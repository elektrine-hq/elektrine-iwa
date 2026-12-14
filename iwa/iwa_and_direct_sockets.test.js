import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_IWA_CSP,
  DEFAULT_IWA_HEADERS,
  INTEGRITY_BLOCK_MAGIC,
  INTEGRITY_BLOCK_VERSION_V2,
  WBN_MAGIC,
  WBN_VERSION_B2,
  base32DecodeLower,
  base32EncodeLower,
  buildUpdateManifest,
  buildWebBundleWbn,
  cborDecode,
  cborEncode,
  computeIsolatedAppOrigin,
  computeWebBundleId,
  generateEd25519KeyPair,
  parseWebBundleId,
  parseWebBundleWbn,
  signWebBundleSwbn,
  verifySignedWebBundleSwbn,
} from "../scripts/build_iwa.mjs";

import { x25519 } from "@noble/curves/ed25519.js";
import {
  AttestationError,
  DirectSocketError,
  DirectTcpChannel,
  DirectUdpChannel,
  NOX_CELL_BYTES,
  NOX_CELL_TYPE_COVER,
  NOX_CELL_TYPE_DATA,
  NOX_CELL_TYPE_WIREGUARD,
  NOX_MAX_PAYLOAD_BYTES,
  RA_TLS_PROTOCOL_VERSION,
  RA_TLS_RECORD_ALERT,
  RA_TLS_RECORD_CLIENT_ACK,
  computeRaTlsReportData,
  createRaTlsRecordCipher,
  createUdpOrFallbackTransport,
  decodeClientHelloRecord,
  decodeNoxCell,
  deriveRaTlsSessionKeys,
  encodeAttestationRecord,
  encodeNoxCell,
  extractWebBundleIdFromOrigin,
  getDirectSocketsCapabilities,
  isIsolatedWebAppContext,
  openAttestedTcpChannel,
  selectTransportStrategy,
} from "./direct_sockets.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const encoder = new TextEncoder();
const decoder = new TextDecoder();

// --- In-memory bidirectional stream helpers for deterministic socket mocks ---

function createAsyncQueue() {
  const items = [];
  const waiters = [];
  let closed = false;

  return {
    push(value) {
      if (closed) return;
      const waiter = waiters.shift();
      if (waiter) {
        waiter.resolve({ value, done: false });
      } else {
        items.push(value);
      }
    },
    close() {
      if (closed) return;
      closed = true;
      while (waiters.length > 0) {
        waiters.shift().resolve({ value: undefined, done: true });
      }
    },
    toReadableStream() {
      return {
        getReader() {
          return {
            read() {
              if (items.length > 0) {
                return Promise.resolve({ value: items.shift(), done: false });
              }
              if (closed) {
                return Promise.resolve({ value: undefined, done: true });
              }
              return new Promise((resolve) => waiters.push({ resolve }));
            },
            cancel() {
              closed = true;
              while (waiters.length > 0) {
                waiters.shift().resolve({ value: undefined, done: true });
              }
              return Promise.resolve();
            },
            releaseLock() {},
          };
        },
      };
    },
  };
}

function createMockTcpPair({
  remoteAddress = "198.51.100.10",
  remotePort = 443,
  localAddress = "127.0.0.1",
  localPort = 54321,
  chunkSplitSize = null,
} = {}) {
  const clientToServer = createAsyncQueue();
  const serverToClient = createAsyncQueue();
  let closed = false;

  function makeSide(inQueue, outQueue, sideMeta) {
    const info = {
      readable: inQueue.toReadableStream(),
      writable: {
        getWriter() {
          return {
            write(chunk) {
              if (closed) return Promise.reject(new Error("Mock TCP socket closed"));
              const bytes = chunk instanceof Uint8Array ? new Uint8Array(chunk) : new Uint8Array(chunk);
              if (chunkSplitSize && chunkSplitSize > 0) {
                for (let i = 0; i < bytes.byteLength; i += chunkSplitSize) {
                  outQueue.push(bytes.slice(i, i + chunkSplitSize));
                }
              } else {
                outQueue.push(bytes);
              }
              return Promise.resolve();
            },
            close() {
              outQueue.close();
              return Promise.resolve();
            },
            releaseLock() {},
          };
        },
      },
      ...sideMeta,
    };

    return {
      opened: Promise.resolve(info),
      close() {
        closed = true;
        inQueue.close();
        outQueue.close();
        return Promise.resolve();
      },
      isClosed: () => closed,
    };
  }

  return {
    clientSocket: makeSide(serverToClient, clientToServer, {
      remoteAddress,
      remotePort,
      localAddress,
      localPort,
    }),
    serverSocket: makeSide(clientToServer, serverToClient, {
      remoteAddress: localAddress,
      remotePort: localPort,
      localAddress: remoteAddress,
      localPort: remotePort,
    }),
  };
}

function createMockUdpPair({
  remoteAddress = "203.0.113.42",
  remotePort = 4433,
  localAddress = "127.0.0.1",
  localPort = 49152,
} = {}) {
  const aToB = createAsyncQueue();
  const bToA = createAsyncQueue();
  let closed = false;

  function makeEndpoint(inQ, outQ, meta) {
    return {
      opened: Promise.resolve({
        readable: inQ.toReadableStream(),
        writable: {
          getWriter() {
            return {
              write(msg) {
                if (closed) return Promise.reject(new Error("Mock UDP socket closed"));
                outQ.push({
                  data: new Uint8Array(msg.data),
                  remoteAddress: meta.localAddress,
                  remotePort: meta.localPort,
                });
                return Promise.resolve();
              },
              close() {
                outQ.close();
                return Promise.resolve();
              },
              releaseLock() {},
            };
          },
        },
        ...meta,
      }),
      close() {
        closed = true;
        inQ.close();
        outQ.close();
        return Promise.resolve();
      },
    };
  }

  return {
    clientSocket: makeEndpoint(bToA, aToB, { remoteAddress, remotePort, localAddress, localPort }),
    serverSocket: makeEndpoint(aToB, bToA, {
      remoteAddress: localAddress,
      remotePort: localPort,
      localAddress: remoteAddress,
      localPort: remotePort,
    }),
  };
}

// --- Real AMD SEV-SNP 1184-byte Report & ARK->ASK->VCEK Builder --------------

function openssl(args) {
  return execFileSync("openssl", args, { stdio: ["ignore", "pipe", "pipe"] });
}

function derIntHex(val) {
  if (val < 128) return "0201" + val.toString(16).padStart(2, "0").toUpperCase();
  return "020200" + val.toString(16).padStart(2, "0").toUpperCase();
}

function derEcdsaToSevLe72(derSig) {
  let pos = 0;
  assert.equal(derSig[pos++], 0x30);
  if (derSig[pos] & 0x80) pos += 1 + (derSig[pos] & 0x7f);
  else pos += 1;
  const parts = [];
  for (let i = 0; i < 2; i += 1) {
    assert.equal(derSig[pos++], 0x02);
    const len = derSig[pos++];
    let v = derSig.subarray(pos, pos + len);
    pos += len;
    while (v.length > 48 && v[0] === 0) v = v.subarray(1);
    const be48 = Buffer.alloc(48);
    v.copy(be48, 48 - v.length);
    const le72 = Buffer.alloc(72);
    for (let j = 0; j < 48; j += 1) le72[j] = be48[47 - j];
    parts.push(le72);
  }
  return parts;
}

function buildSyntheticSevSnpAttestation({
  reportData,
  measurement = crypto.randomBytes(48),
  policy = 0x30000n,
  blSpl = 4,
  teeSpl = 0,
  snpSpl = 29,
  ucodeSpl = 222,
}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "iwa-ratls-snp-"));
  try {
    const chipId = crypto.randomBytes(64);
    const arkKey = path.join(dir, "ark.key");
    const askKey = path.join(dir, "ask.key");
    const vcekKey = path.join(dir, "vcek.key");
    const arkCrt = path.join(dir, "ark.pem");
    const askCsr = path.join(dir, "ask.csr");
    const askCrt = path.join(dir, "ask.pem");
    const vcekCsr = path.join(dir, "vcek.csr");
    const vcekDerPath = path.join(dir, "vcek.der");
    const arkDerPath = path.join(dir, "ark.der");
    const askDerPath = path.join(dir, "ask.der");
    const caExt = path.join(dir, "ca.ext");
    const vcekExt = path.join(dir, "vcek.ext");

    fs.writeFileSync(
      caExt,
      "basicConstraints = critical, CA:true\nkeyUsage = critical, keyCertSign, cRLSign\n",
    );
    fs.writeFileSync(
      vcekExt,
      [
        "basicConstraints = critical, CA:false",
        "keyUsage = critical, digitalSignature",
        `1.3.6.1.4.1.3704.1.3.1 = DER:${derIntHex(blSpl)}`,
        `1.3.6.1.4.1.3704.1.3.2 = DER:${derIntHex(teeSpl)}`,
        `1.3.6.1.4.1.3704.1.3.3 = DER:${derIntHex(snpSpl)}`,
        `1.3.6.1.4.1.3704.1.3.8 = DER:${derIntHex(ucodeSpl)}`,
        `1.3.6.1.4.1.3704.1.4 = DER:${chipId.toString("hex").toUpperCase()}`,
      ].join("\n") + "\n",
    );

    openssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", arkKey]);
    openssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", askKey]);
    openssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", vcekKey]);

    openssl([
      "req", "-new", "-x509", "-sha384", "-days", "30",
      "-key", arkKey, "-subj", "/O=Test AMD/CN=ARK-Milan",
      "-addext", "basicConstraints=critical,CA:true",
      "-addext", "keyUsage=critical,keyCertSign,cRLSign",
      "-out", arkCrt,
    ]);
    openssl(["req", "-new", "-sha384", "-key", askKey, "-subj", "/O=Test AMD/CN=SEV-Milan", "-out", askCsr]);
    openssl([
      "x509", "-req", "-sha384", "-days", "30",
      "-in", askCsr, "-CA", arkCrt, "-CAkey", arkKey, "-CAcreateserial",
      "-extfile", caExt, "-out", askCrt,
    ]);
    openssl(["req", "-new", "-sha384", "-key", vcekKey, "-subj", "/O=Test AMD/CN=SEV-VCEK", "-out", vcekCsr]);
    openssl([
      "x509", "-req", "-sha384", "-days", "30",
      "-in", vcekCsr, "-CA", askCrt, "-CAkey", askKey, "-CAcreateserial",
      "-extfile", vcekExt, "-outform", "DER", "-out", vcekDerPath,
    ]);
    openssl(["x509", "-in", arkCrt, "-outform", "DER", "-out", arkDerPath]);
    openssl(["x509", "-in", askCrt, "-outform", "DER", "-out", askDerPath]);

    const arkDer = fs.readFileSync(arkDerPath);
    const askDer = fs.readFileSync(askDerPath);
    const vcekDer = fs.readFileSync(vcekDerPath);
    const arkFp = crypto.createHash("sha256").update(arkDer).digest("hex");

    const raw = Buffer.alloc(1184);
    raw.writeUInt32LE(5, 0);
    raw.writeBigUInt64LE(policy, 8);
    raw.writeUInt32LE(0, 48); // VMPL 0
    raw.writeUInt32LE(1, 52); // ECDSA P-384 SHA-384
    raw.writeUInt32LE(0, 72); // VCEK signing key
    Buffer.from(reportData).copy(raw, 80);
    Buffer.from(measurement).copy(raw, 144);
    raw[0x180] = blSpl;
    raw[0x181] = teeSpl;
    raw[0x186] = snpSpl;
    raw[0x187] = ucodeSpl;
    chipId.copy(raw, 0x1a0);
    raw[0x1e0] = blSpl;
    raw[0x1e1] = teeSpl;
    raw[0x1e6] = snpSpl;
    raw[0x1e7] = ucodeSpl;
    raw[0x1f0] = blSpl;
    raw[0x1f1] = teeSpl;
    raw[0x1f6] = snpSpl;
    raw[0x1f7] = ucodeSpl;

    const vcekPem = fs.readFileSync(vcekKey, "utf8");
    const derSig = crypto.sign("sha384", raw.subarray(0, 672), vcekPem);
    const [rLe, sLe] = derEcdsaToSevLe72(derSig);
    rLe.copy(raw, 672);
    sLe.copy(raw, 744);

    return {
      reportB64: raw.toString("base64"),
      measurementHex: Buffer.from(measurement).toString("hex"),
      arkFp,
      certBundle: {
        generation: "Milan",
        ark_der_b64: arkDer.toString("base64"),
        ask_der_b64: askDer.toString("base64"),
        vcek_der_b64: vcekDer.toString("base64"),
      },
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ============================================================================
// 1. WICG Web Bundle ID, CBOR, `.wbn` b2 & Integrity Block v2 Tests
// ============================================================================

test("computeWebBundleId implements exact WICG Ed25519 RFC 4648 base32 encoding", () => {
  // Known vector: 32 zero bytes || 0x00 0x01 0x02 -> 54 'a's + "ic" (56 chars)
  const zeroPub = new Uint8Array(32);
  const zeroId = computeWebBundleId(zeroPub);
  assert.equal(zeroId.length, 56);
  assert.equal(zeroId, `${"a".repeat(54)}ic`);
  assert.equal(computeIsolatedAppOrigin(zeroPub), `isolated-app://${"a".repeat(54)}ic/`);

  // Round-trip base32 and parseWebBundleId with a random Ed25519 key pair
  const kp = generateEd25519KeyPair();
  assert.equal(kp.webBundleId.length, 56);
  assert.match(kp.webBundleId, /^[a-z2-7]{52}aaic$/);
  assert.equal(kp.origin, `isolated-app://${kp.webBundleId}/`);

  const parsed = parseWebBundleId(kp.origin);
  assert.equal(parsed.id, kp.webBundleId);
  assert.deepEqual(parsed.publicKeyRaw32, kp.publicKeyRaw32);

  // Base32 encode/decode sanity
  const sample = encoder.encode("elektrine-iwa");
  assert.deepEqual(base32DecodeLower(base32EncodeLower(sample)), sample);

  // Invalid key length must throw
  assert.throws(() => computeWebBundleId(new Uint8Array(31)), /32 bytes/);
  assert.throws(() => parseWebBundleId("isolated-app://invalid!/"), /56 lowercase/);
});

test("deterministic CBOR encoder sorts map keys canonically and round-trips", () => {
  const objA = { webBundleId: "abc", z: 1, a: 2, ed25519PublicKey: new Uint8Array([1, 2, 3]) };
  const objB = { ed25519PublicKey: new Uint8Array([1, 2, 3]), a: 2, webBundleId: "abc", z: 1 };
  const encA = cborEncode(objA);
  const encB = cborEncode(objB);
  assert.deepEqual(encA, encB);

  const decoded = cborDecode(encA);
  assert.equal(decoded.nextOffset, encA.byteLength);
  assert.deepEqual(Object.keys(decoded.value), ["a", "z", "webBundleId", "ed25519PublicKey"]);
  assert.deepEqual(decoded.value.ed25519PublicKey, new Uint8Array([1, 2, 3]));
});

test("buildWebBundleWbn creates valid deterministic b2 CBOR bundle with mandatory IWA headers", () => {
  const html = "<!DOCTYPE html><title>Elektrine IWA</title>";
  const manifest = JSON.stringify({ name: "Elektrine", version: "1.0.0", start_url: "/" });
  const js = "export const ok = true;";

  const entriesForward = [
    { url: "/", body: html, contentType: "text/html; charset=utf-8" },
    { url: "/.well-known/manifest.webmanifest", body: manifest },
    { url: "/assets/app.js", body: js },
  ];
  const entriesReversed = [...entriesForward].reverse();

  const wbnA = buildWebBundleWbn(entriesForward, { primaryUrl: "/" });
  const wbnB = buildWebBundleWbn(entriesReversed, { primaryUrl: "/" });
  assert.deepEqual(wbnA, wbnB);

  // Verify leading CBOR header encodes [8-byte 🌐📦, 4-byte b2\0\0, ...]
  const top = cborDecode(wbnA);
  assert.equal(top.nextOffset, wbnA.byteLength);
  assert.equal(top.value.length, 5);
  assert.deepEqual(top.value[0], WBN_MAGIC);
  assert.deepEqual(top.value[1], WBN_VERSION_B2);

  // Verify parseWebBundleWbn extracts exact payloads and all mandatory IWA isolation headers
  const parsed = parseWebBundleWbn(wbnA);
  assert.equal(parsed.primaryUrl, "/");
  assert.equal(parsed.totalLength, wbnA.byteLength);
  assert.equal(parsed.entries.size, 3);

  const rootEntry = parsed.entries.get("/");
  assert.equal(rootEntry.status, 200);
  assert.equal(decoder.decode(rootEntry.body), html);
  assert.equal(rootEntry.headers["cross-origin-opener-policy"], "same-origin");
  assert.equal(rootEntry.headers["cross-origin-embedder-policy"], "require-corp");
  assert.equal(rootEntry.headers["cross-origin-resource-policy"], "same-origin");
  assert.equal(rootEntry.headers["content-security-policy"], DEFAULT_IWA_CSP);
  assert.equal(
    parsed.entries.get("/.well-known/manifest.webmanifest").headers["content-type"],
    "application/manifest+json; charset=utf-8",
  );
  assert.equal(DEFAULT_IWA_HEADERS["cross-origin-opener-policy"], "same-origin");
});

test("Integrity Block v2 Ed25519 sign + verify passes and rejects every tamper vector", () => {
  const kp = generateEd25519KeyPair();
  const otherKp = generateEd25519KeyPair();

  const wbn = buildWebBundleWbn([
    { url: "/", body: "<!DOCTYPE html><div id=\"iwa-root\"></div>" },
    { url: "/.well-known/manifest.webmanifest", body: "{\"name\":\"Elektrine\",\"version\":\"1.0.0\"}" },
  ]);

  const swbn = signWebBundleSwbn(wbn, {
    privateKeyPem: kp.privateKeyPem,
    publicKeyRaw32: kp.publicKeyRaw32,
  });

  // Check raw leading Integrity Block v2 CBOR structure
  const ibDecoded = cborDecode(swbn, 0);
  assert.equal(ibDecoded.value.length, 4);
  assert.deepEqual(ibDecoded.value[0], INTEGRITY_BLOCK_MAGIC);
  assert.deepEqual(ibDecoded.value[1], INTEGRITY_BLOCK_VERSION_V2);
  assert.equal(ibDecoded.value[2].webBundleId, kp.webBundleId);
  assert.equal(ibDecoded.value[3].length, 1);

  // Cryptographic verification succeeds with expected public key
  const ok = verifySignedWebBundleSwbn(swbn, kp.publicKeyRaw32);
  assert.equal(ok.ok, true);
  assert.equal(ok.webBundleId, kp.webBundleId);
  assert.equal(ok.origin, kp.origin);
  assert.equal(ok.wbnByteLength, wbn.byteLength);
  assert.equal(ok.primaryUrl, null);
  assert.equal(ok.entries.size, 2);

  // 0. Signed Web Bundle with a `primary` section must be rejected (Chromium IWA requirement)
  const wbnWithPrimary = buildWebBundleWbn(
    [{ url: "/", body: "<!DOCTYPE html><div id=\"iwa-root\"></div>" }],
    { primaryUrl: "/" },
  );
  const swbnWithPrimary = signWebBundleSwbn(wbnWithPrimary, {
    privateKeyPem: kp.privateKeyPem,
    publicKeyRaw32: kp.publicKeyRaw32,
  });
  const primaryRes = verifySignedWebBundleSwbn(swbnWithPrimary, kp.publicKeyRaw32);
  assert.equal(primaryRes.ok, false);
  assert.equal(primaryRes.reason, "unexpected_primary_url");

  // 1. Tamper 1 bit inside WBN body -> fails verification
  const tamperedBody = new Uint8Array(swbn);
  tamperedBody[swbn.byteLength - 20] ^= 0x01;
  assert.equal(verifySignedWebBundleSwbn(tamperedBody, kp.publicKeyRaw32).ok, false);

  // 2. Tamper 1 bit inside Ed25519 signature (end of Integrity Block) -> fails verification
  const tamperedSig = new Uint8Array(swbn);
  tamperedSig[ibDecoded.nextOffset - 1] ^= 0x80;
  const sigRes = verifySignedWebBundleSwbn(tamperedSig, kp.publicKeyRaw32);
  assert.equal(sigRes.ok, false);
  assert.equal(sigRes.reason, "invalid_ed25519_signature");

  // 3. Verify against wrong expected public key -> fails closed
  const wrongKeyRes = verifySignedWebBundleSwbn(swbn, otherKp.publicKeyRaw32);
  assert.equal(wrongKeyRes.ok, false);
  assert.equal(wrongKeyRes.reason, "web_bundle_id_mismatch");

  // 4. Corrupt Integrity Block magic -> fails closed
  const badMagic = new Uint8Array(swbn);
  badMagic[2] ^= 0xff;
  const magicRes = verifySignedWebBundleSwbn(badMagic, kp.publicKeyRaw32);
  assert.equal(magicRes.ok, false);
  assert.equal(magicRes.reason, "invalid_integrity_block_magic");

  // 5. Append trailing garbage byte -> fails closed
  const withTrailing = new Uint8Array(swbn.byteLength + 1);
  withTrailing.set(swbn, 0);
  withTrailing[swbn.byteLength] = 0x42;
  assert.equal(verifySignedWebBundleSwbn(withTrailing, kp.publicKeyRaw32).ok, false);

  // 6. Update manifest builder schema check
  const updateManifest = buildUpdateManifest({ version: "1.0.0", src: "./elektrine.swbn" });
  assert.deepEqual(updateManifest, {
    versions: [{ version: "1.0.0", src: "./elektrine.swbn" }],
  });
});

test("IWA manifest.webmanifest and index.html enforce zero-inline-script & Direct Sockets policies", () => {
  const manifestPath = path.join(__dirname, "manifest.webmanifest");
  const htmlPath = path.join(__dirname, "index.html");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const html = fs.readFileSync(htmlPath, "utf8");

  assert.equal(manifest.name, "Elektrine");
  assert.equal(manifest.start_url, "/");
  assert.equal(manifest.display, "standalone");
  assert.equal(manifest.isolated_storage, true);
  assert.deepEqual(manifest.permissions_policy["direct-sockets"], ["self"]);
  assert.deepEqual(manifest.permissions_policy["direct-sockets-private"], ["self"]);
  assert.deepEqual(manifest.permissions_policy["cross-origin-isolated"], ["self"]);
  assert.deepEqual(manifest.permissions_policy["clipboard-write"], ["self"]);

  assert.match(html, /rel="manifest"\s+href="\/\.well-known\/manifest\.webmanifest"/);
  assert.match(html, /<script\s+type="module"\s+src="\.\/iwa_app\.js"><\/script>/);
  assert.doesNotMatch(html, /https?:\/\//i);
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>[\s\S]*?\S[\s\S]*?<\/script>/i);
});

// ============================================================================
// 2. Direct Sockets Capabilities, TCP Framing & RA-TLS Attestation Tests
// ============================================================================

test("IWA origin detection, capabilities, and datagram strategy selection work cleanly", () => {
  const validId = `${"a".repeat(54)}ic`;
  assert.equal(isIsolatedWebAppContext({ protocol: "isolated-app:" }), true);
  assert.equal(isIsolatedWebAppContext({ protocol: "https:" }), false);
  assert.equal(extractWebBundleIdFromOrigin(`isolated-app://${validId}/`), validId);
  assert.equal(extractWebBundleIdFromOrigin("https://elektrine.com/"), null);

  const iwaEnv = {
    TCPSocket: class {},
    UDPSocket: class {},
    TCPServerSocket: class {},
    location: { protocol: "isolated-app:", origin: `isolated-app://${validId}` },
    crossOriginIsolated: true,
  };
  assert.deepEqual(getDirectSocketsCapabilities(iwaEnv), {
    tcp: true,
    udp: true,
    tcpServer: true,
    isolatedApp: true,
    crossOriginIsolated: true,
  });

  assert.equal(selectTransportStrategy({ env: iwaEnv }), "direct-udp");
  assert.equal(
    selectTransportStrategy({
      env: {},
      ohttpRelayUrl: "https://elektrine.com/api/ohttp",
    }),
    "ohttp",
  );
  assert.equal(selectTransportStrategy({ env: {} }), "unavailable");
});

test("DirectTcpChannel handles fragmented streams, bounded maxFrameBytes, and AbortSignal", async () => {
  // Split every write into 3-byte chunks to exercise reassembly across frame boundaries
  const pair = createMockTcpPair({ chunkSplitSize: 3 });
  class MockTcpSocket {
    constructor() {
      return pair.clientSocket;
    }
  }

  const client = new DirectTcpChannel("mx.elektrine.com", 443, {
    maxFrameBytes: 128,
    tcpSocketCtor: MockTcpSocket,
  });
  await client.open();

  const server = await DirectTcpChannel.fromAcceptedSocket(pair.serverSocket, {
    maxFrameBytes: 128,
  });

  const msg = encoder.encode("elektrine-bounded-frame-test-payload");
  await client.writeFrame(msg);
  const receivedByServer = await server.readFrame();
  assert.deepEqual(receivedByServer, msg);

  // Oversized inbound frame length must fail closed immediately
  const oversizedHeader = new Uint8Array(4);
  new DataView(oversizedHeader.buffer).setUint32(0, 50_000, false);
  await server.write(oversizedHeader);
  await assert.rejects(
    () => client.readFrame(),
    (err) => err instanceof DirectSocketError && err.code === "FRAME_TOO_LARGE",
  );

  // AbortSignal cancels a pending read cleanly
  const ac = new AbortController();
  const pendingRead = server.readFrame({ signal: ac.signal, timeoutMs: 5000 });
  ac.abort("user-cancelled");
  await assert.rejects(
    () => pendingRead,
    (err) => err instanceof DirectSocketError && err.code === "ABORTED",
  );

  await client.close();
  await server.close();
});

test("openAttestedTcpChannel verifies real AMD SEV-SNP hardware chain + UKI measurement and encrypts traffic with X25519 + AES-256-GCM", async () => {
  const pair = createMockTcpPair();
  const expectedMeasurement = crypto.randomBytes(48);
  const expectedMeasurementHex = expectedMeasurement.toString("hex");
  const challengeBytes = new Uint8Array(crypto.randomBytes(32));
  const serverEphemeralSk = new Uint8Array(crypto.randomBytes(32));
  const serverEphemeralPub = x25519.getPublicKey(serverEphemeralSk);

  let ackReceived = null;
  let rawWireCiphertext = null;
  let snpArkFp = null;

  const serverTask = (async () => {
    const srv = await DirectTcpChannel.fromAcceptedSocket(pair.serverSocket);
    const { clientNonce, clientEphemeralPub } = decodeClientHelloRecord(await srv.readFrame());
    assert.deepEqual(clientNonce, challengeBytes);
    assert.equal(clientEphemeralPub.byteLength, 32);

    const expectedReportData = await computeRaTlsReportData(
      clientNonce,
      serverEphemeralPub,
      clientEphemeralPub,
    );
    const snp = buildSyntheticSevSnpAttestation({
      reportData: expectedReportData,
      measurement: expectedMeasurement,
    });
    snpArkFp = snp.arkFp;

    await srv.writeFrame(
      encodeAttestationRecord({
        report_b64: snp.reportB64,
        certBundle: snp.certBundle,
        peer_x25519_pub_b64: Buffer.from(serverEphemeralPub).toString("base64"),
      }),
    );

    ackReceived = await srv.readFrame();

    const srvKeys = await deriveRaTlsSessionKeys({
      localSecretKey: serverEphemeralSk,
      remotePublicKey: clientEphemeralPub,
      clientNonce,
      clientPublicKey: clientEphemeralPub,
      serverPublicKey: serverEphemeralPub,
      role: "server",
    });
    const srvCipher = createRaTlsRecordCipher(srvKeys);

    // Wire frame MUST be encrypted ciphertext (must NOT contain plaintext)
    rawWireCiphertext = await srv.readFrame();
    const appMsg = await srvCipher.openRecord(rawWireCiphertext);
    const replyWire = await srvCipher.sealRecord(
      encoder.encode(`attested-echo:${decoder.decode(appMsg)}`),
    );
    await srv.writeFrame(replyWire);

    // Send a tampered ciphertext record -> client MUST fail closed with RA_TLS_DECRYPT_FAILED
    const tamperedWire = new Uint8Array(await srvCipher.sealRecord(encoder.encode("tamper-test")));
    tamperedWire[tamperedWire.byteLength - 1] ^= 0xff;
    await srv.writeFrame(tamperedWire);

    await srv.close();
  })();

  class MockTcpSocket {
    constructor() {
      return pair.clientSocket;
    }
  }

  // Uses built-in verifyHardwareChain: true (default) with zero custom hook!
  const channel = await openAttestedTcpChannel({
    host: "mx.elektrine.com",
    port: 443,
    challengeBytes,
    expectedUkiMeasurements: [expectedMeasurementHex],
    hardwareVerifyOptions: {
      pinnedArkFingerprints: {
        get Milan() {
          return snpArkFp;
        },
      },
    },
    tcpSocketCtor: MockTcpSocket,
  });

  assert.equal(channel.isAttested, true);
  assert.equal(channel.isEncrypted, true);
  assert.equal(channel.measurementHex, expectedMeasurementHex);
  assert.equal(channel.attestation.generation, "Milan");
  assert.equal(channel.attestation.encrypted, true);
  assert.equal(channel.attestation.cipherSuite, "X25519-HKDF-SHA256-AES-256-GCM");

  // Raw unencrypted write()/readChunk() MUST be refused on attested channels
  await assert.rejects(
    () => channel.write(encoder.encode("plaintext-attempt")),
    (err) => err instanceof DirectSocketError && err.code === "PLAINTEXT_FORBIDDEN_ON_ATTESTED_CHANNEL",
  );

  // Send authenticated + encrypted application payload after RA-TLS attestation completes
  const secretPlaintext = "secret-session-init";
  await channel.writeFrame(encoder.encode(secretPlaintext));
  const echo = await channel.readFrame();
  assert.equal(decoder.decode(echo), `attested-echo:${secretPlaintext}`);

  // Tampered wire frame must fail AES-256-GCM authentication
  await assert.rejects(
    () => channel.readFrame(),
    (err) => err instanceof DirectSocketError && err.code === "RA_TLS_DECRYPT_FAILED",
  );

  await channel.close();
  await serverTask;

  // Verify raw wire bytes did NOT transmit plaintext
  assert.ok(rawWireCiphertext && rawWireCiphertext.byteLength > secretPlaintext.length);
  assert.equal(Buffer.from(rawWireCiphertext).includes(Buffer.from(secretPlaintext)), false);

  assert.deepEqual(
    ackReceived,
    new Uint8Array([RA_TLS_RECORD_CLIENT_ACK, RA_TLS_PROTOCOL_VERSION, 0x00]),
  );
});

test("openAttestedTcpChannel supports custom verifyAttestation hook alongside SNP measurement pin and encrypted session", async () => {
  const pair = createMockTcpPair();
  const expectedMeasurement = crypto.randomBytes(48);
  const expectedMeasurementHex = expectedMeasurement.toString("hex");
  const serverSk = new Uint8Array(crypto.randomBytes(32));
  const serverPub = x25519.getPublicKey(serverSk);
  let hookCalled = false;

  const serverTask = (async () => {
    const srv = await DirectTcpChannel.fromAcceptedSocket(pair.serverSocket);
    const { clientNonce, clientEphemeralPub } = decodeClientHelloRecord(await srv.readFrame());
    const snp = buildSyntheticSevSnpAttestation({
      reportData: await computeRaTlsReportData(clientNonce, serverPub, clientEphemeralPub),
      measurement: expectedMeasurement,
    });
    await srv.writeFrame(
      encodeAttestationRecord({
        report_b64: snp.reportB64,
        peer_x25519_pub_b64: Buffer.from(serverPub).toString("base64"),
      }),
    );
    await srv.readFrame(); // ClientAck
    await srv.close();
  })();

  const channel = await openAttestedTcpChannel({
    host: "edge.elektrine.com",
    port: 443,
    expectedUkiMeasurements: [expectedMeasurementHex],
    tcpSocketCtor: class {
      constructor() {
        return pair.clientSocket;
      }
    },
    verifyAttestation: async ({ report, clientNonce, clientEphemeralPub, peerEphemeralPub }) => {
      hookCalled = true;
      assert.equal(report.measurementHex, expectedMeasurementHex);
      assert.equal(clientNonce.byteLength, 32);
      assert.equal(clientEphemeralPub.byteLength, 32);
      assert.deepEqual(peerEphemeralPub, serverPub);
      return { ok: true, generation: "Milan", policy: "custom-pinned" };
    },
  });

  assert.equal(hookCalled, true);
  assert.equal(channel.isAttested, true);
  assert.equal(channel.isEncrypted, true);
  assert.equal(channel.attestation.verifierDetails.policy, "custom-pinned");
  await channel.close();
  await serverTask;
});

test("openAttestedTcpChannel fails closed on missing peer X25519 key, UKI mismatch, stale nonce, debug policy, or unverified sig", async () => {
  // 1. Empty expectedUkiMeasurements fails before opening socket
  let socketConstructed = false;
  await assert.rejects(
    () =>
      openAttestedTcpChannel({
        host: "mx.elektrine.com",
        port: 443,
        expectedUkiMeasurements: [],
        tcpSocketCtor: class {
          constructor() {
            socketConstructed = true;
          }
        },
      }),
    (err) => err instanceof AttestationError && err.code === "MISSING_EXPECTED_MEASUREMENTS",
  );
  assert.equal(socketConstructed, false);

  // Helper to run negative RA-TLS server scenario
  async function runRejectedScenario({
    pinnedHex,
    buildEnvelope,
    verifyAttestation = null,
    verifyHardwareChain = true,
  }) {
    const pair = createMockTcpPair();
    let alertFrame = null;

    const srvTask = (async () => {
      const srv = await DirectTcpChannel.fromAcceptedSocket(pair.serverSocket);
      const { clientNonce, clientEphemeralPub } = decodeClientHelloRecord(await srv.readFrame());
      const envelope = await buildEnvelope(clientNonce, clientEphemeralPub);
      await srv.writeFrame(encodeAttestationRecord(envelope));
      try {
        alertFrame = await srv.readFrame({ timeoutMs: 500 });
      } catch {
        // Socket may close immediately
      }
      await srv.close();
    })();

    let thrown = null;
    try {
      await openAttestedTcpChannel({
        host: "mx.elektrine.com",
        port: 443,
        expectedUkiMeasurements: [pinnedHex],
        tcpSocketCtor: class {
          constructor() {
            return pair.clientSocket;
          }
        },
        verifyAttestation,
        verifyHardwareChain,
      });
    } catch (err) {
      thrown = err;
    }

    await srvTask;
    assert.equal(pair.clientSocket.isClosed(), true);
    return { thrown, alertFrame };
  }

  const pinnedMeasurement = crypto.randomBytes(48);
  const pinnedHex = pinnedMeasurement.toString("hex");
  const rogueMeasurement = crypto.randomBytes(48);
  const validPeerPub = x25519.getPublicKey(new Uint8Array(crypto.randomBytes(32)));
  const validPeerPubB64 = Buffer.from(validPeerPub).toString("base64");

  // 1b. Peer omits ephemeral X25519 key (refuse unencrypted channel) -> MISSING_PEER_EPHEMERAL_KEY
  const noPeerKey = await runRejectedScenario({
    pinnedHex,
    buildEnvelope: async (nonce) => {
      const snp = buildSyntheticSevSnpAttestation({
        reportData: await computeRaTlsReportData(nonce),
        measurement: pinnedMeasurement,
      });
      return { report_b64: snp.reportB64 };
    },
    verifyAttestation: () => ({ ok: true }),
  });
  assert.ok(noPeerKey.thrown instanceof AttestationError);
  assert.equal(noPeerKey.thrown.code, "MISSING_PEER_EPHEMERAL_KEY");

  // 2. Wrong UKI measurement -> UKI_MEASUREMENT_MISMATCH + alert sent
  const wrongUki = await runRejectedScenario({
    pinnedHex,
    buildEnvelope: async (nonce, clientPub) => {
      const snp = buildSyntheticSevSnpAttestation({
        reportData: await computeRaTlsReportData(nonce, validPeerPub, clientPub),
        measurement: rogueMeasurement,
      });
      return { report_b64: snp.reportB64, peer_x25519_pub_b64: validPeerPubB64 };
    },
    verifyAttestation: () => ({ ok: true }),
  });
  assert.ok(wrongUki.thrown instanceof AttestationError);
  assert.equal(wrongUki.thrown.code, "UKI_MEASUREMENT_MISMATCH");
  assert.equal(wrongUki.alertFrame?.[0], RA_TLS_RECORD_ALERT);

  // 3. Replayed/wrong client nonce in report_data -> REPORT_DATA_BINDING_MISMATCH
  const staleNonce = await runRejectedScenario({
    pinnedHex,
    buildEnvelope: async () => {
      const snp = buildSyntheticSevSnpAttestation({
        reportData: crypto.randomBytes(64),
        measurement: pinnedMeasurement,
      });
      return { report_b64: snp.reportB64, peer_x25519_pub_b64: validPeerPubB64 };
    },
    verifyAttestation: () => ({ ok: true }),
  });
  assert.ok(staleNonce.thrown instanceof AttestationError);
  assert.equal(staleNonce.thrown.code, "REPORT_DATA_BINDING_MISMATCH");

  // 4. Debug policy enabled in SEV-SNP report -> INVALID_SNP_REPORT
  const debugReport = await runRejectedScenario({
    pinnedHex,
    buildEnvelope: async (nonce, clientPub) => {
      const snp = buildSyntheticSevSnpAttestation({
        reportData: await computeRaTlsReportData(nonce, validPeerPub, clientPub),
        measurement: pinnedMeasurement,
        policy: 0x30000n | (1n << 19n),
      });
      return { report_b64: snp.reportB64, peer_x25519_pub_b64: validPeerPubB64 };
    },
    verifyAttestation: () => ({ ok: true }),
  });
  assert.ok(debugReport.thrown instanceof AttestationError);
  assert.equal(debugReport.thrown.code, "INVALID_SNP_REPORT");
  assert.equal(debugReport.thrown.reason, "debug_policy_enabled");

  // 5. Unpinned ARK fingerprint in certBundle -> HARDWARE_CHAIN_FAILED
  const unpinnedArk = await runRejectedScenario({
    pinnedHex,
    buildEnvelope: async (nonce, clientPub) => {
      const snp = buildSyntheticSevSnpAttestation({
        reportData: await computeRaTlsReportData(nonce, validPeerPub, clientPub),
        measurement: pinnedMeasurement,
      });
      return {
        report_b64: snp.reportB64,
        certBundle: snp.certBundle,
        peer_x25519_pub_b64: validPeerPubB64,
      };
    },
  });
  assert.ok(unpinnedArk.thrown instanceof AttestationError);
  assert.equal(unpinnedArk.thrown.code, "HARDWARE_CHAIN_FAILED");
  assert.equal(unpinnedArk.thrown.reason, "ark_fingerprint_mismatch");

  // 6. Missing both certBundle and custom verifier -> UNVERIFIED_ATTESTATION_SIGNATURE
  const unverified = await runRejectedScenario({
    pinnedHex,
    buildEnvelope: async (nonce, clientPub) => {
      const snp = buildSyntheticSevSnpAttestation({
        reportData: await computeRaTlsReportData(nonce, validPeerPub, clientPub),
        measurement: pinnedMeasurement,
      });
      return { report_b64: snp.reportB64, peer_x25519_pub_b64: validPeerPubB64 };
    },
  });
  assert.ok(unverified.thrown instanceof AttestationError);
  assert.equal(unverified.thrown.code, "UNVERIFIED_ATTESTATION_SIGNATURE");
});

test("IwaApp.svelte is a focused offline cryptographic verifier without diagnostic clutter", () => {
  const src = fs.readFileSync(path.join(__dirname, "IwaApp.svelte"), "utf8");
  assert.match(src, /Elektrine Offline Verifier/);
  assert.match(src, /runTransparencyVerificationSuite/);
  assert.match(src, /createOriginFetch/);
  assert.doesNotMatch(src, /Boot Local WASM Enclave/);
  assert.doesNotMatch(src, /OHTTP Gateway Test/);
});

// ============================================================================
// 3. DirectUdpChannel (1024-byte Nox/WireGuard Cells) + Fallback Tests
// ============================================================================

test("DirectUdpChannel frames fixed 1024-byte Nox cells, skips cover traffic, and round-trips", async () => {
  // Cell encoding invariants
  const emptyCell = encodeNoxCell(new Uint8Array(0), { sequence: 1 });
  const maxCell = encodeNoxCell(new Uint8Array(NOX_MAX_PAYLOAD_BYTES).fill(0x5a), {
    cellType: NOX_CELL_TYPE_WIREGUARD,
    sequence: 2,
  });
  assert.equal(emptyCell.byteLength, NOX_CELL_BYTES);
  assert.equal(maxCell.byteLength, NOX_CELL_BYTES);
  assert.deepEqual(decodeNoxCell(maxCell).payload, new Uint8Array(NOX_MAX_PAYLOAD_BYTES).fill(0x5a));
  assert.equal(decodeNoxCell(maxCell).cellType, NOX_CELL_TYPE_WIREGUARD);

  assert.throws(
    () => encodeNoxCell(new Uint8Array(NOX_MAX_PAYLOAD_BYTES + 1)),
    (err) => err instanceof DirectSocketError && err.code === "NOX_PAYLOAD_TOO_LARGE",
  );
  assert.throws(
    () => decodeNoxCell(new Uint8Array(512)),
    (err) => err instanceof DirectSocketError && err.code === "INVALID_NOX_CELL_SIZE",
  );
  const badMagicCell = new Uint8Array(NOX_CELL_BYTES);
  assert.throws(
    () => decodeNoxCell(badMagicCell),
    (err) => err instanceof DirectSocketError && err.code === "INVALID_NOX_CELL_MAGIC",
  );

  // Full paired DirectUdpChannel round-trip
  const pair = createMockUdpPair();
  const client = new DirectUdpChannel({
    remoteAddress: "203.0.113.42",
    remotePort: 4433,
    udpSocketCtor: class {
      constructor() {
        return pair.clientSocket;
      }
    },
  });
  const server = new DirectUdpChannel({
    remoteAddress: "127.0.0.1",
    remotePort: 49152,
    udpSocketCtor: class {
      constructor() {
        return pair.serverSocket;
      }
    },
  });

  await client.open();
  await server.open();

  // Send cover cell followed by real data cell
  const coverRes = await client.sendCoverCell();
  assert.equal(coverRes.bytesSent, 1024);
  assert.equal(coverRes.cellType, NOX_CELL_TYPE_COVER);

  const payload = encoder.encode("wireguard-sphinx-onion-packet");
  const sendRes = await client.sendCell(payload, { cellType: NOX_CELL_TYPE_DATA });
  assert.equal(sendRes.bytesSent, 1024);
  assert.equal(sendRes.sequence, 2);

  // Server receives with skipCover: true -> skips dummy cover cell and yields exact payload
  const received = await server.receiveCell({ skipCover: true });
  assert.equal(server.coverCellsSkipped, 1);
  assert.equal(received.rawLength, 1024);
  assert.equal(received.sequence, 2);
  assert.deepEqual(received.payload, payload);

  await client.close();
  await server.close();
});

test("createUdpOrFallbackTransport falls back cleanly to OHTTP outside IWA", async () => {
  // OHTTP relay fallback when UDPSocket does not exist
  let receivedRelayBytes = null;
  const mockFetch = async (_url, init) => {
    receivedRelayBytes = new Uint8Array(init.body);
    const replyCell = encodeNoxCell(encoder.encode("ohttp-cell-reply"), { sequence: 9 });
    return {
      ok: true,
      status: 200,
      async arrayBuffer() {
        return replyCell.buffer;
      },
    };
  };

  const ohttpTransport = createUdpOrFallbackTransport({
    remoteAddress: "nox.elektrine.com",
    remotePort: 4433,
    ohttpRelayUrl: "https://elektrine.com/api/ohttp",
    env: {},
    fetchImpl: mockFetch,
  });
  assert.equal(ohttpTransport.mode, "ohttp-fallback");
  await ohttpTransport.open();
  await ohttpTransport.sendCell(encoder.encode("fallback-ohttp-cell"));
  assert.equal(receivedRelayBytes.byteLength, 1024);
  assert.equal(decoder.decode(decodeNoxCell(receivedRelayBytes).payload), "fallback-ohttp-cell");
  const ohttpReply = await ohttpTransport.receiveCell();
  assert.equal(decoder.decode(ohttpReply.payload), "ohttp-cell-reply");
  await ohttpTransport.close();
});
