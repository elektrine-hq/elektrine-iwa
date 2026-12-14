/**
 * RFC 9458 Oblivious HTTP (OHTTP) + RFC 9292 Binary HTTP (BHTTP) client.
 *
 * Implements DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM matching
 * `elektrine-core::ohttp` and `Elektrine.Security.Ohttp` byte-for-byte.
 */

import { x25519 } from "@noble/curves/ed25519.js";
import { extract, expand } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { createFrontShapedOhttpFetch } from "../front_padding.js";

const OHTTP_KEM_ID = 0x0020;
const OHTTP_KDF_ID = 0x0001;
const OHTTP_AEAD_ID = 0x0001;

const HPKE_VERSION = new TextEncoder().encode("HPKE-v1");
const KEM_SUITE_ID = new Uint8Array([0x4b, 0x45, 0x4d, 0x00, 0x20]);
const HPKE_SUITE_ID = new Uint8Array([
  0x48, 0x50, 0x4b, 0x45, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01,
]);
const REQ_INFO_PREFIX = new TextEncoder().encode("message/bhttp request\0");
const RESP_EXPORTER_CONTEXT = new TextEncoder().encode("message/bhttp response");
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

function concat(...parts) {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function u16Be(n) {
  return new Uint8Array([(n >>> 8) & 0xff, n & 0xff]);
}

function readU16Be(bytes, offset) {
  return (bytes[offset] << 8) | bytes[offset + 1];
}

function labeledExtract(suiteId, salt, label, ikm) {
  const labeledIkm = concat(HPKE_VERSION, suiteId, TEXT_ENCODER.encode(label), ikm);
  return extract(sha256, labeledIkm, salt);
}

function labeledExpand(suiteId, prk, label, info, len) {
  const labeledInfo = concat(u16Be(len), HPKE_VERSION, suiteId, TEXT_ENCODER.encode(label), info);
  return expand(sha256, prk, labeledInfo, len);
}

function encodeVarint(val) {
  if (val < 64) {
    return new Uint8Array([val]);
  }
  if (val < 16384) {
    return new Uint8Array([0x40 | ((val >>> 8) & 0x3f), val & 0xff]);
  }
  if (val < 1073741824) {
    return new Uint8Array([
      0x80 | ((val >>> 24) & 0x3f),
      (val >>> 16) & 0xff,
      (val >>> 8) & 0xff,
      val & 0xff,
    ]);
  }
  throw new Error("bhttp varint overflow");
}

function decodeVarint(bytes, state) {
  if (state.pos >= bytes.length) throw new Error("bhttp unexpected EOF");
  const first = bytes[state.pos];
  const len = 1 << (first >>> 6);
  if (state.pos + len > bytes.length) throw new Error("bhttp truncated varint");
  let val = BigInt(first & 0x3f);
  for (let i = 1; i < len; i += 1) {
    val = (val << 8n) | BigInt(bytes[state.pos + i]);
  }
  state.pos += len;
  return Number(val);
}

function encodeLenBytes(bytes) {
  return concat(encodeVarint(bytes.length), bytes);
}

function decodeLenBytes(bytes, state) {
  const len = decodeVarint(bytes, state);
  if (state.pos + len > bytes.length) throw new Error("bhttp truncated field");
  const out = bytes.subarray(state.pos, state.pos + len);
  state.pos += len;
  return out;
}

function encodeHeaders(headers) {
  const parts = [];
  for (const [k, v] of headers || []) {
    parts.push(encodeLenBytes(TEXT_ENCODER.encode(String(k).toLowerCase())));
    parts.push(encodeLenBytes(TEXT_ENCODER.encode(String(v))));
  }
  return encodeLenBytes(concat(...parts));
}

function decodeHeaders(bytes, state) {
  const section = decodeLenBytes(bytes, state);
  const sub = { pos: 0 };
  const out = [];
  while (sub.pos < section.length) {
    const name = TEXT_DECODER.decode(decodeLenBytes(section, sub));
    const value = TEXT_DECODER.decode(decodeLenBytes(section, sub));
    out.push([name, value]);
  }
  return out;
}

export function padToBucket(bytes, minBucket = 64) {
  let minB = 64;
  while (minB < minBucket) minB *= 2;
  let target = minB;
  while (target < bytes.length) target *= 2;
  const out = new Uint8Array(target);
  out.set(bytes);
  return out;
}

export function encodeBhttpRequest({
  method = "GET",
  scheme = "https",
  authority = "",
  path = "/",
  headers = [],
  body = new Uint8Array(0),
}) {
  const bodyBytes = body instanceof Uint8Array ? body : TEXT_ENCODER.encode(String(body));
  return concat(
    encodeVarint(0),
    encodeLenBytes(TEXT_ENCODER.encode(method)),
    encodeLenBytes(TEXT_ENCODER.encode(scheme)),
    encodeLenBytes(TEXT_ENCODER.encode(authority)),
    encodeLenBytes(TEXT_ENCODER.encode(path)),
    encodeHeaders(headers),
    encodeLenBytes(bodyBytes),
    encodeVarint(0),
  );
}

export function decodeBhttpResponse(bytes) {
  const state = { pos: 0 };
  const framing = decodeVarint(bytes, state);
  if (framing !== 1) throw new Error("bhttp expected response framing");
  let status = decodeVarint(bytes, state);
  while (status >= 100 && status <= 199) {
    decodeHeaders(bytes, state);
    status = decodeVarint(bytes, state);
  }
  if (status < 200 || status > 599) throw new Error("bhttp invalid status");
  const headers = decodeHeaders(bytes, state);
  const body = new Uint8Array(decodeLenBytes(bytes, state));
  if (state.pos < bytes.length) {
    decodeHeaders(bytes, state);
  }
  for (let i = state.pos; i < bytes.length; i += 1) {
    if (bytes[i] !== 0) throw new Error("bhttp non-zero trailing padding");
  }
  return { status, headers, body };
}

export function parseOhttpKeyConfigList(listBytes) {
  const out = [];
  let pos = 0;
  while (pos < listBytes.length) {
    if (pos + 2 > listBytes.length) throw new Error("invalid key config list");
    const len = readU16Be(listBytes, pos);
    pos += 2;
    if (len === 0 || pos + len > listBytes.length) throw new Error("invalid key config length");
    const cfg = listBytes.subarray(pos, pos + len);
    pos += len;
    if (cfg.length < 37) continue;
    const keyId = cfg[0];
    const kemId = readU16Be(cfg, 1);
    const suitesLen = readU16Be(cfg, 35);
    if (kemId !== OHTTP_KEM_ID || 37 + suitesLen !== cfg.length || suitesLen % 4 !== 0) {
      continue;
    }
    let supported = false;
    for (let i = 37; i < cfg.length; i += 4) {
      if (readU16Be(cfg, i) === OHTTP_KDF_ID && readU16Be(cfg, i + 2) === OHTTP_AEAD_ID) {
        supported = true;
        break;
      }
    }
    if (supported) {
      out.push({ keyId, publicKey: new Uint8Array(cfg.subarray(3, 35)) });
    }
  }
  if (out.length === 0) throw new Error("no supported OHTTP key config");
  return out;
}

export async function encapsulateOhttpRequest(keyConfig, plaintextBytes, ephSk = null) {
  const skE = ephSk || crypto.getRandomValues(new Uint8Array(32));
  const enc = x25519.getPublicKey(skE);
  const dh = x25519.getSharedSecret(skE, keyConfig.publicKey);
  if (dh.every((b) => b === 0)) {
    throw new Error("x25519 weak shared secret");
  }

  const kemContext = concat(enc, keyConfig.publicKey);
  const eaePrk = labeledExtract(KEM_SUITE_ID, undefined, "eae_prk", dh);
  const sharedSecret = labeledExpand(KEM_SUITE_ID, eaePrk, "shared_secret", kemContext, 32);

  const hdr = concat(
    new Uint8Array([keyConfig.keyId]),
    u16Be(OHTTP_KEM_ID),
    u16Be(OHTTP_KDF_ID),
    u16Be(OHTTP_AEAD_ID),
  );
  const info = concat(REQ_INFO_PREFIX, hdr);
  const pskIdHash = labeledExtract(HPKE_SUITE_ID, undefined, "psk_id_hash", new Uint8Array(0));
  const infoHash = labeledExtract(HPKE_SUITE_ID, undefined, "info_hash", info);
  const ksContext = concat(new Uint8Array([0x00]), pskIdHash, infoHash);
  const secret = labeledExtract(HPKE_SUITE_ID, sharedSecret, "secret", new Uint8Array(0));

  const key = labeledExpand(HPKE_SUITE_ID, secret, "key", ksContext, 16);
  const baseNonce = labeledExpand(HPKE_SUITE_ID, secret, "base_nonce", ksContext, 12);
  const exporterSecret = labeledExpand(HPKE_SUITE_ID, secret, "exp", ksContext, 32);
  const responseSecret = labeledExpand(
    HPKE_SUITE_ID,
    exporterSecret,
    "sec",
    RESP_EXPORTER_CONTEXT,
    16,
  );

  const aesKey = await crypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["encrypt"]);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: baseNonce, additionalData: new Uint8Array(0) },
      aesKey,
      plaintextBytes,
    ),
  );

  return {
    encapsulatedRequest: concat(hdr, enc, ct),
    context: { enc, responseSecret },
  };
}

export async function decapsulateOhttpResponse(context, encapsulatedResponse) {
  if (!(encapsulatedResponse instanceof Uint8Array) || encapsulatedResponse.length < 32) {
    throw new Error("invalid ohttp response");
  }
  const responseNonce = encapsulatedResponse.subarray(0, 16);
  const ct = encapsulatedResponse.subarray(16);
  const salt = concat(context.enc, responseNonce);
  const prk = extract(sha256, context.responseSecret, salt);
  const aeadKeyRaw = expand(sha256, prk, TEXT_ENCODER.encode("key"), 16);
  const aeadNonce = expand(sha256, prk, TEXT_ENCODER.encode("nonce"), 12);

  const aesKey = await crypto.subtle.importKey("raw", aeadKeyRaw, { name: "AES-GCM" }, false, [
    "decrypt",
  ]);
  return new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: aeadNonce, additionalData: new Uint8Array(0) },
      aesKey,
      ct,
    ),
  );
}

export async function ohttpFetch(relayUrl, keyConfig, reqOpts) {
  const rawReq = encodeBhttpRequest(reqOpts);
  const padded = padToBucket(rawReq, 256);
  const { encapsulatedRequest, context } = await encapsulateOhttpRequest(keyConfig, padded);

  const res = await fetch(relayUrl, {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "message/ohttp-req",
      accept: "message/ohttp-res",
    },
    body: encapsulatedRequest,
  });
  if (!res.ok) {
    throw new Error(`OHTTP relay failed with HTTP ${res.status}`);
  }
  const encResBytes = new Uint8Array(await res.arrayBuffer());
  const plainResBytes = await decapsulateOhttpResponse(context, encResBytes);
  return decodeBhttpResponse(plainResBytes);
}

function decodeBase64ToBytes(b64) {
  const clean = String(b64 || "").trim();
  if (!clean) throw new Error("empty base64 OHTTP key config");
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(clean, "base64"));
  }
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function bytesToHexLower(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * Verifies an attested relay's `ohttp_key_config_b64` bytes against its
 * SEV-SNP measured `ohttp_sha256` hex digest before trusting it as Hop 1.
 */
export function verifyOhttpKeyConfigHash(keyConfigBytes, expectedSha256Hex) {
  if (!expectedSha256Hex || typeof expectedSha256Hex !== "string") return true;
  const expected = expectedSha256Hex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expected)) return false;
  const actual = bytesToHexLower(sha256(keyConfigBytes));
  return actual === expected;
}

/**
 * Selects two distinct AMD SEV-SNP attested relays `[hop1, hop2]` for 2-hop
 * nested RFC 9458 OHTTP, strongly preferring distinct jurisdictions
 * (`country_code`). Returns `null` if fewer than 2 valid relays are available.
 */
export function selectTwoHopRelayPair(relays) {
  if (!Array.isArray(relays)) return null;
  const usable = relays.filter(
    (r) =>
      r &&
      r.sev_snp_attested === true &&
      typeof r.hostname === "string" &&
      r.hostname.trim() !== "" &&
      typeof r.url === "string" &&
      r.url.startsWith("https://"),
  );
  if (usable.length < 2) return null;

  // Hop 1 must publish a verifiable ohttp_key_config_b64 + nested_url (/ohttp).
  const hop1Candidates = usable.filter(
    (r) =>
      typeof r.nested_url === "string" &&
      r.nested_url.startsWith("https://") &&
      typeof r.ohttp_key_config_b64 === "string" &&
      r.ohttp_key_config_b64.trim() !== "",
  );
  if (hop1Candidates.length === 0) return null;

  const hop1 = hop1Candidates[Math.floor(Math.random() * hop1Candidates.length)];
  const diffCountry = usable.filter(
    (r) =>
      r.hostname !== hop1.hostname &&
      r.country_code &&
      hop1.country_code &&
      r.country_code !== hop1.country_code,
  );
  const hop2Pool =
    diffCountry.length > 0 ? diffCountry : usable.filter((r) => r.hostname !== hop1.hostname);
  if (hop2Pool.length === 0) return null;

  const hop2 = hop2Pool[Math.floor(Math.random() * hop2Pool.length)];
  return [hop1, hop2];
}

/**
 * Performs 2-hop nested RFC 9458 OHTTP:
 *   1. Encapsulates inner BHTTP under the Phoenix Gateway HPKE key.
 *   2. Encapsulates outer BHTTP (`POST https://<hop2>/ohttp/relay`) under Hop 1's
 *      SEV-SNP-attested HPKE key (verified against `hop1.ohttp_sha256`).
 *   3. POSTs outer ciphertext to `hop1.nested_url` (`https://<hop1>/ohttp`).
 *   4. Decapsulates outer BHTTP response, then decapsulates inner BHTTP response.
 *
 * Neither relay learns both the client IP and the inner request, and even if
 * one relay and the gateway colluded, the other relay breaks the link.
 */
export async function ohttpTwoHopFetch(
  hop1,
  hop2,
  gatewayKeyConfig,
  reqOpts,
  { fetchImpl = fetch, signal = null } = {},
) {
  const hop1KeyBytes = decodeBase64ToBytes(hop1.ohttp_key_config_b64);
  if (hop1.ohttp_sha256 && !verifyOhttpKeyConfigHash(hop1KeyBytes, hop1.ohttp_sha256)) {
    throw new Error("Hop 1 OHTTP key config SHA-256 mismatch against SEV-SNP attestation");
  }
  const hop1KeyConfig = parseOhttpKeyConfigList(hop1KeyBytes)[0];

  const innerBhttp = padToBucket(encodeBhttpRequest(reqOpts), 256);
  const { encapsulatedRequest: innerEnc, context: innerCtx } = await encapsulateOhttpRequest(
    gatewayKeyConfig,
    innerBhttp,
  );

  const outerBhttp = padToBucket(
    encodeBhttpRequest({
      method: "POST",
      scheme: "https",
      authority: hop2.hostname,
      path: "/ohttp/relay",
      headers: [
        ["content-type", "message/ohttp-req"],
        ["accept", "message/ohttp-res"],
      ],
      body: innerEnc,
    }),
    256,
  );
  const { encapsulatedRequest: outerEnc, context: outerCtx } = await encapsulateOhttpRequest(
    hop1KeyConfig,
    outerBhttp,
  );

  const init = {
    method: "POST",
    credentials: "omit",
    headers: {
      "content-type": "message/ohttp-req",
      accept: "message/ohttp-res",
    },
    body: outerEnc,
  };
  if (signal) init.signal = signal;

  const outerRes = await fetchImpl(hop1.nested_url, init);
  if (!outerRes.ok) {
    throw new Error(`OHTTP 2-hop Hop 1 failed with HTTP ${outerRes.status}`);
  }
  const outerEncRes = new Uint8Array(await outerRes.arrayBuffer());
  const outerPlain = await decapsulateOhttpResponse(outerCtx, outerEncRes);
  const hop2BhttpRes = decodeBhttpResponse(outerPlain);
  if (hop2BhttpRes.status < 200 || hop2BhttpRes.status >= 300) {
    throw new Error(`OHTTP 2-hop Hop 2 failed with HTTP ${hop2BhttpRes.status}`);
  }
  const innerPlain = await decapsulateOhttpResponse(innerCtx, hop2BhttpRes.body);
  return decodeBhttpResponse(innerPlain);
}

/**
 * Reads `<meta name="elektrine-ohttp-relay" content="...">` when present.
 */
export function discoverOhttpRelayUrl(doc = typeof document !== "undefined" ? document : null) {
  const el = doc?.querySelector?.('meta[name="elektrine-ohttp-relay"]');
  const content = (el?.getAttribute?.("content") ?? el?.content ?? "").trim();
  return content !== "" ? content : null;
}

/**
 * Reads `<meta name="elektrine-ohttp-gateway-config" content="...">` when present.
 * Points browsers to Phoenix's `/api/ohttp/config` so Confidential Edge's own
 * `/.well-known/ohttp-gateway` key does not shadow Phoenix's `/api/ohttp` gateway key.
 */
export function discoverOhttpGatewayConfigUrl(
  doc = typeof document !== "undefined" ? document : null,
) {
  const el = doc?.querySelector?.('meta[name="elektrine-ohttp-gateway-config"]');
  const content = (el?.getAttribute?.("content") ?? el?.content ?? "").trim();
  return content !== "" ? content : null;
}

/**
 * Returns `true` ONLY when `relayUrl` is an `https://` URL on a different
 * origin from `window.location.origin` (not a same-origin path like `/api/ohttp`).
 */
export function isExternalRelay(
  relayUrl,
  currentOrigin = typeof window !== "undefined" && window.location?.origin
    ? window.location.origin
    : typeof location !== "undefined" && location?.origin
      ? location.origin
      : null,
) {
  if (typeof relayUrl !== "string") return false;
  const trimmed = relayUrl.trim();
  if (!trimmed || trimmed.startsWith("/")) return false;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:") return false;
  if (!parsed.origin || parsed.origin === "null") return false;
  if (currentOrigin) {
    let parsedCurrent = null;
    try {
      parsedCurrent = new URL(currentOrigin);
    } catch {
      parsedCurrent = null;
    }
    const normalizedCurrent = parsedCurrent
      ? parsedCurrent.origin
      : String(currentOrigin).trim().replace(/\/+$/, "");
    if (normalizedCurrent && parsed.origin === normalizedCurrent) {
      return false;
    }
  }
  return true;
}

function buildBhttpFetchResponse(bhttpRes) {
  const bodyBytes = bhttpRes.body instanceof Uint8Array ? bhttpRes.body : new Uint8Array(0);
  const headerMap = new Map(
    (bhttpRes.headers || []).map(([k, v]) => [String(k).toLowerCase(), String(v)]),
  );
  return {
    ok: bhttpRes.status >= 200 && bhttpRes.status < 300,
    status: bhttpRes.status,
    headers: {
      get(name) {
        return headerMap.get(String(name).toLowerCase()) ?? null;
      },
    },
    async arrayBuffer() {
      return bodyBytes.buffer.slice(bodyBytes.byteOffset, bodyBytes.byteOffset + bodyBytes.byteLength);
    },
    async text() {
      return TEXT_DECODER.decode(bodyBytes);
    },
    async json() {
      return JSON.parse(TEXT_DECODER.decode(bodyBytes));
    },
  };
}

function normalizeBhttpHeaders(headers, defaultAccept) {
  const pairs = [];
  let hasAccept = false;
  const pushPair = (k, v) => {
    const lower = String(k).toLowerCase();
    if (lower === "accept") hasAccept = true;
    pairs.push([lower, String(v)]);
  };

  if (headers) {
    if (typeof headers.forEach === "function") {
      headers.forEach((v, k) => pushPair(k, v));
    } else if (Array.isArray(headers)) {
      for (const entry of headers) {
        if (Array.isArray(entry) && entry.length >= 2) {
          pushPair(entry[0], entry[1]);
        }
      }
    } else if (typeof headers === "object") {
      for (const [k, v] of Object.entries(headers)) {
        if (v !== undefined && v !== null) {
          pushPair(k, v);
        }
      }
    }
  }

  if (!hasAccept) {
    pairs.unshift(["accept", defaultAccept]);
  }
  return pairs;
}

/**
 * Wraps `fetchImpl` so `/api/kt/*` GET lookups travel over RFC 9458 OHTTP when
 * `relayUrl` and `/.well-known/ohttp-gateway` are available.
 *
 * By default (`frontPadding: true`), wraps the OHTTP transport with FRONT
 * Rayleigh-distributed dummy cover requests honoring `isFrontPaddingEnabled()`.
 * Pass `frontPadding: false` to opt out, or an options object to customize
 * `createFrontShapedOhttpFetch`.
 */
const DEFAULT_OHTTP_ALLOWED_PREFIXES = [
  "/api/kt/",
  "/api/pir/",
  "/api/dropboxes/",
  "/api/p2p-drop/",
  "/api/chat/mls/hidden-buckets",
  "/api/chat/messages/sealed",
  "/api/edge/unfurl",
  "/api/edge/attestations",
  "/api/attestations/",
  "/dns-query/oblivious",
  "/login/monarch/blind",
  "/login/opaque/",
  "/api/auth/opaque/",
];

function normalizePathFromInput(input) {
  const raw = typeof input === "string" ? input : String(input?.url || "");
  if (raw.startsWith("/")) return raw;
  try {
    const parsed = new URL(raw);
    return `${parsed.pathname}${parsed.search}`;
  } catch {
    return raw;
  }
}

function encodeBodyToBytes(body) {
  if (body == null) return new Uint8Array(0);
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  if (ArrayBuffer.isView(body)) {
    return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  }
  if (typeof body === "string") return TEXT_ENCODER.encode(body);
  return TEXT_ENCODER.encode(String(body));
}

export function createOhttpFetch(options = {}) {
  const {
    relayUrl = "/api/ohttp",
    gatewayConfigUrl = discoverOhttpGatewayConfigUrl() || "/.well-known/ohttp-gateway",
    relaysDirectoryUrl = "/api/ohttp/relays",
    twoHop = false,
    authority = typeof location !== "undefined" ? location.host : "",
    fetchImpl = fetch,
    requireExternalRelay = false,
    frontPadding = true,
    frontOptions = null,
    matchRequest = null,
  } = options;

  const externalRelayConfigured = isExternalRelay(relayUrl);
  const hasExplicitFallbackDirect =
    Object.prototype.hasOwnProperty.call(options, "fallbackDirect") &&
    options.fallbackDirect !== undefined;
  // When an explicit external HTTPS relay is configured and the caller did not
  // explicitly opt into `fallbackDirect`, fail closed instead of silently
  // downgrading to a direct plaintext fetch.
  const effectiveFallbackDirect = requireExternalRelay
    ? false
    : hasExplicitFallbackDirect
      ? Boolean(options.fallbackDirect)
      : !externalRelayConfigured;

  let cachedKeyConfigPromise = null;
  let cachedRelaysPromise = null;

  async function loadTwoHopPair() {
    if (!twoHop || !relaysDirectoryUrl) return null;
    if (!cachedRelaysPromise) {
      cachedRelaysPromise = (async () => {
        const res = await fetchImpl(relaysDirectoryUrl, {
          method: "GET",
          credentials: "omit",
          headers: { accept: "application/json" },
        });
        if (!res.ok) return [];
        const data = await res.json();
        return Array.isArray(data?.relays) ? data.relays : [];
      })().catch(() => {
        cachedRelaysPromise = null;
        return [];
      });
    }
    const relays = await cachedRelaysPromise;
    return selectTwoHopRelayPair(relays);
  }

  async function loadKeyConfig() {
    if (!cachedKeyConfigPromise) {
      cachedKeyConfigPromise = (async () => {
        const res = await fetchImpl(gatewayConfigUrl, {
          method: "GET",
          credentials: "omit",
          headers: { accept: "application/ohttp-keys" },
        });
        if (!res.ok) {
          throw new Error(`OHTTP gateway config failed with HTTP ${res.status}`);
        }
        const bytes = new Uint8Array(await res.arrayBuffer());
        const configs = parseOhttpKeyConfigList(bytes);
        return configs[0];
      })().catch((err) => {
        cachedKeyConfigPromise = null;
        throw err;
      });
    }
    return cachedKeyConfigPromise;
  }

  function isOhttpLookup(input, init = {}) {
    if (!relayUrl && !requireExternalRelay) return false;
    const method = String(init?.method || "GET").toUpperCase();
    if (!["GET", "POST", "PUT", "DELETE"].includes(method)) return false;
    if (typeof matchRequest === "function") {
      return Boolean(matchRequest(input, init));
    }
    const path = normalizePathFromInput(input);
    return DEFAULT_OHTTP_ALLOWED_PREFIXES.some((prefix) => path.startsWith(prefix));
  }

  async function ohttpWrappedFetch(input, init = {}) {
    if (!isOhttpLookup(input, init)) {
      return fetchImpl(input, init);
    }

    if (requireExternalRelay && !externalRelayConfigured) {
      throw new Error("OHTTP external relay is required but not configured");
    }

    const path = normalizePathFromInput(input);
    const method = String(init?.method || "GET").toUpperCase();
    const bodyBytes = method === "GET" ? new Uint8Array(0) : encodeBodyToBytes(init?.body);

    try {
      const keyConfig = await loadKeyConfig();
      const acceptHeader = path === "/api/kt/checkpoint" ? "text/plain" : "application/json";
      const bhttpHeaders = normalizeBhttpHeaders(init?.headers, acceptHeader);
      const reqOpts = {
        method,
        scheme: "https",
        authority,
        path,
        headers: bhttpHeaders,
        body: bodyBytes,
      };
      const twoHopPair = await loadTwoHopPair();
      if (twoHopPair) {
        const [hop1, hop2] = twoHopPair;
        const bhttpRes = await ohttpTwoHopFetch(hop1, hop2, keyConfig, reqOpts, {
          fetchImpl,
          signal: init?.signal || null,
        });
        return buildBhttpFetchResponse(bhttpRes);
      }
      const rawReq = encodeBhttpRequest(reqOpts);
      const padded = padToBucket(rawReq, 256);
      const { encapsulatedRequest, context } = await encapsulateOhttpRequest(keyConfig, padded);
      const relayInit = {
        method: "POST",
        credentials: "omit",
        headers: {
          "content-type": "message/ohttp-req",
          accept: "message/ohttp-res",
        },
        body: encapsulatedRequest,
      };
      if (init?.signal) {
        relayInit.signal = init.signal;
      }
      const res = await fetchImpl(relayUrl, relayInit);
      if (!res.ok) {
        throw new Error(`OHTTP relay failed with HTTP ${res.status}`);
      }
      const encResBytes = new Uint8Array(await res.arrayBuffer());
      const plainResBytes = await decapsulateOhttpResponse(context, encResBytes);
      return buildBhttpFetchResponse(decodeBhttpResponse(plainResBytes));
    } catch (err) {
      if (effectiveFallbackDirect && !init?.signal?.aborted) {
        return fetchImpl(input, init);
      }
      throw err;
    }
  }

  if (frontPadding === false) {
    return ohttpWrappedFetch;
  }

  const resolvedFrontOptions = {
    ...(frontOptions && typeof frontOptions === "object" ? frontOptions : {}),
    ...(typeof frontPadding === "object" && frontPadding !== null ? frontPadding : {}),
    isOhttpRequest: isOhttpLookup,
  };

  return createFrontShapedOhttpFetch(ohttpWrappedFetch, resolvedFrontOptions);
}
