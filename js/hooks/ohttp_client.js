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

/**
 * Reads `<meta name="elektrine-ohttp-relay" content="...">` when present.
 */
export function discoverOhttpRelayUrl(doc = typeof document !== "undefined" ? document : null) {
  const el = doc?.querySelector?.('meta[name="elektrine-ohttp-relay"]');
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
    gatewayConfigUrl = "/.well-known/ohttp-gateway",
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
      const rawReq = encodeBhttpRequest({
        method,
        scheme: "https",
        authority,
        path,
        headers: bhttpHeaders,
        body: bodyBytes,
      });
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
