#!/usr/bin/env node
/**
 * Pure-Node Isolated Web App (IWA) build pipeline, Web Bundle (`b2`) encoder,
 * WICG Integrity Block v2 Ed25519 signer/verifier, and `update_manifest.json` builder.
 *
 * Zero external npm dependencies: uses Node's built-in `node:crypto` (Ed25519 + SHA-512)
 * and a strict RFC 8949 deterministic CBOR encoder/decoder.
 */

import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// WICG Web Bundle `b2` magic ("🌐📦") and version ("b2\0\0")
export const WBN_MAGIC = new Uint8Array([0xf0, 0x9f, 0x8c, 0x90, 0xf0, 0x9f, 0x93, 0xa6]);
export const WBN_VERSION_B2 = new Uint8Array([0x62, 0x32, 0x00, 0x00]);

// WICG Integrity Block v2 magic ("🖋📦") and version ("2b\0\0")
export const INTEGRITY_BLOCK_MAGIC = new Uint8Array([
  0xf0, 0x9f, 0x96, 0x8b, 0xf0, 0x9f, 0x93, 0xa6,
]);
export const INTEGRITY_BLOCK_VERSION_V2 = new Uint8Array([0x32, 0x62, 0x00, 0x00]);

// WICG Ed25519 Web Bundle ID type suffix: type 0x0001 + 1-byte suffix length 0x02
export const ED25519_BUNDLE_ID_SUFFIX = new Uint8Array([0x00, 0x01, 0x02]);

// ASN.1 SPKI DER prefix for raw 32-byte Ed25519 public keys
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

export const DEFAULT_IWA_CSP =
  "base-uri 'none'; default-src 'self'; object-src 'none'; " +
  "frame-src 'self' https: blob: data:; connect-src 'self' https: wss: blob: data:; " +
  "script-src 'self' 'wasm-unsafe-eval'; img-src 'self' https: blob: data:; " +
  "media-src 'self' https: blob: data:; font-src 'self' blob: data:; " +
  "style-src 'self' 'unsafe-inline'; require-trusted-types-for 'script'; " +
  "trusted-types elektrine-html elektrine-script-url elektrine-worker-url default svelte-trusted-html;";

export const DEFAULT_IWA_HEADERS = Object.freeze({
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-embedder-policy": "require-corp",
  "cross-origin-resource-policy": "same-origin",
  "content-security-policy": DEFAULT_IWA_CSP,
});

const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";
const BASE32_LOOKUP = new Int8Array(128).fill(-1);
for (let i = 0; i < BASE32_ALPHABET.length; i += 1) {
  BASE32_LOOKUP[BASE32_ALPHABET.charCodeAt(i)] = i;
  BASE32_LOOKUP[BASE32_ALPHABET.toUpperCase().charCodeAt(i)] = i;
}

const MIME_TYPES = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".wasm": "application/wasm",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".json": "application/json; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".woff2": "font/woff2",
});

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function concatBytes(...chunks) {
  let total = 0;
  for (const chunk of chunks) total += chunk.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function bytesEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function compareBytesLex(a, b) {
  const minLen = Math.min(a.byteLength, b.byteLength);
  for (let i = 0; i < minLen; i += 1) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.byteLength - b.byteLength;
}

function toUint8(input) {
  if (input instanceof Uint8Array) return input;
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (typeof input === "string") return textEncoder.encode(input);
  throw new TypeError("Expected Uint8Array, Buffer, ArrayBuffer, or string");
}

function uint64Be(value) {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(value), false);
  return buf;
}

function readUint64Be(bytes, offset = 0) {
  if (bytes.byteLength < offset + 8) {
    throw new Error("Truncated uint64");
  }
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 8).getBigUint64(0, false);
}

// --- RFC 4648 Lowercase Base32 (no padding) & WICG Web Bundle ID -------------

export function base32EncodeLower(input) {
  const bytes = toUint8(input);
  let out = "";
  let buffer = 0;
  let bitsLeft = 0;

  for (let i = 0; i < bytes.byteLength; i += 1) {
    buffer = (buffer << 8) | bytes[i];
    bitsLeft += 8;
    while (bitsLeft >= 5) {
      bitsLeft -= 5;
      out += BASE32_ALPHABET[(buffer >>> bitsLeft) & 0x1f];
    }
  }

  if (bitsLeft > 0) {
    out += BASE32_ALPHABET[(buffer << (5 - bitsLeft)) & 0x1f];
  }

  return out;
}

export function base32DecodeLower(str) {
  if (typeof str !== "string" || str.length === 0) {
    throw new Error("Base32 input must be a non-empty string");
  }
  const bytes = [];
  let buffer = 0;
  let bitsLeft = 0;

  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 128 || BASE32_LOOKUP[code] === -1) {
      throw new Error(`Invalid base32 character at index ${i}`);
    }
    buffer = (buffer << 5) | BASE32_LOOKUP[code];
    bitsLeft += 5;
    if (bitsLeft >= 8) {
      bitsLeft -= 8;
      bytes.push((buffer >>> bitsLeft) & 0xff);
    }
  }

  if (bitsLeft > 0 && (buffer & ((1 << bitsLeft) - 1)) !== 0) {
    throw new Error("Non-zero trailing base32 padding bits");
  }

  return new Uint8Array(bytes);
}

/**
 * Computes the WICG Web Bundle ID for a 32-byte raw Ed25519 public key:
 * RFC 4648 lowercase base32 without padding of `(pubkey32 || 0x00 0x01 0x02)`.
 * Produces a deterministic 56-character ID used in `isolated-app://<id>/`.
 */
export function computeWebBundleId(ed25519PublicKeyRaw32) {
  const raw = toUint8(ed25519PublicKeyRaw32);
  if (raw.byteLength !== 32) {
    throw new Error(`Ed25519 public key must be 32 bytes, got ${raw.byteLength}`);
  }
  return base32EncodeLower(concatBytes(raw, ED25519_BUNDLE_ID_SUFFIX));
}

export function computeIsolatedAppOrigin(ed25519PublicKeyRaw32) {
  return `isolated-app://${computeWebBundleId(ed25519PublicKeyRaw32)}/`;
}

export function parseWebBundleId(idOrOrigin) {
  let id = String(idOrOrigin || "").trim().toLowerCase();
  if (id.startsWith("isolated-app://")) {
    id = id.slice("isolated-app://".length).replace(/\/+$/, "");
  }
  if (!/^[a-z2-7]{56}$/.test(id)) {
    throw new Error("Web Bundle ID must be 56 lowercase RFC 4648 base32 characters");
  }
  const decoded = base32DecodeLower(id);
  if (decoded.byteLength !== 35) {
    throw new Error(`Unexpected decoded Web Bundle ID length: ${decoded.byteLength}`);
  }
  const typeSuffix = decoded.slice(32, 35);
  if (!bytesEqual(typeSuffix, ED25519_BUNDLE_ID_SUFFIX)) {
    throw new Error("Unsupported Web Bundle ID key type suffix (expected Ed25519 0x00 0x01 0x02)");
  }
  return {
    id,
    origin: `isolated-app://${id}/`,
    publicKeyRaw32: decoded.slice(0, 32),
    typeSuffix,
  };
}

// --- RFC 8949 Deterministic CBOR Encoder & Decoder ---------------------------

function encodeCborHead(majorType, value) {
  const mt = (majorType & 0x07) << 5;
  const big = typeof value === "bigint" ? value : BigInt(value);
  if (big < 0n) {
    throw new Error("CBOR head argument must be non-negative");
  }
  if (big <= 23n) {
    return new Uint8Array([mt | Number(big)]);
  }
  if (big <= 0xffn) {
    return new Uint8Array([mt | 24, Number(big)]);
  }
  if (big <= 0xffffn) {
    const out = new Uint8Array(3);
    out[0] = mt | 25;
    new DataView(out.buffer).setUint16(1, Number(big), false);
    return out;
  }
  if (big <= 0xffffffffn) {
    const out = new Uint8Array(5);
    out[0] = mt | 26;
    new DataView(out.buffer).setUint32(1, Number(big), false);
    return out;
  }
  if (big <= 0xffffffffffffffffn) {
    const out = new Uint8Array(9);
    out[0] = mt | 27;
    new DataView(out.buffer).setBigUint64(1, big, false);
    return out;
  }
  throw new Error("CBOR integer exceeds uint64 range");
}

export function cborEncodeArrayHeader(length) {
  return encodeCborHead(4, length);
}

/**
 * Deterministic RFC 8949 CBOR encoder.
 * Supports unsigned/negative ints, BigInt, Uint8Array/Buffer (bstr), string (tstr),
 * boolean, null, Array, Map (supports byte-string or text-string keys), and plain objects.
 */
export function cborEncode(value) {
  if (value === null) {
    return new Uint8Array([0xf6]);
  }
  if (value === false) {
    return new Uint8Array([0xf4]);
  }
  if (value === true) {
    return new Uint8Array([0xf5]);
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new Error(`CBOR encoder only supports safe integers, got ${value}`);
    }
    if (value >= 0) {
      return encodeCborHead(0, value);
    }
    return encodeCborHead(1, -1 - value);
  }
  if (typeof value === "bigint") {
    if (value >= 0n) {
      return encodeCborHead(0, value);
    }
    return encodeCborHead(1, -1n - value);
  }
  if (value instanceof Uint8Array) {
    return concatBytes(encodeCborHead(2, value.byteLength), value);
  }
  if (typeof value === "string") {
    const utf8 = textEncoder.encode(value);
    return concatBytes(encodeCborHead(3, utf8.byteLength), utf8);
  }
  if (Array.isArray(value)) {
    const parts = [encodeCborHead(4, value.length)];
    for (const item of value) {
      parts.push(cborEncode(item));
    }
    return concatBytes(...parts);
  }
  if (value instanceof Map || (typeof value === "object" && value !== null)) {
    const entries =
      value instanceof Map ? Array.from(value.entries()) : Object.entries(value);
    const encodedPairs = entries.map(([k, v]) => ({
      keyBytes: cborEncode(k),
      valBytes: cborEncode(v),
    }));
    // RFC 8949 Section 4.2.1 deterministic byte-wise ordering of encoded keys
    encodedPairs.sort((a, b) => compareBytesLex(a.keyBytes, b.keyBytes));
    for (let i = 1; i < encodedPairs.length; i += 1) {
      if (bytesEqual(encodedPairs[i - 1].keyBytes, encodedPairs[i].keyBytes)) {
        throw new Error("Duplicate key in CBOR map");
      }
    }
    const parts = [encodeCborHead(5, encodedPairs.length)];
    for (const pair of encodedPairs) {
      parts.push(pair.keyBytes, pair.valBytes);
    }
    return concatBytes(...parts);
  }

  throw new TypeError(`Unsupported CBOR value type: ${typeof value}`);
}

function decodeCborHead(bytes, offset) {
  if (offset >= bytes.byteLength) {
    throw new Error("CBOR unexpected EOF");
  }
  const initial = bytes[offset];
  const majorType = initial >>> 5;
  const ai = initial & 0x1f;
  let pos = offset + 1;

  if (ai <= 23) {
    return { majorType, arg: BigInt(ai), nextOffset: pos };
  }
  if (ai === 24) {
    if (pos + 1 > bytes.byteLength) throw new Error("CBOR truncated uint8");
    return { majorType, arg: BigInt(bytes[pos]), nextOffset: pos + 1 };
  }
  if (ai === 25) {
    if (pos + 2 > bytes.byteLength) throw new Error("CBOR truncated uint16");
    const val = new DataView(bytes.buffer, bytes.byteOffset + pos, 2).getUint16(0, false);
    return { majorType, arg: BigInt(val), nextOffset: pos + 2 };
  }
  if (ai === 26) {
    if (pos + 4 > bytes.byteLength) throw new Error("CBOR truncated uint32");
    const val = new DataView(bytes.buffer, bytes.byteOffset + pos, 4).getUint32(0, false);
    return { majorType, arg: BigInt(val), nextOffset: pos + 4 };
  }
  if (ai === 27) {
    if (pos + 8 > bytes.byteLength) throw new Error("CBOR truncated uint64");
    const val = new DataView(bytes.buffer, bytes.byteOffset + pos, 8).getBigUint64(0, false);
    return { majorType, arg: val, nextOffset: pos + 8 };
  }
  throw new Error(`Unsupported CBOR additional info: ${ai}`);
}

function bigToSafeNumber(big) {
  return big <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(big) : big;
}

export function cborDecode(input, offset = 0, { maxDepth = 32, preferMap = false } = {}) {
  const bytes = toUint8(input);

  function decodeAt(pos, depth) {
    if (depth > maxDepth) {
      throw new Error("CBOR max nesting depth exceeded");
    }
    const { majorType, arg, nextOffset } = decodeCborHead(bytes, pos);
    let cursor = nextOffset;

    if (majorType === 0) {
      return { value: bigToSafeNumber(arg), nextOffset: cursor };
    }
    if (majorType === 1) {
      const neg = -1n - arg;
      return {
        value: neg >= BigInt(Number.MIN_SAFE_INTEGER) ? Number(neg) : neg,
        nextOffset: cursor,
      };
    }
    if (majorType === 2) {
      const len = Number(arg);
      if (cursor + len > bytes.byteLength) throw new Error("CBOR truncated byte string");
      const val = bytes.slice(cursor, cursor + len);
      return { value: val, nextOffset: cursor + len };
    }
    if (majorType === 3) {
      const len = Number(arg);
      if (cursor + len > bytes.byteLength) throw new Error("CBOR truncated text string");
      const val = textDecoder.decode(bytes.subarray(cursor, cursor + len));
      return { value: val, nextOffset: cursor + len };
    }
    if (majorType === 4) {
      const count = Number(arg);
      const arr = [];
      for (let i = 0; i < count; i += 1) {
        const item = decodeAt(cursor, depth + 1);
        arr.push(item.value);
        cursor = item.nextOffset;
      }
      return { value: arr, nextOffset: cursor };
    }
    if (majorType === 5) {
      const count = Number(arg);
      const pairs = [];
      let allStringKeys = !preferMap;
      for (let i = 0; i < count; i += 1) {
        const keyRes = decodeAt(cursor, depth + 1);
        const valRes = decodeAt(keyRes.nextOffset, depth + 1);
        if (typeof keyRes.value !== "string") {
          allStringKeys = false;
        }
        pairs.push([keyRes.value, valRes.value]);
        cursor = valRes.nextOffset;
      }
      if (allStringKeys) {
        const obj = Object.create(null);
        for (const [k, v] of pairs) obj[k] = v;
        return { value: obj, nextOffset: cursor };
      }
      return { value: new Map(pairs), nextOffset: cursor };
    }
    if (majorType === 7) {
      if (arg === 20n) return { value: false, nextOffset: cursor };
      if (arg === 21n) return { value: true, nextOffset: cursor };
      if (arg === 22n) return { value: null, nextOffset: cursor };
      throw new Error(`Unsupported CBOR simple value: ${arg}`);
    }

    throw new Error(`Unsupported CBOR major type: ${majorType}`);
  }

  return decodeAt(offset, 0);
}

// --- Ed25519 Key Helpers -----------------------------------------------------

export function ed25519Raw32ToPublicKeyObject(publicKeyRaw32) {
  const raw = toUint8(publicKeyRaw32);
  if (raw.byteLength !== 32) {
    throw new Error(`Expected 32-byte Ed25519 public key, got ${raw.byteLength}`);
  }
  const spkiDer = concatBytes(ED25519_SPKI_PREFIX, raw);
  return crypto.createPublicKey({ key: Buffer.from(spkiDer), format: "der", type: "spki" });
}

export function extractEd25519PublicKeyRaw32(keyInput) {
  if (keyInput instanceof Uint8Array && keyInput.byteLength === 32) {
    return new Uint8Array(keyInput);
  }
  let pubKeyObj;
  if (keyInput instanceof crypto.KeyObject) {
    pubKeyObj = keyInput.type === "public" ? keyInput : crypto.createPublicKey(keyInput);
  } else if (typeof keyInput === "string" || Buffer.isBuffer(keyInput)) {
    const text = Buffer.isBuffer(keyInput) ? keyInput.toString("utf8") : keyInput;
    if (text.includes("PRIVATE KEY")) {
      const priv = crypto.createPrivateKey(text);
      pubKeyObj = crypto.createPublicKey(priv);
    } else if (text.includes("PUBLIC KEY")) {
      pubKeyObj = crypto.createPublicKey(text);
    } else {
      throw new Error("Unsupported Ed25519 key string format (expected PEM)");
    }
  } else {
    throw new TypeError("Unsupported Ed25519 key input");
  }

  if (pubKeyObj.asymmetricKeyType !== "ed25519") {
    throw new Error(`Expected Ed25519 key, got ${pubKeyObj.asymmetricKeyType}`);
  }

  const spkiDer = new Uint8Array(pubKeyObj.export({ format: "der", type: "spki" }));
  if (spkiDer.byteLength !== 44 || !bytesEqual(spkiDer.subarray(0, 12), ED25519_SPKI_PREFIX)) {
    throw new Error("Unexpected Ed25519 SPKI DER encoding");
  }
  return spkiDer.slice(12, 44);
}

export function generateEd25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const privateKeyPem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const publicKeyPem = publicKey.export({ format: "pem", type: "spki" }).toString();
  const publicKeyRaw32 = extractEd25519PublicKeyRaw32(publicKey);
  const webBundleId = computeWebBundleId(publicKeyRaw32);
  return {
    privateKeyPem,
    publicKeyPem,
    publicKeyRaw32,
    webBundleId,
    origin: `isolated-app://${webBundleId}/`,
  };
}

// --- Web Bundle `b2` Builder & Parser ----------------------------------------

export function inferMimeType(urlPath) {
  const clean = String(urlPath || "").split(/[?#]/, 1)[0].toLowerCase();
  if (clean === "/" || clean.endsWith("/")) return MIME_TYPES[".html"];
  const ext = path.extname(clean);
  return MIME_TYPES[ext] || "application/octet-stream";
}

function normalizeEntriesInput(entries) {
  if (Array.isArray(entries)) {
    return entries.map((entry) => ({
      url: String(entry.url),
      body: toUint8(entry.body ?? new Uint8Array(0)),
      status: entry.status ?? 200,
      contentType: entry.contentType || null,
      headers: entry.headers || {},
    }));
  }
  if (entries instanceof Map) {
    return Array.from(entries.entries()).map(([url, val]) => {
      if (val instanceof Uint8Array || typeof val === "string") {
        return { url: String(url), body: toUint8(val), status: 200, contentType: null, headers: {} };
      }
      return {
        url: String(url),
        body: toUint8(val.body ?? new Uint8Array(0)),
        status: val.status ?? 200,
        contentType: val.contentType || null,
        headers: val.headers || {},
      };
    });
  }
  if (entries && typeof entries === "object") {
    return Object.entries(entries).map(([url, val]) => {
      if (val instanceof Uint8Array || typeof val === "string") {
        return { url: String(url), body: toUint8(val), status: 200, contentType: null, headers: {} };
      }
      return {
        url: String(url),
        body: toUint8(val.body ?? new Uint8Array(0)),
        status: val.status ?? 200,
        contentType: val.contentType || null,
        headers: val.headers || {},
      };
    });
  }
  throw new TypeError("entries must be an Array, Map, or plain object");
}

function buildResponseHeaderBytes(entry, globalHeaders) {
  const merged = new Map();
  const setLower = (k, v) => {
    if (v === undefined || v === null) return;
    merged.set(String(k).toLowerCase(), String(v));
  };

  for (const [k, v] of Object.entries(DEFAULT_IWA_HEADERS)) setLower(k, v);
  for (const [k, v] of Object.entries(globalHeaders || {})) setLower(k, v);
  for (const [k, v] of Object.entries(entry.headers || {})) setLower(k, v);

  setLower(":status", String(entry.status ?? 200));
  if (!merged.has("content-type")) {
    setLower("content-type", entry.contentType || inferMimeType(entry.url));
  }
  setLower("content-length", String(entry.body.byteLength));

  const byteMap = new Map();
  for (const [k, v] of merged.entries()) {
    byteMap.set(textEncoder.encode(k), textEncoder.encode(v));
  }
  return cborEncode(byteMap);
}

/**
 * Encodes a valid WICG Web Bundle `b2` (`🌐📦` + `b2\0\0`) embedding every entry
 * with mandatory IWA cross-origin isolation & strict CSP response headers.
 */
export function buildWebBundleWbn(entries, { primaryUrl = null, headers = {} } = {}) {
  const normalized = normalizeEntriesInput(entries);
  if (normalized.length === 0) {
    throw new Error("Web Bundle must contain at least one entry");
  }

  // Deterministic ordering by URL string
  normalized.sort((a, b) => (a.url < b.url ? -1 : a.url > b.url ? 1 : 0));

  const responseArrayHeader = cborEncodeArrayHeader(normalized.length);
  const encodedResponses = [];
  const indexMap = new Map();

  let responseOffset = responseArrayHeader.byteLength;
  for (const entry of normalized) {
    if (indexMap.has(entry.url)) {
      throw new Error(`Duplicate Web Bundle entry URL: ${entry.url}`);
    }
    const headerCbor = buildResponseHeaderBytes(entry, headers);
    const responseCbor = cborEncode([headerCbor, entry.body]);
    indexMap.set(entry.url, [responseOffset, responseCbor.byteLength]);
    encodedResponses.push(responseCbor);
    responseOffset += responseCbor.byteLength;
  }

  const responsesSectionBytes = concatBytes(responseArrayHeader, ...encodedResponses);
  const indexSectionBytes = cborEncode(indexMap);

  const sectionRecords = [];
  if (typeof primaryUrl === "string" && primaryUrl.length > 0) {
    sectionRecords.push(["primary", cborEncode(primaryUrl)]);
  }
  sectionRecords.push(["index", indexSectionBytes]);
  sectionRecords.push(["responses", responsesSectionBytes]);

  const sectionLengthsFlat = [];
  for (const [name, secBytes] of sectionRecords) {
    sectionLengthsFlat.push(name, secBytes.byteLength);
  }
  const sectionLengthsBstr = cborEncode(cborEncode(sectionLengthsFlat));

  const sectionsArrayBytes = concatBytes(
    cborEncodeArrayHeader(sectionRecords.length),
    ...sectionRecords.map(([, secBytes]) => secBytes),
  );

  // Top-level 5-element CBOR array: [magic, version, section-lengths, sections, length(8B bstr)]
  const prefix = concatBytes(
    cborEncodeArrayHeader(5),
    cborEncode(WBN_MAGIC),
    cborEncode(WBN_VERSION_B2),
    sectionLengthsBstr,
    sectionsArrayBytes,
  );

  // Length field is ALWAYS 1-byte bstr header (0x48) + 8-byte uint64 BE = 9 bytes
  const totalLength = prefix.byteLength + 9;
  const lengthBstr = cborEncode(uint64Be(totalLength));

  return concatBytes(prefix, lengthBstr);
}

/**
 * Parses and validates a Web Bundle `b2` binary blob.
 */
export function parseWebBundleWbn(input) {
  const bytes = toUint8(input);
  const decoded = cborDecode(bytes, 0);
  if (decoded.nextOffset !== bytes.byteLength) {
    throw new Error("Trailing bytes after Web Bundle CBOR payload");
  }
  const top = decoded.value;
  if (!Array.isArray(top) || top.length !== 5) {
    throw new Error("Web Bundle must be a 5-element CBOR array");
  }
  const [magic, version, sectionLengthsRaw, sections, lengthBytes] = top;
  if (!(magic instanceof Uint8Array) || !bytesEqual(magic, WBN_MAGIC)) {
    throw new Error("Invalid Web Bundle magic bytes");
  }
  if (!(version instanceof Uint8Array) || !bytesEqual(version, WBN_VERSION_B2)) {
    throw new Error("Unsupported Web Bundle version (expected b2)");
  }
  if (!(lengthBytes instanceof Uint8Array) || lengthBytes.byteLength !== 8) {
    throw new Error("Invalid Web Bundle length field");
  }
  const declaredLength = readUint64Be(lengthBytes, 0);
  if (declaredLength !== BigInt(bytes.byteLength)) {
    throw new Error(
      `Web Bundle declared length (${declaredLength}) != actual (${bytes.byteLength})`,
    );
  }
  if (!(sectionLengthsRaw instanceof Uint8Array)) {
    throw new Error("section-lengths must be a CBOR byte string");
  }
  const slDecoded = cborDecode(sectionLengthsRaw, 0);
  if (slDecoded.nextOffset !== sectionLengthsRaw.byteLength || !Array.isArray(slDecoded.value)) {
    throw new Error("Malformed section-lengths CBOR");
  }
  const sl = slDecoded.value;
  if (sl.length % 2 !== 0 || !Array.isArray(sections) || sections.length !== sl.length / 2) {
    throw new Error("Mismatch between section-lengths and sections array");
  }

  let primaryUrl = null;
  let indexSection = null;
  let responsesSection = null;

  for (let i = 0; i < sections.length; i += 1) {
    const name = sl[i * 2];
    const declaredSectionLen = sl[i * 2 + 1];
    const sectionVal = sections[i];
    const reencodedLen = cborEncode(sectionVal).byteLength;
    if (reencodedLen !== declaredSectionLen) {
      throw new Error(
        `Section "${name}" length mismatch: declared ${declaredSectionLen}, actual ${reencodedLen}`,
      );
    }
    if (name === "primary") primaryUrl = sectionVal;
    if (name === "index") indexSection = sectionVal;
    if (name === "responses") responsesSection = sectionVal;
  }

  if (!indexSection || !Array.isArray(responsesSection)) {
    throw new Error("Web Bundle missing required index or responses section");
  }

  // Reconstruct responses byte buffer to verify every index [offset, length] slice
  const responsesRaw = cborEncode(responsesSection);
  const indexEntries =
    indexSection instanceof Map ? Array.from(indexSection.entries()) : Object.entries(indexSection);

  const parsedEntries = new Map();
  for (const [url, loc] of indexEntries) {
    if (!Array.isArray(loc) || loc.length !== 2) {
      throw new Error(`Invalid index location for ${url}`);
    }
    const [offset, len] = loc;
    if (offset + len > responsesRaw.byteLength) {
      throw new Error(`Index slice out of bounds for ${url}`);
    }
    const respDecoded = cborDecode(responsesRaw.subarray(offset, offset + len), 0);
    if (respDecoded.nextOffset !== len || !Array.isArray(respDecoded.value) || respDecoded.value.length !== 2) {
      throw new Error(`Malformed response entry for ${url}`);
    }
    const [headerRaw, bodyBytes] = respDecoded.value;
    const headerDecoded = cborDecode(headerRaw, 0, { preferMap: true });
    const headersObj = {};
    for (const [hk, hv] of headerDecoded.value.entries()) {
      headersObj[textDecoder.decode(hk)] = textDecoder.decode(hv);
    }
    parsedEntries.set(url, {
      url,
      status: Number(headersObj[":status"] || 0),
      headers: headersObj,
      body: bodyBytes,
    });
  }

  return {
    magic,
    version,
    primaryUrl,
    totalLength: bytes.byteLength,
    entries: parsedEntries,
  };
}

// --- WICG Integrity Block v2 Signing & Verification --------------------------

/**
 * Constructs the canonical WICG Integrity Block v2 signing payload:
 *   u64be(64) || SHA-512(wbn)
 *   || u64be(integrityBlockHeader.length) || cbor([magic, version, attributes, []])
 *   || u64be(signatureAttributes.length)  || cbor(signatureAttributes)
 */
export function buildIntegrityBlockSigningPayload(
  wbnSha512,
  integrityBlockHeaderBytes,
  signatureAttributesBytes,
) {
  const hash = toUint8(wbnSha512);
  if (hash.byteLength !== 64) {
    throw new Error(`Expected 64-byte SHA-512 digest, got ${hash.byteLength}`);
  }
  const ibHeader = toUint8(integrityBlockHeaderBytes);
  const sigAttrs = toUint8(signatureAttributesBytes);
  return concatBytes(
    uint64Be(hash.byteLength),
    hash,
    uint64Be(ibHeader.byteLength),
    ibHeader,
    uint64Be(sigAttrs.byteLength),
    sigAttrs,
  );
}

/**
 * Prepends a valid WICG Integrity Block v2 (`🖋📦` + `2b\0\0`) with `webBundleId`
 * attribute and Ed25519 signature stack to a `b2` Web Bundle, producing `.swbn`.
 */
export function signWebBundleSwbn(
  wbnBytesInput,
  { privateKeyPem, publicKeyRaw32 = null, privateKey = null } = {},
) {
  const wbnBytes = toUint8(wbnBytesInput);
  // Sanity-check that input is a valid WBN b2 before signing.
  parseWebBundleWbn(wbnBytes);

  const privKeyObj =
    privateKey instanceof crypto.KeyObject
      ? privateKey
      : typeof privateKeyPem === "string" || Buffer.isBuffer(privateKeyPem)
        ? crypto.createPrivateKey(privateKeyPem)
        : null;

  if (!privKeyObj || privKeyObj.asymmetricKeyType !== "ed25519") {
    throw new Error("signWebBundleSwbn requires an Ed25519 privateKeyPem or KeyObject");
  }

  const derivedPub32 = extractEd25519PublicKeyRaw32(privKeyObj);
  if (publicKeyRaw32 !== null) {
    const providedPub32 = toUint8(publicKeyRaw32);
    if (!bytesEqual(derivedPub32, providedPub32)) {
      throw new Error("Provided publicKeyRaw32 does not match privateKeyPem");
    }
  }

  const webBundleId = computeWebBundleId(derivedPub32);
  const integrityBlockAttributes = { webBundleId };
  const integrityBlockHeaderBytes = cborEncode([
    INTEGRITY_BLOCK_MAGIC,
    INTEGRITY_BLOCK_VERSION_V2,
    integrityBlockAttributes,
    [],
  ]);

  const signatureAttributes = { ed25519PublicKey: derivedPub32 };
  const signatureAttributesBytes = cborEncode(signatureAttributes);

  const wbnSha512 = new Uint8Array(crypto.createHash("sha512").update(wbnBytes).digest());
  const signingPayload = buildIntegrityBlockSigningPayload(
    wbnSha512,
    integrityBlockHeaderBytes,
    signatureAttributesBytes,
  );

  const signature = new Uint8Array(crypto.sign(null, signingPayload, privKeyObj));
  if (signature.byteLength !== 64) {
    throw new Error(`Unexpected Ed25519 signature length: ${signature.byteLength}`);
  }

  const integrityBlockBytes = cborEncode([
    INTEGRITY_BLOCK_MAGIC,
    INTEGRITY_BLOCK_VERSION_V2,
    integrityBlockAttributes,
    [[signatureAttributes, signature]],
  ]);

  return concatBytes(integrityBlockBytes, wbnBytes);
}

/**
 * Parses a Signed Web Bundle (`.swbn`), validates Integrity Block v2 + WBN `b2`,
 * recomputes SHA-512 & canonical signing payload, and cryptographically verifies
 * the Ed25519 signature and Web Bundle ID. Fails closed on any anomaly.
 */
export function verifySignedWebBundleSwbn(swbnBytesInput, expectedPublicKeyRaw32 = null) {
  let swbnBytes;
  try {
    swbnBytes = toUint8(swbnBytesInput);
  } catch {
    return { ok: false, reason: "invalid_swbn_input" };
  }

  let ibDecoded;
  try {
    ibDecoded = cborDecode(swbnBytes, 0);
  } catch (err) {
    return { ok: false, reason: `invalid_integrity_block_cbor: ${err.message}` };
  }

  const ib = ibDecoded.value;
  const wbnOffset = ibDecoded.nextOffset;

  if (!Array.isArray(ib) || ib.length !== 4) {
    return { ok: false, reason: "invalid_integrity_block_structure" };
  }

  const [magic, version, attributes, signatureStack] = ib;
  if (!(magic instanceof Uint8Array) || !bytesEqual(magic, INTEGRITY_BLOCK_MAGIC)) {
    return { ok: false, reason: "invalid_integrity_block_magic" };
  }
  if (!(version instanceof Uint8Array) || !bytesEqual(version, INTEGRITY_BLOCK_VERSION_V2)) {
    return { ok: false, reason: "unsupported_integrity_block_version" };
  }
  if (!attributes || typeof attributes !== "object" || typeof attributes.webBundleId !== "string") {
    return { ok: false, reason: "missing_web_bundle_id_attribute" };
  }

  let parsedBundleId;
  try {
    parsedBundleId = parseWebBundleId(attributes.webBundleId);
  } catch {
    return { ok: false, reason: "invalid_web_bundle_id_format" };
  }

  if (!Array.isArray(signatureStack) || signatureStack.length === 0) {
    return { ok: false, reason: "empty_signature_stack" };
  }

  const wbnBytes = swbnBytes.subarray(wbnOffset);
  if (wbnBytes.byteLength === 0) {
    return { ok: false, reason: "missing_web_bundle_payload" };
  }

  let parsedWbn;
  try {
    parsedWbn = parseWebBundleWbn(wbnBytes);
  } catch (err) {
    return { ok: false, reason: `invalid_web_bundle: ${err.message}` };
  }

  // Chromium's IWA validator requires that Signed Web Bundles omit the `primary` section.
  if (parsedWbn.primaryUrl !== null) {
    return { ok: false, reason: "unexpected_primary_url" };
  }

  // Re-encode canonical Integrity Block v2 header (empty stack) and verify every signature entry
  const integrityBlockHeaderBytes = cborEncode([
    INTEGRITY_BLOCK_MAGIC,
    INTEGRITY_BLOCK_VERSION_V2,
    attributes,
    [],
  ]);
  const wbnSha512 = new Uint8Array(crypto.createHash("sha512").update(wbnBytes).digest());

  let expectedPub32 = null;
  if (expectedPublicKeyRaw32 !== null && expectedPublicKeyRaw32 !== undefined) {
    try {
      expectedPub32 = extractEd25519PublicKeyRaw32(expectedPublicKeyRaw32);
    } catch {
      return { ok: false, reason: "invalid_expected_public_key" };
    }
    const expectedId = computeWebBundleId(expectedPub32);
    if (expectedId !== parsedBundleId.id) {
      return { ok: false, reason: "web_bundle_id_mismatch" };
    }
  }

  let matchedExpectedKey = expectedPub32 === null;
  let primaryPubKeyRaw32 = null;

  for (const entry of signatureStack) {
    if (!Array.isArray(entry) || entry.length !== 2) {
      return { ok: false, reason: "malformed_signature_stack_entry" };
    }
    const [sigAttrs, sigBytes] = entry;
    if (
      !sigAttrs ||
      typeof sigAttrs !== "object" ||
      !(sigAttrs.ed25519PublicKey instanceof Uint8Array) ||
      sigAttrs.ed25519PublicKey.byteLength !== 32
    ) {
      return { ok: false, reason: "missing_ed25519_public_key" };
    }
    if (!(sigBytes instanceof Uint8Array) || sigBytes.byteLength !== 64) {
      return { ok: false, reason: "invalid_ed25519_signature_length" };
    }

    const entryPub32 = sigAttrs.ed25519PublicKey;
    if (!primaryPubKeyRaw32) primaryPubKeyRaw32 = entryPub32;

    if (computeWebBundleId(entryPub32) !== parsedBundleId.id) {
      return { ok: false, reason: "public_key_does_not_match_web_bundle_id" };
    }
    if (expectedPub32 && bytesEqual(entryPub32, expectedPub32)) {
      matchedExpectedKey = true;
    }

    const sigAttrsBytes = cborEncode(sigAttrs);
    const signingPayload = buildIntegrityBlockSigningPayload(
      wbnSha512,
      integrityBlockHeaderBytes,
      sigAttrsBytes,
    );

    let verified = false;
    try {
      const pubKeyObj = ed25519Raw32ToPublicKeyObject(entryPub32);
      verified = crypto.verify(null, signingPayload, pubKeyObj, sigBytes);
    } catch {
      verified = false;
    }

    if (!verified) {
      return { ok: false, reason: "invalid_ed25519_signature" };
    }
  }

  if (!matchedExpectedKey) {
    return { ok: false, reason: "expected_public_key_not_in_signature_stack" };
  }

  return {
    ok: true,
    webBundleId: parsedBundleId.id,
    origin: parsedBundleId.origin,
    publicKeyRaw32: primaryPubKeyRaw32,
    integrityBlockByteLength: wbnOffset,
    wbnByteLength: wbnBytes.byteLength,
    wbnSha512Hex: Buffer.from(wbnSha512).toString("hex"),
    primaryUrl: parsedWbn.primaryUrl,
    entries: parsedWbn.entries,
  };
}

export function buildUpdateManifest({ version, src = "./elektrine.swbn" }) {
  if (typeof version !== "string" || !/^\d+\.\d+\.\d+/.test(version.trim())) {
    throw new Error(`Invalid IWA semver version: ${version}`);
  }
  if (typeof src !== "string" || src.trim().length === 0) {
    throw new Error("Update manifest src must be a non-empty string");
  }
  return {
    versions: [
      {
        version: version.trim(),
        src: src.trim(),
      },
    ],
  };
}

// --- CLI Pipeline ------------------------------------------------------------

function walkFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(full));
    } else if (entry.isFile()) {
      results.push(full);
    }
  }
  return results.sort();
}

export function resolveIwaOutDir(assetsDir) {
  if (process.env.ELEKTRINE_IWA_OUT_DIR?.trim()) {
    return path.resolve(process.env.ELEKTRINE_IWA_OUT_DIR.trim());
  }
  const monorepoPrivDir = path.resolve(assetsDir, "../priv");
  if (fs.existsSync(monorepoPrivDir)) {
    return path.join(monorepoPrivDir, "iwa");
  }
  return path.resolve(assetsDir, "out");
}

function parseExpectedPubkeyInput(input) {
  const raw = String(input || "").trim();
  if (!raw) return null;
  if (raw.includes("PUBLIC KEY") || raw.includes("PRIVATE KEY")) {
    return extractEd25519PublicKeyRaw32(raw);
  }
  if (fs.existsSync(raw)) {
    const text = fs.readFileSync(raw, "utf8").trim();
    return parseExpectedPubkeyInput(text);
  }
  if (raw.startsWith("isolated-app://") || /^[a-z2-7]{56}$/.test(raw)) {
    return parseWebBundleId(raw).publicKeyRaw32;
  }
  const decoded = Buffer.from(raw, "base64");
  if (decoded.byteLength === 32) {
    return new Uint8Array(decoded);
  }
  if (decoded.byteLength === 44 && bytesEqual(new Uint8Array(decoded.subarray(0, 12)), ED25519_SPKI_PREFIX)) {
    return new Uint8Array(decoded.subarray(12, 44));
  }
  throw new Error(
    "Unsupported --pubkey value (expected PEM file/string, raw 32-byte base64, or isolated-app:// Web Bundle ID)",
  );
}

function loadOrCreateSigningKey(privIwaDir, { requireKey = false } = {}) {
  const envKey = process.env.ELEKTRINE_IWA_SIGNING_KEY?.trim();
  if (envKey) {
    const pem = envKey.includes("PRIVATE KEY") ? envKey : fs.readFileSync(envKey, "utf8");
    const publicKeyRaw32 = extractEd25519PublicKeyRaw32(pem);
    return {
      privateKeyPem: pem,
      publicKeyRaw32,
      source: "ELEKTRINE_IWA_SIGNING_KEY",
    };
  }

  if (requireKey || process.env.ELEKTRINE_IWA_REQUIRE_KEY === "1") {
    throw new Error(
      "ELEKTRINE_IWA_SIGNING_KEY is required for release builds (refusing to generate an ephemeral dev key)",
    );
  }

  fs.mkdirSync(privIwaDir, { recursive: true });
  const devKeyPath = path.join(privIwaDir, ".dev-key.pem");
  if (fs.existsSync(devKeyPath)) {
    const pem = fs.readFileSync(devKeyPath, "utf8");
    return {
      privateKeyPem: pem,
      publicKeyRaw32: extractEd25519PublicKeyRaw32(pem),
      source: devKeyPath,
    };
  }

  const generated = generateEd25519KeyPair();
  fs.writeFileSync(devKeyPath, generated.privateKeyPem, { mode: 0o600 });
  return {
    privateKeyPem: generated.privateKeyPem,
    publicKeyRaw32: generated.publicKeyRaw32,
    source: `${devKeyPath} (generated)`,
  };
}

export function buildIwaBundle({ outDir = null, requireKey = false } = {}) {
  const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
  const assetsDir = path.dirname(scriptsDir);
  const iwaSrcDir = path.join(assetsDir, "iwa");
  const privIwaDir = outDir ? path.resolve(outDir) : resolveIwaOutDir(assetsDir);
  const distDir = path.join(privIwaDir, "dist");

  const manifestSrcPath = path.join(iwaSrcDir, "manifest.webmanifest");
  const manifestRaw = fs.readFileSync(manifestSrcPath, "utf8");
  const manifestJson = JSON.parse(manifestRaw);
  const version = String(manifestJson.version || "1.0.0");

  const { privateKeyPem, publicKeyRaw32, source: keySource } = loadOrCreateSigningKey(privIwaDir, {
    requireKey,
  });
  const webBundleId = computeWebBundleId(publicKeyRaw32);
  const origin = `isolated-app://${webBundleId}/`;

  // 1. Run standalone Vite 8 + Svelte 5 IWA build
  const viteBin = path.join(assetsDir, "node_modules", "vite", "bin", "vite.js");
  const viteBuild = spawnSync(
    process.execPath,
    [viteBin, "build", "--config", path.join(assetsDir, "vite.iwa.config.mjs")],
    {
      cwd: assetsDir,
      stdio: "inherit",
      env: {
        ...process.env,
        ELEKTRINE_IWA_OUT_DIR: privIwaDir,
        ELEKTRINE_IWA_DIST_DIR: distDir,
        VITE_IWA_WEB_BUNDLE_ID: webBundleId,
        VITE_IWA_VERSION: version,
      },
    },
  );
  if (viteBuild.status !== 0) {
    throw new Error(`Vite IWA build failed with exit code ${viteBuild.status}`);
  }

  // 2. Stage /.well-known/manifest.webmanifest and /icon.svg into dist/
  const wellKnownDir = path.join(distDir, ".well-known");
  fs.mkdirSync(wellKnownDir, { recursive: true });
  fs.writeFileSync(
    path.join(wellKnownDir, "manifest.webmanifest"),
    `${JSON.stringify(manifestJson, null, 2)}\n`,
    "utf8",
  );
  const iconSrcPath = path.join(iwaSrcDir, "icon.svg");
  if (fs.existsSync(iconSrcPath)) {
    fs.copyFileSync(iconSrcPath, path.join(distDir, "icon.svg"));
  }

  // 3. Enforce strict zero-external-URL & zero-inline-script HTML invariant
  const builtHtmlPath = path.join(distDir, "index.html");
  const builtHtml = fs.readFileSync(builtHtmlPath, "utf8");
  if (/https?:\/\//i.test(builtHtml)) {
    throw new Error("Built IWA index.html must not contain external http(s):// URLs");
  }
  if (/<script(?![^>]*\bsrc=)[^>]*>[\s\S]*?\S[\s\S]*?<\/script>/i.test(builtHtml)) {
    throw new Error("Built IWA index.html must not contain inline <script> bodies");
  }

  // 4. Pack all dist files into Web Bundle `b2` (serving index.html at both "/" and "/index.html")
  const entries = [];
  for (const filePath of walkFiles(distDir)) {
    const rel = path.relative(distDir, filePath).split(path.sep).join("/");
    const urlPath = `/${rel}`;
    const body = new Uint8Array(fs.readFileSync(filePath));
    entries.push({
      url: urlPath,
      body,
      contentType: inferMimeType(urlPath),
    });
    if (urlPath === "/index.html") {
      entries.push({
        url: "/",
        body,
        contentType: MIME_TYPES[".html"],
      });
    }
  }

  // Isolated Web Apps MUST NOT include a `primary` section in the WBN header;
  // Chromium's IWA metadata validator rejects bundles with a primaryURL present.
  const wbnBytes = buildWebBundleWbn(entries);
  const swbnBytes = signWebBundleSwbn(wbnBytes, { privateKeyPem, publicKeyRaw32 });

  // 5. Cryptographically self-verify the emitted .swbn before writing outputs
  const verification = verifySignedWebBundleSwbn(swbnBytes, publicKeyRaw32);
  if (!verification.ok) {
    throw new Error(`Signed Web Bundle self-verification failed: ${verification.reason}`);
  }

  const swbnPath = path.join(privIwaDir, "elektrine.swbn");
  fs.writeFileSync(swbnPath, swbnBytes);

  const swbnSha256 = crypto.createHash("sha256").update(swbnBytes).digest("hex");
  const sha256Path = path.join(privIwaDir, "elektrine.swbn.sha256");
  fs.writeFileSync(sha256Path, `${swbnSha256}  elektrine.swbn\n`, "utf8");

  const updateSrc = process.env.ELEKTRINE_IWA_UPDATE_SRC || "./elektrine.swbn";
  const updateManifest = buildUpdateManifest({ version, src: updateSrc });
  const updateManifestPath = path.join(privIwaDir, "update_manifest.json");
  fs.writeFileSync(updateManifestPath, `${JSON.stringify(updateManifest, null, 2)}\n`, "utf8");

  const metadata = {
    version,
    web_bundle_id: webBundleId,
    origin,
    sha256: swbnSha256,
    wbn_sha512: verification.wbnSha512Hex,
    size_bytes: swbnBytes.byteLength,
    entries: verification.entries.size,
    built_at: new Date().toISOString(),
  };
  const metadataPath = path.join(privIwaDir, "release-metadata.json");
  fs.writeFileSync(metadataPath, `${JSON.stringify(metadata, null, 2)}\n`, "utf8");

  process.stdout.write(
    [
      "Elektrine IWA Signed Web Bundle built & self-verified:",
      `  Origin:          ${origin}`,
      `  Web Bundle ID:   ${webBundleId}`,
      `  Version:         ${version}`,
      `  Entries:         ${verification.entries.size}`,
      `  Bundle size:     ${swbnBytes.byteLength} bytes (IB v2: ${verification.integrityBlockByteLength}B, WBN b2: ${verification.wbnByteLength}B)`,
      `  SWBN SHA-256:    ${swbnSha256}`,
      `  WBN SHA-512:     ${verification.wbnSha512Hex.slice(0, 32)}...`,
      `  Signing key:     ${keySource}`,
      `  SWBN output:     ${swbnPath}`,
      `  SHA-256 output:  ${sha256Path}`,
      `  Update manifest: ${updateManifestPath}`,
      `  Metadata:        ${metadataPath}`,
      "",
    ].join("\n"),
  );

  return {
    webBundleId,
    origin,
    version,
    swbnPath,
    sha256Path,
    swbnSha256,
    updateManifestPath,
    metadataPath,
    verification,
  };
}

function runVerifyCli(args) {
  let swbnFile = "";
  let pubkeyArg = "";

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === "--pubkey" || arg === "-k") {
      pubkeyArg = args[i + 1] || "";
      i += 1;
    } else if (!arg.startsWith("-") && !swbnFile) {
      swbnFile = arg;
    }
  }

  if (!swbnFile) {
    const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
    const assetsDir = path.dirname(scriptsDir);
    swbnFile = path.join(resolveIwaOutDir(assetsDir), "elektrine.swbn");
  }

  const swbnBytes = new Uint8Array(fs.readFileSync(swbnFile));
  const expectedPub32 = pubkeyArg ? parseExpectedPubkeyInput(pubkeyArg) : null;
  const result = verifySignedWebBundleSwbn(swbnBytes, expectedPub32);
  if (!result.ok) {
    throw new Error(`Signed Web Bundle verification failed: ${result.reason}`);
  }

  const sha256 = crypto.createHash("sha256").update(swbnBytes).digest("hex");
  process.stdout.write(
    [
      "Signed Web Bundle verified:",
      `  File:            ${swbnFile}`,
      `  Origin:          ${result.origin}`,
      `  Web Bundle ID:   ${result.webBundleId}`,
      `  Entries:         ${result.entries.size}`,
      `  SWBN SHA-256:    ${sha256}`,
      `  WBN SHA-512:     ${result.wbnSha512Hex}`,
      "",
    ].join("\n"),
  );
  return result;
}

const invokedAsMain =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (invokedAsMain) {
  try {
    const cliArgs = process.argv.slice(2);
    if (cliArgs[0] === "--verify" || cliArgs[0] === "verify") {
      runVerifyCli(cliArgs.slice(1));
    } else if (cliArgs.includes("--help") || cliArgs.includes("-h")) {
      process.stdout.write(
        [
          "Usage:",
          "  node scripts/build_iwa.mjs [--out-dir <dir>] [--require-key]",
          "  node scripts/build_iwa.mjs --verify [elektrine.swbn] [--pubkey <pem|b64|bundle-id>]",
          "",
        ].join("\n"),
      );
    } else {
      let outDir = null;
      let requireKey = false;
      for (let i = 0; i < cliArgs.length; i += 1) {
        if (cliArgs[i] === "--out-dir") {
          outDir = cliArgs[i + 1] || null;
          i += 1;
        } else if (cliArgs[i] === "--require-key") {
          requireKey = true;
        }
      }
      buildIwaBundle({ outDir, requireKey });
    }
  } catch (err) {
    process.stderr.write(`error: ${err?.message || err}\n`);
    process.exitCode = 1;
  }
}
