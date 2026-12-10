/**
 * Direct Sockets Transport Engine for the Elektrine Isolated Web App (IWA).
 *
 * Wraps Chromium's Isolated Web App Direct Sockets API:
 * - `TCPSocket` (`DirectTcpChannel` + zero-WebPKI RA-TLS / AMD SEV-SNP `openAttestedTcpChannel`)
 * - `UDPSocket` (`DirectUdpChannel` with fixed 1024-byte Nox/WireGuard cells + OHTTP fallback)
 */

import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  bytesEqual,
  bytesToHex,
  parseSevSnpReport,
  sha512Bytes,
  utf8Bytes,
  verifySevSnpHardwareChain,
} from "../js/hooks/sev_snp_browser_verify.js";
import { createOhttpFetch } from "../js/hooks/ohttp_client.js";

export const DEFAULT_MAX_FRAME_BYTES = 1024 * 1024;
export const DEFAULT_TIMEOUT_MS = 15_000;

export const NOX_CELL_BYTES = 1024;
export const NOX_CELL_HEADER_BYTES = 12;
export const NOX_MAX_PAYLOAD_BYTES = NOX_CELL_BYTES - NOX_CELL_HEADER_BYTES;
export const NOX_CELL_MAGIC = new Uint8Array([0x4e, 0x58, 0x31, 0x00]); // "NX1\0"
export const NOX_CELL_TYPE_DATA = 0x01;
export const NOX_CELL_TYPE_COVER = 0x02;
export const NOX_CELL_TYPE_WIREGUARD = 0x03;
export const NOX_CELL_TYPE_KEEPALIVE = 0x04;
export const NOX_CELL_TYPE_STUN = 0x05;

export const RA_TLS_PROTOCOL_VERSION = 0x01;
export const RA_TLS_RECORD_CLIENT_HELLO = 0x01;
export const RA_TLS_RECORD_ATTESTATION = 0x02;
export const RA_TLS_RECORD_CLIENT_ACK = 0x03;
export const RA_TLS_RECORD_APP_DATA = 0x04;
export const RA_TLS_RECORD_ALERT = 0x15;

const RA_TLS_BINDING_DOMAIN = utf8Bytes("elektrine-ra-tls-v1\0");
const RA_TLS_KDF_INFO = utf8Bytes("elektrine-ra-tls-v1-traffic-keys");
const MAX_RA_TLS_SEQ = 0x000f_ffff_ffff_ffffn;
const BASE32_BUNDLE_ID_RE = /^[a-z2-7]{56}$/;
const HEX_MEASUREMENT_RE = /^[0-9a-f]{96}$/i;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export class DirectSocketError extends Error {
  constructor(code, message, details = null) {
    super(message || code);
    this.name = "DirectSocketError";
    this.code = code;
    if (details !== null) {
      this.details = details;
    }
  }
}

export class AttestationError extends DirectSocketError {
  constructor(code, reason, details = null) {
    super(code, `RA-TLS attestation failed (${code}): ${reason}`, details);
    this.name = "AttestationError";
    this.reason = reason;
    this.measurementHex = details?.measurementHex ?? null;
  }
}

function toUint8Array(data) {
  if (data instanceof Uint8Array) return data;
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }
  if (typeof data === "string") {
    return textEncoder.encode(data);
  }
  throw new DirectSocketError("INVALID_PAYLOAD", "Expected Uint8Array, ArrayBuffer, or string");
}

function concatUint8(...parts) {
  let total = 0;
  for (const part of parts) total += part.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function bytesToBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function fillRandomBytes(target) {
  if (target.byteLength === 0) return target;
  const chunkLimit = 65536;
  for (let offset = 0; offset < target.byteLength; offset += chunkLimit) {
    const slice = target.subarray(offset, Math.min(target.byteLength, offset + chunkLimit));
    globalThis.crypto.getRandomValues(slice);
  }
  return target;
}

function constantTimeStringEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string") return false;
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i += 1) {
    diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
  }
  return diff === 0;
}

function validateHost(host) {
  if (typeof host !== "string") {
    throw new DirectSocketError("INVALID_HOST", "Host must be a non-empty string");
  }
  const trimmed = host.trim();
  if (trimmed.length === 0 || /[\s\r\n\0]/.test(trimmed)) {
    throw new DirectSocketError("INVALID_HOST", "Host contains invalid characters");
  }
  return trimmed;
}

function validatePort(port, { allowZero = false } = {}) {
  const minPort = allowZero ? 0 : 1;
  if (!Number.isInteger(port) || port < minPort || port > 65535) {
    throw new DirectSocketError(
      "INVALID_PORT",
      `Port must be an integer between ${minPort} and 65535`,
    );
  }
  return port;
}

function raceWithAbortAndTimeout(promise, { signal, timeoutMs, onCancel } = {}) {
  if (signal?.aborted) {
    onCancel?.();
    return Promise.reject(
      new DirectSocketError("ABORTED", String(signal.reason || "Operation aborted")),
    );
  }

  let timerId = null;
  let abortHandler = null;

  const racers = [promise];

  if (typeof timeoutMs === "number" && Number.isFinite(timeoutMs) && timeoutMs > 0) {
    racers.push(
      new Promise((_, reject) => {
        timerId = setTimeout(() => {
          onCancel?.();
          reject(new DirectSocketError("TIMEOUT", `Operation timed out after ${timeoutMs}ms`));
        }, timeoutMs);
      }),
    );
  }

  if (signal) {
    racers.push(
      new Promise((_, reject) => {
        abortHandler = () => {
          onCancel?.();
          reject(new DirectSocketError("ABORTED", String(signal.reason || "Operation aborted")));
        };
        signal.addEventListener("abort", abortHandler, { once: true });
      }),
    );
  }

  // Prevent unhandled rejection if the underlying promise rejects after timeout/abort wins.
  promise.catch(() => {});

  return Promise.race(racers).finally(() => {
    if (timerId !== null) clearTimeout(timerId);
    if (signal && abortHandler) signal.removeEventListener("abort", abortHandler);
  });
}

/**
 * Returns true when running inside an Isolated Web App (`isolated-app:` origin).
 */
export function isIsolatedWebAppContext(loc = globalThis.location) {
  try {
    return Boolean(loc && loc.protocol === "isolated-app:");
  } catch {
    return false;
  }
}

/**
 * Extracts and validates the 56-character RFC 4648 base32 Web Bundle ID from
 * an `isolated-app://<id>/` origin or Location object.
 */
export function extractWebBundleIdFromOrigin(originOrLoc = globalThis.location) {
  try {
    const raw =
      typeof originOrLoc === "string"
        ? originOrLoc
        : originOrLoc?.href || originOrLoc?.origin || "";
    if (!raw || !raw.startsWith("isolated-app://")) return null;
    const withoutScheme = raw.slice("isolated-app://".length);
    const hostPart = withoutScheme.split(/[/?#]/, 1)[0].toLowerCase();
    return BASE32_BUNDLE_ID_RE.test(hostPart) ? hostPart : null;
  } catch {
    return null;
  }
}

/**
 * Inspects live Direct Sockets & isolation capabilities in the current runtime.
 */
export function getDirectSocketsCapabilities(env = globalThis) {
  return {
    tcp: typeof env?.TCPSocket === "function",
    udp: typeof env?.UDPSocket === "function",
    tcpServer: typeof env?.TCPServerSocket === "function",
    isolatedApp: isIsolatedWebAppContext(env?.location),
    crossOriginIsolated: Boolean(env?.crossOriginIsolated),
  };
}

/**
 * Selects the best available datagram transport given current runtime capabilities.
 */
export function selectTransportStrategy({
  env = globalThis,
  ohttpRelayUrl = null,
  udpSocketCtor,
} = {}) {
  const hasUdp =
    typeof udpSocketCtor === "function" ||
    (udpSocketCtor === undefined && getDirectSocketsCapabilities(env).udp);
  if (hasUdp) {
    return "direct-udp";
  }

  if (ohttpRelayUrl) {
    return "ohttp";
  }

  return "unavailable";
}

/**
 * Computes the 64-byte RA-TLS `report_data` cryptographic binding:
 * `SHA-512("elektrine-ra-tls-v1\0" || clientNonce || peerBindingBytes || clientEphemeralPub)`.
 */
export async function computeRaTlsReportData(
  clientNonce,
  peerBindingBytes = new Uint8Array(0),
  clientEphemeralPub = new Uint8Array(0),
) {
  const nonce = toUint8Array(clientNonce);
  if (nonce.byteLength !== 32) {
    throw new DirectSocketError("INVALID_NONCE", "RA-TLS client nonce must be 32 bytes");
  }
  const binding = toUint8Array(peerBindingBytes);
  const clientPub = toUint8Array(clientEphemeralPub);
  return sha512Bytes(concatUint8(RA_TLS_BINDING_DOMAIN, nonce, binding, clientPub));
}

export function encodeClientHelloRecord(clientNonce, clientEphemeralPub) {
  const nonce = toUint8Array(clientNonce);
  if (nonce.byteLength !== 32) {
    throw new DirectSocketError("INVALID_NONCE", "ClientHello nonce must be exactly 32 bytes");
  }
  const pub = toUint8Array(clientEphemeralPub);
  if (pub.byteLength !== 32) {
    throw new DirectSocketError(
      "INVALID_EPHEMERAL_KEY",
      "ClientHello ephemeral X25519 public key must be exactly 32 bytes",
    );
  }
  return concatUint8(
    new Uint8Array([RA_TLS_RECORD_CLIENT_HELLO, RA_TLS_PROTOCOL_VERSION]),
    nonce,
    pub,
  );
}

export function decodeClientHelloRecord(frameBytes) {
  const bytes = toUint8Array(frameBytes);
  if (
    bytes.byteLength !== 66 ||
    bytes[0] !== RA_TLS_RECORD_CLIENT_HELLO ||
    bytes[1] !== RA_TLS_PROTOCOL_VERSION
  ) {
    throw new AttestationError("INVALID_CLIENT_HELLO", "Malformed RA-TLS ClientHello record");
  }
  return {
    version: bytes[1],
    clientNonce: bytes.slice(2, 34),
    clientEphemeralPub: bytes.slice(34, 66),
  };
}

function isAllZeroBytes(bytes) {
  let acc = 0;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    acc |= bytes[i];
  }
  return acc === 0;
}

function deriveRecordNonce(baseIv, seq) {
  const nonce = new Uint8Array(baseIv);
  const view = new DataView(nonce.buffer, nonce.byteOffset, 12);
  const hi = Number((seq >> 32n) & 0xffff_ffffn);
  const lo = Number(seq & 0xffff_ffffn);
  view.setUint32(4, view.getUint32(4, false) ^ hi, false);
  view.setUint32(8, view.getUint32(8, false) ^ lo, false);
  return nonce;
}

function buildRecordAad(seq) {
  const aad = new Uint8Array(10);
  aad[0] = RA_TLS_RECORD_APP_DATA;
  aad[1] = RA_TLS_PROTOCOL_VERSION;
  const view = new DataView(aad.buffer);
  view.setBigUint64(2, seq, false);
  return aad;
}

/**
 * Derives directional AES-256-GCM traffic keys + base IVs from ephemeral
 * X25519 ECDH bound to `(clientNonce, clientPublicKey, serverPublicKey)`.
 */
export async function deriveRaTlsSessionKeys({
  localSecretKey,
  remotePublicKey,
  clientNonce,
  clientPublicKey,
  serverPublicKey,
  role = "client",
}) {
  const sk = toUint8Array(localSecretKey);
  const remotePk = toUint8Array(remotePublicKey);
  const nonce = toUint8Array(clientNonce);
  const clientPk = toUint8Array(clientPublicKey);
  const serverPk = toUint8Array(serverPublicKey);
  if (
    sk.byteLength !== 32 ||
    remotePk.byteLength !== 32 ||
    nonce.byteLength !== 32 ||
    clientPk.byteLength !== 32 ||
    serverPk.byteLength !== 32
  ) {
    throw new AttestationError("INVALID_KEY_EXCHANGE", "RA-TLS X25519 parameters must be 32 bytes");
  }
  if (isAllZeroBytes(remotePk)) {
    throw new AttestationError("INVALID_PEER_EPHEMERAL_KEY", "Peer X25519 public key is all zeros");
  }

  const sharedSecret = x25519.getSharedSecret(sk, remotePk);
  if (isAllZeroBytes(sharedSecret)) {
    throw new AttestationError("INVALID_PEER_EPHEMERAL_KEY", "Low-order X25519 shared secret rejected");
  }

  const salt = sha256(concatUint8(nonce, clientPk, serverPk));
  const keyMaterial = hkdf(sha256, sharedSecret, salt, RA_TLS_KDF_INFO, 88);
  sharedSecret.fill(0);

  const c2sKeyRaw = keyMaterial.slice(0, 32);
  const s2cKeyRaw = keyMaterial.slice(32, 64);
  const c2sIv = keyMaterial.slice(64, 76);
  const s2cIv = keyMaterial.slice(76, 88);
  keyMaterial.fill(0);

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    c2sKeyRaw.fill(0);
    s2cKeyRaw.fill(0);
    throw new DirectSocketError("WEBCRYPTO_UNAVAILABLE", "WebCrypto SubtleCrypto required for RA-TLS");
  }

  const txRaw = role === "server" ? s2cKeyRaw : c2sKeyRaw;
  const rxRaw = role === "server" ? c2sKeyRaw : s2cKeyRaw;
  const txIv = role === "server" ? s2cIv : c2sIv;
  const rxIv = role === "server" ? c2sIv : s2cIv;

  const [txKey, rxKey] = await Promise.all([
    subtle.importKey("raw", txRaw, { name: "AES-GCM" }, false, ["encrypt"]),
    subtle.importKey("raw", rxRaw, { name: "AES-GCM" }, false, ["decrypt"]),
  ]);
  c2sKeyRaw.fill(0);
  s2cKeyRaw.fill(0);

  return { txKey, rxKey, txIv, rxIv };
}

/**
 * Wraps an already-attested `DirectTcpChannel` record layer with authenticated
 * AES-256-GCM transport encryption (X25519 + HKDF-SHA256) using monotonic
 * sequence numbers and explicit AAD binding.
 */
export function createRaTlsRecordCipher({ txKey, rxKey, txIv, rxIv }) {
  let txSeq = 0n;
  let rxSeq = 0n;

  return {
    async sealRecord(plaintext) {
      if (txSeq >= MAX_RA_TLS_SEQ) {
        throw new DirectSocketError("RA_TLS_SEQ_EXHAUSTED", "RA-TLS transmit sequence limit reached");
      }
      const seq = txSeq;
      txSeq += 1n;
      const bytes = toUint8Array(plaintext);
      const iv = deriveRecordNonce(txIv, seq);
      const aad = buildRecordAad(seq);
      const ct = new Uint8Array(
        await globalThis.crypto.subtle.encrypt(
          { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
          txKey,
          bytes,
        ),
      );
      return concatUint8(aad, ct);
    },

    async openRecord(wireFrame) {
      const frame = toUint8Array(wireFrame);
      if (frame.byteLength < 10 + 16) {
        throw new DirectSocketError("RA_TLS_RECORD_TRUNCATED", "Encrypted RA-TLS record is truncated");
      }
      if (frame[0] !== RA_TLS_RECORD_APP_DATA || frame[1] !== RA_TLS_PROTOCOL_VERSION) {
        throw new DirectSocketError("RA_TLS_INVALID_RECORD", "Unexpected RA-TLS encrypted record header");
      }
      const view = new DataView(frame.buffer, frame.byteOffset, 10);
      const wireSeq = view.getBigUint64(2, false);
      if (wireSeq !== rxSeq) {
        throw new DirectSocketError(
          "RA_TLS_SEQUENCE_MISMATCH",
          `RA-TLS record sequence mismatch (expected ${rxSeq}, got ${wireSeq})`,
        );
      }
      const iv = deriveRecordNonce(rxIv, rxSeq);
      const aad = frame.subarray(0, 10);
      const ciphertext = frame.subarray(10);
      try {
        const plain = new Uint8Array(
          await globalThis.crypto.subtle.decrypt(
            { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
            rxKey,
            ciphertext,
          ),
        );
        rxSeq += 1n;
        return plain;
      } catch {
        throw new DirectSocketError("RA_TLS_DECRYPT_FAILED", "RA-TLS AES-256-GCM authentication failed");
      }
    },
  };
}

export function encodeAttestationRecord(envelope) {
  const payload = textEncoder.encode(JSON.stringify(envelope));
  return concatUint8(
    new Uint8Array([RA_TLS_RECORD_ATTESTATION, RA_TLS_PROTOCOL_VERSION]),
    payload,
  );
}

export function decodeAttestationRecord(frameBytes) {
  const bytes = toUint8Array(frameBytes);
  if (bytes.byteLength < 4 || bytes[0] !== RA_TLS_RECORD_ATTESTATION) {
    throw new AttestationError("INVALID_ATTESTATION_RECORD", "Unexpected RA-TLS record type");
  }
  if (bytes[1] !== RA_TLS_PROTOCOL_VERSION) {
    throw new AttestationError(
      "UNSUPPORTED_RA_TLS_VERSION",
      `Unsupported RA-TLS version: ${bytes[1]}`,
    );
  }
  try {
    const parsed = JSON.parse(textDecoder.decode(bytes.subarray(2)));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Envelope must be a JSON object");
    }
    return parsed;
  } catch (err) {
    throw new AttestationError(
      "MALFORMED_ATTESTATION_ENVELOPE",
      err?.message || "Invalid JSON in attestation record",
    );
  }
}

/**
 * Encodes a payload into a fixed 1024-byte Nox / WireGuard UDP cell with
 * CSPRNG random padding so every datagram on the wire has identical length.
 */
export function encodeNoxCell(
  payload = new Uint8Array(0),
  {
    cellType = NOX_CELL_TYPE_DATA,
    flags = 0,
    sequence = 0,
    randomBytesFn = null,
  } = {},
) {
  const body = toUint8Array(payload);
  if (body.byteLength > NOX_MAX_PAYLOAD_BYTES) {
    throw new DirectSocketError(
      "NOX_PAYLOAD_TOO_LARGE",
      `Nox cell payload (${body.byteLength}B) exceeds ${NOX_MAX_PAYLOAD_BYTES}B limit`,
    );
  }

  const cell = new Uint8Array(NOX_CELL_BYTES);
  cell.set(NOX_CELL_MAGIC, 0);
  cell[4] = cellType & 0xff;
  cell[5] = flags & 0xff;
  const view = new DataView(cell.buffer);
  view.setUint16(6, body.byteLength, false);
  view.setUint32(8, sequence >>> 0, false);
  cell.set(body, NOX_CELL_HEADER_BYTES);

  const padStart = NOX_CELL_HEADER_BYTES + body.byteLength;
  const padLen = NOX_CELL_BYTES - padStart;
  if (padLen > 0) {
    if (typeof randomBytesFn === "function") {
      const rand = toUint8Array(randomBytesFn(padLen));
      if (rand.byteLength !== padLen) {
        throw new DirectSocketError("INVALID_RANDOM_BYTES", "randomBytesFn returned wrong length");
      }
      cell.set(rand, padStart);
    } else {
      fillRandomBytes(cell.subarray(padStart));
    }
  }

  return cell;
}

/**
 * Decodes and validates a fixed 1024-byte Nox / WireGuard UDP cell.
 */
export function decodeNoxCell(rawBytes) {
  const cell = toUint8Array(rawBytes);
  if (cell.byteLength !== NOX_CELL_BYTES) {
    throw new DirectSocketError(
      "INVALID_NOX_CELL_SIZE",
      `Expected fixed ${NOX_CELL_BYTES}-byte Nox cell, received ${cell.byteLength} bytes`,
    );
  }
  if (!bytesEqual(cell.subarray(0, 4), NOX_CELL_MAGIC)) {
    throw new DirectSocketError("INVALID_NOX_CELL_MAGIC", "Invalid Nox cell magic header");
  }
  const view = new DataView(cell.buffer, cell.byteOffset, cell.byteLength);
  const cellType = cell[4];
  const flags = cell[5];
  const payloadLength = view.getUint16(6, false);
  const sequence = view.getUint32(8, false);
  if (payloadLength > NOX_MAX_PAYLOAD_BYTES) {
    throw new DirectSocketError(
      "INVALID_NOX_CELL_LENGTH",
      `Nox cell payload length ${payloadLength} exceeds maximum ${NOX_MAX_PAYLOAD_BYTES}`,
    );
  }

  return {
    cellType,
    flags,
    sequence,
    payload: cell.slice(NOX_CELL_HEADER_BYTES, NOX_CELL_HEADER_BYTES + payloadLength),
    rawLength: NOX_CELL_BYTES,
  };
}

/**
 * Bounded, AbortSignal-aware TCP channel over Chromium IWA Direct Sockets `TCPSocket`.
 */
export class DirectTcpChannel {
  constructor(
    host,
    port,
    {
      socketOptions = {},
      maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
      defaultTimeoutMs = DEFAULT_TIMEOUT_MS,
      tcpSocketCtor,
      _acceptedSocket = null,
    } = {},
  ) {
    this.host = _acceptedSocket ? String(host || "127.0.0.1") : validateHost(host);
    this.port = _acceptedSocket ? Number(port || 0) : validatePort(port);
    this.socketOptions = { ...socketOptions };
    this.maxFrameBytes = Math.max(16, Math.trunc(maxFrameBytes));
    this.defaultTimeoutMs = defaultTimeoutMs;
    this.tcpSocketCtor = tcpSocketCtor !== undefined ? tcpSocketCtor : globalThis.TCPSocket;

    this.socket = _acceptedSocket;
    this.reader = null;
    this.writer = null;
    this.remoteAddress = null;
    this.remotePort = null;
    this.localAddress = null;
    this.localPort = null;
    this.opened = false;
    this.closed = false;
    this.attestation = null;

    this._chunks = [];
    this._bufferedBytes = 0;
  }

  static async fromAcceptedSocket(socket, opts = {}) {
    const channel = new DirectTcpChannel(opts.host || "127.0.0.1", opts.port || 0, {
      ...opts,
      _acceptedSocket: socket,
    });
    await channel._attachOpenedSocket(socket, opts);
    return channel;
  }

  get isAttested() {
    return Boolean(this.attestation?.verified);
  }

  get measurementHex() {
    return this.attestation?.measurementHex ?? null;
  }

  async open({ signal, timeoutMs = this.defaultTimeoutMs } = {}) {
    if (this.opened) return this;
    if (this.closed) {
      throw new DirectSocketError("SOCKET_CLOSED", "Cannot reopen a closed DirectTcpChannel");
    }
    if (typeof this.tcpSocketCtor !== "function") {
      throw new DirectSocketError(
        "DIRECT_SOCKETS_UNAVAILABLE",
        "TCPSocket is unavailable outside an Isolated Web App with direct-sockets permission",
      );
    }

    const socket = new this.tcpSocketCtor(this.host, this.port, this.socketOptions);
    this.socket = socket;
    await this._attachOpenedSocket(socket, { signal, timeoutMs });
    return this;
  }

  async _attachOpenedSocket(socket, { signal, timeoutMs = this.defaultTimeoutMs } = {}) {
    try {
      const info = await raceWithAbortAndTimeout(Promise.resolve(socket.opened), {
        signal,
        timeoutMs,
        onCancel: () => {
          try {
            socket.close?.()?.catch?.(() => {});
          } catch {
            // Ignore close failures during cancel.
          }
        },
      });
      this.reader = info.readable.getReader();
      this.writer = info.writable.getWriter();
      this.remoteAddress = info.remoteAddress ?? this.host;
      this.remotePort = info.remotePort ?? this.port;
      this.localAddress = info.localAddress ?? null;
      this.localPort = info.localPort ?? null;
      this.opened = true;
    } catch (err) {
      this.closed = true;
      this.socket = null;
      if (err instanceof DirectSocketError) throw err;
      throw new DirectSocketError(
        "TCP_CONNECT_FAILED",
        `Failed to open TCP socket to ${this.host}:${this.port}: ${err?.message || err}`,
      );
    }
  }

  _ensureOpen() {
    if (!this.opened || this.closed || !this.reader || !this.writer) {
      throw new DirectSocketError("SOCKET_NOT_OPEN", "DirectTcpChannel is not open");
    }
  }

  _consumeBuffered(byteCount) {
    if (byteCount === 0) return new Uint8Array(0);
    const out = new Uint8Array(byteCount);
    let written = 0;
    while (written < byteCount && this._chunks.length > 0) {
      const head = this._chunks[0];
      const need = byteCount - written;
      if (head.byteLength <= need) {
        out.set(head, written);
        written += head.byteLength;
        this._chunks.shift();
      } else {
        out.set(head.subarray(0, need), written);
        this._chunks[0] = head.subarray(need);
        written += need;
      }
    }
    this._bufferedBytes -= written;
    return out;
  }

  async write(data, { signal, timeoutMs = this.defaultTimeoutMs } = {}) {
    this._ensureOpen();
    const bytes = toUint8Array(data);
    await raceWithAbortAndTimeout(this.writer.write(bytes), {
      signal,
      timeoutMs,
    });
    return bytes.byteLength;
  }

  async writeFrame(payload, { signal, timeoutMs = this.defaultTimeoutMs } = {}) {
    this._ensureOpen();
    const body = toUint8Array(payload);
    if (body.byteLength > this.maxFrameBytes) {
      throw new DirectSocketError(
        "FRAME_TOO_LARGE",
        `Outbound frame (${body.byteLength}B) exceeds maxFrameBytes (${this.maxFrameBytes}B)`,
      );
    }
    const framed = new Uint8Array(4 + body.byteLength);
    new DataView(framed.buffer).setUint32(0, body.byteLength, false);
    framed.set(body, 4);
    await raceWithAbortAndTimeout(this.writer.write(framed), {
      signal,
      timeoutMs,
    });
    return body.byteLength;
  }

  async readChunk({ signal, timeoutMs = this.defaultTimeoutMs } = {}) {
    this._ensureOpen();
    if (this._bufferedBytes > 0) {
      return this._consumeBuffered(this._bufferedBytes);
    }
    const { value, done } = await raceWithAbortAndTimeout(this.reader.read(), {
      signal,
      timeoutMs,
    });
    if (done || !value) return null;
    return toUint8Array(value);
  }

  async readExact(byteCount, { signal, timeoutMs = this.defaultTimeoutMs } = {}) {
    this._ensureOpen();
    if (!Number.isInteger(byteCount) || byteCount < 0) {
      throw new DirectSocketError("INVALID_READ_LENGTH", "byteCount must be a non-negative integer");
    }
    if (byteCount === 0) return new Uint8Array(0);
    if (byteCount > this.maxFrameBytes) {
      throw new DirectSocketError(
        "FRAME_TOO_LARGE",
        `Requested read (${byteCount}B) exceeds maxFrameBytes (${this.maxFrameBytes}B)`,
      );
    }

    const deadline =
      typeof timeoutMs === "number" && Number.isFinite(timeoutMs) && timeoutMs > 0
        ? Date.now() + timeoutMs
        : null;

    while (this._bufferedBytes < byteCount) {
      const remainingMs = deadline !== null ? Math.max(1, deadline - Date.now()) : null;
      if (deadline !== null && Date.now() >= deadline) {
        throw new DirectSocketError("TIMEOUT", `Read timed out after ${timeoutMs}ms`);
      }
      const { value, done } = await raceWithAbortAndTimeout(this.reader.read(), {
        signal,
        timeoutMs: remainingMs,
      });
      if (done) {
        throw new DirectSocketError(
          "UNEXPECTED_EOF",
          `TCP stream closed before reading ${byteCount} bytes (got ${this._bufferedBytes})`,
        );
      }
      if (value && value.byteLength > 0) {
        const chunk = toUint8Array(value);
        if (this._bufferedBytes + chunk.byteLength > this.maxFrameBytes + 4) {
          // Allow bounded read-ahead up to one max frame + header to prevent peer OOM attacks.
          const allowed = this.maxFrameBytes + 4 - this._bufferedBytes;
          if (allowed <= 0) {
            throw new DirectSocketError(
              "READ_BUFFER_OVERFLOW",
              `Peer exceeded bounded read buffer (${this.maxFrameBytes}B)`,
            );
          }
          this._chunks.push(chunk.subarray(0, allowed));
          this._bufferedBytes += allowed;
          if (this._bufferedBytes < byteCount) {
            throw new DirectSocketError(
              "READ_BUFFER_OVERFLOW",
              `Peer exceeded bounded read buffer (${this.maxFrameBytes}B)`,
            );
          }
        } else {
          this._chunks.push(chunk);
          this._bufferedBytes += chunk.byteLength;
        }
      }
    }

    return this._consumeBuffered(byteCount);
  }

  async readFrame({ maxBytes = this.maxFrameBytes, signal, timeoutMs = this.defaultTimeoutMs } = {}) {
    this._ensureOpen();
    const limit = Math.min(Math.max(1, Math.trunc(maxBytes)), this.maxFrameBytes);
    const deadline =
      typeof timeoutMs === "number" && Number.isFinite(timeoutMs) && timeoutMs > 0
        ? Date.now() + timeoutMs
        : null;

    const header = await this.readExact(4, { signal, timeoutMs });
    const length = new DataView(header.buffer, header.byteOffset, 4).getUint32(0, false);
    if (length > limit) {
      throw new DirectSocketError(
        "FRAME_TOO_LARGE",
        `Inbound frame length (${length}B) exceeds bounded limit (${limit}B)`,
      );
    }
    const remainingMs = deadline !== null ? Math.max(1, deadline - Date.now()) : timeoutMs;
    return this.readExact(length, { signal, timeoutMs: remainingMs });
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    this.opened = false;
    this._chunks = [];
    this._bufferedBytes = 0;

    try {
      await this.reader?.cancel?.();
    } catch {
      // Ignore cancel errors on closing socket.
    }
    try {
      this.reader?.releaseLock?.();
    } catch {
      // Ignore lock release errors.
    }
    try {
      await this.writer?.close?.();
    } catch {
      // Ignore writer close errors.
    }
    try {
      this.writer?.releaseLock?.();
    } catch {
      // Ignore lock release errors.
    }
    try {
      await this.socket?.close?.();
    } catch {
      // Ignore underlying socket close errors.
    }

    this.reader = null;
    this.writer = null;
    this.socket = null;
  }
}

function normalizeExpectedMeasurements(expectedUkiMeasurements) {
  const list =
    expectedUkiMeasurements instanceof Set
      ? Array.from(expectedUkiMeasurements)
      : Array.isArray(expectedUkiMeasurements)
        ? expectedUkiMeasurements
        : typeof expectedUkiMeasurements === "string"
          ? [expectedUkiMeasurements]
          : [];

  const normalized = new Set();
  for (const item of list) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim().toLowerCase();
    if (HEX_MEASUREMENT_RE.test(trimmed)) {
      normalized.add(trimmed);
    }
  }
  return normalized;
}

function includesMeasurementConstantTime(expectedSet, actualHex) {
  const normalizedActual = String(actualHex || "").toLowerCase();
  let matched = false;
  for (const candidate of expectedSet) {
    if (constantTimeStringEqual(candidate, normalizedActual)) {
      matched = true;
    }
  }
  return matched;
}

/**
 * Opens a Direct Sockets `TCPSocket` and performs a framed RA-TLS / AMD SEV-SNP
 * `SNP_GET_REPORT` attestation handshake before returning the channel.
 *
 * Zero trust in WebPKI or OS CAs: the connection is closed and rejected unless:
 * 1. The peer returns a structurally valid 1184-byte AMD SEV-SNP report (no debug/migration, VMPL 0).
 * 2. `report_data` cryptographically binds our fresh 32-byte client nonce (+ optional peer binding).
 * 3. The 48-byte launch `measurement` matches a pinned UKI measurement in `expectedUkiMeasurements`.
 * 4. The report signature is verified via the pinned AMD ARK -> ASK -> VCEK hardware chain
 *    and/or an explicit `verifyAttestation` hook.
 */
export async function openAttestedTcpChannel({
  host,
  port,
  expectedUkiMeasurements,
  verifyAttestation = null,
  verifyHardwareChain = true,
  hardwareVerifyOptions = {},
  challengeBytes = null,
  maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  signal,
  socketOptions = {},
  tcpSocketCtor,
} = {}) {
  const expectedSet = normalizeExpectedMeasurements(expectedUkiMeasurements);
  if (expectedSet.size === 0) {
    throw new AttestationError(
      "MISSING_EXPECTED_MEASUREMENTS",
      "At least one pinned 96-hex-char SHA-384 UKI measurement is required",
    );
  }

  const clientNonce =
    challengeBytes !== null
      ? toUint8Array(challengeBytes)
      : fillRandomBytes(new Uint8Array(32));
  if (clientNonce.byteLength !== 32) {
    throw new AttestationError("INVALID_NONCE", "challengeBytes must be exactly 32 bytes");
  }

  const clientEphemeralSk = fillRandomBytes(new Uint8Array(32));
  const clientEphemeralPub = x25519.getPublicKey(clientEphemeralSk);

  const channel = new DirectTcpChannel(host, port, {
    socketOptions,
    maxFrameBytes,
    defaultTimeoutMs: timeoutMs,
    tcpSocketCtor,
  });

  async function failClosed(code, reason, details = null) {
    try {
      if (channel.opened && !channel.closed) {
        await channel.writeFrame(
          new Uint8Array([RA_TLS_RECORD_ALERT, RA_TLS_PROTOCOL_VERSION, 0x01]),
          { timeoutMs: 1000 },
        );
      }
    } catch {
      // Best-effort alert frame before closing.
    }
    await channel.close();
    throw new AttestationError(code, reason, details);
  }

  await channel.open({ signal, timeoutMs });

  try {
    // 1. Send ClientHello with fresh 32-byte attestation challenge nonce + ephemeral X25519 pubkey.
    await channel.writeFrame(encodeClientHelloRecord(clientNonce, clientEphemeralPub), {
      signal,
      timeoutMs,
    });

    // 2. Receive peer RA-TLS attestation record.
    const rawRecord = await channel.readFrame({ signal, timeoutMs });
    const envelope = decodeAttestationRecord(rawRecord);

    // 3. Parse AMD SEV-SNP 1184-byte SNP_GET_REPORT.
    let reportB64 = envelope.report_b64 || envelope.reportB64 || null;
    if (!reportB64 && envelope.reportBytes) {
      reportB64 = bytesToBase64(toUint8Array(envelope.reportBytes));
    }
    if (typeof reportB64 !== "string" || reportB64.length === 0) {
      await failClosed("MISSING_SNP_REPORT", "Peer attestation record omitted SNP_GET_REPORT");
    }

    const parsedReport = parseSevSnpReport(reportB64);
    if (!parsedReport.ok) {
      await failClosed("INVALID_SNP_REPORT", parsedReport.reason);
    }

    // 4. Require peer's 32-byte ephemeral X25519 public key and verify fresh nonce +
    //    both ephemeral keys are bound in 64-byte SEV-SNP report_data.
    const rawPeerPubB64 = envelope.peer_x25519_pub_b64 || envelope.peer_binding_b64 || null;
    let peerEphemeralPub = null;
    if (typeof rawPeerPubB64 === "string" && rawPeerPubB64.trim().length > 0) {
      try {
        peerEphemeralPub = Uint8Array.from(atob(rawPeerPubB64.trim()), (c) => c.charCodeAt(0));
      } catch {
        peerEphemeralPub = null;
      }
    } else if (
      typeof envelope.peerBindingHex === "string" &&
      /^[0-9a-f]{64}$/i.test(envelope.peerBindingHex)
    ) {
      peerEphemeralPub = Uint8Array.from(
        envelope.peerBindingHex.match(/.{2}/g).map((h) => parseInt(h, 16)),
      );
    }
    if (!peerEphemeralPub || peerEphemeralPub.byteLength !== 32 || isAllZeroBytes(peerEphemeralPub)) {
      await failClosed(
        "MISSING_PEER_EPHEMERAL_KEY",
        "Peer attestation record must include a valid 32-byte ephemeral X25519 public key for transport encryption",
        { measurementHex: parsedReport.measurementHex },
      );
    }

    const expectedSha512Binding = await computeRaTlsReportData(
      clientNonce,
      peerEphemeralPub,
      clientEphemeralPub,
    );
    if (!bytesEqual(parsedReport.reportData, expectedSha512Binding)) {
      await failClosed(
        "REPORT_DATA_BINDING_MISMATCH",
        "SNP report_data does not bind client nonce and ephemeral X25519 keys",
        { measurementHex: parsedReport.measurementHex },
      );
    }

    // 5. Verify 48-byte launch measurement against pinned UKI measurement set.
    if (!includesMeasurementConstantTime(expectedSet, parsedReport.measurementHex)) {
      await failClosed(
        "UKI_MEASUREMENT_MISMATCH",
        `Unexpected UKI measurement ${parsedReport.measurementHex}`,
        { measurementHex: parsedReport.measurementHex },
      );
    }

    // 6. Verify AMD SEV-SNP hardware chain and/or explicit caller verifier hook.
    let signatureVerified = false;
    let generation = null;
    let verifierDetails = null;

    if (envelope.certBundle && verifyHardwareChain !== false) {
      const hwResult = await verifySevSnpHardwareChain(
        parsedReport,
        envelope.certBundle,
        hardwareVerifyOptions,
      );
      if (!hwResult.ok) {
        await failClosed("HARDWARE_CHAIN_FAILED", hwResult.reason, {
          measurementHex: parsedReport.measurementHex,
        });
      }
      signatureVerified = true;
      generation = hwResult.generation;
    }

    if (typeof verifyAttestation === "function") {
      const hookResult = await verifyAttestation({
        report: parsedReport,
        envelope,
        clientNonce,
        clientEphemeralPub,
        peerBindingBytes: peerEphemeralPub,
        peerEphemeralPub,
        host: channel.host,
        port: channel.port,
        expectedMeasurements: expectedSet,
      });
      const ok = hookResult === true || hookResult?.ok === true;
      if (!ok) {
        await failClosed(
          "CUSTOM_ATTESTATION_REJECTED",
          hookResult?.reason || "verifyAttestation returned false",
          { measurementHex: parsedReport.measurementHex },
        );
      }
      signatureVerified = true;
      verifierDetails = typeof hookResult === "object" ? hookResult : { ok: true };
      if (!generation && verifierDetails?.generation) {
        generation = verifierDetails.generation;
      }
    }

    if (!signatureVerified) {
      await failClosed(
        "UNVERIFIED_ATTESTATION_SIGNATURE",
        "No AMD SEV-SNP certBundle or verifyAttestation hook authenticated the report",
        { measurementHex: parsedReport.measurementHex },
      );
    }

    // 7. Derive forward-secret X25519 + HKDF-SHA256 + AES-256-GCM transport keys
    //    and send ClientAck only after all cryptographic attestation checks pass.
    const sessionKeys = await deriveRaTlsSessionKeys({
      localSecretKey: clientEphemeralSk,
      remotePublicKey: peerEphemeralPub,
      clientNonce,
      clientPublicKey: clientEphemeralPub,
      serverPublicKey: peerEphemeralPub,
      role: "client",
    });
    const recordCipher = createRaTlsRecordCipher(sessionKeys);

    await channel.writeFrame(
      new Uint8Array([RA_TLS_RECORD_CLIENT_ACK, RA_TLS_PROTOCOL_VERSION, 0x00]),
      { signal, timeoutMs },
    );

    // Replace raw transport methods with authenticated AES-256-GCM record framing
    // and refuse raw unencrypted writes/reads on the attested channel.
    const rawWriteFrame = channel.writeFrame.bind(channel);
    const rawReadExact = channel.readExact.bind(channel);

    channel.writeFrame = async (payload, opts = {}) => {
      const encryptedRecord = await recordCipher.sealRecord(payload);
      return rawWriteFrame(encryptedRecord, opts);
    };
    channel.readFrame = async ({
      maxBytes = channel.maxFrameBytes,
      signal: readSignal,
      timeoutMs: readTimeoutMs = channel.defaultTimeoutMs,
    } = {}) => {
      channel._ensureOpen();
      const limit = Math.min(Math.max(1, Math.trunc(maxBytes)), channel.maxFrameBytes);
      const deadline =
        typeof readTimeoutMs === "number" && Number.isFinite(readTimeoutMs) && readTimeoutMs > 0
          ? Date.now() + readTimeoutMs
          : null;
      const header = await rawReadExact(4, { signal: readSignal, timeoutMs: readTimeoutMs });
      const length = new DataView(header.buffer, header.byteOffset, 4).getUint32(0, false);
      if (length > limit) {
        throw new DirectSocketError(
          "FRAME_TOO_LARGE",
          `Inbound frame length (${length}B) exceeds bounded limit (${limit}B)`,
        );
      }
      const remainingMs = deadline !== null ? Math.max(1, deadline - Date.now()) : readTimeoutMs;
      const encryptedRecord = await rawReadExact(length, {
        signal: readSignal,
        timeoutMs: remainingMs,
      });
      return recordCipher.openRecord(encryptedRecord);
    };
    channel.write = async () => {
      throw new DirectSocketError(
        "PLAINTEXT_FORBIDDEN_ON_ATTESTED_CHANNEL",
        "Raw plaintext write() is forbidden on an RA-TLS attested channel; use writeFrame()",
      );
    };
    channel.readChunk = async () => {
      throw new DirectSocketError(
        "PLAINTEXT_FORBIDDEN_ON_ATTESTED_CHANNEL",
        "Raw plaintext readChunk() is forbidden on an RA-TLS attested channel; use readFrame()",
      );
    };
    channel.readExact = async () => {
      throw new DirectSocketError(
        "PLAINTEXT_FORBIDDEN_ON_ATTESTED_CHANNEL",
        "Raw plaintext readExact() is forbidden on an RA-TLS attested channel; use readFrame()",
      );
    };
    channel.isEncrypted = true;

    channel.attestation = Object.freeze({
      verified: true,
      encrypted: true,
      cipherSuite: "X25519-HKDF-SHA256-AES-256-GCM",
      measurementHex: parsedReport.measurementHex,
      reportVersion: parsedReport.version,
      reportedTcb: Object.freeze({ ...parsedReport.reportedTcb }),
      generation,
      clientNonceHex: bytesToHex(clientNonce),
      clientEphemeralPubHex: bytesToHex(clientEphemeralPub),
      peerBindingHex: bytesToHex(peerEphemeralPub),
      verifierDetails,
      verifiedAt: Date.now(),
    });

    return channel;
  } catch (err) {
    if (!channel.closed) {
      await channel.close();
    }
    throw err;
  } finally {
    clientEphemeralSk.fill(0);
  }
}

/**
 * Direct Sockets `UDPSocket` wrapper framing every datagram into fixed
 * 1024-byte Nox / WireGuard cells.
 */
export class DirectUdpChannel {
  constructor({
    remoteAddress,
    remotePort,
    localAddress,
    localPort,
    sendBufferSize,
    receiveBufferSize,
    defaultTimeoutMs = DEFAULT_TIMEOUT_MS,
    udpSocketCtor,
  } = {}) {
    this.remoteAddress = remoteAddress ? validateHost(remoteAddress) : null;
    this.remotePort =
      remotePort !== undefined && remotePort !== null ? validatePort(remotePort) : null;
    this.localAddress = localAddress ? validateHost(localAddress) : null;
    this.localPort =
      localPort !== undefined && localPort !== null
        ? validatePort(localPort, { allowZero: true })
        : null;
    this.sendBufferSize = sendBufferSize;
    this.receiveBufferSize = receiveBufferSize;
    this.defaultTimeoutMs = defaultTimeoutMs;
    this.udpSocketCtor = udpSocketCtor !== undefined ? udpSocketCtor : globalThis.UDPSocket;

    this.socket = null;
    this.reader = null;
    this.writer = null;
    this.opened = false;
    this.closed = false;
    this.txSequence = 0;
    this.coverCellsSkipped = 0;
  }

  async open({ signal, timeoutMs = this.defaultTimeoutMs } = {}) {
    if (this.opened) return this;
    if (this.closed) {
      throw new DirectSocketError("SOCKET_CLOSED", "Cannot reopen a closed DirectUdpChannel");
    }
    if (typeof this.udpSocketCtor !== "function") {
      throw new DirectSocketError(
        "DIRECT_SOCKETS_UNAVAILABLE",
        "UDPSocket is unavailable outside an Isolated Web App with direct-sockets permission",
      );
    }

    const opts = {};
    if (this.remoteAddress) opts.remoteAddress = this.remoteAddress;
    if (this.remotePort !== null) opts.remotePort = this.remotePort;
    if (this.localAddress) opts.localAddress = this.localAddress;
    if (this.localPort !== null) opts.localPort = this.localPort;
    if (this.sendBufferSize !== undefined) opts.sendBufferSize = this.sendBufferSize;
    if (this.receiveBufferSize !== undefined) opts.receiveBufferSize = this.receiveBufferSize;

    const socket = new this.udpSocketCtor(opts);
    this.socket = socket;

    try {
      const info = await raceWithAbortAndTimeout(Promise.resolve(socket.opened), {
        signal,
        timeoutMs,
        onCancel: () => {
          try {
            socket.close?.()?.catch?.(() => {});
          } catch {
            // Ignore cancel close error.
          }
        },
      });
      this.reader = info.readable.getReader();
      this.writer = info.writable.getWriter();
      this.remoteAddress = info.remoteAddress ?? this.remoteAddress;
      this.remotePort = info.remotePort ?? this.remotePort;
      this.localAddress = info.localAddress ?? this.localAddress;
      this.localPort = info.localPort ?? this.localPort;
      this.opened = true;
      return this;
    } catch (err) {
      this.closed = true;
      this.socket = null;
      if (err instanceof DirectSocketError) throw err;
      throw new DirectSocketError(
        "UDP_OPEN_FAILED",
        `Failed to open UDP socket: ${err?.message || err}`,
      );
    }
  }

  _ensureOpen() {
    if (!this.opened || this.closed || !this.reader || !this.writer) {
      throw new DirectSocketError("SOCKET_NOT_OPEN", "DirectUdpChannel is not open");
    }
  }

  async sendCell(
    payload,
    {
      cellType = NOX_CELL_TYPE_DATA,
      flags = 0,
      sequence = null,
      raw = false,
      remoteAddress,
      remotePort,
      signal,
      timeoutMs = this.defaultTimeoutMs,
    } = {},
  ) {
    this._ensureOpen();
    const seq = sequence !== null ? sequence >>> 0 : (this.txSequence = (this.txSequence + 1) >>> 0);
    const cellBytes = raw
      ? toUint8Array(payload)
      : encodeNoxCell(payload, { cellType, flags, sequence: seq });

    if (cellBytes.byteLength !== NOX_CELL_BYTES) {
      throw new DirectSocketError(
        "INVALID_NOX_CELL_SIZE",
        `UDP cell must be exactly ${NOX_CELL_BYTES} bytes`,
      );
    }

    const message = { data: cellBytes };
    if (remoteAddress) message.remoteAddress = remoteAddress;
    if (remotePort !== undefined) message.remotePort = remotePort;

    await raceWithAbortAndTimeout(this.writer.write(message), {
      signal,
      timeoutMs,
    });

    return { bytesSent: NOX_CELL_BYTES, sequence: seq, cellType };
  }

  async sendCoverCell(opts = {}) {
    return this.sendCell(new Uint8Array(0), {
      ...opts,
      cellType: NOX_CELL_TYPE_COVER,
    });
  }

  async receiveCell({
    signal,
    timeoutMs = this.defaultTimeoutMs,
    skipCover = false,
  } = {}) {
    this._ensureOpen();
    const deadline =
      typeof timeoutMs === "number" && Number.isFinite(timeoutMs) && timeoutMs > 0
        ? Date.now() + timeoutMs
        : null;

    while (true) {
      const remainingMs = deadline !== null ? Math.max(1, deadline - Date.now()) : null;
      if (deadline !== null && Date.now() >= deadline) {
        throw new DirectSocketError("TIMEOUT", `UDP receive timed out after ${timeoutMs}ms`);
      }
      const { value, done } = await raceWithAbortAndTimeout(this.reader.read(), {
        signal,
        timeoutMs: remainingMs,
      });
      if (done || !value) {
        return null;
      }
      const rawData = value instanceof Uint8Array ? value : value.data;
      const decoded = decodeNoxCell(rawData);
      if (skipCover && decoded.cellType === NOX_CELL_TYPE_COVER) {
        this.coverCellsSkipped += 1;
        continue;
      }
      return {
        ...decoded,
        remoteAddress: value.remoteAddress ?? this.remoteAddress,
        remotePort: value.remotePort ?? this.remotePort,
      };
    }
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    this.opened = false;

    try {
      await this.reader?.cancel?.();
    } catch {
      // Ignore cancel errors.
    }
    try {
      this.reader?.releaseLock?.();
    } catch {
      // Ignore release errors.
    }
    try {
      await this.writer?.close?.();
    } catch {
      // Ignore writer close errors.
    }
    try {
      this.writer?.releaseLock?.();
    } catch {
      // Ignore release errors.
    }
    try {
      await this.socket?.close?.();
    } catch {
      // Ignore underlying socket close errors.
    }

    this.reader = null;
    this.writer = null;
    this.socket = null;
  }
}

/**
 * Clean transport selector wrapping `DirectUdpChannel` when inside an IWA with
 * Direct Sockets `UDPSocket`, automatically falling back to RFC 9458 OHTTP
 * relay when running in a standard browser tab.
 */
export function createUdpOrFallbackTransport({
  remoteAddress,
  remotePort,
  ohttpRelayUrl = null,
  ohttpGatewayConfigUrl = "/.well-known/ohttp-gateway",
  fetchImpl = globalThis.fetch,
  udpSocketCtor,
  env = globalThis,
  defaultTimeoutMs = DEFAULT_TIMEOUT_MS,
} = {}) {
  const strategy = selectTransportStrategy({
    env,
    ohttpRelayUrl,
    udpSocketCtor,
  });

  if (strategy === "direct-udp") {
    const channel = new DirectUdpChannel({
      remoteAddress,
      remotePort,
      defaultTimeoutMs,
      udpSocketCtor,
    });
    return {
      mode: "direct-udp",
      channel,
      open: (opts) => channel.open(opts),
      sendCell: (payload, opts) => channel.sendCell(payload, opts),
      receiveCell: (opts) => channel.receiveCell(opts),
      close: () => channel.close(),
    };
  }

  if (strategy === "ohttp") {
    const wrappedFetch = createOhttpFetch({
      relayUrl: ohttpRelayUrl,
      gatewayConfigUrl: ohttpGatewayConfigUrl,
      fetchImpl,
      frontPadding: false,
      fallbackDirect: true,
      matchRequest: (_input, init) => Boolean(init?.headers?.["x-elektrine-nox-cell"]),
    });
    const inbox = [];
    let txSeq = 0;

    return {
      mode: "ohttp-fallback",
      async open() {
        return this;
      },
      async sendCell(
        payload,
        { cellType = NOX_CELL_TYPE_DATA, flags = 0, sequence = null, signal } = {},
      ) {
        const seq = sequence !== null ? sequence >>> 0 : (txSeq = (txSeq + 1) >>> 0);
        const cell = encodeNoxCell(payload, { cellType, flags, sequence: seq });
        const res = await wrappedFetch(ohttpRelayUrl, {
          method: "POST",
          credentials: "omit",
          headers: {
            "content-type": "application/octet-stream",
            "x-elektrine-nox-cell": "1",
          },
          body: cell,
          signal,
        });
        if (!res.ok) {
          throw new DirectSocketError(
            "OHTTP_FALLBACK_FAILED",
            `OHTTP cell relay returned HTTP ${res.status}`,
          );
        }
        const replyBytes = new Uint8Array(await res.arrayBuffer());
        if (replyBytes.byteLength === NOX_CELL_BYTES) {
          inbox.push(decodeNoxCell(replyBytes));
        }
        return { bytesSent: NOX_CELL_BYTES, sequence: seq, cellType, mode: "ohttp-fallback" };
      },
      async receiveCell() {
        return inbox.length > 0 ? inbox.shift() : null;
      },
      async close() {
        inbox.length = 0;
      },
    };
  }

  return {
    mode: "unavailable",
    async open() {
      throw new DirectSocketError(
        "NO_DATAGRAM_TRANSPORT",
        "Neither Direct Sockets UDPSocket nor OHTTP fallback is available",
      );
    },
    async sendCell() {
      throw new DirectSocketError("NO_DATAGRAM_TRANSPORT", "No datagram transport available");
    },
    async receiveCell() {
      return null;
    },
    async close() {},
  };
}
