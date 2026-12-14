/**
 * Full client-side WebCrypto + ML-DSA-65 verifier for:
 * - AMD SEV-SNP 1184-byte hardware attestation reports
 * - AMD ARK (pinned SHA-256) -> ASK -> VCEK X.509 trust chain (RSA-PSS / ECDSA P-384)
 * - AMD VCEK custom OIDs (hwID, blSPL, teeSPL, snpSPL, ucodeSPL) + CVE-2024-56161 TCB floors
 * - ECDSA P-384 / SHA-384 hardware signature over report bytes 0..672
 * - Ed25519 mail relay receipts
 * - FIPS 204 ML-DSA-65 verification of /api/attestations/uki-pins against the pinned canary key
 *
 * When paired with the Nerve browser extension (Code Verification), a compromised
 * web server cannot forge SEV-SNP badges, UKI pins, or relay receipts.
 */

const SEV_SNP_REPORT_BYTES = 1184;
const SEV_SNP_SIGNED_BODY_BYTES = 672;
const REPORT_VERSION_OFFSET = 0;
const REPORT_POLICY_OFFSET = 8;
const REPORT_VMPL_OFFSET = 48;
const REPORT_SIG_ALGO_OFFSET = 52;
const REPORT_FLAGS_OFFSET = 72;
const REPORT_DATA_OFFSET = 80;
const REPORT_DATA_LEN = 64;
const REPORT_MEASUREMENT_OFFSET = 144;
const REPORT_MEASUREMENT_LEN = 48;
const REPORT_REPORTED_TCB_OFFSET = 0x180;
const REPORT_CHIP_ID_OFFSET = 0x1a0;
const REPORT_CHIP_ID_LEN = 64;
const REPORT_COMMITTED_TCB_OFFSET = 0x1e0;
const REPORT_LAUNCH_TCB_OFFSET = 0x1f0;
const REPORT_SIG_R_OFFSET = 672;
const REPORT_SIG_S_OFFSET = 744;

const SIG_ALGO_ECDSA_P384_SHA384 = 1;
const POLICY_MIGRATE_MA_BIT = 1n << 18n;
const POLICY_DEBUG_BIT = 1n << 19n;

// Official AMD Root Key (ARK) DER SHA-256 fingerprints (lowercase hex).
export const PINNED_AMD_ARK_FINGERPRINTS = Object.freeze({
  Milan: "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd",
  Genoa: "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1",
  Turin: "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a",
});

// CVE-2024-56161 safe minimum TCB SPL floors per AMD SEV-SNP generation.
export const MIN_TCB_FLOORS = Object.freeze({
  Milan: { blSpl: 4, teeSpl: 0, snpSpl: 24, ucodeSpl: 213 },
  Genoa: { blSpl: 10, teeSpl: 0, snpSpl: 24, ucodeSpl: 84 },
  Turin: { fmcSpl: 0, blSpl: 4, teeSpl: 0, snpSpl: 4, ucodeSpl: 16 },
});

// SHA-256 of the raw 1,952-byte FIPS 204 ML-DSA-65 canary public key
// (apps/elektrine_web/priv/canary/canary-public-key.mldsa65.pem).
export const PINNED_CANARY_MLDSA65_PUBKEY_SHA256 =
  "343c42e5c2ebbd654a66e5ff9ed6799bd4d5018060cf537193ef1393e1d71dfc";

const OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
const OID_RSA_PSS = "1.2.840.113549.1.1.10";
const OID_SHA384_WITH_RSA = "1.2.840.113549.1.1.12";
const OID_ECDSA_WITH_SHA384 = "1.2.840.10045.4.3.3";
const OID_SHA256 = "2.16.840.1.101.3.4.2.1";
const OID_SHA384 = "2.16.840.1.101.3.4.2.2";
const OID_SHA512 = "2.16.840.1.101.3.4.2.3";
const OID_BASIC_CONSTRAINTS = "2.5.29.19";

const OID_AMD_BL_SPL = "1.3.6.1.4.1.3704.1.3.1";
const OID_AMD_FMC_SPL = "1.3.6.1.4.1.3704.1.3.9";
const OID_AMD_TEE_SPL = "1.3.6.1.4.1.3704.1.3.2";
const OID_AMD_SNP_SPL = "1.3.6.1.4.1.3704.1.3.3";
const OID_AMD_UCODE_SPL = "1.3.6.1.4.1.3704.1.3.8";
const OID_AMD_HWID = "1.3.6.1.4.1.3704.1.4";

const encoder = new TextEncoder();
const logCache = new Map();
const certCache = new Map();
let ukiPinsPromise = null;

export function utf8Bytes(str) {
  return encoder.encode(String(str));
}

export function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function base64ToBytes(b64) {
  if (typeof b64 !== "string" || b64.length === 0) return null;
  try {
    const normalized = b64.replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(digest));
}

export async function sha512Bytes(bytes) {
  const digest = await crypto.subtle.digest("SHA-512", bytes);
  return new Uint8Array(digest);
}

/**
 * Verifies an Ed25519 signature via WebCrypto.
 * Returns "ok" | "invalid" | "unsupported".
 */
export async function verifyEd25519(publicKeyB64, messageBytes, signatureB64) {
  if (!globalThis.crypto?.subtle) return "unsupported";
  const pubBytes = base64ToBytes(publicKeyB64);
  const sigBytes = base64ToBytes(signatureB64);
  if (!pubBytes || pubBytes.length !== 32 || !sigBytes || sigBytes.length !== 64) {
    return "invalid";
  }

  let key;
  try {
    key = await crypto.subtle.importKey("raw", pubBytes, { name: "Ed25519" }, false, ["verify"]);
  } catch {
    return "unsupported";
  }

  try {
    const valid = await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, messageBytes);
    return valid ? "ok" : "invalid";
  } catch {
    return "invalid";
  }
}

// --- Minimal strict ASN.1 DER & X.509 parser --------------------------------

function readDerTlv(bytes, offset) {
  if (offset >= bytes.length) throw new Error("der_eof");
  const tag = bytes[offset];
  if (offset + 1 >= bytes.length) throw new Error("der_truncated_len");
  const lenByte = bytes[offset + 1];
  let len = 0;
  let headerLen = 2;
  if (lenByte < 0x80) {
    len = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || offset + 2 + numOctets > bytes.length) {
      throw new Error("der_invalid_len");
    }
    for (let i = 0; i < numOctets; i += 1) {
      len = (len << 8) | bytes[offset + 2 + i];
    }
    headerLen = 2 + numOctets;
  }
  const valueStart = offset + headerLen;
  const valueEnd = valueStart + len;
  if (valueEnd > bytes.length) throw new Error("der_length_oob");
  return {
    tag,
    valueStart,
    valueEnd,
    nextOffset: valueEnd,
    raw: bytes.subarray(offset, valueEnd),
    value: bytes.subarray(valueStart, valueEnd),
  };
}

function readDerChildren(bytes, start, end) {
  const out = [];
  let pos = start;
  while (pos < end) {
    const child = readDerTlv(bytes, pos);
    out.push(child);
    pos = child.nextOffset;
  }
  if (pos !== end) throw new Error("der_trailing_bytes");
  return out;
}

function parseDerOid(val) {
  if (val.length === 0) throw new Error("der_empty_oid");
  const parts = [Math.floor(val[0] / 40), val[0] % 40];
  let acc = 0n;
  let inArc = false;
  for (let i = 1; i < val.length; i += 1) {
    const b = val[i];
    acc = (acc << 7n) | BigInt(b & 0x7f);
    inArc = true;
    if ((b & 0x80) === 0) {
      parts.push(acc.toString());
      acc = 0n;
      inArc = false;
    }
  }
  if (inArc) throw new Error("der_truncated_oid");
  return parts.join(".");
}

function parseDerUnsignedInt(derBytes) {
  const tlv = readDerTlv(derBytes, 0);
  if (tlv.tag !== 0x02 || tlv.value.length === 0 || tlv.value.length > 8) {
    throw new Error("der_invalid_int");
  }
  if (tlv.value[0] & 0x80) throw new Error("der_negative_int");
  let val = 0;
  for (let i = 0; i < tlv.value.length; i += 1) {
    val = val * 256 + tlv.value[i];
  }
  return val;
}

function parseDerTime(tlv) {
  const str = new TextDecoder("ascii").decode(tlv.value);
  if (tlv.tag === 0x17) {
    // UTCTime: YYMMDDHHMMSSZ
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(str);
    if (!m) throw new Error("der_invalid_utctime");
    const yy = Number(m[1]);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  }
  if (tlv.tag === 0x18) {
    // GeneralizedTime: YYYYMMDDHHMMSSZ
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(str);
    if (!m) throw new Error("der_invalid_gentime");
    return Date.UTC(
      Number(m[1]),
      Number(m[2]) - 1,
      Number(m[3]),
      Number(m[4]),
      Number(m[5]),
      Number(m[6]),
    );
  }
  throw new Error("der_unexpected_time_tag");
}

function parseRsaPssParams(algSeqChildren) {
  let hashName = "SHA-384";
  let saltLength = 48;
  if (algSeqChildren.length < 2 || algSeqChildren[1].tag !== 0x30) {
    return { hashName, saltLength };
  }
  const params = readDerChildren(
    algSeqChildren[1].value,
    0,
    algSeqChildren[1].value.length,
  );
  for (const field of params) {
    if (field.tag === 0xa0) {
      const hashAlg = readDerTlv(field.value, 0);
      const hashOidTlv = readDerTlv(hashAlg.value, 0);
      const oid = parseDerOid(hashOidTlv.value);
      if (oid === OID_SHA256) hashName = "SHA-256";
      else if (oid === OID_SHA384) hashName = "SHA-384";
      else if (oid === OID_SHA512) hashName = "SHA-512";
    } else if (field.tag === 0xa2) {
      saltLength = parseDerUnsignedInt(field.value);
    }
  }
  return { hashName, saltLength };
}

function derEncodeLength(len) {
  if (len < 0x80) return new Uint8Array([len]);
  if (len < 0x100) return new Uint8Array([0x81, len]);
  return new Uint8Array([0x82, (len >> 8) & 0xff, len & 0xff]);
}

function normalizeRsaSpki(spkiBytes) {
  const outer = readDerTlv(spkiBytes, 0);
  const children = readDerChildren(spkiBytes, outer.valueStart, outer.valueEnd);
  if (children.length !== 2) return spkiBytes;
  const algChildren = readDerChildren(spkiBytes, children[0].valueStart, children[0].valueEnd);
  const algOid = parseDerOid(algChildren[0].value);
  if (algOid === OID_RSA_ENCRYPTION) return spkiBytes;
  if (algOid !== OID_RSA_PSS) return spkiBytes;
  // Standard rsaEncryption AlgorithmIdentifier + NULL
  const rsaAlgId = new Uint8Array([
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
  ]);
  const body = concatBytes(rsaAlgId, children[1].raw);
  return concatBytes(new Uint8Array([0x30]), derEncodeLength(body.length), body);
}

function derEcdsaSigToP1363(derSig, coordBytes = 48) {
  const seq = readDerTlv(derSig, 0);
  if (seq.tag !== 0x30) throw new Error("ecdsa_sig_not_seq");
  const ints = readDerChildren(derSig, seq.valueStart, seq.valueEnd);
  if (ints.length !== 2 || ints[0].tag !== 0x02 || ints[1].tag !== 0x02) {
    throw new Error("ecdsa_sig_bad_ints");
  }
  const out = new Uint8Array(coordBytes * 2);
  for (let i = 0; i < 2; i += 1) {
    let v = ints[i].value;
    while (v.length > coordBytes && v[0] === 0) v = v.subarray(1);
    if (v.length > coordBytes) throw new Error("ecdsa_sig_coord_overflow");
    out.set(v, i * coordBytes + (coordBytes - v.length));
  }
  return out;
}

export function parseX509Cert(derBytes) {
  const outer = readDerTlv(derBytes, 0);
  if (outer.tag !== 0x30 || outer.nextOffset !== derBytes.length) {
    throw new Error("x509_invalid_outer_seq");
  }
  const top = readDerChildren(derBytes, outer.valueStart, outer.valueEnd);
  if (top.length !== 3) throw new Error("x509_expected_3_elements");
  const [tbsTlv, sigAlgTlv, sigValTlv] = top;
  if (tbsTlv.tag !== 0x30 || sigAlgTlv.tag !== 0x30 || sigValTlv.tag !== 0x03) {
    throw new Error("x509_unexpected_top_tags");
  }
  if (sigValTlv.value.length < 2 || sigValTlv.value[0] !== 0) {
    throw new Error("x509_invalid_sig_bitstring");
  }

  const sigAlgChildren = readDerChildren(derBytes, sigAlgTlv.valueStart, sigAlgTlv.valueEnd);
  const sigAlgOid = parseDerOid(sigAlgChildren[0].value);
  const rsaPssParams = sigAlgOid === OID_RSA_PSS ? parseRsaPssParams(sigAlgChildren) : null;

  const tbsFields = readDerChildren(derBytes, tbsTlv.valueStart, tbsTlv.valueEnd);
  let idx = 0;
  if (tbsFields[idx]?.tag === 0xa0) idx += 1; // optional version
  // serialNumber, signature, issuer, validity, subject, spki
  const validityTlv = tbsFields[idx + 3];
  const spkiTlv = tbsFields[idx + 5];
  if (!validityTlv || validityTlv.tag !== 0x30 || !spkiTlv || spkiTlv.tag !== 0x30) {
    throw new Error("x509_missing_validity_or_spki");
  }
  const validityChildren = readDerChildren(derBytes, validityTlv.valueStart, validityTlv.valueEnd);
  const notBeforeMs = parseDerTime(validityChildren[0]);
  const notAfterMs = parseDerTime(validityChildren[1]);

  const extensions = new Map();
  let isCa = false;
  for (let i = idx + 6; i < tbsFields.length; i += 1) {
    if (tbsFields[i].tag === 0xa3) {
      const extSeq = readDerTlv(derBytes, tbsFields[i].valueStart);
      if (extSeq.tag !== 0x30) throw new Error("x509_bad_ext_seq");
      const extList = readDerChildren(derBytes, extSeq.valueStart, extSeq.valueEnd);
      for (const ext of extList) {
        const parts = readDerChildren(derBytes, ext.valueStart, ext.valueEnd);
        const oid = parseDerOid(parts[0].value);
        const valTlv = parts[parts.length - 1];
        if (valTlv.tag === 0x04) {
          extensions.set(oid, valTlv.value);
          if (oid === OID_BASIC_CONSTRAINTS) {
            const bcSeq = readDerTlv(valTlv.value, 0);
            const bcChildren = readDerChildren(valTlv.value, bcSeq.valueStart, bcSeq.valueEnd);
            if (bcChildren[0]?.tag === 0x01 && bcChildren[0].value[0] !== 0) {
              isCa = true;
            }
          }
        }
      }
    }
  }

  return {
    derBytes,
    tbsBytes: tbsTlv.raw,
    spkiBytes: spkiTlv.raw,
    sigAlgOid,
    rsaPssParams,
    signatureBytes: sigValTlv.value.subarray(1),
    notBeforeMs,
    notAfterMs,
    isCa,
    extensions,
  };
}

async function verifyX509Signature(cert, issuerCert) {
  if (cert.sigAlgOid === OID_RSA_PSS) {
    const hashName = cert.rsaPssParams?.hashName || "SHA-384";
    const saltLength = cert.rsaPssParams?.saltLength ?? 48;
    const spki = normalizeRsaSpki(issuerCert.spkiBytes);
    const key = await crypto.subtle.importKey(
      "spki",
      spki,
      { name: "RSA-PSS", hash: hashName },
      false,
      ["verify"],
    );
    return crypto.subtle.verify(
      { name: "RSA-PSS", saltLength },
      key,
      cert.signatureBytes,
      cert.tbsBytes,
    );
  }
  if (cert.sigAlgOid === OID_SHA384_WITH_RSA) {
    const spki = normalizeRsaSpki(issuerCert.spkiBytes);
    const key = await crypto.subtle.importKey(
      "spki",
      spki,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-384" },
      false,
      ["verify"],
    );
    return crypto.subtle.verify(
      { name: "RSASSA-PKCS1-v1_5" },
      key,
      cert.signatureBytes,
      cert.tbsBytes,
    );
  }
  if (cert.sigAlgOid === OID_ECDSA_WITH_SHA384) {
    const key = await crypto.subtle.importKey(
      "spki",
      issuerCert.spkiBytes,
      { name: "ECDSA", namedCurve: "P-384" },
      false,
      ["verify"],
    );
    const p1363Sig = derEcdsaSigToP1363(cert.signatureBytes, 48);
    return crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-384" },
      key,
      p1363Sig,
      cert.tbsBytes,
    );
  }
  return false;
}

function decodeTcb(bytes, offset, gen = "Milan") {
  const slice = bytes.subarray(offset, offset + 8);
  if (slice.every((b) => b === 0)) return null;
  if (gen === "Turin") {
    return {
      fmcSpl: slice[0],
      blSpl: slice[1],
      teeSpl: slice[2],
      snpSpl: slice[3],
      ucodeSpl: slice[7],
    };
  }
  return {
    blSpl: slice[0],
    teeSpl: slice[1],
    snpSpl: slice[6],
    ucodeSpl: slice[7],
  };
}

function checkTcbFloor(tcb, floor) {
  if (!tcb || !floor) return true;
  if (
    typeof floor.fmcSpl === "number" &&
    (typeof tcb.fmcSpl !== "number" || tcb.fmcSpl < floor.fmcSpl)
  ) {
    return false;
  }
  return (
    tcb.blSpl >= floor.blSpl &&
    tcb.teeSpl >= floor.teeSpl &&
    tcb.snpSpl >= floor.snpSpl &&
    tcb.ucodeSpl >= floor.ucodeSpl
  );
}

/**
 * Parses and validates local invariants of a raw 1184-byte AMD SEV-SNP report.
 */
export function parseSevSnpReport(reportB64) {
  const bytes = base64ToBytes(reportB64);
  if (!bytes || bytes.length !== SEV_SNP_REPORT_BYTES) {
    return { ok: false, reason: "invalid_report_length" };
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const version = view.getUint32(REPORT_VERSION_OFFSET, true);
  if (version < 2 || version > 5) {
    return { ok: false, reason: "unsupported_report_version" };
  }

  const policy = view.getBigUint64(REPORT_POLICY_OFFSET, true);
  const vmpl = view.getUint32(REPORT_VMPL_OFFSET, true);
  const sigAlgo = view.getUint32(REPORT_SIG_ALGO_OFFSET, true);
  const flags = view.getUint32(REPORT_FLAGS_OFFSET, true);
  const signingKey = (flags >>> 2) & 0x7;

  if ((policy & POLICY_DEBUG_BIT) !== 0n) {
    return { ok: false, reason: "debug_policy_enabled" };
  }
  if ((policy & POLICY_MIGRATE_MA_BIT) !== 0n) {
    return { ok: false, reason: "migrate_ma_enabled" };
  }
  if (vmpl !== 0) {
    return { ok: false, reason: "nonzero_vmpl" };
  }
  if (sigAlgo !== SIG_ALGO_ECDSA_P384_SHA384) {
    return { ok: false, reason: "unsupported_signature_algo" };
  }
  if (signingKey !== 0) {
    return { ok: false, reason: "unsupported_signing_key" };
  }

  const reportData = bytes.slice(REPORT_DATA_OFFSET, REPORT_DATA_OFFSET + REPORT_DATA_LEN);
  const measurementBytes = bytes.slice(
    REPORT_MEASUREMENT_OFFSET,
    REPORT_MEASUREMENT_OFFSET + REPORT_MEASUREMENT_LEN,
  );
  if (measurementBytes.every((b) => b === 0)) {
    return { ok: false, reason: "zero_measurement" };
  }

  const chipId = bytes.slice(REPORT_CHIP_ID_OFFSET, REPORT_CHIP_ID_OFFSET + REPORT_CHIP_ID_LEN);
  if (chipId.every((b) => b === 0)) {
    return { ok: false, reason: "zero_chip_id" };
  }

  const currentTcb = decodeTcb(bytes, 0x38);
  const reportedTcb = {
    blSpl: bytes[REPORT_REPORTED_TCB_OFFSET],
    teeSpl: bytes[REPORT_REPORTED_TCB_OFFSET + 1],
    snpSpl: bytes[REPORT_REPORTED_TCB_OFFSET + 6],
    ucodeSpl: bytes[REPORT_REPORTED_TCB_OFFSET + 7],
  };
  const committedTcb = decodeTcb(bytes, REPORT_COMMITTED_TCB_OFFSET);
  const launchTcb = decodeTcb(bytes, REPORT_LAUNCH_TCB_OFFSET);

  const platformInfo = view.getBigUint64(0x40, true);
  const smtAllowed = ((policy >> 16n) & 1n) === 1n;
  const platformSmtEnabled = (platformInfo & 1n) === 1n;
  const smtDisabledVerified = !smtAllowed && !platformSmtEnabled;

  return {
    ok: true,
    rawBytes: bytes,
    signedBody: bytes.subarray(0, SEV_SNP_SIGNED_BODY_BYTES),
    version,
    policy,
    platformInfo,
    smtAllowed,
    platformSmtEnabled,
    smtDisabledVerified,
    vmpl,
    reportData,
    measurementHex: bytesToHex(measurementBytes),
    chipId,
    currentTcb,
    reportedTcb,
    committedTcb,
    launchTcb,
  };
}

function extractReportP1363Sig(rawBytes) {
  const rLe = rawBytes.subarray(REPORT_SIG_R_OFFSET, REPORT_SIG_R_OFFSET + 72);
  const sLe = rawBytes.subarray(REPORT_SIG_S_OFFSET, REPORT_SIG_S_OFFSET + 72);
  for (let i = 48; i < 72; i += 1) {
    if (rLe[i] !== 0 || sLe[i] !== 0) return null;
  }
  const p1363 = new Uint8Array(96);
  for (let i = 0; i < 48; i += 1) {
    p1363[i] = rLe[47 - i];
    p1363[48 + i] = sLe[47 - i];
  }
  return p1363;
}

/**
 * Cryptographically verifies the full AMD SEV-SNP hardware chain in WebCrypto:
 * 1. Pinned AMD ARK SHA-256 fingerprint (Milan / Genoa)
 * 2. X.509 validity + BasicConstraints (CA=true on ARK/ASK) + ARK -> ASK -> VCEK signatures
 * 3. CVE-2024-56161 minimum TCB floors across reported_tcb, committed_tcb, launch_tcb
 * 4. VCEK custom AMD OIDs (hwID, blSPL, teeSPL, snpSPL, ucodeSPL) vs report fields
 * 5. ECDSA P-384 / SHA-384 signature over report bytes 0..672 using VCEK public key
 */
export async function verifySevSnpHardwareChain(parsedReport, certBundle, opts = {}) {
  const pinnedArks = opts.pinnedArkFingerprints || PINNED_AMD_ARK_FINGERPRINTS;
  const minTcbFloors = opts.minTcbFloors || MIN_TCB_FLOORS;
  const nowMs = typeof opts.nowMs === "number" ? opts.nowMs : Date.now();

  const gen = certBundle?.generation;
  const expectedArkFp = gen ? pinnedArks[gen] : null;
  if (!expectedArkFp) {
    return { ok: false, reason: "unpinned_ark_generation" };
  }

  const floor = minTcbFloors[gen];
  if (!floor) {
    return { ok: false, reason: "unknown_tcb_floor" };
  }
  const currentTcb = decodeTcb(parsedReport.rawBytes, 0x38, gen);
  const reportedTcb = decodeTcb(parsedReport.rawBytes, REPORT_REPORTED_TCB_OFFSET, gen) || {
    fmcSpl: gen === "Turin" ? 0 : null,
    blSpl: 0,
    teeSpl: 0,
    snpSpl: 0,
    ucodeSpl: 0,
  };
  const committedTcb = decodeTcb(parsedReport.rawBytes, REPORT_COMMITTED_TCB_OFFSET, gen);
  const launchTcb = decodeTcb(parsedReport.rawBytes, REPORT_LAUNCH_TCB_OFFSET, gen);

  if (!checkTcbFloor(currentTcb, floor)) {
    return { ok: false, reason: "current_tcb_below_minimum_floor" };
  }
  if (!checkTcbFloor(committedTcb, floor)) {
    return { ok: false, reason: "committed_tcb_below_minimum_floor" };
  }
  if (!checkTcbFloor(launchTcb, floor)) {
    return { ok: false, reason: "launch_tcb_below_minimum_floor" };
  }
  // Match server-side `Elektrine.Security.SevSnp.verify_all_tcb_floors/3`:
  // Some Milan SEV-SNP hypervisors (e.g. Servury Blackbox) pin `reported_tcb`
  // via SNP_SET_EXT_CONFIG to `snpSpl = 23` for VCEK/sealed-key stability
  // across host PSP updates while running patched PSP firmware
  // (`committed_tcb.snpSpl >= 24`, `launch_tcb.snpSpl >= 24`) and patched
  // microcode (`ucodeSpl >= 213`). When both `committedTcb` and `launchTcb`
  // are present and pass the full Milan floor, allow `reportedTcb.snpSpl >= 23`.
  const reportedFloor =
    gen === "Milan" &&
    committedTcb &&
    launchTcb &&
    !opts.minTcbFloors &&
    floor.snpSpl === 24
      ? { ...floor, snpSpl: 23 }
      : floor;
  if (!checkTcbFloor(reportedTcb, reportedFloor)) {
    return { ok: false, reason: "tcb_below_minimum_floor" };
  }

  const arkDer = base64ToBytes(certBundle.ark_der_b64);
  const askDer = base64ToBytes(certBundle.ask_der_b64);
  const vcekDer = base64ToBytes(certBundle.vcek_der_b64);
  if (!arkDer || !askDer || !vcekDer) {
    return { ok: false, reason: "invalid_cert_bundle" };
  }

  const actualArkFp = await sha256Hex(arkDer);
  if (actualArkFp !== expectedArkFp.toLowerCase()) {
    return { ok: false, reason: "ark_fingerprint_mismatch" };
  }

  let ark;
  let ask;
  let vcek;
  try {
    ark = parseX509Cert(arkDer);
    ask = parseX509Cert(askDer);
    vcek = parseX509Cert(vcekDer);
  } catch {
    return { ok: false, reason: "invalid_x509_der" };
  }

  if (!ark.isCa || !ask.isCa || vcek.isCa) {
    return { ok: false, reason: "invalid_ca_constraints" };
  }
  for (const cert of [ark, ask, vcek]) {
    if (nowMs < cert.notBeforeMs || nowMs > cert.notAfterMs) {
      return { ok: false, reason: "cert_expired_or_not_yet_valid" };
    }
  }

  try {
    const arkSelfOk = await verifyX509Signature(ark, ark);
    if (!arkSelfOk) return { ok: false, reason: "invalid_ark_signature" };
    const askOk = await verifyX509Signature(ask, ark);
    if (!askOk) return { ok: false, reason: "invalid_ask_signature" };
    const vcekOk = await verifyX509Signature(vcek, ask);
    if (!vcekOk) return { ok: false, reason: "invalid_vcek_signature" };
  } catch {
    return { ok: false, reason: "cert_chain_verify_error" };
  }

  // Verify VCEK AMD custom OIDs match report chip_id and reported_tcb.
  const vcekHwid = vcek.extensions.get(OID_AMD_HWID);
  if (gen === "Turin") {
    for (let i = 8; i < parsedReport.chipId.length; i += 1) {
      if (parsedReport.chipId[i] !== 0) {
        return { ok: false, reason: "invalid_turin_chip_id_padding" };
      }
    }
  }
  const expectedHwid = gen === "Turin" ? parsedReport.chipId.subarray(0, 8) : parsedReport.chipId;
  if (!vcekHwid || !bytesEqual(vcekHwid, expectedHwid)) {
    return { ok: false, reason: "hwid_mismatch" };
  }
  try {
    const tcb = reportedTcb;
    if (parseDerUnsignedInt(vcek.extensions.get(OID_AMD_BL_SPL)) !== tcb.blSpl) {
      return { ok: false, reason: "bl_spl_mismatch" };
    }
    if (parseDerUnsignedInt(vcek.extensions.get(OID_AMD_TEE_SPL)) !== tcb.teeSpl) {
      return { ok: false, reason: "tee_spl_mismatch" };
    }
    if (parseDerUnsignedInt(vcek.extensions.get(OID_AMD_SNP_SPL)) !== tcb.snpSpl) {
      return { ok: false, reason: "snp_spl_mismatch" };
    }
    if (parseDerUnsignedInt(vcek.extensions.get(OID_AMD_UCODE_SPL)) !== tcb.ucodeSpl) {
      return { ok: false, reason: "ucode_spl_mismatch" };
    }
    if (gen === "Turin") {
      if (
        typeof tcb.fmcSpl !== "number" ||
        !vcek.extensions.get(OID_AMD_FMC_SPL) ||
        parseDerUnsignedInt(vcek.extensions.get(OID_AMD_FMC_SPL)) !== tcb.fmcSpl
      ) {
        return { ok: false, reason: "fmc_spl_mismatch" };
      }
    }
  } catch {
    return { ok: false, reason: "invalid_vcek_tcb_extensions" };
  }

  const p1363Sig = extractReportP1363Sig(parsedReport.rawBytes);
  if (!p1363Sig) {
    return { ok: false, reason: "invalid_report_signature_encoding" };
  }

  try {
    const vcekKey = await crypto.subtle.importKey(
      "spki",
      vcek.spkiBytes,
      { name: "ECDSA", namedCurve: "P-384" },
      false,
      ["verify"],
    );
    const sigOk = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-384" },
      vcekKey,
      p1363Sig,
      parsedReport.signedBody,
    );
    if (!sigOk) {
      return { ok: false, reason: "invalid_report_signature" };
    }
  } catch {
    return { ok: false, reason: "invalid_report_signature" };
  }

  if (opts.requireSmtDisabled === true && !parsedReport.smtDisabledVerified) {
    return { ok: false, reason: "smt_enabled" };
  }

  return {
    ok: true,
    generation: gen,
    smtDisabledVerified: parsedReport.smtDisabledVerified === true,
  };
}

export async function verifySignedUkiPinsBytes(
  rawPinsBytes,
  sigBytes,
  canaryPemText,
  expectedPubkeySha256 = PINNED_CANARY_MLDSA65_PUBKEY_SHA256,
) {
  if (!(rawPinsBytes instanceof Uint8Array) || !(sigBytes instanceof Uint8Array)) {
    return { ok: false, reason: "invalid_uki_pins_inputs" };
  }
  const b64 = String(canaryPemText || "").replace(/-----[^-]+-----/g, "");
  const der = base64ToBytes(b64);
  if (!der || der.length < 1952) {
    return { ok: false, reason: "invalid_canary_mldsa65_pem" };
  }
  const rawPub = der.subarray(der.length - 1952);
  const actualHash = await sha256Hex(rawPub);
  if (actualHash !== expectedPubkeySha256.toLowerCase()) {
    return { ok: false, reason: "canary_mldsa65_pubkey_mismatch" };
  }

  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  if (ml_dsa65.verify(sigBytes, rawPinsBytes, rawPub) !== true) {
    return { ok: false, reason: "uki_pins_mldsa65_signature_invalid" };
  }

  let data;
  try {
    data = JSON.parse(new TextDecoder("utf-8").decode(rawPinsBytes));
  } catch {
    return { ok: false, reason: "uki_pins_invalid_json" };
  }
  const set = new Set();
  const byProfile = new Map();
  const smtRequiredMeasurements = new Set();
  const items = Array.isArray(data?.measurements) ? data.measurements : [];
  for (const item of items) {
    const m = typeof item === "string" ? item : item?.measurement;
    if (typeof m === "string" && m.length === 96) {
      const norm = m.toLowerCase();
      set.add(norm);
      if (item && typeof item === "object" && item.require_smt_disabled === true) {
        smtRequiredMeasurements.add(norm);
      }
      const prof = typeof item?.profile === "string" ? item.profile.trim().toLowerCase() : null;
      if (prof) {
        if (!byProfile.has(prof)) byProfile.set(prof, new Set());
        byProfile.get(prof).add(norm);
      }
    }
  }
  return { ok: true, measurements: set, byProfile, smtRequiredMeasurements };
}

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

/**
 * Verifies detached Ed25519 threshold co-signatures (`uki_measurements.json.cosigs.json`)
 * over `rawPinsBytes` against `trustedPubkeysHex` requiring at least `threshold`
 * distinct verified co-signers.
 */
export async function verifyUkiPinCosignatures(
  rawPinsBytes,
  cosigsRaw,
  trustedPubkeysHex = [],
  threshold = 0,
) {
  const req = Number.isInteger(threshold) && threshold > 0 ? threshold : 0;
  if (req === 0) {
    return { ok: true, verifiedCount: 0, threshold: 0, verifiedPubkeys: [] };
  }
  const trusted = new Set(
    (Array.isArray(trustedPubkeysHex) ? trustedPubkeysHex : [])
      .map((entry) => {
        const s = String(entry || "").trim();
        const hex = s.includes(":") ? s.split(":").pop() : s;
        return hex.trim().toLowerCase();
      })
      .filter((hex) => /^[0-9a-f]{64}$/.test(hex)),
  );
  if (trusted.size < req) {
    return { ok: false, reason: "insufficient_trusted_cosigners", verifiedCount: 0, threshold: req };
  }
  if (!cosigsRaw) {
    return { ok: false, reason: "missing_cosigs", verifiedCount: 0, threshold: req };
  }
  let parsed;
  try {
    parsed = typeof cosigsRaw === "string" ? JSON.parse(cosigsRaw) : cosigsRaw;
  } catch {
    return { ok: false, reason: "invalid_cosigs_json", verifiedCount: 0, threshold: req };
  }
  if (parsed?.version !== 1 || !Array.isArray(parsed?.signatures)) {
    return { ok: false, reason: "invalid_cosigs_json", verifiedCount: 0, threshold: req };
  }
  const expectedSha = await sha256Hex(rawPinsBytes);
  const declaredSha = String(parsed.payload_sha256 || "").trim().toLowerCase();
  if (declaredSha !== expectedSha) {
    return { ok: false, reason: "cosig_payload_hash_mismatch", verifiedCount: 0, threshold: req };
  }
  const msgBytes = new TextEncoder().encode(`elektrine-uki-pins-cosig-v1\n${expectedSha}`);
  const verifiedPubkeys = new Set();
  for (const sigEntry of parsed.signatures) {
    const pubHex = String(sigEntry?.pubkey_hex || "").trim().toLowerCase();
    const sigB64 = String(sigEntry?.sig_b64 || "").trim();
    if (!trusted.has(pubHex) || verifiedPubkeys.has(pubHex)) continue;
    const pubBytes = hexToBytes(pubHex);
    const sigBytes = base64ToBytes(sigB64);
    if (!pubBytes || pubBytes.length !== 32 || !sigBytes || sigBytes.length !== 64) continue;
    const spki = new Uint8Array(ED25519_SPKI_PREFIX.length + 32);
    spki.set(ED25519_SPKI_PREFIX, 0);
    spki.set(pubBytes, ED25519_SPKI_PREFIX.length);
    try {
      const key = await crypto.subtle.importKey("spki", spki, { name: "Ed25519" }, false, [
        "verify",
      ]);
      const ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, msgBytes);
      if (ok) verifiedPubkeys.add(pubHex);
    } catch {
      // Ignore invalid key/signature entries and continue counting valid ones.
    }
  }
  const sorted = [...verifiedPubkeys].sort();
  if (sorted.length < req) {
    return {
      ok: false,
      reason: "insufficient_cosignatures",
      verifiedCount: sorted.length,
      threshold: req,
      verifiedPubkeys: sorted,
    };
  }
  return { ok: true, verifiedCount: sorted.length, threshold: req, verifiedPubkeys: sorted };
}

const KIND_TO_UKI_PROFILES = Object.freeze({
  edge_node: ["edge"],
  mta_relay: ["mx"],
  mta_outbound_relay: ["mx"],
  maid_node: ["maid", "mx"],
  kt_witness: ["mx", "edge", "witness"],
  dedicated_node: ["node"],
});

/**
 * Checks whether `measurementHex` is pinned for the expected UKI profile(s)
 * corresponding to `kind`, preventing cross-profile pin confusion (e.g., an
 * `edge` measurement passing verification for an `mx` relay).
 * Fails closed on unknown `kind`.
 */
export function isMeasurementPinnedForKind(pinsResult, kind, measurementHex) {
  if (!pinsResult || !measurementHex || typeof kind !== "string") return false;
  const allowedProfiles = KIND_TO_UKI_PROFILES[kind];
  if (!Array.isArray(allowedProfiles)) return false;
  const norm = String(measurementHex).trim().toLowerCase();
  const byProfile = pinsResult.byProfile;
  if (byProfile instanceof Map && byProfile.size > 0) {
    return allowedProfiles.some((prof) => byProfile.get(prof)?.has(norm));
  }
  return Boolean(pinsResult.measurements && pinsResult.measurements.has(norm));
}

export async function fetchAttestationLog(kind, subject, limit = 25) {
  const cacheKey = `${kind}:${subject}:${limit}`;
  if (logCache.has(cacheKey)) {
    return logCache.get(cacheKey);
  }
  const params = new URLSearchParams({
    kind,
    subject,
    limit: String(limit),
    include_reports: "1",
  });
  const promise = fetch(`/api/attestations/log?${params.toString()}`, {
    headers: { accept: "application/json" },
    credentials: "same-origin",
  })
    .then((res) => (res.ok ? res.json() : null))
    .then((data) => (Array.isArray(data?.entries) ? data.entries : null))
    .catch(() => null)
    .then((entries) => {
      if (!entries) logCache.delete(cacheKey);
      return entries;
    });

  logCache.set(cacheKey, promise);
  return promise;
}

export async function fetchSevSnpCertBundle(ktPosition) {
  if (typeof ktPosition !== "number" || ktPosition < 0) return null;
  if (certCache.has(ktPosition)) {
    return certCache.get(ktPosition);
  }
  const promise = fetch(`/api/attestations/log/${ktPosition}/certs`, {
    headers: { accept: "application/json" },
    credentials: "same-origin",
  })
    .then((res) => (res.ok ? res.json() : null))
    .catch(() => null)
    .then((bundle) => {
      if (!bundle) certCache.delete(ktPosition);
      return bundle;
    });

  certCache.set(ktPosition, promise);
  return promise;
}

async function fetchAndVerifyUkiPinsOnce(cacheMode) {
  const opts = { credentials: "same-origin", cache: cacheMode };
  const [pinsRes, sigRes, keyRes] = await Promise.all([
    fetch("/api/attestations/uki-pins", opts),
    fetch("/api/attestations/uki-pins.mldsa65.sig", opts),
    fetch("/canary-key.mldsa65.pem", opts),
  ]);
  if (!pinsRes.ok || !sigRes.ok || !keyRes.ok) {
    return { ok: false, reason: "uki_pins_fetch_failed" };
  }
  const rawPins = new Uint8Array(await pinsRes.arrayBuffer());
  const sigBytes = new Uint8Array(await sigRes.arrayBuffer());
  const pemText = await keyRes.text();
  return verifySignedUkiPinsBytes(rawPins, sigBytes, pemText);
}

/**
 * Fetches `/api/attestations/uki-pins` alongside `/api/attestations/uki-pins.mldsa65.sig`
 * and `/canary-key.mldsa65.pem`, verifying the FIPS 204 ML-DSA-65 detached signature
 * against the pinned canary public key SHA-256 before returning the measurement set.
 */
export async function fetchUkiPinnedMeasurements() {
  if (ukiPinsPromise) return ukiPinsPromise;
  const promise = (async () => {
    try {
      const first = await fetchAndVerifyUkiPinsOnce("no-cache");
      if (first.ok) return first;
      // Retry once bypassing browser cache in case a deploy rotated pins+sig mid-flight.
      if (first.reason === "uki_pins_mldsa65_signature_invalid") {
        return await fetchAndVerifyUkiPinsOnce("reload");
      }
      return first;
    } catch {
      return { ok: false, reason: "uki_pins_fetch_error" };
    }
  })().then((res) => {
    if (!res?.ok) ukiPinsPromise = null;
    return res;
  });
  ukiPinsPromise = promise;
  return promise;
}

export function buildCanonicalPayload(version, fields) {
  const keys = Object.keys(fields).sort();
  let out = `${version}\n`;
  for (const k of keys) {
    out += `${k}=${fields[k]}\n`;
  }
  return out;
}
