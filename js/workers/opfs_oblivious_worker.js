/**
 * Dedicated Web Worker & cryptographic block-device engine for the
 * VeraCrypt-style fixed-size oblivious OPFS container (`elektrine-vault.bin`).
 *
 * Security invariants:
 * - Allocates a single fixed power-of-two flat file (default 16 MiB; presets
 *   16 / 64 / 256 MiB) filled initially with CSPRNG random noise via synchronous
 *   `FileSystemSyncAccessHandle` random-access block I/O.
 * - Every 4096-byte block is independently encrypted with AES-256-GCM:
 *   `12-byte random nonce || 4068-byte ciphertext || 16-byte auth tag`,
 *   authenticated with block-index + container-size + volume-mode AAD under an
 *   HKDF-SHA256 derived non-extractable key. Used and unused blocks are
 *   cryptographically indistinguishable on disk (zero filenames, zero counts,
 *   zero size leaks).
 * - Hidden decoy volume support: Primary superblock lives at block 0 (allocating
 *   in the lower half first); optional Hidden volume superblock lives at a
 *   key-derived offset in the upper half `[totalBlocks/2 .. totalBlocks-1]`.
 * - Copy-on-write updates + CSPRNG scrubbing of freed/deleted blocks, and full
 *   CSPRNG overwrite + truncation + removal on `shredContainer()`.
 */

export const CONTAINER_FILENAME = "elektrine-vault.bin"
export const BLOCK_SIZE = 4096
export const NONCE_SIZE = 12
export const TAG_SIZE = 16
export const PAYLOAD_SIZE = BLOCK_SIZE - NONCE_SIZE - TAG_SIZE // 4068 bytes
export const DEFAULT_CONTAINER_SIZE = 16 * 1024 * 1024 // 16 MiB
export const PRESET_CONTAINER_SIZES = Object.freeze([
  16 * 1024 * 1024,
  64 * 1024 * 1024,
  256 * 1024 * 1024
])
export const MIN_CONTAINER_SIZE = 64 * 1024 // 64 KiB (16 blocks)

const SUPERBLOCK_MAGIC = new Uint8Array([0x45, 0x4c, 0x4b, 0x4f, 0x42, 0x4c, 0x56, 0x31]) // "ELKOBLV1"
const SUPERBLOCK_VERSION = 1
const SUPERBLOCK_HEADER_SIZE = 48
const SUPERBLOCK_INLINE_CAPACITY = PAYLOAD_SIZE - SUPERBLOCK_HEADER_SIZE // 4020 bytes

const CHAIN_MAGIC = 0x454c4b43 // "ELKC"
const CHAIN_HEADER_SIZE = 12
const CHAIN_DATA_CAPACITY = PAYLOAD_SIZE - CHAIN_HEADER_SIZE // 4056 bytes
const BLOCK_NONE = 0xffffffff

const RANDOM_CHUNK_BYTES = 65536
const encoder = new TextEncoder()
const decoder = new TextDecoder()

const HKDF_SALT = encoder.encode("elektrine:opfs-oblivious:v1:salt")
const PRIMARY_KEY_INFO = encoder.encode("elektrine:opfs-oblivious:v1:primary:block-key")
const HIDDEN_KEY_INFO = encoder.encode("elektrine:opfs-oblivious:v1:hidden:block-key")
const HIDDEN_OFFSET_INFO = encoder.encode("elektrine:opfs-oblivious:v1:hidden:superblock-offset")
const BLOCK_AAD_PREFIX = encoder.encode("elektrine:opfs-oblivious:v1:blk:")

function makeError(code, message) {
  const err = new Error(message || code)
  err.code = code
  return err
}

export function isValidContainerSize(sizeBytes) {
  if (!Number.isSafeInteger(sizeBytes) || sizeBytes < MIN_CONTAINER_SIZE) {
    return false
  }
  if (sizeBytes % BLOCK_SIZE !== 0) {
    return false
  }
  const big = BigInt(sizeBytes)
  return (big & (big - 1n)) === 0n
}

export function fillRandomBytes(target) {
  for (let offset = 0; offset < target.byteLength; offset += RANDOM_CHUNK_BYTES) {
    const len = Math.min(RANDOM_CHUNK_BYTES, target.byteLength - offset)
    crypto.getRandomValues(target.subarray(offset, offset + len))
  }
  return target
}

function randomUint32() {
  const buf = new Uint32Array(1)
  crypto.getRandomValues(buf)
  return buf[0]
}

function entryKey(namespace, id) {
  const ns = String(namespace ?? "").trim()
  const itemId = String(id ?? "").trim()
  if (!ns || !itemId) {
    throw makeError("InvalidEntryKey", "Namespace and entry id must be non-empty strings")
  }
  if (ns.includes("\u0000") || itemId.includes("\u0000")) {
    throw makeError("InvalidEntryKey", "Namespace and entry id cannot contain NUL bytes")
  }
  return `${ns}\u0000${itemId}`
}

function normalizeBytes(input) {
  if (input instanceof Uint8Array) {
    return input
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input)
  }
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength)
  }
  if (typeof input === "string") {
    return encoder.encode(input)
  }
  throw makeError("InvalidEntryBytes", "Expected Uint8Array, ArrayBuffer, or string")
}

function buildBlockAad(blockIndex, totalBlocks, hidden) {
  const aad = new Uint8Array(BLOCK_AAD_PREFIX.byteLength + 9)
  aad.set(BLOCK_AAD_PREFIX, 0)
  const view = new DataView(aad.buffer, aad.byteOffset + BLOCK_AAD_PREFIX.byteLength, 9)
  view.setUint32(0, blockIndex >>> 0, false)
  view.setUint32(4, totalBlocks >>> 0, false)
  view.setUint8(8, hidden ? 1 : 0)
  return aad
}

export async function deriveVolumeCrypto(keyBytes, totalBlocks, hidden = false) {
  const raw = normalizeBytes(keyBytes)
  if (raw.byteLength < 16) {
    throw makeError("InvalidKeyLength", "Container key must be at least 16 bytes")
  }
  const keyCopy = new Uint8Array(raw)
  try {
    const baseKey = await crypto.subtle.importKey("raw", keyCopy, "HKDF", false, [
      "deriveKey",
      "deriveBits"
    ])
    const aesKey = await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: HKDF_SALT,
        info: hidden ? HIDDEN_KEY_INFO : PRIMARY_KEY_INFO
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    )

    let superblockIndex = 0
    if (hidden) {
      const halfBlocks = totalBlocks / 2
      const offsetBits = await crypto.subtle.deriveBits(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: HKDF_SALT,
          info: HIDDEN_OFFSET_INFO
        },
        baseKey,
        32
      )
      const offsetU32 = new DataView(offsetBits).getUint32(0, false)
      superblockIndex = halfBlocks + (offsetU32 % halfBlocks)
    }

    return { aesKey, superblockIndex }
  } finally {
    keyCopy.fill(0)
  }
}

async function encryptBlock(aesKey, blockIndex, totalBlocks, hidden, payloadBytes) {
  if (payloadBytes.byteLength !== PAYLOAD_SIZE) {
    throw makeError("InvalidBlockPayload", `Block payload must be exactly ${PAYLOAD_SIZE} bytes`)
  }
  const iv = new Uint8Array(NONCE_SIZE)
  crypto.getRandomValues(iv)
  const aad = buildBlockAad(blockIndex, totalBlocks, hidden)
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      aesKey,
      payloadBytes
    )
  )
  const out = new Uint8Array(BLOCK_SIZE)
  out.set(iv, 0)
  out.set(sealed, NONCE_SIZE)
  return out
}

async function decryptBlock(aesKey, blockIndex, totalBlocks, hidden, blockBytes) {
  if (blockBytes.byteLength !== BLOCK_SIZE) {
    throw makeError("InvalidBlockSize", `Block must be exactly ${BLOCK_SIZE} bytes`)
  }
  const iv = blockBytes.subarray(0, NONCE_SIZE)
  const ciphertextAndTag = blockBytes.subarray(NONCE_SIZE, BLOCK_SIZE)
  const aad = buildBlockAad(blockIndex, totalBlocks, hidden)
  const plain = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      aesKey,
      ciphertextAndTag
    )
  )
  if (plain.byteLength !== PAYLOAD_SIZE) {
    throw makeError("CorruptBlockPayload", "Decrypted block payload length mismatch")
  }
  return plain
}

function writeFullRandomFile(syncHandle, sizeBytes) {
  const chunk = new Uint8Array(Math.min(RANDOM_CHUNK_BYTES, sizeBytes))
  try {
    syncHandle.truncate(sizeBytes)
    for (let offset = 0; offset < sizeBytes; offset += chunk.byteLength) {
      const len = Math.min(chunk.byteLength, sizeBytes - offset)
      const slice = len === chunk.byteLength ? chunk : chunk.subarray(0, len)
      fillRandomBytes(slice)
      syncHandle.write(slice, { at: offset })
    }
    syncHandle.flush()
  } finally {
    chunk.fill(0)
  }
}

function readBlockSync(syncHandle, blockIndex) {
  const buf = new Uint8Array(BLOCK_SIZE)
  const n = syncHandle.read(buf, { at: blockIndex * BLOCK_SIZE })
  if (n !== BLOCK_SIZE) {
    throw makeError("ShortBlockRead", `Short read at block ${blockIndex}: ${n}`)
  }
  return buf
}

function writeBlockSync(syncHandle, blockIndex, blockBytes) {
  const n = syncHandle.write(blockBytes, { at: blockIndex * BLOCK_SIZE })
  if (n !== BLOCK_SIZE) {
    throw makeError("ShortBlockWrite", `Short write at block ${blockIndex}: ${n}`)
  }
}

function scrubBlocksSync(syncHandle, blockIndices) {
  if (!Array.isArray(blockIndices) || blockIndices.length === 0) return
  const noise = new Uint8Array(BLOCK_SIZE)
  try {
    for (const idx of blockIndices) {
      fillRandomBytes(noise)
      writeBlockSync(syncHandle, idx, noise)
    }
    syncHandle.flush()
  } finally {
    noise.fill(0)
  }
}

function matchSuperblockMagic(payload) {
  for (let i = 0; i < SUPERBLOCK_MAGIC.byteLength; i += 1) {
    if (payload[i] !== SUPERBLOCK_MAGIC[i]) return false
  }
  return true
}

function encodeSuperblockPayload({
  totalBlocks,
  hidden,
  dirHeadBlock,
  dirByteLength,
  generation,
  createdAt,
  updatedAt,
  inlineDirBytes
}) {
  const payload = new Uint8Array(PAYLOAD_SIZE)
  fillRandomBytes(payload)
  payload.set(SUPERBLOCK_MAGIC, 0)
  const view = new DataView(payload.buffer, payload.byteOffset, SUPERBLOCK_HEADER_SIZE)
  view.setUint32(8, SUPERBLOCK_VERSION, false)
  view.setUint32(12, totalBlocks >>> 0, false)
  view.setUint32(16, hidden ? 1 : 0, false)
  view.setUint32(20, dirHeadBlock >>> 0, false)
  view.setUint32(24, dirByteLength >>> 0, false)
  view.setUint32(28, generation >>> 0, false)
  view.setFloat64(32, createdAt, false)
  view.setFloat64(40, updatedAt, false)
  if (inlineDirBytes.byteLength > SUPERBLOCK_INLINE_CAPACITY) {
    throw makeError("SuperblockInlineOverflow", "Inline directory slice exceeds superblock capacity")
  }
  payload.set(inlineDirBytes, SUPERBLOCK_HEADER_SIZE)
  return payload
}

function decodeSuperblockPayload(payload, expectedTotalBlocks, expectedHidden) {
  if (!matchSuperblockMagic(payload)) {
    throw makeError("InvalidSuperblockMagic", "Superblock magic mismatch")
  }
  const view = new DataView(payload.buffer, payload.byteOffset, SUPERBLOCK_HEADER_SIZE)
  const version = view.getUint32(8, false)
  const totalBlocks = view.getUint32(12, false)
  const flags = view.getUint32(16, false)
  const dirHeadBlock = view.getUint32(20, false)
  const dirByteLength = view.getUint32(24, false)
  const generation = view.getUint32(28, false)
  const createdAt = view.getFloat64(32, false)
  const updatedAt = view.getFloat64(40, false)

  if (version !== SUPERBLOCK_VERSION) {
    throw makeError("UnsupportedSuperblockVersion", `Unsupported version: ${version}`)
  }
  if (totalBlocks !== expectedTotalBlocks) {
    throw makeError("SuperblockSizeMismatch", "Container block count mismatch")
  }
  const isHidden = (flags & 1) === 1
  if (isHidden !== Boolean(expectedHidden)) {
    throw makeError("SuperblockModeMismatch", "Volume mode mismatch")
  }

  const inlineLen = Math.min(dirByteLength, SUPERBLOCK_INLINE_CAPACITY)
  const inlineDirBytes = payload.slice(SUPERBLOCK_HEADER_SIZE, SUPERBLOCK_HEADER_SIZE + inlineLen)

  return {
    version,
    totalBlocks,
    hidden: isHidden,
    dirHeadBlock,
    dirByteLength,
    generation,
    createdAt,
    updatedAt,
    inlineDirBytes
  }
}

function encodeChainBlockPayload(nextBlock, slice) {
  if (slice.byteLength > CHAIN_DATA_CAPACITY) {
    throw makeError("ChainBlockOverflow", "Directory chunk exceeds chain block capacity")
  }
  const payload = new Uint8Array(PAYLOAD_SIZE)
  fillRandomBytes(payload)
  const view = new DataView(payload.buffer, payload.byteOffset, CHAIN_HEADER_SIZE)
  view.setUint32(0, CHAIN_MAGIC, false)
  view.setUint32(4, nextBlock >>> 0, false)
  view.setUint32(8, slice.byteLength >>> 0, false)
  payload.set(slice, CHAIN_HEADER_SIZE)
  return payload
}

function decodeChainBlockPayload(payload) {
  const view = new DataView(payload.buffer, payload.byteOffset, CHAIN_HEADER_SIZE)
  const magic = view.getUint32(0, false)
  const nextBlock = view.getUint32(4, false)
  const usedBytes = view.getUint32(8, false)
  if (magic !== CHAIN_MAGIC || usedBytes > CHAIN_DATA_CAPACITY) {
    throw makeError("CorruptDirectoryChain", "Directory chain block header invalid")
  }
  return {
    nextBlock,
    data: payload.slice(CHAIN_HEADER_SIZE, CHAIN_HEADER_SIZE + usedBytes)
  }
}

function pickRandomBlocks(candidates, count) {
  if (candidates.length < count) {
    throw makeError("ContainerFull", `Need ${count} blocks, only ${candidates.length} free`)
  }
  const pool = candidates.slice()
  const chosen = new Array(count)
  for (let i = 0; i < count; i += 1) {
    const remaining = pool.length - i
    const swapIdx = i + (randomUint32() % remaining)
    const tmp = pool[i]
    pool[i] = pool[swapIdx]
    pool[swapIdx] = tmp
    chosen[i] = pool[i]
  }
  return chosen
}

function createOpfsHandleProvider(filename = CONTAINER_FILENAME) {
  async function withLock(fn) {
    const locks = globalThis.navigator?.locks
    if (locks && typeof locks.request === "function") {
      return locks.request(`elektrine:opfs-oblivious-io:${filename}`, { mode: "exclusive" }, fn)
    }
    return fn()
  }

  return {
    backend: "opfs-sync",
    async withHandle({ create = true } = {}, task) {
      return withLock(async () => {
        const storage = globalThis.navigator?.storage
        if (!storage || typeof storage.getDirectory !== "function") {
          throw makeError("OpfsUnavailable", "Origin Private File System is unavailable")
        }
        const root = await storage.getDirectory()
        const fileHandle = await root.getFileHandle(filename, { create })
        if (typeof fileHandle.createSyncAccessHandle !== "function") {
          throw makeError(
            "SyncAccessHandleUnavailable",
            "FileSystemSyncAccessHandle is only available inside a Dedicated Worker"
          )
        }
        const syncHandle = await fileHandle.createSyncAccessHandle()
        try {
          return await task(syncHandle)
        } finally {
          try {
            syncHandle.flush()
          } catch (_flushErr) {}
          try {
            syncHandle.close()
          } catch (_closeErr) {}
        }
      })
    },
    async removeFile() {
      return withLock(async () => {
        const storage = globalThis.navigator?.storage
        if (!storage || typeof storage.getDirectory !== "function") return false
        const root = await storage.getDirectory()
        try {
          await root.removeEntry(filename)
          return true
        } catch (_err) {
          return false
        }
      })
    }
  }
}

/**
 * Core oblivious block-container engine. Can run against real OPFS
 * `FileSystemSyncAccessHandle` inside a Dedicated Worker or against an injected
 * synchronous handle provider in unit tests.
 */
export class ObliviousContainerEngine {
  constructor({ filename = CONTAINER_FILENAME, handleProvider = null } = {}) {
    this.filename = filename
    this.handleProvider = handleProvider || createOpfsHandleProvider(filename)
    this.mounted = false
    this.sizeBytes = 0
    this.totalBlocks = 0
    this.hidden = false
    this.superblockIndex = 0
    this.aesKey = null
    this.generation = 0
    this.createdAt = 0
    this.updatedAt = 0
    this.dirBlocks = []
    this.entries = new Map()
  }

  _requireMounted() {
    if (!this.mounted || !this.aesKey) {
      throw makeError("ContainerNotMounted", "Oblivious container is not initialized/mounted")
    }
  }

  _collectUsedBlocks(excludeBlocks = null) {
    const used = new Set()
    used.add(this.superblockIndex)
    for (const blk of this.dirBlocks) used.add(blk)
    for (const entry of this.entries.values()) {
      for (const blk of entry.blocks) used.add(blk)
    }
    if (excludeBlocks) {
      for (const blk of excludeBlocks) used.add(blk)
    }
    return used
  }

  _allocateBlocks(count, extraReserved = null) {
    if (count === 0) return []
    const used = this._collectUsedBlocks(extraReserved)
    const halfBlocks = this.totalBlocks / 2

    if (this.hidden) {
      const upperCandidates = []
      for (let i = halfBlocks; i < this.totalBlocks; i += 1) {
        if (!used.has(i)) upperCandidates.push(i)
      }
      return pickRandomBlocks(upperCandidates, count)
    }

    // Primary allocates in the lower half `[1 .. halfBlocks - 1]` first so an
    // optional hidden volume in `[halfBlocks .. totalBlocks - 1]` is untouched
    // unless primary exceeds half the container.
    const lowerCandidates = []
    for (let i = 1; i < halfBlocks; i += 1) {
      if (!used.has(i)) lowerCandidates.push(i)
    }
    if (lowerCandidates.length >= count) {
      return pickRandomBlocks(lowerCandidates, count)
    }
    const upperCandidates = []
    for (let i = halfBlocks; i < this.totalBlocks; i += 1) {
      if (!used.has(i)) upperCandidates.push(i)
    }
    const chosenLower = pickRandomBlocks(lowerCandidates, lowerCandidates.length)
    const remaining = count - chosenLower.length
    const chosenUpper = pickRandomBlocks(upperCandidates, remaining)
    return chosenLower.concat(chosenUpper)
  }

  async _loadDirectoryFromSyncHandle(syncHandle) {
    const rawSb = readBlockSync(syncHandle, this.superblockIndex)
    const sbPayload = await decryptBlock(
      this.aesKey,
      this.superblockIndex,
      this.totalBlocks,
      this.hidden,
      rawSb
    )
    const sb = decodeSuperblockPayload(sbPayload, this.totalBlocks, this.hidden)

    const dirChunks = [sb.inlineDirBytes]
    const visitedBlocks = new Set([this.superblockIndex])
    const dirBlocks = []
    let cursor = sb.dirHeadBlock
    let assembledLen = sb.inlineDirBytes.byteLength

    while (cursor !== BLOCK_NONE) {
      if (cursor >= this.totalBlocks || visitedBlocks.has(cursor)) {
        throw makeError("CorruptDirectoryChain", "Directory chain cycle or out-of-bounds block")
      }
      visitedBlocks.add(cursor)
      dirBlocks.push(cursor)
      const rawChain = readBlockSync(syncHandle, cursor)
      const chainPayload = await decryptBlock(
        this.aesKey,
        cursor,
        this.totalBlocks,
        this.hidden,
        rawChain
      )
      const parsedChain = decodeChainBlockPayload(chainPayload)
      dirChunks.push(parsedChain.data)
      assembledLen += parsedChain.data.byteLength
      cursor = parsedChain.nextBlock
    }

    if (assembledLen < sb.dirByteLength) {
      throw makeError("CorruptDirectoryLength", "Directory byte length truncated")
    }

    const dirBytes = new Uint8Array(sb.dirByteLength)
    let writePos = 0
    for (const chunk of dirChunks) {
      const take = Math.min(chunk.byteLength, sb.dirByteLength - writePos)
      if (take > 0) {
        dirBytes.set(chunk.subarray(0, take), writePos)
        writePos += take
      }
    }

    const parsed = dirBytes.byteLength > 0 ? JSON.parse(decoder.decode(dirBytes)) : { v: 1, entries: {} }
    const nextEntries = new Map()
    if (parsed && typeof parsed === "object" && parsed.entries && typeof parsed.entries === "object") {
      for (const [key, meta] of Object.entries(parsed.entries)) {
        if (
          meta &&
          typeof meta.ns === "string" &&
          typeof meta.id === "string" &&
          Number.isSafeInteger(meta.size) &&
          Array.isArray(meta.blocks)
        ) {
          nextEntries.set(key, {
            ns: meta.ns,
            id: meta.id,
            size: meta.size,
            blocks: meta.blocks.slice(),
            updatedAt: Number(meta.updatedAt || 0)
          })
        }
      }
    }

    this.generation = sb.generation
    this.createdAt = sb.createdAt
    this.updatedAt = sb.updatedAt
    this.dirBlocks = dirBlocks
    this.entries = nextEntries
  }

  async _refreshIfStale(syncHandle) {
    const rawSb = readBlockSync(syncHandle, this.superblockIndex)
    const sbPayload = await decryptBlock(
      this.aesKey,
      this.superblockIndex,
      this.totalBlocks,
      this.hidden,
      rawSb
    )
    const sb = decodeSuperblockPayload(sbPayload, this.totalBlocks, this.hidden)
    if (sb.generation !== this.generation) {
      await this._loadDirectoryFromSyncHandle(syncHandle)
    }
  }

  async _commitDirectory(syncHandle, newlyAllocatedExtra = null) {
    const entriesObj = {}
    for (const [key, meta] of this.entries.entries()) {
      entriesObj[key] = meta
    }
    const dirBytes = encoder.encode(JSON.stringify({ v: 1, entries: entriesObj }))
    const inlineLen = Math.min(dirBytes.byteLength, SUPERBLOCK_INLINE_CAPACITY)
    const inlineSlice = dirBytes.subarray(0, inlineLen)
    const overflowBytes = dirBytes.subarray(inlineLen)

    const neededDirBlocks =
      overflowBytes.byteLength > 0 ? Math.ceil(overflowBytes.byteLength / CHAIN_DATA_CAPACITY) : 0
    const oldDirBlocks = this.dirBlocks.slice()
    const newDirBlocks =
      neededDirBlocks > 0 ? this._allocateBlocks(neededDirBlocks, newlyAllocatedExtra) : []

    for (let i = 0; i < newDirBlocks.length; i += 1) {
      const start = i * CHAIN_DATA_CAPACITY
      const end = Math.min(overflowBytes.byteLength, start + CHAIN_DATA_CAPACITY)
      const slice = overflowBytes.subarray(start, end)
      const nextBlock = i + 1 < newDirBlocks.length ? newDirBlocks[i + 1] : BLOCK_NONE
      const chainPayload = encodeChainBlockPayload(nextBlock, slice)
      const encrypted = await encryptBlock(
        this.aesKey,
        newDirBlocks[i],
        this.totalBlocks,
        this.hidden,
        chainPayload
      )
      writeBlockSync(syncHandle, newDirBlocks[i], encrypted)
    }

    const now = Date.now()
    const nextGen = (this.generation + 1) >>> 0
    const sbPayload = encodeSuperblockPayload({
      totalBlocks: this.totalBlocks,
      hidden: this.hidden,
      dirHeadBlock: newDirBlocks.length > 0 ? newDirBlocks[0] : BLOCK_NONE,
      dirByteLength: dirBytes.byteLength,
      generation: nextGen,
      createdAt: this.createdAt || now,
      updatedAt: now,
      inlineDirBytes: inlineSlice
    })
    const encryptedSb = await encryptBlock(
      this.aesKey,
      this.superblockIndex,
      this.totalBlocks,
      this.hidden,
      sbPayload
    )
    writeBlockSync(syncHandle, this.superblockIndex, encryptedSb)
    syncHandle.flush()

    this.generation = nextGen
    this.updatedAt = now
    this.dirBlocks = newDirBlocks

    if (oldDirBlocks.length > 0) {
      scrubBlocksSync(syncHandle, oldDirBlocks)
    }
  }

  async initContainer({
    sizeBytes = DEFAULT_CONTAINER_SIZE,
    keyBytes,
    hidden = false,
    format = false,
    createIfMissing
  } = {}) {
    if (!isValidContainerSize(sizeBytes)) {
      throw makeError(
        "InvalidContainerSize",
        `Container size must be a power of two >= ${MIN_CONTAINER_SIZE} bytes`
      )
    }
    const totalBlocks = sizeBytes / BLOCK_SIZE
    const { aesKey, superblockIndex } = await deriveVolumeCrypto(keyBytes, totalBlocks, hidden)

    return this.handleProvider.withHandle({ create: true }, async (syncHandle) => {
      const existingSize = syncHandle.getSize()
      let freshlyAllocated = false

      if (existingSize === 0 || (format && !hidden)) {
        writeFullRandomFile(syncHandle, sizeBytes)
        freshlyAllocated = true
      } else if (existingSize !== sizeBytes) {
        if (format) {
          writeFullRandomFile(syncHandle, sizeBytes)
          freshlyAllocated = true
        } else {
          throw makeError(
            "ContainerSizeMismatch",
            `Existing container is ${existingSize} bytes, requested ${sizeBytes} bytes (pass format: true to recreate)`
          )
        }
      }

      this.sizeBytes = sizeBytes
      this.totalBlocks = totalBlocks
      this.hidden = Boolean(hidden)
      this.superblockIndex = superblockIndex
      this.aesKey = aesKey
      this.dirBlocks = []
      this.entries = new Map()
      this.generation = 0
      this.createdAt = Date.now()
      this.updatedAt = this.createdAt

      let createdVolume = false
      if (!freshlyAllocated && !(format && hidden)) {
        try {
          await this._loadDirectoryFromSyncHandle(syncHandle)
          this.mounted = true
          return {
            ...this._buildStatsSnapshot(),
            created: false,
            freshlyAllocated: false
          }
        } catch (_decryptErr) {
          const allowCreate =
            createIfMissing !== undefined ? Boolean(createIfMissing) : Boolean(hidden)
          if (!allowCreate) {
            this.closeSession()
            throw makeError(
              "InvalidVolumeKey",
              "Could not decrypt oblivious container superblock with the provided key"
            )
          }
          createdVolume = true
        }
      } else {
        createdVolume = true
      }

      // Format this volume's superblock only (leaving all other blocks untouched CSPRNG / sibling volume)
      this.mounted = true
      await this._commitDirectory(syncHandle)
      return {
        ...this._buildStatsSnapshot(),
        created: createdVolume,
        freshlyAllocated
      }
    })
  }

  async putEntry(namespace, id, bytes) {
    this._requireMounted()
    const key = entryKey(namespace, id)
    const data = normalizeBytes(bytes)
    const neededBlocks = data.byteLength === 0 ? 0 : Math.ceil(data.byteLength / PAYLOAD_SIZE)

    return this.handleProvider.withHandle({ create: false }, async (syncHandle) => {
      await this._refreshIfStale(syncHandle)
      const previous = this.entries.get(key) || null
      const oldBlocks = previous ? previous.blocks.slice() : []

      // Copy-on-write: allocate completely fresh blocks while oldBlocks remain reserved
      const newBlocks = this._allocateBlocks(neededBlocks)
      const payloadBuf = new Uint8Array(PAYLOAD_SIZE)
      try {
        for (let i = 0; i < newBlocks.length; i += 1) {
          fillRandomBytes(payloadBuf)
          const start = i * PAYLOAD_SIZE
          const end = Math.min(data.byteLength, start + PAYLOAD_SIZE)
          payloadBuf.set(data.subarray(start, end), 0)
          const encrypted = await encryptBlock(
            this.aesKey,
            newBlocks[i],
            this.totalBlocks,
            this.hidden,
            payloadBuf
          )
          writeBlockSync(syncHandle, newBlocks[i], encrypted)
        }
      } finally {
        payloadBuf.fill(0)
      }

      const now = Date.now()
      this.entries.set(key, {
        ns: String(namespace).trim(),
        id: String(id).trim(),
        size: data.byteLength,
        blocks: newBlocks,
        updatedAt: now
      })

      try {
        await this._commitDirectory(syncHandle, oldBlocks)
      } catch (err) {
        if (previous) this.entries.set(key, previous)
        else this.entries.delete(key)
        scrubBlocksSync(syncHandle, newBlocks)
        throw err
      }

      if (oldBlocks.length > 0) {
        scrubBlocksSync(syncHandle, oldBlocks)
      }

      return {
        namespace: String(namespace).trim(),
        id: String(id).trim(),
        size: data.byteLength,
        blocks: newBlocks.length,
        updatedAt: now
      }
    })
  }

  async getEntry(namespace, id) {
    this._requireMounted()
    const key = entryKey(namespace, id)

    return this.handleProvider.withHandle({ create: false }, async (syncHandle) => {
      await this._refreshIfStale(syncHandle)
      const meta = this.entries.get(key)
      if (!meta) return null
      if (meta.size === 0) return new Uint8Array(0)

      const out = new Uint8Array(meta.size)
      let writeOffset = 0
      for (const blockIdx of meta.blocks) {
        const rawBlock = readBlockSync(syncHandle, blockIdx)
        const plain = await decryptBlock(
          this.aesKey,
          blockIdx,
          this.totalBlocks,
          this.hidden,
          rawBlock
        )
        const take = Math.min(PAYLOAD_SIZE, meta.size - writeOffset)
        out.set(plain.subarray(0, take), writeOffset)
        plain.fill(0)
        writeOffset += take
      }
      return out
    })
  }

  async deleteEntry(namespace, id) {
    this._requireMounted()
    const key = entryKey(namespace, id)

    return this.handleProvider.withHandle({ create: false }, async (syncHandle) => {
      await this._refreshIfStale(syncHandle)
      const existing = this.entries.get(key)
      if (!existing) return false

      const freedBlocks = existing.blocks.slice()
      this.entries.delete(key)
      try {
        await this._commitDirectory(syncHandle, freedBlocks)
      } catch (err) {
        this.entries.set(key, existing)
        throw err
      }
      if (freedBlocks.length > 0) {
        scrubBlocksSync(syncHandle, freedBlocks)
      }
      return true
    })
  }

  async listEntries(namespace = null) {
    this._requireMounted()
    const filterNs = namespace == null ? null : String(namespace).trim()

    return this.handleProvider.withHandle({ create: false }, async (syncHandle) => {
      await this._refreshIfStale(syncHandle)
      const list = []
      for (const meta of this.entries.values()) {
        if (filterNs === null || meta.ns === filterNs) {
          list.push({
            namespace: meta.ns,
            id: meta.id,
            size: meta.size,
            updatedAt: meta.updatedAt
          })
        }
      }
      list.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
      return list
    })
  }

  _buildStatsSnapshot() {
    const used = this.mounted ? this._collectUsedBlocks().size : 0
    const volumeCapacityBlocks = this.mounted
      ? this.hidden
        ? this.totalBlocks / 2
        : this.totalBlocks
      : 0
    return {
      initialized: this.mounted,
      mounted: this.mounted,
      filename: this.filename,
      sizeBytes: this.sizeBytes,
      blockSize: BLOCK_SIZE,
      payloadSize: PAYLOAD_SIZE,
      totalBlocks: this.totalBlocks,
      usedBlocks: used,
      freeBlocks: Math.max(0, volumeCapacityBlocks - used),
      entryCount: this.entries.size,
      hidden: this.hidden,
      superblockIndex: this.mounted ? this.superblockIndex : null,
      generation: this.generation,
      backend: this.handleProvider.backend || "opfs-sync"
    }
  }

  async stats() {
    if (!this.mounted) {
      return this._buildStatsSnapshot()
    }
    return this.handleProvider.withHandle({ create: false }, async (syncHandle) => {
      await this._refreshIfStale(syncHandle)
      return this._buildStatsSnapshot()
    })
  }

  closeSession() {
    this.mounted = false
    this.aesKey = null
    this.sizeBytes = 0
    this.totalBlocks = 0
    this.hidden = false
    this.superblockIndex = 0
    this.generation = 0
    this.createdAt = 0
    this.updatedAt = 0
    this.dirBlocks = []
    this.entries.clear()
    return { closed: true }
  }

  async shredContainer() {
    let bytesOverwritten = 0
    try {
      await this.handleProvider.withHandle({ create: false }, async (syncHandle) => {
        const size = syncHandle.getSize()
        if (size > 0) {
          writeFullRandomFile(syncHandle, size)
          bytesOverwritten = size
          syncHandle.truncate(0)
          syncHandle.flush()
        }
      })
    } catch (_missingErr) {
      // Container file may already be absent; still proceed with remove & key drop.
    }

    const removed = await this.handleProvider.removeFile()
    this.closeSession()
    return { shredded: true, removed, bytesOverwritten }
  }
}

export async function dispatchContainerRpc(engine, msg) {
  const { id = "unknown", cmd, payload = {} } = msg || {}
  try {
    if (cmd === "initContainer") {
      const data = await engine.initContainer(payload)
      return { id, ok: true, data }
    }
    if (cmd === "putEntry") {
      const data = await engine.putEntry(payload.namespace, payload.id, payload.bytes)
      return { id, ok: true, data }
    }
    if (cmd === "getEntry") {
      const bytes = await engine.getEntry(payload.namespace, payload.id)
      return {
        id,
        ok: true,
        data: bytes,
        transfer: bytes instanceof Uint8Array ? [bytes.buffer] : []
      }
    }
    if (cmd === "deleteEntry") {
      const deleted = await engine.deleteEntry(payload.namespace, payload.id)
      return { id, ok: true, data: deleted }
    }
    if (cmd === "listEntries") {
      const entries = await engine.listEntries(payload.namespace)
      return { id, ok: true, data: entries }
    }
    if (cmd === "stats") {
      const info = await engine.stats()
      return { id, ok: true, data: info }
    }
    if (cmd === "closeSession") {
      const info = engine.closeSession()
      return { id, ok: true, data: info }
    }
    if (cmd === "shredContainer") {
      const info = await engine.shredContainer()
      return { id, ok: true, data: info }
    }
    return { id, ok: false, code: "UnknownCommand", error: `Unknown command: ${String(cmd)}` }
  } catch (err) {
    return {
      id,
      ok: false,
      code: err?.code || "ObliviousContainerError",
      error: String(err?.message || err)
    }
  }
}

const isDedicatedWorker =
  typeof DedicatedWorkerGlobalScope !== "undefined" &&
  typeof self !== "undefined" &&
  self instanceof DedicatedWorkerGlobalScope

if (isDedicatedWorker) {
  const workerEngine = new ObliviousContainerEngine({ filename: CONTAINER_FILENAME })
  self.onmessage = async (event) => {
    const msg = event?.data || {}
    const reply = await dispatchContainerRpc(workerEngine, msg)
    const transfer = Array.isArray(reply.transfer) ? reply.transfer : []
    const wireReply = {
      id: reply.id,
      ok: reply.ok,
      ...(reply.ok ? { data: reply.data } : { code: reply.code, error: reply.error })
    }
    if (transfer.length > 0) {
      self.postMessage(wireReply, transfer)
    } else {
      self.postMessage(wireReply)
    }
  }
}
