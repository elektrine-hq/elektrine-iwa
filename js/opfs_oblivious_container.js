/**
 * Client facade for the VeraCrypt-style fixed-size oblivious OPFS container
 * (`elektrine-vault.bin`).
 *
 * Runs synchronous random-access block I/O (`FileSystemSyncAccessHandle`) inside
 * a Dedicated Web Worker (`./workers/opfs_oblivious_worker.js`) so the main
 * thread never touches raw disk blocks, filenames, or unencrypted metadata.
 *
 * Also supports an injected `handleProvider` / in-process engine for Node.js
 * unit tests where browser OPFS Dedicated Workers are unavailable.
 */

import {
  BLOCK_SIZE,
  CONTAINER_FILENAME,
  DEFAULT_CONTAINER_SIZE,
  MIN_CONTAINER_SIZE,
  ObliviousContainerEngine,
  PAYLOAD_SIZE,
  PRESET_CONTAINER_SIZES,
  dispatchContainerRpc,
  isValidContainerSize
} from "./workers/opfs_oblivious_worker.js"

export {
  BLOCK_SIZE,
  CONTAINER_FILENAME,
  DEFAULT_CONTAINER_SIZE,
  MIN_CONTAINER_SIZE,
  PAYLOAD_SIZE,
  PRESET_CONTAINER_SIZES,
  isValidContainerSize
}

const PREF_STORAGE_KEY = "elektrine:opfs-oblivious-config:v1"
const encoder = new TextEncoder()
// Keep hidden-volume mode strictly in volatile RAM so localStorage never reveals
// whether a plausible-deniability hidden volume is configured.
let sessionHiddenEnabled = false

function prefStorage() {
  try {
    return (typeof window !== "undefined" && window.localStorage) || globalThis.localStorage || null
  } catch (_err) {
    return null
  }
}

export function hasOpfsObliviousSupport() {
  try {
    const nav = (typeof window !== "undefined" ? window.navigator : null) || globalThis.navigator
    return Boolean(
      typeof Worker === "function" &&
        nav?.storage &&
        typeof nav.storage.getDirectory === "function"
    )
  } catch (_err) {
    return false
  }
}

export function getContainerPreference() {
  const defaults = {
    enabled: false,
    sizeBytes: DEFAULT_CONTAINER_SIZE,
    hiddenEnabled: sessionHiddenEnabled
  }
  try {
    const raw = prefStorage()?.getItem(PREF_STORAGE_KEY)
    if (!raw) return defaults
    const parsed = JSON.parse(raw)
    const sizeBytes = isValidContainerSize(parsed?.sizeBytes)
      ? parsed.sizeBytes
      : DEFAULT_CONTAINER_SIZE
    return {
      enabled: Boolean(parsed?.enabled),
      sizeBytes,
      hiddenEnabled: sessionHiddenEnabled
    }
  } catch (_err) {
    return defaults
  }
}

export function setContainerPreference(patch = {}) {
  const current = getContainerPreference()
  if (patch.hiddenEnabled !== undefined) {
    sessionHiddenEnabled = Boolean(patch.hiddenEnabled)
  }
  const persisted = {
    enabled: patch.enabled !== undefined ? Boolean(patch.enabled) : current.enabled,
    sizeBytes:
      patch.sizeBytes !== undefined && isValidContainerSize(patch.sizeBytes)
        ? patch.sizeBytes
        : current.sizeBytes
  }
  try {
    prefStorage()?.setItem(PREF_STORAGE_KEY, JSON.stringify(persisted))
  } catch (_err) {
    // Ignore restricted storage errors.
  }
  return { ...persisted, hiddenEnabled: sessionHiddenEnabled }
}

/**
 * Derives an independent 32-byte container volume key from the vault MDK
 * (or an optional decoy passphrase for the hidden volume) using HKDF-SHA256.
 */
export async function deriveContainerKeyFromMdk(
  mdkBytes,
  { hidden = false, decoyPassphrase = "" } = {}
) {
  if (!(mdkBytes instanceof Uint8Array) || mdkBytes.byteLength < 16) {
    throw new Error("InvalidMdkBytes")
  }
  let ikm
  if (hidden && typeof decoyPassphrase === "string" && decoyPassphrase.trim() !== "") {
    const passBytes = encoder.encode(decoyPassphrase.trim())
    ikm = new Uint8Array(mdkBytes.byteLength + passBytes.byteLength)
    ikm.set(mdkBytes, 0)
    ikm.set(passBytes, mdkBytes.byteLength)
    passBytes.fill(0)
  } else {
    ikm = new Uint8Array(mdkBytes)
  }

  try {
    const baseKey = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"])
    const bits = await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: encoder.encode("elektrine:opfs-container-kdf:v1"),
        info: encoder.encode(
          hidden ? "elektrine:opfs-container:hidden-key:v1" : "elektrine:opfs-container:primary-key:v1"
        )
      },
      baseKey,
      256
    )
    return new Uint8Array(bits)
  } finally {
    ikm.fill(0)
  }
}

function defaultWorkerFactory() {
  return new Worker(new URL("./workers/opfs_oblivious_worker.js", import.meta.url), {
    type: "module",
    name: "elektrine-opfs-oblivious"
  })
}

/**
 * Creates an oblivious OPFS container client instance.
 * Uses a Dedicated Worker in browsers; falls back to an in-process engine when
 * `handleProvider` is supplied (e.g. unit tests) or `useWorker: false`.
 */
export function createObliviousContainer({
  filename = CONTAINER_FILENAME,
  useWorker = true,
  workerFactory = defaultWorkerFactory,
  handleProvider = null
} = {}) {
  let worker = null
  let directEngine = null
  let rpcSeq = 0
  let mounted = false
  let lastStats = null
  const pending = new Map()
  const listeners = new Set()

  function notifyChange() {
    for (const fn of listeners) {
      try {
        fn({ mounted, stats: lastStats })
      } catch (_err) {}
    }
  }

  function ensureTransport() {
    if (handleProvider || !useWorker || !hasOpfsObliviousSupport()) {
      if (!directEngine) {
        directEngine = new ObliviousContainerEngine({ filename, handleProvider })
      }
      return "direct"
    }
    if (!worker) {
      worker = workerFactory()
      worker.onmessage = (event) => {
        const msg = event?.data
        if (!msg || typeof msg.id !== "string") return
        const entry = pending.get(msg.id)
        if (entry) {
          pending.delete(msg.id)
          entry.resolve(msg)
        }
      }
      worker.onerror = (event) => {
        const message = event?.message || "OPFS Oblivious Worker error"
        for (const [id, entry] of pending.entries()) {
          pending.delete(id)
          entry.resolve({ id, ok: false, code: "WorkerError", error: message })
        }
      }
    }
    return "worker"
  }

  async function rpc(cmd, payload = {}, transfer = []) {
    rpcSeq += 1
    const id = `opfs-${rpcSeq}`
    const mode = ensureTransport()
    let reply
    if (mode === "direct") {
      reply = await dispatchContainerRpc(directEngine, { id, cmd, payload })
    } else {
      reply = await new Promise((resolve) => {
        pending.set(id, { resolve })
        if (transfer.length > 0) {
          worker.postMessage({ id, cmd, payload }, transfer)
        } else {
          worker.postMessage({ id, cmd, payload })
        }
      })
    }
    if (!reply?.ok) {
      const err = new Error(reply?.error || `OPFS container RPC failed: ${cmd}`)
      err.code = reply?.code || "ObliviousContainerError"
      throw err
    }
    return reply.data
  }

  async function initContainer({
    sizeBytes = DEFAULT_CONTAINER_SIZE,
    keyBytes,
    hidden = false,
    format = false,
    createIfMissing
  } = {}) {
    if (!(keyBytes instanceof Uint8Array || keyBytes instanceof ArrayBuffer)) {
      throw new Error("keyBytes must be a Uint8Array or ArrayBuffer")
    }
    const keyCopy =
      keyBytes instanceof Uint8Array
        ? new Uint8Array(keyBytes)
        : new Uint8Array(keyBytes.slice(0))
    const payload = {
      sizeBytes,
      keyBytes: keyCopy,
      hidden: Boolean(hidden),
      format: Boolean(format),
      ...(createIfMissing !== undefined ? { createIfMissing: Boolean(createIfMissing) } : {})
    }
    const transfer = ensureTransport() === "worker" ? [keyCopy.buffer] : []
    try {
      const info = await rpc("initContainer", payload, transfer)
      mounted = true
      lastStats = info
      notifyChange()
      return info
    } finally {
      try {
        keyCopy.fill(0)
      } catch (_detachedErr) {
        // Detached after transfer to Worker.
      }
    }
  }

  async function putEntry(namespace, id, bytes) {
    const raw =
      bytes instanceof Uint8Array
        ? new Uint8Array(bytes)
        : bytes instanceof ArrayBuffer
          ? new Uint8Array(bytes.slice(0))
          : encoder.encode(String(bytes ?? ""))
    const transfer = ensureTransport() === "worker" ? [raw.buffer] : []
    return rpc("putEntry", { namespace, id, bytes: raw }, transfer)
  }

  async function getEntry(namespace, id) {
    const result = await rpc("getEntry", { namespace, id })
    if (result == null) return null
    return result instanceof Uint8Array ? result : new Uint8Array(result)
  }

  async function deleteEntry(namespace, id) {
    return rpc("deleteEntry", { namespace, id })
  }

  async function listEntries(namespace = null) {
    return rpc("listEntries", { namespace })
  }

  async function stats() {
    if (!mounted && !worker && !directEngine) {
      return {
        initialized: false,
        mounted: false,
        filename,
        sizeBytes: 0,
        blockSize: BLOCK_SIZE,
        payloadSize: PAYLOAD_SIZE,
        totalBlocks: 0,
        usedBlocks: 0,
        freeBlocks: 0,
        entryCount: 0,
        hidden: false,
        superblockIndex: null,
        generation: 0,
        backend: handleProvider ? handleProvider.backend || "mock" : "opfs-sync"
      }
    }
    const info = await rpc("stats", {})
    mounted = Boolean(info?.mounted)
    lastStats = info
    return info
  }

  async function closeSession({ terminateWorker = false } = {}) {
    mounted = false
    lastStats = null
    try {
      if (worker || directEngine) {
        await rpc("closeSession", {})
      }
    } catch (_err) {
      // Best-effort worker key drop.
    } finally {
      if (terminateWorker && worker) {
        try {
          worker.terminate?.()
        } catch (_termErr) {}
        worker = null
        pending.clear()
      }
      notifyChange()
    }
    return { closed: true }
  }

  async function shredContainer() {
    mounted = false
    lastStats = null
    try {
      const result = await rpc("shredContainer", {})
      if (worker) {
        try {
          worker.terminate?.()
        } catch (_termErr) {}
        worker = null
        pending.clear()
      }
      notifyChange()
      return result
    } catch (err) {
      notifyChange()
      throw err
    }
  }

  function isMounted() {
    return mounted
  }

  function subscribe(fn) {
    listeners.add(fn)
    return () => listeners.delete(fn)
  }

  return {
    initContainer,
    putEntry,
    getEntry,
    deleteEntry,
    listEntries,
    stats,
    closeSession,
    shredContainer,
    isMounted,
    hasCustomBackend: Boolean(handleProvider),
    subscribe
  }
}

let activeContainer = createObliviousContainer()

/**
 * Replaces the active singleton container (used in tests to inject an in-memory
 * synchronous block handle without browser OPFS).
 */
export function setActiveObliviousContainer(instance) {
  activeContainer = instance || createObliviousContainer()
  return activeContainer
}

export function getActiveObliviousContainer() {
  return activeContainer
}

export function isContainerMounted() {
  return activeContainer.isMounted()
}

export function initContainer(options) {
  return activeContainer.initContainer(options)
}

export function putEntry(namespace, id, bytes) {
  return activeContainer.putEntry(namespace, id, bytes)
}

export function getEntry(namespace, id) {
  return activeContainer.getEntry(namespace, id)
}

export function deleteEntry(namespace, id) {
  return activeContainer.deleteEntry(namespace, id)
}

export function listEntries(namespace) {
  return activeContainer.listEntries(namespace)
}

export function stats() {
  return activeContainer.stats()
}

export function closeContainerSession(options) {
  return activeContainer.closeSession(options)
}

export function shredContainer() {
  return activeContainer.shredContainer()
}

export function subscribeContainer(fn) {
  return activeContainer.subscribe(fn)
}

/**
 * Auto-mounts the oblivious OPFS container after vault unlock if the user has
 * enabled it in Security Settings.
 */
export async function maybeUnlockContainerForVault(mdkBytes, { hidden = false, decoyPassphrase = "" } = {}) {
  const pref = getContainerPreference()
  if (!pref.enabled) return null
  if (!hasOpfsObliviousSupport() && !activeContainer.hasCustomBackend) {
    return null
  }
  const keyBytes = await deriveContainerKeyFromMdk(mdkBytes, { hidden, decoyPassphrase })
  try {
    return await initContainer({
      sizeBytes: pref.sizeBytes,
      keyBytes,
      hidden
    })
  } finally {
    keyBytes.fill(0)
  }
}
