/**
 * FRONT (Gong & Wang, USENIX Security) Adaptive Traffic Morphing client for
 * Elektrine's OHTTP and WebTransport transports.
 *
 * Implements the exact Rayleigh inverse-CDF front-loaded dummy padding scheduler
 * and 3-byte fixed-cell wire framing matching `elektrine-edge/src/front.rs` so
 * browser and edge node interoperate byte-for-byte while capping dummy bandwidth
 * overhead to 15-25%.
 */

export const FRONT_STORAGE_KEY = "elektrine:front-padding"
export const FRONT_CONFIG_CHANGED_EVENT = "elektrine:front-padding-config-changed"

export const FRONT_FRAME_REAL = 0x01
export const FRONT_FRAME_DUMMY = 0x02
export const FRONT_CELL_HEADER_LEN = 3
export const MAX_FRONT_CELL_BYTES = 0xffff + FRONT_CELL_HEADER_LEN

export const WT_FRAME_FRONT_DUMMY = 0x20
export const WT_FRAME_FRONT_CELL = 0x21

export const FRONT_DUMMY_HEADER = "X-Elektrine-Front-Dummy"
export const FRONT_NOISE_HEADER = "X-Elektrine-Front-Noise"

/**
 * Matches `FRONT_WINDOW_SIGMA_DIVISOR` in `elektrine-edge/src/front.rs`:
 * sigma = windowMs / 3.5 -> mode at ~28.6% of window, median at ~33.6% (< W/2),
 * and ~78.5% of dummies concentrated in the opening half [0, W/2].
 */
export const FRONT_WINDOW_SIGMA_DIVISOR = 3.5
const FRONT_WINDOW_CDF_MAX =
  1 - Math.exp(-0.5 * FRONT_WINDOW_SIGMA_DIVISOR * FRONT_WINDOW_SIGMA_DIVISOR)

export const DEFAULT_FRONT_CONFIG = Object.freeze({
  maxClientDummies: 12,
  maxServerDummies: 16,
  wMinMs: 1000,
  wMaxMs: 4000,
  maxOverheadRatio: 0.25,
  cellBytes: 1024
})

const TEXT_ENCODER = new TextEncoder()

function defaultLocalStorage() {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      return window.localStorage
    }
  } catch {
    // Storage access may be blocked in restricted contexts
  }
  return null
}

function fillCsprng(bytes) {
  const MAX_CHUNK = 65536
  for (let offset = 0; offset < bytes.length; offset += MAX_CHUNK) {
    const end = Math.min(offset + MAX_CHUNK, bytes.length)
    crypto.getRandomValues(bytes.subarray(offset, end))
  }
  return bytes
}

/**
 * Returns a cryptographically random IEEE-754 float uniformly distributed in [0, 1)
 * using 53 bits of CSPRNG entropy.
 */
export function csprngUnitFloat() {
  const words = new Uint32Array(2)
  crypto.getRandomValues(words)
  const hi = words[0] >>> 5 // 27 bits
  const lo = words[1] >>> 6 // 26 bits
  return (hi * 67108864 + lo) / 9007199254740992
}

function randomIntInclusive(low, high, randomFn = csprngUnitFloat) {
  const lo = Math.floor(low)
  const hi = Math.floor(high)
  if (hi <= lo) return lo
  const u = Math.min(Math.max(Number(randomFn()) || 0, 0), 1 - 1e-12)
  return lo + Math.floor(u * (hi - lo + 1))
}

function toUint8Array(data) {
  if (data instanceof Uint8Array) return data
  if (data instanceof ArrayBuffer) return new Uint8Array(data)
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
  }
  if (typeof data === "string") return TEXT_ENCODER.encode(data)
  if (Array.isArray(data)) return Uint8Array.from(data)
  return null
}

function nextPowerOfTwoBucket(size, minBucket = 256) {
  let target = Math.max(64, minBucket)
  while (target < size) target *= 2
  return target
}

function generateNoiseHex(byteCount = 16) {
  const buf = fillCsprng(new Uint8Array(byteCount))
  let hex = ""
  for (let i = 0; i < buf.length; i += 1) {
    hex += buf[i].toString(16).padStart(2, "0")
  }
  return hex
}

function hasDummyHeader(headers) {
  if (!headers) return false
  if (typeof headers.get === "function") {
    return headers.get(FRONT_DUMMY_HEADER) === "1"
  }
  if (Array.isArray(headers)) {
    return headers.some(
      ([k, v]) => String(k).toLowerCase() === FRONT_DUMMY_HEADER.toLowerCase() && String(v) === "1"
    )
  }
  if (typeof headers === "object") {
    for (const [k, v] of Object.entries(headers)) {
      if (String(k).toLowerCase() === FRONT_DUMMY_HEADER.toLowerCase() && String(v) === "1") {
        return true
      }
    }
  }
  return false
}

/**
 * Exact Rayleigh inverse-CDF quantile sampler:
 *   delayMs = round(scaleMs * sqrt(-2 * ln(1 - u)))
 *
 * Matches `elektrine_edge::webtransport::front::sample_rayleigh_delay_ms`.
 */
export function sampleRayleighDelayMs(u, scaleMs) {
  if (!Number.isFinite(u) || u <= 0 || !Number.isFinite(scaleMs) || scaleMs <= 0) {
    return 0
  }
  const clamped = Math.min(Math.max(u, 0), 1 - 1e-12)
  const delay = scaleMs * Math.sqrt(-2 * Math.log(1 - clamped))
  if (!Number.isFinite(delay) || delay <= 0) return 0
  return Math.round(delay)
}

/**
 * Samples a front-loaded Rayleigh delay truncated smoothly onto [0, windowMs]
 * with sigma = windowMs / FRONT_WINDOW_SIGMA_DIVISOR.
 */
export function sampleFrontWindowDelayMs(u, windowMs) {
  if (!Number.isFinite(windowMs) || windowMs <= 0 || !Number.isFinite(u) || u <= 0) {
    return 0
  }
  const sigmaMs = windowMs / FRONT_WINDOW_SIGMA_DIVISOR
  const clampedU = Math.min(Math.max(u, 0), 1 - 1e-12)
  return Math.min(windowMs, sampleRayleighDelayMs(clampedU * FRONT_WINDOW_CDF_MAX, sigmaMs))
}

/**
 * Generates a monotonically sorted FRONT Rayleigh burst schedule of dummy
 * dispatch offsets (in milliseconds from burst start).
 */
export function generateFrontSchedule({
  maxDummies = undefined,
  maxClientDummies = DEFAULT_FRONT_CONFIG.maxClientDummies,
  wMinMs = DEFAULT_FRONT_CONFIG.wMinMs,
  wMaxMs = DEFAULT_FRONT_CONFIG.wMaxMs,
  exactCount = null,
  randomFn = csprngUnitFloat
} = {}) {
  const safeMin = Math.max(1, Math.floor(wMinMs))
  const safeMax = Math.max(safeMin, Math.floor(wMaxMs))
  const windowMs = randomIntInclusive(safeMin, safeMax, randomFn)
  const rayleighScaleMs = Math.round(windowMs / FRONT_WINDOW_SIGMA_DIVISOR)

  const cap = Math.max(0, Math.floor(maxDummies ?? maxClientDummies))
  const count =
    exactCount !== null && exactCount !== undefined
      ? Math.max(0, Math.min(cap, Math.floor(exactCount)))
      : cap === 0
        ? 0
        : randomIntInclusive(1, cap, randomFn)

  const delaysMs = []
  for (let i = 0; i < count; i += 1) {
    const u = Number(randomFn())
    delaysMs.push(sampleFrontWindowDelayMs(u, windowMs))
  }
  delaysMs.sort((a, b) => a - b)

  return {
    windowMs,
    rayleighScaleMs,
    delaysMs
  }
}

/**
 * Encodes a real payload or dummy cover frame into a fixed-size FRONT cell
 * padded with CSPRNG noise (`[frameType: u8, lenHi: u8, lenLo: u8, ...payload, ...noise]`).
 *
 * Wire-identical to `encode_real_cell` / `encode_dummy_cell` in `front.rs`.
 */
export function encodeFrontCell(payload, options = {}) {
  const cellBytes = options.cellBytes ?? DEFAULT_FRONT_CONFIG.cellBytes
  const isDummy = Boolean(options.dummy) || payload === null || payload === undefined

  if (!Number.isInteger(cellBytes) || cellBytes < FRONT_CELL_HEADER_LEN) {
    throw new RangeError(`FRONT cellBytes must be an integer >= ${FRONT_CELL_HEADER_LEN}`)
  }
  if (cellBytes > MAX_FRONT_CELL_BYTES) {
    throw new RangeError(`FRONT cellBytes must be <= ${MAX_FRONT_CELL_BYTES}`)
  }

  if (isDummy) {
    const cell = fillCsprng(new Uint8Array(cellBytes))
    cell[0] = FRONT_FRAME_DUMMY
    return cell
  }

  const bytes = toUint8Array(payload)
  if (!bytes) {
    throw new TypeError("FRONT real cell payload must be a Uint8Array, ArrayBuffer, array, or string")
  }
  const maxPayload = cellBytes - FRONT_CELL_HEADER_LEN
  if (bytes.length > maxPayload) {
    throw new RangeError(`FRONT payload (${bytes.length} B) exceeds cell capacity (${maxPayload} B)`)
  }

  const cell = new Uint8Array(cellBytes)
  cell[0] = FRONT_FRAME_REAL
  cell[1] = (bytes.length >>> 8) & 0xff
  cell[2] = bytes.length & 0xff
  cell.set(bytes, FRONT_CELL_HEADER_LEN)
  const padOffset = FRONT_CELL_HEADER_LEN + bytes.length
  if (padOffset < cellBytes) {
    fillCsprng(cell.subarray(padOffset))
  }
  return cell
}

export function encodeFrontRealCell(payload, cellBytes = DEFAULT_FRONT_CONFIG.cellBytes) {
  return encodeFrontCell(payload, { cellBytes, dummy: false })
}

export function encodeFrontDummyCell(cellBytes = DEFAULT_FRONT_CONFIG.cellBytes) {
  return encodeFrontCell(null, { cellBytes, dummy: true })
}

/**
 * Decodes a FRONT fixed-size cell, unpadding real frames and marking dummies
 * for silent stripping. Returns `null` on malformed input without throwing.
 */
export function decodeFrontCell(raw) {
  const bytes = toUint8Array(raw)
  if (!bytes || bytes.length < FRONT_CELL_HEADER_LEN) {
    return null
  }
  const frameType = bytes[0]
  if (frameType === FRONT_FRAME_DUMMY) {
    return {
      frameType: FRONT_FRAME_DUMMY,
      type: "dummy",
      dummy: true,
      payload: null
    }
  }
  if (frameType === FRONT_FRAME_REAL) {
    const declaredLen = (bytes[1] << 8) | bytes[2]
    const available = bytes.length - FRONT_CELL_HEADER_LEN
    if (declaredLen > available) {
      return null
    }
    return {
      frameType: FRONT_FRAME_REAL,
      type: "real",
      dummy: false,
      payload: bytes.subarray(FRONT_CELL_HEADER_LEN, FRONT_CELL_HEADER_LEN + declaredLen)
    }
  }
  return null
}

/**
 * Reads persisted FRONT traffic morphing preference from `localStorage`.
 * Defaults to `true` when unset or when storage is unavailable.
 */
export function isFrontPaddingEnabled(storage = defaultLocalStorage()) {
  if (!storage || typeof storage.getItem !== "function") return true
  try {
    const raw = storage.getItem(FRONT_STORAGE_KEY)
    if (raw === null || raw === undefined || raw === "") return true
    const normalized = String(raw).trim().toLowerCase()
    return normalized !== "false" && normalized !== "0" && normalized !== "off"
  } catch {
    return true
  }
}

/**
 * Persists FRONT traffic morphing preference under `elektrine:front-padding`
 * and notifies listeners via `elektrine:front-padding-config-changed`.
 */
export function setFrontPaddingEnabled(
  enabled,
  {
    storage = defaultLocalStorage(),
    dispatchTarget = typeof window !== "undefined" ? window : null
  } = {}
) {
  const next = Boolean(enabled)
  try {
    storage?.setItem?.(FRONT_STORAGE_KEY, next ? "true" : "false")
  } catch {
    // Ignore quota or storage restriction errors
  }
  if (dispatchTarget && typeof dispatchTarget.dispatchEvent === "function") {
    try {
      const EventCtor = typeof CustomEvent === "function" ? CustomEvent : null
      if (EventCtor) {
        dispatchTarget.dispatchEvent(
          new EventCtor(FRONT_CONFIG_CHANGED_EVENT, { detail: { enabled: next } })
        )
      }
    } catch {
      // Ignore event dispatch issues in non-DOM environments
    }
  }
  return next
}

/**
 * Tracks real vs dummy traffic bytes and enforces a strict overhead ratio cap
 * (`dummyBytes / realBytes <= maxOverheadRatio`, default 0.25).
 */
export class FrontBudgetTracker {
  constructor({ maxOverheadRatio = DEFAULT_FRONT_CONFIG.maxOverheadRatio } = {}) {
    this.maxOverheadRatio =
      Number.isFinite(maxOverheadRatio) && maxOverheadRatio >= 0 ? maxOverheadRatio : 0.25
    this.realCount = 0
    this.dummyCount = 0
    this.realBytes = 0
    this.dummyBytes = 0
    this.reservedDummyBytes = 0
  }

  recordReal(bytes) {
    const n = Math.max(0, Math.floor(Number(bytes) || 0))
    this.realCount += 1
    this.realBytes += n
  }

  remainingDummyBytes(dummyBytes = null) {
    if (this.realBytes <= 0 || this.maxOverheadRatio <= 0) return 0
    const rawAllowed = this.realBytes * this.maxOverheadRatio
    const maxAllowed =
      Number.isFinite(dummyBytes) && dummyBytes > 0
        ? Math.ceil(rawAllowed / dummyBytes - 1e-9) * dummyBytes
        : Math.floor(rawAllowed)
    return Math.max(0, maxAllowed - this.dummyBytes - this.reservedDummyBytes)
  }

  availableDummies(dummyBytes) {
    if (!Number.isFinite(dummyBytes) || dummyBytes <= 0) return 0
    return Math.floor(this.remainingDummyBytes(dummyBytes) / dummyBytes)
  }

  reserveDummy(dummyBytes) {
    if (!Number.isFinite(dummyBytes) || dummyBytes <= 0) return false
    if (dummyBytes > this.remainingDummyBytes(dummyBytes)) return false
    this.reservedDummyBytes += dummyBytes
    return true
  }

  commitReservedDummy(dummyBytes) {
    const n = Math.max(0, Math.floor(Number(dummyBytes) || 0))
    this.reservedDummyBytes = Math.max(0, this.reservedDummyBytes - n)
    this.dummyBytes += n
    this.dummyCount += 1
  }

  releaseReservedDummy(dummyBytes) {
    const n = Math.max(0, Math.floor(Number(dummyBytes) || 0))
    this.reservedDummyBytes = Math.max(0, this.reservedDummyBytes - n)
  }

  overheadRatio() {
    if (this.realBytes <= 0) return 0
    return this.dummyBytes / this.realBytes
  }

  snapshot() {
    return {
      realCount: this.realCount,
      dummyCount: this.dummyCount,
      realBytes: this.realBytes,
      dummyBytes: this.dummyBytes,
      reservedDummyBytes: this.reservedDummyBytes,
      overheadRatio: this.overheadRatio()
    }
  }
}

function resolveEnabled(enabledOpt, storage) {
  if (typeof enabledOpt === "function") return Boolean(enabledOpt())
  if (typeof enabledOpt === "boolean") return enabledOpt
  return isFrontPaddingEnabled(storage)
}

function estimateOhttpRequestBytes(input, init, minBucket) {
  const url = typeof input === "string" ? input : String(input?.url || "")
  let bodyLen = 0
  const body = init?.body
  if (body instanceof Uint8Array) bodyLen = body.byteLength
  else if (body instanceof ArrayBuffer) bodyLen = body.byteLength
  else if (ArrayBuffer.isView(body)) bodyLen = body.byteLength
  else if (typeof body === "string") bodyLen = TEXT_ENCODER.encode(body).byteLength
  return nextPowerOfTwoBucket(url.length + bodyLen + 64, minBucket)
}

/**
 * Wraps an Elektrine OHTTP fetch function so each real OHTTP request burst
 * schedules front-loaded Rayleigh-distributed dummy cover requests capped to
 * the configured overhead budget (default <=25%).
 *
 * Dummy cover requests include `X-Elektrine-Front-Dummy: 1` inside the encrypted
 * BHTTP envelope and are cleanly aborted on `pagehide` / unmount / `destroy()`.
 */
export function createFrontShapedOhttpFetch(ohttpFetch, opts = {}) {
  if (typeof ohttpFetch !== "function") {
    throw new TypeError("createFrontShapedOhttpFetch requires an ohttpFetch function")
  }

  const {
    enabled = undefined,
    storage = undefined,
    isOhttpRequest = () => true,
    decoyPath = "/api/kt/head",
    decoyBucketBytes = 256,
    maxClientDummies = DEFAULT_FRONT_CONFIG.maxClientDummies,
    wMinMs = DEFAULT_FRONT_CONFIG.wMinMs,
    wMaxMs = DEFAULT_FRONT_CONFIG.wMaxMs,
    maxOverheadRatio = DEFAULT_FRONT_CONFIG.maxOverheadRatio,
    randomFn = csprngUnitFloat,
    setTimeoutFn = (...args) => globalThis.setTimeout(...args),
    clearTimeoutFn = (id) => globalThis.clearTimeout(id),
    windowTarget = typeof window !== "undefined" ? window : null,
    signal = null,
    onDummyScheduled = null,
    onDummySent = null
  } = opts

  const budget = new FrontBudgetTracker({ maxOverheadRatio })
  const pendingTimers = new Map()
  const inFlightControllers = new Set()
  let destroyed = false

  function cleanup() {
    if (destroyed) return
    destroyed = true
    for (const [timerId, reservedBytes] of pendingTimers.entries()) {
      clearTimeoutFn(timerId)
      budget.releaseReservedDummy(reservedBytes)
    }
    pendingTimers.clear()
    for (const controller of inFlightControllers) {
      try {
        controller.abort()
      } catch {
        // Ignore abort errors during teardown
      }
    }
    inFlightControllers.clear()
    if (windowTarget && typeof windowTarget.removeEventListener === "function") {
      windowTarget.removeEventListener("pagehide", onPageHide)
    }
    if (signal && typeof signal.removeEventListener === "function") {
      signal.removeEventListener("abort", onExternalAbort)
    }
  }

  function onPageHide() {
    cleanup()
  }

  function onExternalAbort() {
    cleanup()
  }

  if (signal?.aborted) {
    destroyed = true
  } else {
    if (windowTarget && typeof windowTarget.addEventListener === "function") {
      windowTarget.addEventListener("pagehide", onPageHide)
    }
    if (signal && typeof signal.addEventListener === "function") {
      signal.addEventListener("abort", onExternalAbort, { once: true })
    }
  }

  function scheduleDecoyBurst() {
    if (destroyed || !resolveEnabled(enabled, storage)) return
    const available = budget.availableDummies(decoyBucketBytes)
    if (available <= 0) return

    const cap = Math.min(maxClientDummies, available)
    const schedule = generateFrontSchedule({
      maxDummies: cap,
      wMinMs,
      wMaxMs,
      randomFn
    })

    for (const delayMs of schedule.delaysMs) {
      if (!budget.reserveDummy(decoyBucketBytes)) break
      onDummyScheduled?.({ delayMs, windowMs: schedule.windowMs, decoyPath })
      const timerId = setTimeoutFn(() => {
        pendingTimers.delete(timerId)
        if (destroyed || !resolveEnabled(enabled, storage)) {
          budget.releaseReservedDummy(decoyBucketBytes)
          return
        }
        budget.commitReservedDummy(decoyBucketBytes)
        const controller = typeof AbortController === "function" ? new AbortController() : null
        if (controller) inFlightControllers.add(controller)

        const decoyInit = {
          method: "GET",
          headers: {
            [FRONT_DUMMY_HEADER]: "1",
            [FRONT_NOISE_HEADER]: generateNoiseHex(16)
          }
        }
        if (controller) {
          decoyInit.signal = controller.signal
        }

        Promise.resolve()
          .then(() => ohttpFetch(decoyPath, decoyInit))
          .then(() => {
            onDummySent?.({ delayMs, decoyPath, overheadRatio: budget.overheadRatio() })
          })
          .catch(() => {
            // Swallow aborted or transient decoy errors silently
          })
          .finally(() => {
            if (controller) inFlightControllers.delete(controller)
          })
      }, delayMs)

      if (timerId && typeof timerId === "object" && typeof timerId.unref === "function") {
        timerId.unref()
      }
      pendingTimers.set(timerId, decoyBucketBytes)
    }
  }

  async function shapedOhttpFetch(input, init = {}) {
    const isDummyCall = hasDummyHeader(init?.headers)
    const shouldShape = !isDummyCall && !destroyed && Boolean(isOhttpRequest(input, init))
    if (shouldShape && resolveEnabled(enabled, storage)) {
      const reqBytes = estimateOhttpRequestBytes(input, init, decoyBucketBytes)
      budget.recordReal(reqBytes)
      scheduleDecoyBurst()
    }
    return ohttpFetch(input, init)
  }

  shapedOhttpFetch.destroy = cleanup
  shapedOhttpFetch.abort = cleanup
  shapedOhttpFetch.stats = () => ({
    ...budget.snapshot(),
    pendingTimers: pendingTimers.size,
    inFlightDummies: inFlightControllers.size,
    destroyed
  })

  return shapedOhttpFetch
}

/**
 * Wraps a WebTransport session (`wtSession.datagrams.{writable,readable}`) so:
 * - Outgoing datagrams are framed into fixed-size FRONT cells (`cellBytes`,
 *   default 1024 B) and accompanied by Rayleigh front-loaded dummy cells
 *   strictly bounded by `maxOverheadRatio` (default <=25%).
 * - Incoming dummy cells are stripped silently on the reader while real cells
 *   are unpadded transparently before reaching the application.
 */
export function createFrontShapedWebTransport(wtSession, opts = {}) {
  if (!wtSession || !wtSession.datagrams) {
    throw new TypeError("createFrontShapedWebTransport requires a WebTransport session with datagrams")
  }

  const {
    enabled = undefined,
    storage = undefined,
    cellBytes = DEFAULT_FRONT_CONFIG.cellBytes,
    frameCells = true,
    maxClientDummies = DEFAULT_FRONT_CONFIG.maxClientDummies,
    wMinMs = DEFAULT_FRONT_CONFIG.wMinMs,
    wMaxMs = DEFAULT_FRONT_CONFIG.wMaxMs,
    maxOverheadRatio = DEFAULT_FRONT_CONFIG.maxOverheadRatio,
    randomFn = csprngUnitFloat,
    setTimeoutFn = (...args) => globalThis.setTimeout(...args),
    clearTimeoutFn = (id) => globalThis.clearTimeout(id),
    windowTarget = typeof window !== "undefined" ? window : null,
    signal = null,
    onDummyScheduled = null,
    onDummySent = null
  } = opts

  const budget = new FrontBudgetTracker({ maxOverheadRatio })
  const pendingTimers = new Map()
  let dummiesStripped = 0
  let malformedDropped = 0
  let destroyed = false

  const dummyWireSize = frameCells ? cellBytes : 5 + cellBytes

  function buildDummyWireChunk() {
    const dummyCell = encodeFrontDummyCell(cellBytes)
    if (frameCells) return dummyCell
    const wtFrame = new Uint8Array(5 + dummyCell.length)
    wtFrame[0] = WT_FRAME_FRONT_DUMMY
    // seq = 0 BE (dummy datagrams never advance receiver sequence windows)
    wtFrame.set(dummyCell, 5)
    return wtFrame
  }

  function clearAllTimers() {
    for (const [timerId, reservedBytes] of pendingTimers.entries()) {
      clearTimeoutFn(timerId)
      budget.releaseReservedDummy(reservedBytes)
    }
    pendingTimers.clear()
  }

  function cleanup() {
    if (destroyed) return
    destroyed = true
    clearAllTimers()
    if (windowTarget && typeof windowTarget.removeEventListener === "function") {
      windowTarget.removeEventListener("pagehide", onPageHide)
    }
    if (signal && typeof signal.removeEventListener === "function") {
      signal.removeEventListener("abort", onExternalAbort)
    }
  }

  function onPageHide() {
    cleanup()
  }

  function onExternalAbort() {
    cleanup()
  }

  if (signal?.aborted) {
    destroyed = true
  } else {
    if (windowTarget && typeof windowTarget.addEventListener === "function") {
      windowTarget.addEventListener("pagehide", onPageHide)
    }
    if (signal && typeof signal.addEventListener === "function") {
      signal.addEventListener("abort", onExternalAbort, { once: true })
    }
  }

  function scheduleDummyCells(writeDummyFn) {
    if (destroyed || !resolveEnabled(enabled, storage)) return
    const available = budget.availableDummies(dummyWireSize)
    if (available <= 0) return

    const cap = Math.min(maxClientDummies, available)
    const schedule = generateFrontSchedule({
      maxDummies: cap,
      wMinMs,
      wMaxMs,
      randomFn
    })

    for (const delayMs of schedule.delaysMs) {
      if (!budget.reserveDummy(dummyWireSize)) break
      onDummyScheduled?.({ delayMs, windowMs: schedule.windowMs })
      const timerId = setTimeoutFn(() => {
        pendingTimers.delete(timerId)
        if (destroyed || !resolveEnabled(enabled, storage)) {
          budget.releaseReservedDummy(dummyWireSize)
          return
        }
        budget.commitReservedDummy(dummyWireSize)
        const dummyChunk = buildDummyWireChunk()
        Promise.resolve()
          .then(() => writeDummyFn(dummyChunk))
          .then(() => {
            onDummySent?.({ delayMs, bytes: dummyChunk.length, overheadRatio: budget.overheadRatio() })
          })
          .catch(() => {
            // Ignore write errors if WebTransport closed while dummy fired
          })
      }, delayMs)

      if (timerId && typeof timerId === "object" && typeof timerId.unref === "function") {
        timerId.unref()
      }
      pendingTimers.set(timerId, dummyWireSize)
    }
  }

  const shapedWritable = {
    getWriter() {
      const innerWriter = wtSession.datagrams.writable.getWriter()
      let writerReleased = false

      const safeWrite = (chunk) => {
        if (writerReleased || destroyed) return Promise.resolve()
        return innerWriter.write(chunk)
      }

      return {
        async write(chunk) {
          const payload = toUint8Array(chunk)
          if (!payload) {
            throw new TypeError("WebTransport datagram chunk must be binary data")
          }
          const wireChunk = frameCells ? encodeFrontRealCell(payload, cellBytes) : payload
          await innerWriter.write(wireChunk)
          if (!destroyed && resolveEnabled(enabled, storage)) {
            budget.recordReal(wireChunk.length)
            scheduleDummyCells(safeWrite)
          }
        },
        async close() {
          writerReleased = true
          clearAllTimers()
          return innerWriter.close?.()
        },
        async abort(reason) {
          writerReleased = true
          clearAllTimers()
          return innerWriter.abort?.(reason)
        },
        releaseLock() {
          writerReleased = true
          clearAllTimers()
          return innerWriter.releaseLock?.()
        }
      }
    }
  }

  const shapedReadable = {
    getReader() {
      const innerReader = wtSession.datagrams.readable.getReader()
      return {
        async read() {
          while (true) {
            const result = await innerReader.read()
            if (result.done) return result
            const chunk = toUint8Array(result.value)
            if (!chunk) {
              malformedDropped += 1
              continue
            }
            if (frameCells) {
              const decoded = decodeFrontCell(chunk)
              if (!decoded) {
                malformedDropped += 1
                continue
              }
              if (decoded.dummy) {
                dummiesStripped += 1
                continue
              }
              return { value: decoded.payload, done: false }
            }
            if (chunk.length >= 5 && chunk[0] === WT_FRAME_FRONT_DUMMY) {
              dummiesStripped += 1
              continue
            }
            return { value: chunk, done: false }
          }
        },
        async cancel(reason) {
          return innerReader.cancel?.(reason)
        },
        releaseLock() {
          return innerReader.releaseLock?.()
        }
      }
    }
  }

  return {
    ready: wtSession.ready,
    closed: wtSession.closed,
    datagrams: {
      writable: shapedWritable,
      readable: shapedReadable
    },
    stats() {
      return {
        ...budget.snapshot(),
        dummiesStripped,
        malformedDropped,
        pendingTimers: pendingTimers.size,
        destroyed
      }
    },
    destroy: cleanup,
    close(closeInfo) {
      cleanup()
      return wtSession.close?.(closeInfo)
    }
  }
}
