/**
 * WebTransport (HTTP/3 QUIC Datagrams + Streams) browser client with automatic
 * Phoenix Channel / WebSocket fallback for Elektrine's 3D World & Rally engine.
 */

import {
  WT_FRAME_FRONT_CELL,
  WT_FRAME_FRONT_DUMMY,
  createFrontShapedWebTransport,
  decodeFrontCell
} from "./front_padding.js"

export const MAX_DATAGRAM_BYTES = 1200
export const DATAGRAM_HEADER_LEN = 5
export const FRAME_PING = 0x01
export const FRAME_PONG = 0x02
export const FRAME_STATE_UPDATE = 0x10
export const FRAME_INPUT_TICK = 0x11
export const FRAME_FRONT_DUMMY = WT_FRAME_FRONT_DUMMY
export const FRAME_FRONT_CELL = WT_FRAME_FRONT_CELL

export function encodeDatagram(frameType, seq, payload) {
  const body = payload instanceof Uint8Array ? payload : new Uint8Array(payload)
  if (DATAGRAM_HEADER_LEN + body.length > MAX_DATAGRAM_BYTES) {
    throw new Error(`WebTransport datagram exceeds ${MAX_DATAGRAM_BYTES} bytes`)
  }
  const out = new Uint8Array(DATAGRAM_HEADER_LEN + body.length)
  out[0] = frameType & 0xff
  const dv = new DataView(out.buffer)
  dv.setUint32(1, seq >>> 0, false)
  out.set(body, DATAGRAM_HEADER_LEN)
  return out
}

export function decodeDatagram(raw) {
  const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw)
  if (bytes.length < DATAGRAM_HEADER_LEN || bytes.length > MAX_DATAGRAM_BYTES) {
    return null
  }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  return {
    frameType: bytes[0],
    seq: dv.getUint32(1, false),
    payload: bytes.subarray(DATAGRAM_HEADER_LEN)
  }
}

export function isNewerSeq(seq, prev) {
  if (prev === null || prev === undefined) return true
  const diff = (seq - prev) >>> 0
  return diff > 0 && diff < 0x80000000
}

export class WebTransportClient {
  constructor({
    url,
    fallbackSend,
    onDatagram,
    onStateChange,
    webTransportCtor,
    frontPadding = false,
    frontOptions = null
  } = {}) {
    this.url = url
    this.fallbackSend = typeof fallbackSend === "function" ? fallbackSend : null
    this.onDatagram = typeof onDatagram === "function" ? onDatagram : null
    this.onStateChange = typeof onStateChange === "function" ? onStateChange : null
    this.webTransportCtor =
      webTransportCtor !== undefined ? webTransportCtor : globalThis.WebTransport
    this.frontPadding = frontPadding
    this.frontOptions = frontOptions
    this.mode = "disconnected"
    this.txSeq = 0
    this.lastRxSeq = null
    this.transport = null
    this.writer = null
    this.closed = false
    this.frontDummiesStripped = 0
  }

  async connect() {
    if (typeof this.webTransportCtor !== "function") {
      this._setMode("websocket-fallback")
      return this.mode
    }
    try {
      const rawTransport = new this.webTransportCtor(this.url)
      await rawTransport.ready
      const transport = this.frontPadding
        ? createFrontShapedWebTransport(rawTransport, {
            frameCells: false,
            ...(this.frontOptions && typeof this.frontOptions === "object"
              ? this.frontOptions
              : {}),
            ...(typeof this.frontPadding === "object" && this.frontPadding !== null
              ? this.frontPadding
              : {})
          })
        : rawTransport
      this.transport = transport
      this.writer = transport.datagrams.writable.getWriter()
      this._setMode("webtransport")
      this._pumpIncoming(transport.datagrams.readable)
      return this.mode
    } catch (_err) {
      this._setMode("websocket-fallback")
      return this.mode
    }
  }

  async sendDatagram(frameType, payload) {
    this.txSeq = (this.txSeq + 1) >>> 0
    const frame = encodeDatagram(frameType, this.txSeq, payload)
    if (this.mode === "webtransport" && this.writer) {
      await this.writer.write(frame)
      return { mode: "webtransport", seq: this.txSeq }
    }
    if (this.fallbackSend) {
      await this.fallbackSend(frame)
      return { mode: "websocket-fallback", seq: this.txSeq }
    }
    return { mode: "dropped", seq: this.txSeq }
  }

  handleIncomingBytes(raw) {
    const decoded = decodeDatagram(raw)
    if (!decoded) return false
    if (decoded.frameType === FRAME_FRONT_DUMMY) {
      this.frontDummiesStripped += 1
      return false
    }
    if (decoded.frameType === FRAME_FRONT_CELL) {
      const cell = decodeFrontCell(decoded.payload)
      if (!cell || cell.dummy) {
        if (cell?.dummy) this.frontDummiesStripped += 1
        return false
      }
      decoded.payload = cell.payload
    }
    if (!isNewerSeq(decoded.seq, this.lastRxSeq)) return false
    this.lastRxSeq = decoded.seq
    this.onDatagram?.(decoded)
    return true
  }

  async close() {
    this.closed = true
    try {
      this.writer?.releaseLock?.()
      this.transport?.close?.()
    } catch (_e) {
      // ignore close errors
    }
    this.transport = null
    this.writer = null
    this._setMode("disconnected")
  }

  async _pumpIncoming(readable) {
    const reader = readable.getReader()
    try {
      while (!this.closed) {
        const { value, done } = await reader.read()
        if (done) break
        if (value) this.handleIncomingBytes(value)
      }
    } catch (_e) {
      if (!this.closed) this._setMode("websocket-fallback")
    } finally {
      reader.releaseLock?.()
    }
  }

  _setMode(mode) {
    this.mode = mode
    this.onStateChange?.(mode)
  }
}
