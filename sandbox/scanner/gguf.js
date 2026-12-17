// GGUF v2/v3 little-endian metadata only. Never follow tensor offsets.
import { constants } from 'node:fs'
import { open } from 'node:fs/promises'

export const MAX_GGUF_LOCAL_HEADER_BYTES = 16 * 1024 * 1024
const widths = [1, 1, 2, 2, 4, 4, 4, 1, 0, 0, 8, 8, 8]
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
const short = Symbol('need more bytes')

export function parseGgufHeader(input) {
  try {
    const buf = input.subarray(0, MAX_GGUF_LOCAL_HEADER_BYTES)
    const view = new DataView(buf.buffer, buf.byteOffset, buf.length)
    let offset = 0
    function take(n) {
      if (n > buf.length - offset) throw short
      offset += n
      return offset - n
    }
    function u32() { return view.getUint32(take(4), true) }
    function size(max = Number.MAX_SAFE_INTEGER) {
      const n = Number(view.getBigUint64(take(8), true))
      if (!Number.isSafeInteger(n) || n > max) throw Error('Unsafe GGUF count or length')
      return n
    }
    function string() {
      const n = size(1024 * 1024)
      return utf8.decode(buf.subarray(take(n), offset))
    }
    function skip(type, count, depth) {
      if (type >= widths.length) throw Error('Unknown GGUF type')
      if (widths[type]) return take(count * widths[type])
      if (type === 8) {
        for (let i = 0; i < count; i++) take(size(1024 * 1024))
        return
      }
      if (depth >= 4 && count) throw Error('GGUF array nesting limit')
      for (let i = 0; i < count; i++) skip(u32(), size(2_000_000), depth + 1)
    }

    if (u32() !== 0x46554747) throw Error('Invalid GGUF magic')
    const version = u32()
    if (version !== 2 && version !== 3) throw Error('Unsupported GGUF version')
    const tensorCount = size()
    const kvCount = size(8192)
    const strings = new Map()
    const keys = new Set()
    let complete = true
    try {
      for (let i = 0; i < kvCount; i++) {
        const key = string()
        if (!key || keys.has(key)) throw Error('Empty or duplicate GGUF key')
        keys.add(key)
        const type = u32()
        if (type === 8) strings.set(key, string())
        else skip(type, 1, 0)
      }
    } catch (e) {
      if (e !== short) throw e
      complete = false
    }
    return { ok: true, version, tensorCount, kvCount, complete, bytesConsumed: offset, strings,
      truncatedReason: complete ? null : 'Incomplete metadata' }
  } catch (e) {
    return { ok: false, error: e === short ? 'Short GGUF header' : e.message }
  }
}

export async function readGgufHeader(file) {
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW)
  try {
    const buf = Buffer.allocUnsafe(Math.min((await handle.stat()).size, MAX_GGUF_LOCAL_HEADER_BYTES))
    let end = 0
    let result
    do {
      const { bytesRead } = await handle.read(buf, end, Math.min(1024 * 1024, buf.length - end))
      end += bytesRead
      result = parseGgufHeader(buf.subarray(0, end))
      if (!bytesRead || !result.ok || result.complete) break
    } while (end < buf.length)
    return result
  } finally { await handle.close() }
}
