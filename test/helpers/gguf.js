export function u32(n) {
  const b = Buffer.alloc(4)
  b.writeUInt32LE(n)
  return b
}
export function u64(n) {
  const b = Buffer.alloc(8)
  b.writeBigUInt64LE(BigInt(n))
  return b
}
export function string(s) {
  return Buffer.concat([u64(Buffer.byteLength(s)), Buffer.from(s)])
}
export function gguf(fields = {}, version = 3) {
  const parts = [Buffer.from('GGUF'), u32(version), u64(0), u64(Object.keys(fields).length)]
  for (const [key, value] of Object.entries(fields)) {
    parts.push(string(key), ...(typeof value === 'string' ? [u32(8), string(value)] : [value]))
  }
  return Buffer.concat(parts)
}
