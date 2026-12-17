import { test } from 'node:test'
import assert from 'node:assert/strict'
import { gguf, string, u32, u64 } from './helpers/gguf.js'
import { parseGgufHeader } from '../sandbox/scanner/gguf.js'

test('GGUF skips large token arrays before chat metadata', () => {
  const token = string('example')
  const tokens = Buffer.concat([u32(9), u32(8), u64(150000), Buffer.alloc(token.length * 150000, token)])
  for (const v of [2, 3]) {
    const bytes = gguf({ tokens, 'tokenizer.chat_template': 'hello' }, v)
    const start = performance.now()
    const r = parseGgufHeader(bytes)
    assert.ok(performance.now() - start < 100)
    assert.equal(r.strings.get('tokenizer.chat_template'), 'hello')
    assert.equal(r.bytesConsumed, bytes.length)
    assert.equal(parseGgufHeader(bytes.subarray(0, -1)).complete, false)
  }
})

test('rejects hostile counts, depth, lengths, types and versions', () => {
  const huge = gguf()
  huge.fill(255, 16)
  const nested = Buffer.concat([u32(9), ...Array(5).fill([u32(9), u64(1)]).flat()])
  for (const b of [huge, gguf({}, 99), gguf({ a: nested }), gguf({ a: u32(42) }),
    gguf({ a: Buffer.concat([u32(8), u64(1048577)]) }), Buffer.alloc(2)]) {
    assert.equal(parseGgufHeader(b).ok, false)
  }
})
