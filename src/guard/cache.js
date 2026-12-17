import { mkdir, open, rename, unlink } from 'node:fs/promises'
import { constants } from 'node:fs'
import { randomUUID } from 'node:crypto'
import { homedir } from 'node:os'
import path from 'node:path'

const limit = 5 * 1024 * 1024
const ttl = 15 * 60 * 1000

export async function cache(disabled) {
  const dir = path.join(process.env.XDG_CACHE_HOME || path.join(homedir(), '.cache'), 'git-bouncer')
  const file = path.join(dir, 'guard-cache.json')
  const entries = new Map()
  const now = Date.now()
  let dirty = false
  if (!disabled) {
    try {
      const h = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
      try {
        const st = await h.stat()
        if (st.isFile() && st.size <= limit) {
          const buf = Buffer.allocUnsafe(st.size)
          if ((await h.read(buf)).bytesRead === st.size) {
            for (const [key, time, value] of JSON.parse(buf.toString())) {
              if (time <= now && now - time < ttl) entries.set(key, [time, value])
            }
          }
        }
      } finally { await h.close() }
    } catch { entries.clear() }
  }
  return {
    get(key) { return entries.get(key)?.[1] },
    set(key, value) {
      if (disabled) return
      dirty = true
      entries.delete(key)
      entries.set(key, [now, value])
    },
    async save() {
      if (!dirty) return
      const tmp = file + '.' + randomUUID()
      try {
        let bytes = 2
        const rows = []
        for (const [key, entry] of [...entries].reverse()) {
          const row = JSON.stringify([key, ...entry])
          bytes += Buffer.byteLength(row) + 1
          if (bytes > limit) break
          rows.push(row)
        }
        await mkdir(dir, { recursive: true, mode: 0o700 })
        const h = await open(tmp, 'wx', 0o600)
        try { await h.writeFile('[' + rows.reverse().join(',') + ']') } finally { await h.close() }
        await rename(tmp, file)
      } catch { await unlink(tmp).catch(() => {}) }
    },
  }
}
