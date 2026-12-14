// Static checks only. Never load a Vite config or invoke a package manager here.
import { constants, open, readdir } from 'node:fs/promises'
import path from 'node:path'
import { foldPath } from '../paths.js'

const exact = /^(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})$/

// https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7
export function isViteVulnerableCve2026140097(version) {
  if (typeof version !== 'string' || !exact.test(version)) return false
  const [major, minor, patch] = version.split('.').map(Number)
  if (major === 4 || major === 5) return true
  if (major === 6) return minor < 4 || (minor === 4 && patch < 6)
  if (major === 7) return minor < 3 || (minor === 3 && patch < 8)
  return major === 8 && (minor === 0 || (minor <= 3 && patch < [0, 7, 5, 7][minor]))
}

async function metadata(dir, name, max) {
  for (const part of name.split('/')) {
    const entries = await readdir(dir, { withFileTypes: true }).catch(() => [])
    const matches = entries.filter(e => foldPath(e.name) === part)
    if (matches.length !== 1) return null
    const entry = matches[0]
    if (part.endsWith('.json') ? !entry.isFile() : !entry.isDirectory()) return null
    dir = path.join(dir, entry.name)
  }
  let fh
  try {
    fh = await open(dir, constants.O_RDONLY | constants.O_NOFOLLOW)
    const st = await fh.stat()
    if (st.isFile() && st.size <= max) return JSON.parse((await fh.readFile('utf8')).replace(/^\uFEFF/, ''))
  } catch { /* Unknown versions still warn. */ } finally { await fh?.close() }
  return null
}

async function resolveVersion(dir, manifest) {
  const lock = await metadata(dir, 'package-lock.json', 64 * 1024 * 1024)
  const locked = lock?.packages?.['node_modules/vite']?.version ?? lock?.dependencies?.vite?.version
  if (locked != null) return locked
  const installed = await metadata(dir, 'node_modules/vite/package.json', 16 * 1024 * 1024)
  if (installed?.version != null) return installed.version
  const pkg = manifest ?? await metadata(dir, 'package.json', 16 * 1024 * 1024)
  return pkg?.devDependencies?.vite ?? pkg?.dependencies?.vite
}

export async function viteFinding(root, file, exposure, findings, manifest) {
  if (!exposure) return
  const version = await resolveVersion(path.dirname(path.join(root, file)), manifest)
  const high = exposure === 'server' && isViteVulnerableCve2026140097(version)
  findings.add({ id: 'VITE-HOST-EXPOSED', file, severity: high ? 'high' : 'medium',
    title: high ? 'Vite dev server is network-exposed on a version vulnerable to CVE-2026-140097'
      : exposure === 'preview' ? 'Vite preview server binds to the network' : 'Vite dev server binds to the network (--host / server.host)',
    evidence: exposure + ', Vite ' + (typeof version === 'string' && exact.test(version) ? version : 'version unknown'),
    detail: 'Keep Vite on loopback on untrusted networks. CVE-2026-140097 allows remote code execution on affected development servers. Preview alone does not establish that exposure.' })
}

export function viteCommand(cmd) {
  let result
  for (const segment of cmd.split(/[;&|\n]/)) {
    const words = segment.trim().replace(/["']/g, '').split(/\s+/)
    let i = 0
    while (/^(?:\w+=.*|env|cross-env)$/.test(words[i] ?? '')) i++
    if (words[i] === 'npm' && words[i + 1] !== 'exec') continue
    while (/^(?:npx|npm|exec|pnpm|yarn|bunx|bun|dlx|--yes|-y)$/.test(words[i] ?? '')) i++
    if (!/(?:^|[\\/])vite(?:\.cmd)?$/i.test(words[i])) continue
    const preview = words[i + 1] === 'preview'
    if (/^(?:build|optimize)$/.test(words[i + 1])) continue
    for (i++; i < words.length; i++) {
      const m = /^--host(?:=(.*))?$/i.exec(words[i])
      if (!m) continue
      const value = m[1] ?? words[i + 1]
      if (value && !/^(?:0\.0\.0\.0|::|true|--.*)$/i.test(value)) continue
      if (!preview) return 'server'
      result = 'preview'
    }
  }
  return result
}

// Tokenize literal object properties. Skip comments and keep quoted prose opaque.
export function viteConfig(text) {
  let result, section, key, previous
  let depth = 0
  for (const [token] of text.matchAll(/\/\/[^\r\n]*|\/\*[\s\S]*?(?:\*\/|$)|"(?:\\[\s\S]|[^"\\])*(?:"|$)|'(?:\\[\s\S]|[^'\\])*(?:'|$)|`(?:\\[\s\S]|[^`\\])*(?:`|$)|[\w$]+|[^\s]/g)) {
    if (token.startsWith('//') || token.startsWith('/*')) continue
    if (token === ':') { key = previous; continue }
    if (token === '{') {
      depth++
      if (key === 'server' || key === 'preview') section = { key, depth }
    } else if (token === '}') {
      if (section?.depth === depth) section = null
      depth--
    } else if (section?.depth === depth && key === 'host' && /^(?:true|['"](?:0\.0\.0\.0|::)['"])$/.test(token)) {
      if (section.key === 'server') return 'server'
      result = 'preview'
    }
    previous = token.replace(/^['"]|['"]$/g, '')
    key = null
  }
  return result
}
