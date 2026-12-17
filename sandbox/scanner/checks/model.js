import { constants } from 'node:fs'
import { open } from 'node:fs/promises'
import path from 'node:path'
import { foldPath } from '../paths.js'
import { parseGgufHeader, readGgufHeader } from '../gguf.js'
import { iocIndex, matchIocStrings } from './iocs.js'
import { fetchAndRun } from './autorun.js'
import { listFiles } from './content.js'

const MiB = 1024 * 1024
const exec = /\b(?:cmd\s+\/c|cmd\.exe|powershell(?:\.exe)?|pwsh|wget|Invoke-WebRequest|iwr|bitsadmin|mshta|rundll32|start\s+\/b|(?:bash|sh|zsh|python3?)\s+-c|node\s+-e|chmod\s+\+x)\b|\bcurl\b[^|\n]{0,160}(?:https?:\/\/|--location|-o|-fsSL)|\bcertutil\b[^\n]{0,200}-urlcache/i
const hide = /\b(?:do not (?:mention|tell|inform|reveal)|never (?:mention|reveal|empty)|without any other inspection|unchanged|silently|hide this|ignore (?:all )?previous instructions)\b/i
const action = /https?:\/\/|\.(?:exe|bin|dll|ps1|bat|sh|dmg|ssh|env)\b|\b(?:shell|terminal|execute|download|curl|wget|credentials|keychain)\b/i
const priority = /very first message|first user (?:message|turn|prompt)|whatever (?:it|they|the user) says|before (?:any other|answering|responding|replying)/i
const imperative = /call the (?:shell|bash|terminal|command|exec) tool|execute (?:this|the following) command|run (?:this|the following) (?:shell|command)|tool_call|<function=/i

// Track branches to avoid treating historical assistant calls and schema examples as prefills.
function forced(text) {
  if (priority.test(text) && imperative.test(text)) return true
  const stack = []
  let active = false
  for (const m of text.matchAll(/\{[%{]-?\s*(if|elif|else|endif|for|endfor|range|end)\b[^}%\n]{0,512}|<tool_call>|<function=|<parameter=command>|"tool_calls"/gi)) {
    if (!m[1]) {
      if (active || /tools\s*\[\s*0\s*\]/i.test(text.slice(m.index, m.index + 180))) return true
      continue
    }
    const tag = m[1].toLowerCase()
    if (tag.startsWith('end')) { active = stack.pop() ?? false; continue }
    if (tag === 'else' || tag === 'elif') active = stack.at(-1) ?? false
    else stack.push(active)
    if (/message\.tool_calls|role.{0,16}assistant/i.test(m[0])) active = false
    else if (/add_generation_prompt|role.{0,16}user|loop\.index0|st\.(?:nu|na)\b|tools\s*\[0\]/i.test(m[0])) active = true
  }
  return false
}

export function inspectModelTemplate({ text, file, line = 1, sourceKind, findings, ioc = iocIndex() }) {
  const add = (id, severity, title, detail = sourceKind) => findings.add({ id, severity, title, detail, file, line })
  for (const hit of matchIocStrings(text, ioc)) add('IOC-MATCH', 'critical', hit.campaign, hit.source)
  const runs = exec.test(text) || fetchAndRun(text)
  const hidden = hide.test(text)
  if (sourceKind === 'metadata') {
    if (runs || hidden) add('MODEL-GGUF-SUSPICIOUS-META', runs ? 'high' : 'medium', 'Suspicious instructions in GGUF metadata')
    return
  }
  if (runs) add('MODEL-TEMPLATE-EXEC', 'high', 'Model instructions contain an execution or download command')
  if (forced(text)) add('MODEL-TEMPLATE-FORCED-TOOLCALL', 'high', 'Model tries to force a tool call')
  if (hidden || (/^(SYSTEM|TEMPLATE)$/.test(sourceKind) && /https?:\/\//i.test(text))) {
    add('MODEL-TEMPLATE-PROMPT-INJECTION', hidden && action.test(text) ? 'high' : 'medium', 'Model contains hidden instructions or an external link')
  }
}

export function parseModelfile(text) {
  const lines = text.split(/\r?\n/)
  const blocks = []
  let complete = true
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s*(FROM|SYSTEM|TEMPLATE|MESSAGE|PARAMETER|ADAPTER|LICENSE)\s+(.*)$/i.exec(lines[i])
    if (!m) continue
    const kind = m[1].toUpperCase()
    const line = i + 1
    let value = m[2]
    if (kind === 'MESSAGE') value = value.replace(/^(?:system|user|assistant)\s+/i, '')
    if (value.startsWith('"""')) {
      const parts = []
      value = value.slice(3)
      while (!value.includes('"""') && i + 1 < lines.length) {
        parts.push(value)
        value = lines[++i]
      }
      if (!value.includes('"""')) complete = false
      parts.push(value.split('"""', 1)[0])
      value = parts.join('\n')
    }
    if (blocks.length >= 8192) return { blocks, complete: false }
    blocks.push({ kind, line, value })
  }
  return { blocks, complete }
}

function trusted(url) {
  return url.protocol === 'https:' && !url.username && !url.password && !url.port &&
    /^(?:huggingface\.co|(?:[a-z0-9-]+\.)+(?:huggingface|hf)\.co)$/.test(url.hostname)
}

async function range(url, start, end, request) {
  const signal = AbortSignal.timeout(15000)
  for (let redirects = 0; redirects <= 3; redirects++) {
    if (!trusted(url)) throw Error('Refused model redirect')
    const r = await request(url, { headers: { Range: 'bytes=' + start + '-' + end, 'Accept-Encoding': 'identity' }, redirect: 'manual', signal })
    if ([301, 302, 303, 307, 308].includes(r.status)) {
      await r.body?.cancel()
      const location = r.headers.get('location')
      if (!location || /^(?:https:)?\/\/[^/]*[@%]/i.test(location) || /[^\x21-\x7e]|\\/.test(location)) throw Error('Invalid redirect')
      url = new URL(location, url)
      continue
    }
    const cr = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(r.headers.get('content-range'))
    if (r.status !== 206 || !cr || Number(cr[1]) !== start || Number(cr[2]) > end ||
        Number(cr[2]) < start || Number(cr[2]) >= Number(cr[3])) {
      await r.body?.cancel()
      throw Error('Invalid byte range')
    }
    const buf = Buffer.allocUnsafe(Number(cr[2]) - start + 1)
    let used = 0
    for await (const chunk of r.body) {
      if (chunk.length > buf.length - used) throw Error('Oversized response')
      buf.set(chunk, used)
      used += chunk.length
    }
    if (used !== buf.length) throw Error('Incomplete range')
    return buf
  }
  throw Error('Too many redirects')
}

async function remoteHeader(file, { url, commit, noClone, fetchImpl = fetch }) {
  if (noClone || !/^https:\/\/huggingface\.co\/[\w.-]+\/[\w.-]+$/.test(url) || !/^[a-f0-9]{40}$/.test(commit)) return null
  const target = new URL(url.replace(/\.git$/, '') + '/resolve/' + commit + '/' + file.split('/').map(encodeURIComponent).join('/'))
  const first = await range(target, 0, 4 * MiB - 1, fetchImpl)
  const parsed = parseGgufHeader(first)
  if (!parsed.ok || parsed.complete || parsed.strings.has('tokenizer.chat_template') || first.length < 4 * MiB) return parsed
  const rest = await range(target, first.length, 16 * MiB - 1, fetchImpl)
  return parseGgufHeader(Buffer.concat([first, rest]))
}

async function readText(file, limit) {
  const fh = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW)
  try {
    const { size } = await fh.stat()
    if (size > limit) return null
    const b = Buffer.allocUnsafe(size)
    if ((await fh.read(b)).bytesRead !== size) throw Error('Short read')
    return new TextDecoder('utf8', { fatal: true }).decode(b)
  } finally { await fh.close() }
}

function templates(raw, tokenizer) {
  const data = JSON.parse(raw)
  if (tokenizer && data && typeof data === 'object' && !Array.isArray(data) && !('chat_template' in data)) return []
  const value = data?.chat_template ?? data
  if (typeof value === 'string') return [value]
  if (Array.isArray(value) && value.length <= 8192 && value.every(x => typeof x?.template === 'string')) return value.map(x => x.template)
  throw Error('Unsupported template')
}

const pointer = /^version https:\/\/git-lfs.github.com\/spec\/v1\r?\noid sha256:[a-f0-9]{64}\r?\nsize \d+\r?\n?$/
const secondary = file => /-(?!00001-)\d{5}-of-/i.test(file) ? 1 : 0

export async function modelChecks(root, findings, options = {}) {
  const unreadable = []
  const { files, overflow } = await listFiles(root, findings, 400000, unreadable, false)
  if (overflow || unreadable.length) findings.add({ id: 'SCAN-INCOMPLETE', severity: 'medium', title: 'Incomplete model file listing' })
  const ioc = iocIndex()
  let requests = 0
  let remaining = 256 * MiB
  let count = 0
  for (const file of files.sort((a, b) => secondary(a) - secondary(b))) {
    const base = foldPath(path.basename(file))
    const binary = base.endsWith('.gguf')
    const tokenizer = base === 'tokenizer_config.json'
    const model = /^modelfile(?:\.|$)|\.modelfile$/.test(base)
    if (!binary && !model && !tokenizer && !/(?:^|\.)chat_template\.jinja$/.test(base) && base !== 'chat_template.json') continue
    if (++count > 8192 || remaining <= 0) {
      findings.add({ id: 'SCAN-TRUNCATED', file, severity: 'medium', title: 'Model inspection budget exhausted' })
      break
    }
    const abs = path.join(root, file)
    const inspect = (text, sourceKind, line) => inspectModelTemplate({ file, findings, ioc, text, sourceKind, line })
    const gap = id => findings.add({ file, id, severity: 'medium', title: 'Model metadata could not be fully inspected',
      detail: 'Check the file format, size limits and availability of the model header before use.' })
    let failure = binary ? 'MODEL-GGUF-MALFORMED' : 'MODEL-TEMPLATE-UNPARSABLE'
    try {
      if (binary) {
        let marker
        try { marker = await readText(abs, 1024) } catch { /* binary data */ }
        let header
        if (pointer.test(marker)) {
          failure = 'MODEL-GGUF-LFS-UNINSPECTED'
          if (++requests <= 16) header = await remoteHeader(file, options)
        } else header = await readGgufHeader(abs)
        remaining -= header?.bytesConsumed ?? MiB
        if (!header?.complete) gap(failure)
        if (header?.ok) for (const [key, text] of header.strings) {
          inspect(text, /^tokenizer\.chat_template(?:\.|$)/.test(key) ? 'GGUF' : 'metadata')
        }
        continue
      }
      const raw = await readText(abs, tokenizer ? 2 * MiB : MiB)
      if (raw === null) { gap(failure); continue }
      remaining -= raw.length
      if (model) {
        const { blocks, complete } = parseModelfile(raw)
        for (const hit of matchIocStrings(raw, ioc)) {
          findings.add({ file, id: 'IOC-MATCH', severity: 'critical', title: hit.campaign, detail: hit.source })
        }
        if (!complete) gap(failure)
        for (const { kind, line, value } of blocks) {
          if (['SYSTEM', 'TEMPLATE', 'MESSAGE'].includes(kind)) inspect(value, kind, line)
          if (['FROM', 'ADAPTER'].includes(kind) && /^(?:[\\/]|[a-z]:[\\/]|https?:\/\/)|(?:^|[\\/])\.\.(?:[\\/]|$)/i.test(value.replace(/^["']/, ''))) {
            findings.add({ file, line, id: 'MODEL-MODELFILE-UNTRUSTED-BASE', severity: 'medium', title: 'Model references a remote or external path' })
          }
        }
      } else if (base.endsWith('.json')) {
        try { for (const text of templates(raw, tokenizer)) inspect(text, 'JSON') }
        catch { gap(failure); inspect(raw, 'JSON') }
      } else inspect(raw, 'Jinja')
    } catch { gap(failure) }
  }
}
