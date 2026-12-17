// Parse data only. Unsupported install syntax must never turn into a clean empty graph.
import { constants } from 'node:fs'
import { open, realpath } from 'node:fs/promises'
import path from 'node:path'
import { KNOWN_PY_INDEXES } from '../../sandbox/scanner/checks/registry-data.js'

export const normalize = name => name.toLowerCase().replace(/[-_.]+/g, '-')
const managers = /^(?:pip3?|python3?|uv|uvx|pipx|poetry|npm|pnpm|yarn|bun|npx|bunx)$/
const python = /^(?:pip3?|uv|uvx|pipx|poetry)$/
const bad = () => { throw Error('GUARD-CMD-UNPARSABLE') }
const source = () => { throw Error('GUARD-UNTRUSTED-SOURCE') }

export function spec(ecosystem, value) {
  if (typeof value !== 'string' || value.length > 1024) bad()
  const py = ecosystem === 'PyPI'
  if (/:|\\|^\.|^\/|\s@|^git\+/.test(value) || (value.includes('/') && (py || !value.startsWith('@')))) source()
  const m = py
    ? /^([a-z0-9][\w.-]*)(?:\[([\w., -]+)\])?\s*(.*)$/i.exec(value)
    : /^((?:@[\w.-]+\/)?[\w.-]+)(?:@(.+))?$/.exec(value)
  if (!m || (py && !/[a-z0-9]$/i.test(m[1])) || m[1].length > 214 || /(?:^|\/)\.{1,2}$/.test(m[1])) bad()
  const range = (py ? m[3] : m[2] || '').trim().replace(/^\((.*)\)$/, '$1')
  if (py && range && !/^[<>=!~]/.test(range)) bad()
  if (!/^[\w.*^~!<>=,| +\-]*$/.test(range)) bad()
  return { ecosystem, name: py ? normalize(m[1]) : m[1].toLowerCase(), range,
    extras: py && m[2] ? m[2].split(',').map(x => normalize(x.trim())) : [] }
}

function tokenize(cmd) {
  const segments = []
  let words = [], word = '', quote = '', unsafe = false
  function flush() {
    if (word) words.push(word)
    word = ''
  }
  function split() {
    flush()
    if (words.length) segments.push(words)
    words = []
  }
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i]
    if (c === '\\' && quote !== "'") {
      if (++i === cmd.length) unsafe = true
      else if (cmd[i] !== '\n') word += cmd[i]
    } else if (quote) {
      if (quote === c) quote = ''
      else word += c
    } else if (c === '"' || c === "'") quote = c
    else if (';&|\n'.includes(c)) split()
    else if (/\s/.test(c)) flush()
    else if (c === '#' && !word) {
      while (i < cmd.length && cmd[i] !== '\n') i++
      split()
    } else word += c
  }
  split()
  return { segments, unsafe: unsafe || !!quote || /[$\x60]|\beval\b|\bbase64\s+(-d|--decode)/.test(cmd) }
}

async function local(root, file) {
  if (/^[a-z]+:|^[/\\]/i.test(file)) source()
  const base = await realpath(root)
  const name = path.resolve(base, file)
  if (path.isAbsolute(path.relative(base, name)) || path.relative(base, name).startsWith('..') || await realpath(name) !== name) source()
  const h = await open(name, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const st = await h.stat()
    if (!st.isFile() || st.size > 1024 * 1024) bad()
    const b = Buffer.allocUnsafe(st.size)
    if ((await h.read(b)).bytesRead !== st.size) bad()
    return new TextDecoder('utf8', { fatal: true }).decode(b)
  } finally { await h.close() }
}

async function project(cwd, add, flags) {
  let manifest
  try { manifest = JSON.parse(await local(cwd, 'package.json')) } catch (e) { if (e.code !== 'ENOENT') throw e }
  const dependencies = { ...manifest?.dependencies, ...manifest?.devDependencies, ...manifest?.optionalDependencies }
  if (manifest?.scripts && ['install', 'preinstall', 'postinstall', 'prepare'].some(k => manifest.scripts[k])) flags.script = true
  for (const file of ['npm-shrinkwrap.json', 'package-lock.json']) {
    try {
      const lock = JSON.parse(await local(cwd, file))
      if (!lock.packages) { flags.partial = true; break }
      for (const [key, item] of Object.entries(lock.packages)) {
        if (!key) continue
        if (item.resolved && !/^https:\/\/registry\.npmjs\.org\//.test(item.resolved)) source()
        const name = item.name || key.split('node_modules/').at(-1)
        if (!item.version) bad()
        add(spec('npm', name + '@' + item.version))
        if (key === 'node_modules/' + name) delete dependencies[name]
      }
      break
    } catch (e) { if (e.code !== 'ENOENT') throw e }
  }
  for (const [name, range] of Object.entries(dependencies)) add(spec('npm', name + '@' + range))
  for (const file of ['yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb', '.npmrc']) {
    try { await local(cwd, file); flags.partial = true } catch (e) { if (e.code !== 'ENOENT') throw e }
  }
}

export async function parseCommand(cmd, cwd = process.cwd()) {
  if (!cmd || cmd.length > 262144) bad()
  const { segments, unsafe } = tokenize(cmd)
  const roots = [], flags = {}, constraints = new Map()
  let files = 0, changedDirectory = false
  function add(node) {
    if (roots.length >= 250) bad()
    roots.push(node)
  }
  async function args(words, ecosystem, runner = false, constraint = false, depth = 0) {
    if (depth > 4) bad()
    const start = roots.length
    let noDeps = false, ignoreScripts = false
    for (let i = 0; i < words.length; i++) {
      const word = words[i]
      if (word === '--no-deps') { if (ecosystem !== 'PyPI') bad(); noDeps = true; continue }
      if (word === '--ignore-scripts') { ignoreScripts = true; continue }
      if (/^(?:-D|-g|-y|-U|--global|--yes|--save-dev|--save|--upgrade|--user|--quiet|--no-cache-dir|--)$/.test(word)) continue
      const opt = /^(--(?:constraint|requirement|index-url|extra-index-url|registry|find-links|editable|package))(?:=(.*))?$|^(-[rcife])(.*)$/.exec(word)
      if (opt) {
        const key = opt[1] || opt[3]
        const val = opt[2] ?? (opt[4] || words[++i])
        if (!val) bad()
        if (['-r', '-c', '--requirement', '--constraint'].includes(key)) {
          if (changedDirectory) bad()
          if (++files > 8 || ecosystem !== 'PyPI') bad()
          const data = await local(cwd, val)
          for (const raw of data.replace(/\\\r?\n/g, '').split('\n')) {
            const line = raw.trim().replace(/#.*$/, '').trim()
            if (!line) continue
            if (line.includes(';')) flags.partial = true
            const entry = line.split(';', 1)[0].trim()
            await args(entry.startsWith('-') ? entry.split(/\s+/) : [entry], ecosystem, false, constraint || ['-c', '--constraint'].includes(key), depth + 1)
          }
        } else if (key === '--package' && runner) add(spec(ecosystem, val))
        else if (key === '--registry' && ecosystem === 'npm') {
          if (!/^https:\/\/registry\.npmjs\.org\/?$/.test(val)) source()
        } else if (['-i', '--index-url', '--extra-index-url'].includes(key) && ecosystem === 'PyPI') {
          if (!/^https:\/\/pypi\.org(?:\/simple)?\/?$/.test(val)) {
            if (!KNOWN_PY_INDEXES.test(val)) source()
            flags.partial = true
          }
        } else source()
        continue
      }
      if (word.startsWith('-')) bad()
      if (runner && roots.length > start) break
      if (words[i + 1] === '@' || word === '..' || word === '.') source()
      const node = spec(ecosystem, word)
      if (constraint) constraints.set(node.name, node.range)
      else add(node)
      if (runner) break
    }
    for (const node of roots.slice(start)) {
      if (noDeps) node.noDeps = true
      if (ignoreScripts) node.ignoreScripts = true
    }
  }
  for (const words of segments) {
    if (['cd', 'pushd', 'popd'].includes(words[0])) changedDirectory = true
    const joined = words.join(' ')
    const nested = /\b(?:pip3?|npm|pnpm|poetry|pipx|uv|yarn|bun)\s+(?:install|i|add|exec|run)\b|\b(?:npx|bunx|uvx)\s+/
    if (unsafe && (nested.test(joined) || /\bbase64\s+(?:-d|--decode)\b/.test(cmd) && /\|\s*(?:sh|bash|zsh|eval)\b/.test(cmd))) bad()
    const pos = words.findIndex(w => managers.test(path.basename(w)))
    if (pos < 0) {
      if (nested.test(joined) || /\b(?:pip3?|npm|pnpm|yarn|bun)\.(?:exe|cmd)\b/i.test(joined)) bad()
      continue
    }
    let manager = path.basename(words[pos])
    const rest = words.slice(pos + 1)
    if (/^python/.test(manager)) {
      if (rest[0] !== '-m' || rest[1] !== 'pip') {
        if (nested.test(joined)) bad()
        continue
      }
      manager = 'pip'
      rest.splice(0, 2)
    }
    if (manager === 'uv' && rest[0] === 'pip') rest.shift()
    const py = python.test(manager)
    const runner = ['uvx', 'npx', 'bunx'].includes(manager) || (manager === 'pipx' && rest[0] === 'run') || (!py && rest[0] === 'exec')
    if (!runner && !['install', 'i', 'add'].includes(rest[0]) && !(manager === 'yarn' && !rest.length)) {
      if (rest.some(x => ['install', 'i', 'add', 'exec'].includes(x)) || unsafe && rest[0]?.includes('$')) bad()
      continue
    }
    if (['echo', 'printf'].includes(words[0])) continue
    if (unsafe || words.slice(0, pos).some(w => w.includes('=') || w === 'cd')) bad()
    if (!['uvx', 'npx', 'bunx'].includes(manager)) rest.shift()
    const before = roots.length
    await args(rest, py ? 'PyPI' : 'npm', runner)
    if (before === roots.length) {
      if (py || runner || changedDirectory) bad()
      await project(cwd, add, flags)
      if (before === roots.length) flags.partial = true
    }
  }
  return { roots, flags, constraints }
}
