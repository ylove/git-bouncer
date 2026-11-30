// .NET 10 file-based apps (1.1.0 release audit): a lone app.cs whose first lines carry `#:` directives
// (`#:package Id@version`, `#:sdk Name@version`, `#:property Name=Value`, `#:project path`) and maybe a
// `#!/usr/bin/env dotnet` line. `dotnet run app.cs`, `dotnet build app.cs` and the C# extension for VS Code
// (Roslyn's file-based programs, on by default) turn those into a virtual project and restore and build it,
// with no *.csproj in sight. C# scripts (.csx) and F# scripts (.fsx) pull NuGet packages with `#r "nuget: ..."`.

import { openSync, readSync, closeSync, fstatSync } from 'node:fs'

import { decodeMsbuild } from '../xml.js'

// How much of a file is read for its directives. A file past this is a file-based app anyway (fail closed).
export const HEADER_LIMITS = Object.freeze({ bytes: 4 * 1024 * 1024 })

/** The first `n` bytes of a file (all of it if smaller), and its size. */
export function readHead(abs, n) {
  let fd
  try {
    fd = openSync(abs, 'r')
    const size = fstatSync(fd).size
    const b = Buffer.alloc(Math.min(n, size))
    const got = readSync(fd, b, 0, b.length, 0)
    return { buf: b.subarray(0, got), size }
  } catch { return null } finally { if (fd !== undefined) closeSync(fd) }
}

// Roslyn ends a line at \r, \n, U+0085, U+2028 and U+2029, and skips \t, \v, \f, U+001A (Ctrl-Z) and every
// Unicode space separator (and a byte-order mark) as whitespace. Its exact rules for where the directive
// header ends aren't re-implemented here: git-bouncer fails closed instead (1.1.0 release audit, round 2).
//
// Everything below walks the text by index, one pass, with no regular expression over a whole file or a
// whole line: the patterns this replaced were quadratic on long runs of blanks (1.1.0 audit, D-07).
const isBreak = c => c === 0x0a || c === 0x0d || c === 0x85 || c === 0x2028 || c === 0x2029
/** What JavaScript's \s matches, plus Ctrl-Z and the byte-order mark. */
const isBlank = c => c === 0x20 || (c >= 0x09 && c <= 0x0d) || c === 0x1a || c === 0xa0 || c === 0x1680 || (c >= 0x2000 && c <= 0x200a) ||
  c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff

/** `s` without leading and trailing blanks (linear, unlike a /^\s+|\s+$/ replace on a long run of blanks). */
export function trimBlank(s) {
  let a = 0
  let b = s.length
  while (a < b && isBlank(s.charCodeAt(a))) a++
  while (b > a && isBlank(s.charCodeAt(b - 1))) b--
  return a === 0 && b === s.length ? s : s.slice(a, b)
}

const isNameStart = c => (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)
const isNameChar = c => isNameStart(c) || (c >= 0x30 && c <= 0x39) || c === 0x5f || c === 0x2d

/**
 * The ways a compiler could read these bytes: by byte-order mark (UTF-8/16/32, else UTF-8), and as Latin-1
 * (what a file that isn't valid UTF-8 may fall back to, where the byte 0x85 is U+0085, a line break).
 */
export function readings(buf) {
  const a = decodeMsbuild(buf).text
  const b = buf.toString('latin1')
  return a === b ? [a] : [a, b]
}

/** Call fn(lineStart, lineEnd, lineNumber) for every line of `text` (a \r\n pair is one break). */
function eachLine(text, fn) {
  const n = text.length
  let start = 0
  let line = 1
  for (let i = 0; i <= n; i++) {
    if (i < n && !isBreak(text.charCodeAt(i))) continue
    fn(start, i, line++)
    if (i < n && text.charCodeAt(i) === 0x0d && text.charCodeAt(i + 1) === 0x0a) i++
    start = i + 1
  }
}

/**
 * Every `#:` and `#!` line in a C# file, in any reading of it, anywhere in it: Roslyn reads `#:` directives
 * only at the top, but where "the top" ends depends on whitespace and line-break rules a scanner can get
 * wrong, so every such line counts (a directive after code is a compile error, so ordinary code has none).
 * @returns {{directives: {kind: string, value: string, line: number}[], capped: boolean}}
 *   kind: 'shebang', or the word after `#:` (package, sdk, property, project, ...), lowercased;
 *   capped: the file is larger than git-bouncer reads (it counts as an app, and its directives as unread)
 */
export function directivesOf(buf, { truncated = false } = {}) {
  const seen = new Set()
  const directives = []
  for (const text of readings(buf)) {
    eachLine(text, (start, end, line) => {
      let a = start
      while (a < end && isBlank(text.charCodeAt(a))) a++
      if (text.charCodeAt(a) !== 0x23 || a + 1 >= end) return
      const mark = text.charCodeAt(a + 1)
      if (mark !== 0x21 && mark !== 0x3a) return
      let b = end
      while (b > a + 2 && isBlank(text.charCodeAt(b - 1))) b--
      let d
      if (mark === 0x21) d = { kind: 'shebang', value: trimBlank(text.slice(a + 2, b)), line }
      else {
        let k = a + 2
        while (k < b && isBlank(text.charCodeAt(k))) k++
        let e = k
        if (e < b && isNameStart(text.charCodeAt(e))) { e++; while (e < b && isNameChar(text.charCodeAt(e))) e++ }
        d = e > k ? { kind: text.slice(k, e).toLowerCase(), value: trimBlank(text.slice(e, b)), line } : { kind: '', value: trimBlank(text.slice(a + 2, b)), line }
      }
      const key = `${d.kind}\u0000${d.value}`
      if (seen.has(key)) return
      seen.add(key)
      directives.push(d)
    })
  }
  return { directives, capped: truncated }
}

/** Read a .cs file's directives from disk. null: not readable (the content checks report unreadable files). */
export function fileBasedHeader(abs) {
  const h = readHead(abs, HEADER_LIMITS.bytes)
  if (!h) return null
  return directivesOf(h.buf, { truncated: h.size > h.buf.length })
}

/**
 * Does the file start with the two bytes "#!"? The SDK takes any such file as a file-based app's entry point,
 * whatever its name (VirtualProjectBuilder.IsValidEntryPointPath: `dotnet run tool`; release audit round 3).
 */
export function startsWithShebang(abs) {
  const h = readHead(abs, 2)
  return h !== null && h.buf.length === 2 && h.buf[0] === 0x23 && h.buf[1] === 0x21
}

// The directives the SDK acts on (and the ones newer SDKs add). In a file that isn't .cs, a `#:` line of
// another kind is a comment style some shell scripts use ("#: Usage: ..."), and the SDK would only stop
// with an error on it, so it doesn't make the file an app.
const SDK_DIRECTIVES = new Set(['package', 'sdk', 'property', 'project', 'include', 'exclude', 'ref', 'reference', 'file'])

/**
 * A file of any name that starts with "#!" and has a `#:` directive the SDK acts on: a file-based app it
 * would build (`#!/usr/bin/env dotnet` + `#:package ...` in a file called `tool`). An ordinary shell or
 * Python script starting with "#!" has none, and isn't one.
 * @returns {{directives: object[], capped: boolean}|null}  the directives, or null when it isn't one
 */
export function shebangApp(abs) {
  if (!startsWithShebang(abs)) return null
  const h = fileBasedHeader(abs)
  return h && h.directives.some(d => SDK_DIRECTIVES.has(d.kind)) ? h : null
}

/** Is this C# file a file-based app (any `#:` or `#!` line, or too large to read)? */
export function isFileBasedApp(abs) {
  const h = fileBasedHeader(abs)
  return h !== null && (h.directives.length > 0 || h.capped)
}

// --- scripts and notebooks --------------------------------------------------------------------------
//
// `#r "nuget: Id, 1.0"` (C# and F# scripts), `#r @"nuget: ..."` and `#r """nuget: ..."""` (F#), dotnet-script's
// `#load "nuget: Id, 1.0"`, and F#'s `#i "nuget: <feed>"`.
//
// 1.1.0 audit, D-02: the pattern this replaced wanted a blank after `#r` and the letters "nuget" right after
// the quote. F# reads a directive as tokens (`#`, a name, then arguments), so `#r"nuget: X"`, `# r "nuget: X"`,
// `#r (*c*) "nuget: X"` and `#r "\u006euget: X"` all restore X, and dotnet-script's own pattern allows no
// blank at all. So this reader takes every `#`, anywhere, followed (blanks allowed) by r, load, i or
// reference, skips blanks, line breaks and comments, and reads the string that follows with its escapes
// decoded. A directive it can't read to the end is reported (`unread`), never dropped.

const REFERENCE_WORDS = new Set(['r', 'load', 'i', 'reference'])
const MAX_ARGUMENT = 4096 // characters of one directive's string that are read
const MAX_NOTES = 8
const MAX_DIRECTIVE_TEXT = 8 * 1024 * 1024 // characters of directive arguments read from one script, in all

/** F# (and C#) escapes in a regular string: \n, \", \u0041, \U00000041, \x41, \065. Verbatim strings have none. */
function unescapeString(s) {
  if (!s.includes('\\')) return s
  let out = ''
  for (let i = 0; i < s.length; i++) {
    const c = s[i]
    if (c !== '\\' || i + 1 >= s.length) { out += c; continue }
    const e = s[++i]
    const hex = n => {
      const h = s.slice(i + 1, i + 1 + n)
      if (h.length !== n || !/^[0-9a-fA-F]+$/.test(h)) return null
      const cp = Number.parseInt(h, 16)
      if (cp > 0x10ffff) return null
      i += n
      return String.fromCodePoint(cp)
    }
    let r = null
    if (e === 'u') r = hex(4)
    else if (e === 'U') r = hex(8)
    else if (e === 'x') r = hex(2)
    else if (e >= '0' && e <= '9') {
      const d = s.slice(i, i + 3)
      if (/^[0-9]{3}$/.test(d) && Number(d) <= 255) { i += 2; r = String.fromCharCode(Number(d)) }
    } else r = { n: '\n', t: '\t', r: '\r', b: '\b', a: '\u0007', f: '\f', v: '\v', 0: '\0', '\\': '\\', '"': '"', '\'': '\'' }[e] ?? null
    out += r === null ? `\\${e}` : r
  }
  return out
}

/** One package reference from the text after "nuget:": "Id", "Id, 1.0", "Id, Version=1.0", "Id/1.0". */
function packageOf(spec) {
  const [idPart, ...rest] = spec.split(',')
  const id = trimBlank(idPart)
  const version = trimBlank(rest.join(',')).replace(/^version[ \t]*=[ \t]*/i, '') || null
  return { id, version }
}

/**
 * The reference directives in one reading of a script.
 * @returns {{args: {word: string, value: string, line: number}[], unread: string[]}}
 */
function referenceDirectives(text) {
  const n = text.length
  const args = []
  const unread = []
  const note = m => { if (unread.length < MAX_NOTES) unread.push(m) }
  // indexOf with a memo: the same search is never repeated over the same stretch, so many unclosed
  // comments or strings still cost one pass.
  const finder = needle => {
    let from = 0
    let hit = -2
    return i => {
      if (hit === -1 && i >= from) return -1
      if (hit >= 0 && i >= from && i <= hit) return hit
      from = i
      hit = text.indexOf(needle, i)
      return hit
    }
  }
  const closeComment = finder('*)')
  const closeBlock = finder('*/')
  const closeTriple = finder('"""')
  let line = 1
  let counted = 0
  let work = 0
  const lineAt = i => { for (; counted < i; counted++) { const c = text.charCodeAt(counted); if (isBreak(c) && !(c === 0x0d && text.charCodeAt(counted + 1) === 0x0a)) line++ } return line }
  let i = 0
  for (;;) {
    const h = text.indexOf('#', i)
    if (h === -1) break
    i = h + 1
    let p = h + 1
    while (p < n && isBlank(text.charCodeAt(p)) && !isBreak(text.charCodeAt(p))) p++
    let e = p
    while (e < n && isNameStart(text.charCodeAt(e))) e++
    const word = text.slice(p, e).toLowerCase()
    if (!REFERENCE_WORDS.has(word) || (e < n && isNameChar(text.charCodeAt(e)))) continue
    // Blanks, line breaks and comments between the name and its argument.
    let q = e
    let lost = false
    for (;;) {
      while (q < n && isBlank(text.charCodeAt(q))) q++
      const two = text.startsWith('(*', q) ? closeComment : text.startsWith('/*', q) ? closeBlock : null
      if (!two) break
      const end = two(q + 2)
      if (end === -1) { lost = true; break }
      q = end + 2
    }
    const at = lineAt(h)
    if (lost) { note(`line ${at}: a #${word} directive followed by a comment that never ends`); continue }
    let verbatim = false
    if (text.charCodeAt(q) === 0x40 && text.charCodeAt(q + 1) === 0x22) { verbatim = true; q++ } // @"..."
    else if (text.charCodeAt(q) === 0x24 && text.charCodeAt(q + 1) === 0x22) q++ // $"..."
    if (text.charCodeAt(q) !== 0x22) {
      // No string: `#r` in prose or code ("issue #r 12"), a C# `#region`-like line, or a Cake/.NET Interactive
      // form (`#r nuget:Id,1.0`), which is read as a bare argument up to the end of the line.
      if (!/^(nuget|dotnet|paket)[ \t]*:/i.test(text.slice(q, q + 16))) continue
      let b = q
      while (b < n && !isBreak(text.charCodeAt(b)) && b - q < MAX_ARGUMENT) b++
      args.push({ word, value: trimBlank(text.slice(q, b)), line: at })
      i = Math.max(i, b)
      continue
    }
    let value
    let closed = true
    if (text.startsWith('"""', q)) {
      const end = closeTriple(q + 3)
      closed = end !== -1 && end - (q + 3) <= MAX_ARGUMENT
      value = text.slice(q + 3, closed ? end : q + 3 + MAX_ARGUMENT)
    } else {
      // Up to the closing quote or the end of the line, whichever comes first.
      let b = q + 1
      let raw = ''
      closed = false
      for (; b < n && b - q <= MAX_ARGUMENT; b++) {
        const c = text.charCodeAt(b)
        if (isBreak(c)) break
        if (c === 0x22) { if (verbatim && text.charCodeAt(b + 1) === 0x22) { raw += '"'; b++; continue } closed = true; break }
        if (c === 0x5c && !verbatim && b + 1 < n && !isBreak(text.charCodeAt(b + 1))) { raw += text[b] + text[b + 1]; b++; continue }
        raw += text[b]
      }
      value = verbatim ? raw : unescapeString(raw)
      i = Math.max(i, b) // a quote or a line break: never past a line start, where another directive may begin
    }
    args.push({ word, value, line: at })
    work += value.length
    if (work > MAX_DIRECTIVE_TEXT) { note('more #r/#load text than git-bouncer reads'); break }
    if (!closed) note(`line ${at}: a #${word} directive whose text never ends (or is longer than ${MAX_ARGUMENT} characters)`)
  }
  return { args, unread }
}

/**
 * The NuGet packages a script's text pulls, and what could not be read.
 * @returns {{packages: {id: string, version: string|null}[], uses: boolean, unread: string[], sources: string[]}}
 */
export function scriptPackagesOfText(texts) {
  const packages = []
  const seen = new Set()
  const unread = []
  const sources = []
  let uses = false
  const note = m => { if (!unread.includes(m) && unread.length < MAX_NOTES) unread.push(m) }
  for (const text of texts) {
    const d = referenceDirectives(text)
    for (const m of d.unread) { uses = true; note(m) }
    for (const a of d.args) {
      const v = trimBlank(a.value)
      const m = /^([A-Za-z][A-Za-z0-9_-]{1,40})[ \t]*:/.exec(v) // a dependency manager's key ("nuget:", "paket:"); one letter is a drive
      if (!m) continue
      const key = m[1].toLowerCase()
      const rest = v.slice(m[0].length)
      if (key !== 'nuget' && key !== 'dotnet') {
        // http: and file: are plain paths to some hosts; any other key is a dependency manager git-bouncer doesn't read.
        if (key !== 'http' && key !== 'https' && key !== 'file') { uses = true; note(`line ${a.line}: #${a.word} "${key}: ..." uses a dependency manager git-bouncer does not read`) }
        continue
      }
      uses = true
      if (a.word === 'i') { if (sources.length < MAX_NOTES) sources.push(trimBlank(rest).slice(0, 120)); continue }
      // Cake's form: nuget:?package=Id&version=1.0, or nuget:https://feed/?package=Id.
      if (rest.includes('?') && /[?&]package=/i.test(rest)) {
        const feed = trimBlank(rest.slice(0, rest.indexOf('?')))
        if (feed && sources.length < MAX_NOTES) sources.push(feed.slice(0, 120))
        const get = k => { const x = new RegExp(`[?&]${k}=([^&"' \\t]*)`, 'i').exec(rest); if (!x) return null; try { return decodeURIComponent(x[1]) } catch { return x[1] } }
        const id = get('package') ?? ''
        const k = `${id}\u0000${get('version')}`
        if (id && !seen.has(k)) { seen.add(k); packages.push({ id, version: get('version') }) }
        if (!id) note(`line ${a.line}: a #${a.word} package reference git-bouncer could not read`)
        continue
      }
      const p = packageOf(rest)
      if (!p.id) { note(`line ${a.line}: a #${a.word} "nuget:" reference with no package name`); continue }
      const k = `${p.id}\u0000${p.version}`
      if (seen.has(k)) continue
      seen.add(k)
      packages.push(p)
    }
  }
  return { packages, uses, unread, sources }
}

/**
 * The NuGet packages a .csx/.fsx script pulls, read by byte-order mark (and as Latin-1). `capped`: the
 * script is larger than git-bouncer reads (it counts as pulling packages, and the rest is unread).
 * @returns {{packages: {id: string, version: string|null}[], uses: boolean, capped: boolean, unread: string[], sources: string[]}}
 */
export function scriptPackages(abs) {
  const h = readHead(abs, HEADER_LIMITS.bytes)
  if (!h) return { packages: [], uses: false, capped: false, unread: [], sources: [] }
  const r = scriptPackagesOfText(readings(h.buf))
  const capped = h.size > h.buf.length
  return { ...r, uses: r.uses || capped, capped }
}

// Cake scripts: `#addin nuget:?package=Id&version=1.0`, `#tool`, `#module`, `#load nuget:?package=...`,
// quoted or not, and `#r`. (`#l` and `#reference` are Cake's short and long forms.)
const CAKE_WORDS = ['addin', 'tool', 'module', 'load', 'l', 'r', 'reference', 'recipe']

/** The NuGet packages a Cake script (build.cake) pulls. Same shape as scriptPackages. */
export function cakePackages(abs) {
  const h = readHead(abs, HEADER_LIMITS.bytes)
  if (!h) return { packages: [], uses: false, capped: false, unread: [], sources: [] }
  const lines = []
  for (const text of readings(h.buf)) {
    eachLine(text, (start, end) => {
      let a = start
      while (a < end && isBlank(text.charCodeAt(a))) a++
      if (text.charCodeAt(a) !== 0x23) return
      let e = a + 1
      while (e < end && isNameStart(text.charCodeAt(e))) e++
      const word = text.slice(a + 1, e).toLowerCase()
      if (!CAKE_WORDS.includes(word)) return
      // Normalized to the script form, so one reader handles both: #r "<argument>".
      const arg = trimBlank(text.slice(e, Math.min(end, e + MAX_ARGUMENT))).replace(/^"|"[ \t;]*$/g, '')
      lines.push(`#r "${arg.replace(/\\/g, '\\\\').replace(/"/g, '')}"`)
    })
  }
  const r = scriptPackagesOfText([lines.join('\n')])
  const capped = h.size > h.buf.length
  return { ...r, uses: r.uses || capped, capped }
}

/**
 * The NuGet packages a .NET Interactive notebook pulls: a .dib file is text, read like a script; a Jupyter
 * .ipynb is JSON whose code cells are read like scripts (and, when it isn't valid JSON, its raw text is,
 * with JSON's \" taken as a quote).
 */
export function notebookPackages(abs, ext) {
  const h = readHead(abs, HEADER_LIMITS.bytes)
  if (!h) return { packages: [], uses: false, capped: false, unread: [], sources: [] }
  const capped = h.size > h.buf.length
  let texts = readings(h.buf)
  if (ext === '.ipynb') {
    const cells = []
    let parsed = false
    if (!capped) {
      try {
        const nb = JSON.parse(texts[0].replace(/^\uFEFF/, ''))
        const walk = list => { for (const c of Array.isArray(list) ? list : []) { const src = c?.source ?? c?.input; cells.push(Array.isArray(src) ? src.filter(x => typeof x === 'string').join('') : typeof src === 'string' ? src : '') } }
        walk(nb?.cells)
        for (const w of Array.isArray(nb?.worksheets) ? nb.worksheets : []) walk(w?.cells)
        parsed = true
      } catch { /* read as text below */ }
    }
    texts = parsed ? [cells.join('\n')] : texts.map(t => t.split('\\"').join('"').split('\\n').join('\n'))
  }
  const r = scriptPackagesOfText(texts)
  // A notebook larger than is read: most are Python with large outputs, so it counts as a .NET one only if
  // the word "nuget" is anywhere in the rest of it (one pass over the file).
  const more = capped && (ext !== '.ipynb' || mentions(abs, 'nuget'))
  return { ...r, uses: r.uses || more, capped: capped && (ext !== '.ipynb' || more) }
}

/** Does the file contain `word` (ASCII, any case) anywhere? Read in chunks; never throws. */
function mentions(abs, word) {
  let fd
  try {
    fd = openSync(abs, 'r')
    const chunk = Buffer.alloc(1024 * 1024)
    let carry = ''
    for (let pos = 0; ;) {
      const got = readSync(fd, chunk, 0, chunk.length, pos)
      if (got <= 0) return false
      const t = carry + chunk.toString('latin1', 0, got).toLowerCase()
      if (t.includes(word)) return true
      carry = t.slice(-(word.length - 1))
      pos += got
    }
  } catch { return true } finally { if (fd !== undefined) closeSync(fd) }
}

/** Does a .csx/.fsx script pull NuGet packages? Past the read limit: yes (fail closed). */
export function scriptUsesNuget(abs) {
  return scriptPackages(abs).uses
}

// Paket: `nuget Id [version]` lines in paket.dependencies, and `    Id (1.2.3)` under NUGET in paket.lock.
/** @returns {{packages: {id: string, version: string|null}[], capped: boolean}} */
export function paketPackages(abs, base) {
  const h = readHead(abs, HEADER_LIMITS.bytes)
  if (!h) return { packages: [], capped: false }
  const packages = []
  const seen = new Set()
  const add = (id, version) => { const k = `${id}\u0000${version}`; if (!seen.has(k)) { seen.add(k); packages.push({ id, version }) } }
  for (const text of readings(h.buf)) {
    let section = ''
    eachLine(text, (start, end) => {
      if (end - start > 2048) return
      const raw = text.slice(start, end)
      if (base === 'paket.lock') {
        if (/^[A-Z]+$/.test(raw.trim())) { section = raw.trim(); return }
        const m = section === 'NUGET' ? /^ {4}([A-Za-z0-9_.-]+) \(([^)\s]+)\)/.exec(raw) : null
        if (m) add(m[1], m[2])
      } else {
        const m = /^[ \t]*(?:nuget|clitool)[ \t]+([A-Za-z0-9_.-]+)/i.exec(raw)
        if (m) add(m[1], null)
      }
    })
  }
  return { packages, capped: h.size > h.buf.length }
}

// What the first bytes of a file of any name say (1.1.0 audit, D-04 and D-11): MSBuild loads any file named
// on its command line, and `dotnet run --file <path>` builds any file as an app.
const HEAD_BYTES = 4096
const FILE_DIRECTIVES = new Set(['package', 'sdk', 'property', 'project'])

/**
 * @returns {{shebang: boolean, project: boolean, directives: boolean}} shebang: starts with the bytes "#!";
 *   project: its first element is <Project (an MSBuild file, whatever it is called); directives: a line in
 *   its first 4 KiB starts with #:package, #:sdk, #:property or #:project
 */
export function sniffHead(abs) {
  const out = { shebang: false, project: false, directives: false }
  const h = readHead(abs, HEAD_BYTES)
  if (!h || h.buf.length < 2) return out
  const b = h.buf
  out.shebang = b[0] === 0x23 && b[1] === 0x21
  // Cheap filter before decoding: only text that starts (after a byte-order mark and blanks) with "<", "#" or "/".
  let k = 0
  if (b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) k = 3
  const wide = (b[0] === 0xff && b[1] === 0xfe) || (b[0] === 0xfe && b[1] === 0xff)
  if (!wide) {
    while (k < b.length && (b[k] === 0x20 || (b[k] >= 0x09 && b[k] <= 0x0d))) k++
    if (k >= b.length || (b[k] !== 0x3c && b[k] !== 0x23 && b[k] !== 0x2f)) return out
  }
  for (const text of readings(b)) {
    // The first element: after the byte-order mark, blanks, the XML declaration, comments and a DOCTYPE.
    let i = 0
    const n = text.length
    for (;;) {
      while (i < n && isBlank(text.charCodeAt(i))) i++
      if (text.startsWith('<?', i)) { const e = text.indexOf('?>', i + 2); if (e === -1) break; i = e + 2; continue }
      if (text.startsWith('<!--', i)) { const e = text.indexOf('-->', i + 4); if (e === -1) break; i = e + 3; continue }
      if (text.startsWith('<!', i)) { const e = text.indexOf('>', i + 2); if (e === -1) break; i = e + 1; continue }
      break
    }
    if (text.startsWith('<', i)) {
      let e = i + 1
      while (e < n && e - i < 80 && !isBlank(text.charCodeAt(e)) && text[e] !== '>' && text[e] !== '/') e++
      const name = text.slice(i + 1, e)
      if (name === 'Project' || name.endsWith(':Project')) out.project = true
    }
    eachLine(text, (start, end) => {
      let a = start
      while (a < end && isBlank(text.charCodeAt(a))) a++
      if (text.charCodeAt(a) !== 0x23 || text.charCodeAt(a + 1) !== 0x3a) return
      let s = a + 2
      while (s < end && isBlank(text.charCodeAt(s))) s++
      let e = s
      while (e < end && isNameChar(text.charCodeAt(e))) e++
      if (FILE_DIRECTIVES.has(text.slice(s, e).toLowerCase()) && e < end && isBlank(text.charCodeAt(e))) out.directives = true
    })
  }
  return out
}

/**
 * A file of any name with `#:package`-style lines near its top and no "#!": `dotnet run --file <path>` builds
 * it as an app ("If --file is explicitly specified, just use that", dotnet/sdk RunCommand).
 * @returns {{directives: object[], capped: boolean}|null}
 */
export function directiveApp(abs) {
  if (!sniffHead(abs).directives) return null
  const h = fileBasedHeader(abs)
  // With no "#!" to go by, the line has to read as a directive and not as prose ("#: package manager notes"):
  // one name (with a version), Name=Value, or one path.
  const shaped = d => ((d.kind === 'package' || d.kind === 'sdk') && /^[\w.-]+(@\S+)?$/.test(d.value)) || (d.kind === 'property' && /^[\w.-]+=/.test(d.value)) || (d.kind === 'project' && /^\S+$/.test(d.value))
  return h && h.directives.some(shaped) ? h : null
}

/**
 * Split a `#:package` or `#:sdk` value into a name and a version: "Id@1.0.0", "Id@[1.0,2.0)", "Id@1.*",
 * or (older previews) "Id 1.0.0". A bare "Id" has no version: NuGet takes any version, the lowest.
 */
export function nameAndVersion(value) {
  const v = String(value).trim()
  const at = v.indexOf('@')
  if (at > 0) return { name: v.slice(0, at).trim(), version: v.slice(at + 1).trim() }
  const sp = v.search(/\s/)
  if (sp > 0) return { name: v.slice(0, sp), version: v.slice(sp).trim() }
  return { name: v, version: null }
}

/** Split a `#:property` value: "Name=Value", or (older previews) "Name Value". */
export function propertyOf(value) {
  const v = String(value).trim()
  const eq = v.indexOf('=')
  if (eq > 0) return { name: v.slice(0, eq).trim(), value: v.slice(eq + 1).trim() }
  const sp = v.search(/\s/)
  if (sp > 0) return { name: v.slice(0, sp), value: v.slice(sp).trim() }
  return { name: v, value: '' }
}
