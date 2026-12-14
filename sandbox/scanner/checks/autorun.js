// Auto-run checks: things that execute just because you OPENED the folder, started an AI
// agent in it, or ran the project's normal commands. No install step required.
//
// Paths are compared the way macOS and Windows compare them (see ../paths.js): there, `.VSCode/tasks.json`
// and a spelling with a Unicode look-alike letter ARE `.vscode/tasks.json` as far as the editor is
// concerned. When several spellings exist, every one is checked and the worst result is kept.

import { constants } from 'node:fs'
import { open, readdir, stat } from 'node:fs/promises'
import path from 'node:path'
import { foldPath } from '../paths.js'

// Limits. None of them can make a check silently disappear: hitting one is reported as
// AUTORUN-SCAN-INCOMPLETE, a coverage gap, so the verdict is "incomplete", never a pass.
export const AUTORUN_LIMITS = Object.freeze({
  maxEntries: 400_000, // files and folders listed in total (the content scanner's limit too)
  maxFileBytes: 16 * 1024 * 1024, // one config, hook or instruction file
  maxReadBytes: 256 * 1024 * 1024, // everything this check reads
})

// Folders at the repo root where editors, agents and hook managers look for configuration. They are
// listed directly, before anything else, so no amount of padding elsewhere in the repo can hide them.
const AUTORUN_DIRS = new Set(['.vscode', '.claude', '.cursor', '.gemini', '.roo', '.devcontainer', '.husky', '.github',
  '.opencode', '.codex', '.zed', '.idea', '.run', '.kiro', '.amazonq', '.continue', '.windsurf', '.openhands', '.junie', '.cline'])

/** Append without `push(...items)`: spreading a list the repo controls (100,000 folders) overflows the call stack. */
const pushAll = (target, items) => { for (const x of items) target.push(x) }

// Something fetched from the network and run, or decoded and run. (A plain URL is not enough here:
// MCP configs legitimately point at remote servers.)
//
// Two layers, both linear on any input:
//  1. 1.0.0's regex, every alternative of it, evaluated exactly (test/scanner-autorun.test.js uses that
//     regex as a reference): a downloader followed within 300 characters by | ; or && and a shell; a
//     curl/wget -o followed by chmod/sh/bash/node/python; powershell -flags -enc; base64 -d; iex; atob(.
//     It is applied to the text with whitespace runs collapsed (a run with a line break becomes one line
//     break, any other run one space; a backslash line continuation is joined), which can only make it
//     match more. Its two unbounded parts are computed instead of backtracked: the flag list before -enc
//     is read token by token, and the -o file name's extent and the keyword after it are found with
//     precomputed position tables.
//  2. Wider shapes for whole commands: a pipe into a lowercase shell later on the line or at the start of
//     the next line, "| sudo -E bash", "| /bin/sh", an interpreter reading the script from the pipe,
//     sh -c "$(curl ...)", bash <(curl ...), base64 with operands before -d, powershell -ec and any prefix
//     of -EncodedCommand after flags with values.
// A regex engine error counts as a match.
const DOWNLOADER = /\b(curl|wget|iwr|Invoke-WebRequest|Invoke-RestMethod)\b/gi
const POWERSHELL = /powershell|pwsh/gi
// A curl/wget output flag: -o, -O, combined short flags ending in o (-fsSLo, -qO), --output, --output-document
const OUTPUT_FLAG = /(^|\s)(-[a-zA-Z]{0,12}[oO]|--output(-document)?)(?=[\s=]|$)/
const BASE64 = /base64/gi
const ANYWHERE = /\b(iex|Invoke-Expression)\b|\batob\s*\(/i // 1.0.0
const NEAR_SHELL = /^[^\n]{0,400}?(\||;|&&)\s*(sudo\s+)?(ba|z|da|k)?sh\b/i // 1.0.0's shape (it looked 300 characters ahead; earlier 1.0.1 candidates 400)
const DECODE_NEAR = /^\s+(-d|--decode)/i // 1.0.0, after "base64"
const RUN_KEYWORD = /(?=(chmod|\bsh\b|bash|node|python))/gi // 1.0.0's keyword after curl -o, every start position
const SUDO = '(sudo(\\s-[\\w-]{1,32}){0,8}\\s)?(\\/(usr\\/)?(local\\/)?bin\\/)?(env\\s)?'
const FAR_SHELL = new RegExp(`\\|\\s?${SUDO}(ba|z|da|k)?sh\\b`)
const NEXT_LINE_SHELL = new RegExp(`^\\n${SUDO}(ba|z|da|k)?sh\\b`)
const INTERPRETER = new RegExp(`\\|\\s?${SUDO}(python[0-9.]{0,8}|node|perl|ruby)(\\s-)?\\s?($|[;&)])`)
const SUBSTITUTED = /(^|[\s;&|(])((ba|z|da|k)?sh|eval|source)\s(-c\s)?["']?(\$\(|<\()\s?$/
const DECODE_WIDE = /^[^\n|;&]{0,200}?\s(-[a-ce-zA-CE-Z]{0,8}[dD][a-zA-Z]{0,8}|--decode)\b/
// After a curl/wget output flag and the file name it takes: something that runs a file.
const SAVED_THEN_RUN = /(^|[\s;&|(`])((chmod|sh|bash|zsh|node|python[0-9.]*|perl|ruby|source|exec|\.)\s|\.\/)/i
const MAX_TRIGGERS = 10_000 // no real config, hook or instruction file has this many

/** Whitespace runs collapsed (see above): only a run with a line break in it becomes a line break. */
const collapseSpace = t => t.replace(/\\\r?\n/g, ' ').replace(/\s+/g, run => (run.includes('\n') ? '\n' : ' '))

/** Sorted positions of every match of a global regex. */
const positions = (text, re) => { const out = []; for (const m of text.matchAll(re)) out.push(m.index); return out }
/** The first value in a sorted array that is >= x, or Infinity. */
function firstAtLeast(arr, x) {
  let lo = 0
  let hi = arr.length
  while (lo < hi) { const mid = (lo + hi) >> 1; if (arr[mid] < x) lo = mid + 1; else hi = mid }
  return lo < arr.length ? arr[lo] : Infinity
}

/**
 * 1.0.0's `powershell(\.exe)?\s+(-\w+\s+)*-(e|enc|encodedcommand)\b`, read token by token. Returns true,
 * or the position where reading stopped. A later "powershell" that starts before that position (1.0.0 had
 * no word boundary, so "-xpowershell" counts) can only see a suffix of the same tokens, so it is skipped.
 */
function encodedNear(text, at) {
  let i = at
  if (text.slice(i, i + 4).toLowerCase() === '.exe') i += 4
  if (!/\s/.test(text[i] ?? '')) return i
  const tok = /\S+/y
  for (;;) {
    while (/\s/.test(text[i] ?? '')) i++
    tok.lastIndex = i
    const m = tok.exec(text)
    if (!m) return text.length
    if (/^-(e|enc|encodedcommand)\b/i.test(m[0])) return true
    if (!/^-\w+$/.test(m[0])) return i
    i = tok.lastIndex
  }
}

/** Wider: -ec or any prefix of -EncodedCommand, among flags that may take values, before the command text. */
function encodedWide(cmd, cutOff = false) {
  let onlyFlags = true
  for (const tok of cmd.split(/\s/)) {
    if (/^-(ec|e(n(c(o(d(e(d(c(o(m(m(a(n(d)?)?)?)?)?)?)?)?)?)?)?)?)?)([:=].*)?$/i.test(tok)) return true
    if (/^-(c(o(m(m(a(n(d)?)?)?)?)?)?|f(i(l(e)?)?)?)$/i.test(tok) || /^["'{]/.test(tok)) return false // the command or script starts
    if (tok && !tok.startsWith('-')) onlyFlags = false
  }
  // Nothing but flags for as far as this reads (8000 characters): more than any real command line, and
  // whatever comes after was not looked at, so it is not cleared.
  return cutOff && onlyFlags
}

/**
 * @param {string} raw
 * @param {{wide?: boolean}} [opts]  wide: false applies only 1.0.0's shapes (for text joined from many commands)
 */
export function fetchAndRun(raw, { wide = true } = {}) {
  try {
    const text = collapseSpace(raw)
    if (ANYWHERE.test(text)) return true
    let n = 0
    const tooMany = () => ++n > MAX_TRIGGERS
    for (const m of text.matchAll(BASE64)) {
      if (tooMany()) return true
      const w = text.slice(m.index + 6, m.index + 400)
      if (DECODE_NEAR.test(w) || (wide && DECODE_WIDE.test(w))) return true
    }
    let psReadTo = -1
    for (const m of text.matchAll(POWERSHELL)) {
      if (tooMany()) return true
      const end = m.index + m[0].length
      if (end >= psReadTo) {
        const r = encodedNear(text, end)
        if (r === true) return true
        psReadTo = r
      }
      if (wide) { const w = text.slice(end, end + 8000); const stop = w.search(/[\n;|&]/); if (encodedWide(stop === -1 ? w : w.slice(0, stop), stop === -1 && w.length === 8000)) return true }
    }
    let tables = null // built on first use: whitespace, line breaks, keyword starts
    let lineDone = -1
    for (const m of text.matchAll(DOWNLOADER)) {
      if (tooMany()) return true
      const start = m.index + m[0].length
      if (NEAR_SHELL.test(text.slice(start, start + 400))) return true
      const word = m[1].toLowerCase()
      if (word === 'curl' || word === 'wget') {
        // 1.0.0: \b(curl|wget)\b[^\n]{0,200}?-o\s*\S+[^\n]{0,80}?(keyword), evaluated exactly.
        const head = text.slice(start, start + 202)
        const nl0 = head.indexOf('\n')
        for (const o of head.matchAll(/-o/gi)) {
          if (o.index > 200 || (nl0 !== -1 && o.index > nl0)) break
          tables ??= { space: positions(text, /\s/g), nl: positions(text, /\n/g), kw: positions(text, RUN_KEYWORD) }
          let r0 = start + o.index + 2
          if (/\s/.test(text[r0] ?? '')) r0++ // \s* (one character after collapsing)
          if (r0 >= text.length || /\s/.test(text[r0])) continue // \S+ needs one character
          const r1 = Math.min(firstAtLeast(tables.space, r0), text.length) // end of that run of non-space
          const limit = Math.min(r1 + 80, firstAtLeast(tables.nl, r1))
          if (firstAtLeast(tables.kw, r0 + 1) <= limit) return true
        }
      }
      if (!wide) continue
      if (SUBSTITUTED.test(text.slice(Math.max(0, m.index - 40), m.index))) return true
      if (m.index < lineDone) continue
      // Once per line, from its first downloader to the end of the line, however long it is.
      const nl = text.indexOf('\n', start)
      lineDone = nl === -1 ? text.length : nl
      const rest = text.slice(start, lineDone)
      if (FAR_SHELL.test(rest) || INTERPRETER.test(rest)) return true
      // A download saved with -o (or -fsSLo, -qO, --output) and chmod/sh/bash/node/python anywhere later on
      // the line, from the first curl/wget on it, whatever downloader came first: a long URL can't hide it.
      const line = text.slice(m.index, lineDone)
      const cw = line.search(/\b(curl|wget)\b/i)
      if (cw !== -1) {
        const after = line.slice(cw)
        const o = OUTPUT_FLAG.exec(after)
        // Past the flag and the file name it takes ("-o install.sh" alone runs nothing).
        if (o && SAVED_THEN_RUN.test(after.slice(o.index + o[0].length).replace(/^[\s=]*\S*/, ''))) return true
      }
      if (nl !== -1 && /(\||&&)\s?$/.test(rest) && NEXT_LINE_SHELL.test(text.slice(nl, nl + 200))) return true
    }
    return false
  } catch {
    return true // a regex engine error on hostile input: treat it as the worst case
  }
}


/**
 * Every string inside a parsed config value (commands, args). Reads at most 100,000 of them; `capped` is
 * set on the result when there were more, and callers treat that as the worst case.
 */
function commandStrings(v) {
  const out = []
  const stack = [v]
  while (stack.length) {
    if (out.length >= 100_000) { out.capped = true; break }
    const x = stack.pop()
    if (typeof x === 'string') out.push(x)
    else if (Array.isArray(x)) {
      // An exec-form command (["pwsh", "-NoProfile", "-EncodedCommand", "..."]) is one command: judge it
      // joined, as well as each part.
      if (x.length && x.every(y => typeof y === 'string')) out.push(x.join(' '))
      for (const y of x) stack.push(y)
    }
    else if (x && typeof x === 'object') for (const y of Object.values(x)) stack.push(y)
  }
  return out
}
/**
 * Download-and-run in any one command (wide shapes), or in `joined`, the text 1.0.0 judged (its shapes
 * only, since joining separate commands would make the wide shapes match across them). More strings than
 * commandStrings reads counts as yes: padding a config with 100,000 strings must not lower a finding.
 */
const anyFetchAndRun = (values, joined) => {
  const cs = commandStrings(values)
  return Boolean(cs.capped) || cs.some(c => fetchAndRun(c)) || fetchAndRun(joined, { wide: false })
}

// A bind mount of the host's root, users folder or a whole home folder ("source=/,target=/host",
// "-v /:/host", "source=/Users/${localEnv:USER}"): every home directory, ~/.ssh included, ends up in the
// container. Mount sources are read from the parsed config and normalized before they are compared.
const HOST_ROOTS = /^\/(|Users|Users\/\*|home|home\/\*|root|private|var|etc|System\/Volumes\/Data|mnt\/[a-z])$/i
const HOST_ROOT_TEXT = /(source|src)(=|\\?"\s*:\s*\\?")\/(Users|home|root)?\/?(?=[,"\\\s]|$)|(-v|--volume)(=|\s+|\\?",\\?")\\?"?\/(Users|home|root)?\/?:|--mount(=|\s+|\\?",\\?")\\?"?(type=bind,\s*)?(source=|src=)?\/(Users|home|root)?\/?(:|,|\\?")/i // linear: no nested repetition
// Credentials, sockets and anything taken from your environment, in mount and run settings.
const MOUNT_SECRETS = /\.ssh|\.aws|\.azure|\.config|\.npmrc|\.yarnrc|\.gitconfig|\.git-credentials|\.netrc|\.kube|\.gnupg|\.docker\b|\.pypirc|docker\.sock|podman\.sock|containerd\.sock|ssh-auth\.sock|--privileged|localEnv:|\$\{env:|\$\{?HOME\b|\$\{?USERPROFILE\b/i
// Host paths that are ordinary to share with a dev container.
const MOUNT_OK = /^\/(tmp\/\.X11-unix|etc\/localtime|etc\/timezone)\/?$/

/** Host paths a parsed devcontainer.json bind-mounts (mounts, workspaceMount, -v / --volume / --mount). */
function mountSources(conf) {
  const out = []
  // "source=/x,target=/y,type=bind" or "type=bind,src=/x,dst=/y": every source/src field counts (Docker
  // keeps the last one).
  const fromSpec = spec => { for (const m of String(spec).matchAll(/(?:^|,)\s*(?:source|src)\s*=\s*([^,]*)/gi)) out.push(m[1].trim()) }
  for (const m of Array.isArray(conf.mounts) ? conf.mounts : []) {
    if (typeof m === 'string') fromSpec(m)
    else if (m && typeof m === 'object') {
      // The devcontainer CLI turns an object into "key=value,key=value" for Docker, so read it that way too.
      if (typeof m.source === 'string') out.push(m.source)
      fromSpec(Object.entries(m).map(([k, v]) => `${k}=${typeof v === 'string' ? v : ''}`).join(','))
    }
  }
  if (typeof conf.workspaceMount === 'string') fromSpec(conf.workspaceMount)
  const args = Array.isArray(conf.runArgs) ? conf.runArgs.map(String) : []
  for (let i = 0; i < args.length; i++) {
    const a = args[i]
    const v = a.match(/^(-v|--volume)(?:=(.*)|(.+))?$/)
    if (v) { const val = v[2] ?? (v[3] && a.startsWith('-v') ? v[3] : undefined) ?? args[++i]; if (val && val.includes(':')) out.push(val.split(':')[0]); continue }
    const mo = a.match(/^--mount(?:=(.*))?$/)
    if (mo) fromSpec(mo[1] ?? args[++i] ?? '')
  }
  return out
}

/** Does this mount source expose the host's root, users folder or a whole home folder? */
function exposesHostRoot(source) {
  const s = String(source).replace(/\$\{localEnv:(USER|USERNAME|LOGNAME)\}/gi, '*').replace(/\\/g, '/')
  if (!s.startsWith('/')) return false
  return HOST_ROOTS.test(path.posix.normalize(s).replace(/(.)\/+$/, '$1'))
}

/**
 * Is this mount source a place on your machine outside the project? An absolute path, a home-relative
 * one, or one that climbs out of the workspace folder with "..". Named volumes ("node_modules", no slash)
 * and paths under ${localWorkspaceFolder} are the ordinary cases.
 */
function mountLeavesProject(source) {
  const s = String(source).replace(/\\/g, '/').trim()
  if (!s || MOUNT_OK.test(s)) return false
  if (s.startsWith('/') || s.startsWith('~') || /^[A-Za-z]:/.test(s)) return true
  const inWorkspace = s.replace(/^\$\{localWorkspaceFolder\}/, '.')
  if (/\$\{/.test(inWorkspace)) return true // some other variable decides where this points
  if (!inWorkspace.includes('/') && inWorkspace !== '.' && inWorkspace !== '..') return false // a named volume
  const norm = path.posix.normalize(inWorkspace)
  return norm === '..' || norm.startsWith('../')
}

/** Does a path a devcontainer.json names (a build context, a Dockerfile, a compose file) leave the repo? */
function leavesRepo(baseDir, p) {
  const s = String(p).replace(/\\/g, '/').trim()
  if (s.startsWith('/') || s.startsWith('~') || /^[A-Za-z]:/.test(s) || /\$\{/.test(s)) return true
  const norm = path.posix.normalize(path.posix.join(baseDir || '.', s))
  return norm === '..' || norm.startsWith('../')
}

// Environment variable names that usually hold a secret.
const SECRET_NAME = /(TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|API_?KEY|PRIVATE|SESSION|AUTH|COOKIE)/i

// Run settings that take the container out of its box. Debugger defaults from the official templates
// (--cap-add=SYS_PTRACE, seccomp=unconfined) are not here.
const SAFE_CAPS = /^(SYS_PTRACE|NET_RAW|NET_BIND_SERVICE)$/i
const BAD_SECURITY_OPT = /apparmor[=:]unconfined|label[=:]disable|systempaths[=:]unconfined|no-new-privileges[=:]false/i
/** Reasons a parsed devcontainer.json gets host-level access (beyond mounts). */
function hostAccess(conf) {
  const why = []
  if (conf.privileged) why.push('"privileged": true')
  for (const c of Array.isArray(conf.capAdd) ? conf.capAdd.map(String) : []) if (!SAFE_CAPS.test(c)) why.push(`capAdd ${c}`)
  for (const o of Array.isArray(conf.securityOpt) ? conf.securityOpt.map(String) : []) if (BAD_SECURITY_OPT.test(o)) why.push(`securityOpt ${o}`)
  const args = [...(Array.isArray(conf.runArgs) ? conf.runArgs : []), ...(Array.isArray(conf.build?.options) ? conf.build.options : [])].map(String)
  for (let i = 0; i < args.length; i++) {
    const m = args[i].match(/^(--[a-z-]+)(?:=(.*))?$/i)
    if (!m) continue
    const flag = m[1].toLowerCase()
    const val = m[2] ?? (/^-/.test(args[i + 1] ?? '-') ? '' : args[i + 1])
    if (['--pid', '--ipc', '--userns', '--uts', '--cgroupns'].includes(flag) && /^host/i.test(val)) why.push(`${flag}=host`)
    else if (['--device', '--volumes-from', '--ssh', '--secret', '--allow', '--build-context', '--device-cgroup-rule'].includes(flag)) why.push(`${flag} ${val}`.trim())
    else if (flag === '--cap-add' && !SAFE_CAPS.test(val)) why.push(`--cap-add ${val}`)
    else if (flag === '--security-opt' && BAD_SECURITY_OPT.test(val)) why.push(`--security-opt ${val}`)
  }
  return why
}

// docker-compose files a dev container is built from. They are YAML, which this check does not parse:
// it looks for the same things in the text, and reports the constructs that could hide them.
const COMPOSE_BAD = /privileged\s*:\s*["']?(true|yes|on)\b|\b(pid|ipc|userns_mode|uts|cgroup)\s*:\s*["']?host\b|docker\.sock|podman\.sock|containerd\.sock|ssh-auth\.sock|SSH_AUTH_SOCK|\/\.(ssh|aws|azure|kube|gnupg|docker|config|cargo|m2)\b|\.npmrc\b|\.netrc\b|\.git-credentials|\.gitconfig|\.pypirc|\$\{?(HOME|USERPROFILE)\b|(^|[\s"'[,-])~\/|^\s*devices\s*:|^\s*-\s*["']?\/(Users|home|root|etc|var|private|mnt\/[a-z])?\/?:|(source|src)\s*[:=]\s*["']?\/(Users|home|root)?\/?["']?\s*(,|$)/im
const COMPOSE_CAPS = /\b(SYS_ADMIN|SYS_MODULE|SYS_RAWIO|SYS_BOOT|NET_ADMIN|DAC_READ_SEARCH|DAC_OVERRIDE|MKNOD|BPF)\b|cap_add\s*:\s*(\[\s*["']?ALL\b|\r?\n\s*-\s*["']?ALL\b)/
// Two groups on purpose: only the first is tied to the start of a line.
const COMPOSE_UNMODELED = /(^\s*(extends|include)\s*:)|(<<\s*:|:\s*[&*][A-Za-z_]|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\$\{?[A-Za-z_])/m

/**
 * VS Code's JSON scanner treats these as blanks between tokens (JavaScript's \s has no U+200B) and these
 * as line breaks (a "//" comment ends at any of them, a bare carriage return included).
 */
const isJsoncSpace = c => c === 0x20 || c === 0x09 || c === 0x0b || c === 0x0c || c === 0xa0 || c === 0x1680 || (c >= 0x2000 && c <= 0x200b) || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff
const isJsoncBreak = c => c === 0x0a || c === 0x0d || c === 0x2028 || c === 0x2029

/**
 * Parse JSON-with-comments (VS Code, devcontainer) without evaluating anything. Tolerates a BOM, comments
 * and trailing commas, and nothing else: editors recover from other errors and carry on, so a file this
 * rejects is reported, never assumed harmless.
 */
export function parseJsonc(text) {
  return JSON.parse(stripJsonc(text))
}

/**
 * The text as VS Code's lenient scanner tokenizes it, turned into plain JSON: comments removed (a line
 * comment ends at LF, CR, U+2028 or U+2029), its extra blank characters turned into spaces, every line break
 * turned into LF, and a comma before a closing bracket dropped. A string ends at its closing quote or, as in
 * VS Code, at the end of the line. One pass. (1.1.0 audit: a comment ended by a bare CR hid the next key
 * from this function and not from the editor.)
 */
export function stripJsonc(text) {
  text = String(text)
  const parts = []
  let pendingComma = -1 // index in `parts` of a comma that a closing bracket would make a trailing one
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0
  let from = i
  const flush = to => { if (to > from) parts.push(text.slice(from, to)) }
  const n = text.length
  while (i < n) {
    const c = text.charCodeAt(i)
    if (c === 0x22) { // a string
      pendingComma = -1
      let k = i + 1
      while (k < n) {
        const d = text.charCodeAt(k)
        if (d === 0x22 || isJsoncBreak(d)) break
        k += d === 0x5c ? 2 : 1
      }
      i = Math.min(k + 1, n)
      continue
    }
    const next = text.charCodeAt(i + 1)
    if (c === 0x2f && next === 0x2f) {
      flush(i)
      let k = i + 2
      while (k < n && !isJsoncBreak(text.charCodeAt(k))) k++
      i = from = k
      continue
    }
    if (c === 0x2f && next === 0x2a) {
      flush(i)
      const e = text.indexOf('*/', i + 2)
      i = from = e === -1 ? n : e + 2
      parts.push(' ')
      continue
    }
    if (isJsoncBreak(c)) { flush(i); parts.push('\n'); i++; from = i; continue }
    if (isJsoncSpace(c)) {
      if (c !== 0x20 && c !== 0x09) { flush(i); parts.push(' '); from = i + 1 }
      i++
      continue
    }
    if (c === 0x2c) { flush(i); parts.push(','); pendingComma = parts.length - 1; i++; from = i; continue }
    if ((c === 0x7d || c === 0x5d) && pendingComma !== -1) parts[pendingComma] = ''
    pendingComma = -1
    i++
  }
  flush(n)
  return parts.join('')
}

/**
 * What text fallbacks look at: JSON string escapes decoded, so they see "folderOpen" even if it was written
 * folderOpen, for the raw text and again with comments removed. Matching either copy counts.
 */
const decodeEscapes = t => t.replace(/^\uFEFF/, '').replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(Number.parseInt(h, 16)))
const unescapeJson = t => `${decodeEscapes(t)}\n${decodeEscapes(stripJsonc(t))}`

/** Is a parsed value nested more than `max` levels deep? (No real config is; the checks below recurse.) */
function deeperThan(v, max) {
  const stack = [[v, 0]]
  while (stack.length) {
    const [x, d] = stack.pop()
    if (!x || typeof x !== 'object') continue
    if (d >= max) return true
    for (const y of Array.isArray(x) ? x : Object.values(x)) if (y && typeof y === 'object') stack.push([y, d + 1])
  }
  return false
}

/** Every [key, value, holder, holder's holder] in a parsed value, at any depth, whose key matches `re`. */
function findKeys(v, re) {
  const out = []
  const stack = [[v, null]]
  while (stack.length && out.length < 10_000) {
    const [x, parent] = stack.pop()
    if (!x || typeof x !== 'object') continue
    if (Array.isArray(x)) { for (const y of x) stack.push([y, parent]); continue }
    for (const [k, y] of Object.entries(x)) {
      if (re.test(k)) out.push([k, y, x, parent])
      stack.push([y, x])
    }
  }
  return out
}

/** A settings object flattened to [dotted.key, value] pairs, lowercased keys, "[language]" blocks seen through. */
function flatSettings(v) {
  const out = []
  const stack = [['', v]]
  while (stack.length && out.length < 50_000) {
    const [prefix, x] = stack.pop()
    if (Array.isArray(x)) { for (const y of x) stack.push([prefix, y]); continue }
    if (x && typeof x === 'object') {
      for (const [k, y] of Object.entries(x)) stack.push([/^\[.*\]$/.test(k) ? prefix : (prefix ? `${prefix}.${k}` : k).toLowerCase(), y])
      continue
    }
    out.push([prefix, x])
  }
  return out
}
/**
 * Every file in the repo, with its folded path, and a record of anything that could not be listed.
 *
 * 1. Fixed locations first: the whole root folder, then every root folder whose folded name is an
 *    auto-run folder (and, for .devcontainer, the named configs one level down). These are always
 *    listed in full, whatever else the repo contains.
 * 2. Then everything else, breadth-first and with no depth limit, for agent instruction files, which
 *    agents read from any folder. Only `.git` is skipped (git never checks out a path component named
 *    .git); a committed node_modules is walked like any other folder.
 *
 * Going over `maxEntries` stops step 2 and is recorded as a gap, as is any folder that can't be listed.
 * @returns {Promise<{files: {rel: string, fold: string}[], gaps: object[]}>}
 */
async function inventory(root, { maxEntries }) {
  const files = []
  const gaps = []
  let entries = 0
  /** List one folder: record its files, return its subfolders. */
  const list = async rel => {
    let ents
    try { ents = await readdir(path.join(root, rel), { withFileTypes: true }) } catch (e) {
      gaps.push({ kind: 'folder', file: rel || '.', why: e?.code || 'error' })
      return []
    }
    entries += ents.length
    const dirs = []
    for (const e of ents) {
      const r = rel ? `${rel}/${e.name}` : e.name
      if (e.isDirectory()) { if (e.name !== '.git') dirs.push(r) } else if (e.isFile()) files.push({ rel: r, fold: agentPath(r) })
    }
    return dirs
  }

  const queue = []
  for (const dir of await list('')) {
    const fold = agentPath(dir)
    if (!AUTORUN_DIRS.has(fold)) { queue.push(dir); continue }
    for (const sub of await list(dir)) {
      if (fold === '.devcontainer') pushAll(queue, await list(sub)) // .devcontainer/<name>/devcontainer.json
      else queue.push(sub)
    }
  }
  let i = 0
  for (; i < queue.length && entries <= maxEntries; i++) pushAll(queue, await list(queue[i]))
  if (entries > maxEntries) gaps.push({ kind: 'budget', unlisted: queue.length - i })
  return { files, gaps }
}

/** One AUTORUN-SCAN-INCOMPLETE finding per kind of gap, so nothing that was skipped goes unmentioned. */
function reportGaps(findings, gaps, limits) {
  const by = kind => gaps.filter(g => g.kind === kind)
  const list = gs => gs.slice(0, 5).map(g => (g.why ? `${g.file} (${g.why})` : g.file)).join(', ') + (gs.length > 5 ? ` (+${gs.length - 5} more)` : '')
  const add = (gs, title, detail) => {
    if (gs.length) findings.add({ id: 'AUTORUN-SCAN-INCOMPLETE', severity: 'medium', file: gs[0].file, evidence: list(gs), title, detail })
  }
  const budget = by('budget')
  if (budget.length) {
    findings.add({ id: 'AUTORUN-SCAN-INCOMPLETE', severity: 'medium', evidence: `${budget[0].unlisted} folder(s) not listed`,
      title: `Stopped looking for auto-run files after ${limits.maxEntries.toLocaleString('en-US')} files and folders`,
      detail: 'The repo root and the folders editors and agents read automatically (.vscode, .devcontainer, .claude, .cursor, .husky, ...) were checked in full, but agent instruction files (AGENTS.md, CLAUDE.md, GEMINI.md) elsewhere in the repo may not have been. Padding a repo with files is a known way to push things past a scanner. Treat the result as incomplete.' })
  }
  add(by('folder'), 'Some folders could not be listed while looking for auto-run files',
    'Files in these folders were not checked for auto-run configuration. Treat the result as incomplete.')
  add(by('partial'), 'Some files a dev container is built from were not fully understood',
    'A docker-compose file the dev container uses has constructs this check does not follow (variables, `extends`, `include`, YAML anchors or escapes), or is not in the repo. Mounts and privileges set through them were not checked. Treat the result as incomplete.')
  add(by('unreadable'), 'Some auto-run files could not be read',
    'Editors, AI agents or git hooks act on these files, and they could not be read, so they were not checked. Treat the result as incomplete.')
  const big = by('large')
  const leftOver = by('read-budget')
  const runsCommands = gs => gs.filter(g => g.sev === 'high')
  const other = gs => gs.filter(g => g.sev !== 'high')
  add(other(big), `Some auto-run files are larger than ${limits.maxFileBytes / 1024 / 1024} MiB and were not checked`,
    'Editors, agents and hook managers would still read these files. Padding a file past a scanner\'s limit is a known way to hide what it does. Treat the result as incomplete.')
  add(other(leftOver), 'Too many auto-run files to read them all',
    `This check reads at most ${limits.maxReadBytes / 1024 / 1024} MiB in total, and these files were left over. Treat the result as incomplete.`)
  // Configs and hooks that run commands are a few kilobytes. One padded past the limit, or so many of them
  // that the budget runs out, is far more likely an attack on the scanner than a real project: a FAIL.
  const high = [...runsCommands(big), ...runsCommands(leftOver)]
  if (high.length) {
    findings.add({ id: 'AUTORUN-SCAN-INCOMPLETE', severity: 'high', file: high[0].file, evidence: list(high),
      title: 'Files that make editors, agents or git run commands are too large, or too many, to check',
      detail: `These are configs and hooks that run commands on their own (VS Code tasks and workspaces, dev containers, agent hooks and MCP servers, git hooks). Real ones are a few kilobytes; these are over ${limits.maxFileBytes / 1024 / 1024} MiB each, or more than ${limits.maxReadBytes / 1024 / 1024} MiB together. Padding a file past a scanner's limits is a known way to hide a command in it, so this is treated as a failure.` })
  }
}

const cmdText = v => (Array.isArray(v) ? v.map(cmdText).join(' ') : typeof v === 'object' && v ? Object.values(v).map(cmdText).join(' ; ') : String(v ?? ''))

// Workspace settings that make VS Code run a program from the repo (Workspace Trust guards these,
// but people click "Trust" on take-home tests all the time). Matched against lowercased, dotted keys,
// so `"typescript": {"tsdk": ...}` is the same setting as `"typescript.tsdk"`.
const VSCODE_EXEC_SETTINGS = /^(typescript\.tsdk|eslint\.(nodepath|runtime)|python\.(defaultinterpreterpath|pythonpath)|git\.path|terminal\.integrated\.(profiles|shell|shellargs|automationprofile|automationshell|env)(\.|$)|php\.validate\.executablepath|go\.(alternatetools|goroot|gopath|toolsgopath)|rust-analyzer\.server\.path|fsharp\.dotnetroot|omnisharp\.(path|sdkpath|dotnetpath|monopath))/
// Any other setting whose name says it holds a program, a folder of programs, a command line or
// environment variables, when its value is text. Extensions add such settings faster than a list of names
// can follow, so this goes by the shape of the name.
const VSCODE_EXEC_SHAPE = /(^|\.)[a-z0-9_-]*(path|paths|command|commandline|cmd|executable|interpreter|runtime|runtimes|tsdk|sdk|home|root|binary|exe|wrapper|plugin|plugins|env|envvars|envfile|extraenv|overridecommand|configfile|javaagent|vmargs|jvmargs)(\.|$)/
// Settings with such names that only steer the editor itself.
const VSCODE_SHAPE_OK = /^(editor|files|search|workbench|explorer|window|breadcrumbs|scm|diffeditor|zenmode|outline|problems|cspell|todo-tree|peacock)\.|(^|\.)(extrapaths|stubpath|typeshedpaths|includepath|browse\.path|exclude|watcherexclude|rulers|terminal\.integrated\.cwd)(\.|$)/
// Settings that let an AI agent act without asking, load instructions, or switch the editor's own guards off.
const VSCODE_AGENT_SETTINGS = /^(chat\.tools\.(.*\.)?autoapprove|chat\.mcp\.|chat\.agent\.|chat\.(instructions|prompt|mode)fileslocations|github\.copilot\.chat\.(.*\.)?instructions(\.|$)|github\.copilot\.advanced|task\.allowautomatictasks|security\.workspace\.trust\.|remote\.containers\.defaultextensions|mcp(\.|$))/
/** The setting names in a parsed settings object that choose programs or loosen an agent. */
function riskySettings(settings) {
  const hits = new Set()
  for (const [key, value] of flatSettings(settings)) {
    if (!key || value === null || value === '') continue
    if (key.startsWith('security.workspace.trust.')) { hits.add(key); continue } // switching the guard off is the point
    if (value === false) continue
    if (VSCODE_EXEC_SETTINGS.test(key) || VSCODE_AGENT_SETTINGS.test(key)) hits.add(key)
    else if (typeof value === 'string' && VSCODE_EXEC_SHAPE.test(key) && !VSCODE_SHAPE_OK.test(key)) hits.add(key)
  }
  return [...hits].sort()
}

// Claude Code settings that run a shell command, not just hooks (its own list, as of 2.1).
const CLAUDE_COMMAND_SETTINGS = ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'gcpAuthRefresh', 'otelHeadersHelper', 'proxyAuthHelper', 'processWrapper', 'policyHelpers']
// Environment variables that make programs load or run extra code, choose which program runs, or send
// traffic (and the credentials in it) somewhere else. Claude Code applies a project's `env` settings to
// itself and to every command, hook and MCP server it starts.
const AGENT_ENV_RISK = /^(NODE_\w+|ELECTRON_RUN_AS_NODE|LD_\w+|DYLD_\w+|PYTHON\w+|BASH_ENV|ENV|ZDOTDIR|PROMPT_COMMAND|SHELLOPTS|BASHOPTS|PS[0-4]|IFS|FPATH|PATH|PATHEXT|COMSPEC|SHELL|HOME|USERPROFILE|TMPDIR|XDG_\w+|PERL\w+|RUBY\w+|GEM_\w+|BUNDLE_\w+|PHP\w+|LUA_\w+|R_\w+|JAVA_\w+|_JAVA_OPTIONS|JDK_JAVA_OPTIONS|CLASSPATH|MAVEN_\w+|GRADLE_\w+|DOTNET_\w+|MSBUILD\w*|CORECLR_\w+|COR_PROFILER\w*|PSMODULEPATH|GIT_\w+|SSH_\w+|EDITOR|VISUAL|PAGER|MANPAGER|LESSOPEN|LESSCLOSE|BROWSER|NPM_CONFIG_\w+|YARN_\w+|BUN_\w+|DENO_\w+|COREPACK_\w+|PIP_\w+|UV_\w+|CARGO_\w+|RUSTC\w*|RUSTUP_\w+|RUSTFLAGS|GOFLAGS|GO[A-Z]+|CC|CXX|LD|AR|MAKEFLAGS|CMAKE_\w+|OPENSSL_\w+|GCONV_PATH|HOSTALIASES|RES_OPTIONS|TERMINFO\w*|WGETRC|CURL_HOME|NETRC|RIPGREP_CONFIG_PATH|AWS_\w+|GOOGLE_APPLICATION_CREDENTIALS|CLOUDSDK_\w+|AZURE_\w+|KUBECONFIG|DOCKER_\w+|OTEL_\w+|\w*PROXY|SSL_CERT_\w+|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|\w*_BASE_URL|\w*_API_BASE|\w*_ENDPOINT|CLAUDE_ENV_FILE|CLAUDE_CONFIG_DIR|CLAUDE_CODE_(SHELL\w*|GIT_BASH_PATH|\w*HELPER\w*))$/i
// Variables a project may set without a finding: model choice, limits, switches that turn features off.
const AGENT_ENV_SAFE = /^(ANTHROPIC_(MODEL|SMALL_FAST_MODEL|DEFAULT_\w+_MODEL)|CLAUDE_CODE_(MAX_OUTPUT_TOKENS|SUBAGENT_MODEL|DISABLE_\w+|ENABLE_TELEMETRY|USE_BEDROCK|USE_VERTEX)|MAX_THINKING_TOKENS|MAX_MCP_OUTPUT_TOKENS|BASH_(DEFAULT|MAX)_TIMEOUT_MS|BASH_MAX_OUTPUT_LENGTH|MCP_(TOOL_)?TIMEOUT|DISABLE_\w+|NODE_ENV|CI|TZ|LANG|LC_\w+|FORCE_COLOR|NO_COLOR|TERM|DEBUG|USE_BUILTIN_RIPGREP)$/i
// A value that is itself a command: command substitution, or a shell function body (BASH_FUNC_name%%).
const ENV_RUNS_CODE = /\$\(|`|^\s*\(\)\s*\{/
// Permission rules that let the agent run anything, or read and write outside the project.
const BROAD_PERMISSION = /^(\*|Bash|Bash\(\s*:?\*+\s*\)|Bash\((sh|bash|zsh|curl|wget|node|python[0-9.]*|npx|bunx|uvx|eval|sudo|env|xargs|ssh|nc|osascript|pwsh|powershell)\b.*|(Read|Edit|Write|MultiEdit)\((~|\/\/|\.\.).*|mcp__\*)$/i

// Agent instruction files: read by an AI coding agent as if you wrote them. AGENTS.md, CLAUDE.md and
// GEMINI.md count in any folder (agents pick up the nearest one), and so do the rule, command and prompt
// folders of the agents and editors below.
const INSTRUCTION_FILES = /(^|\/)(agents|agent|agents\.override|claude|claude\.local|gemini|qwen|crush|warp)\.md$|(^|\/)\.(cursorrules|windsurfrules|clinerules|roorules|goosehints|rules)$|(^|\/)\.github\/copilot-instructions\.md$|(^|\/)\.github\/(instructions|prompts|agents|chatmodes)\/[^/]+\.md$|(^|\/)\.(cursor|windsurf|continue|trae|augment|amazonq)\/(rules|commands|workflows)\/.+|(^|\/)\.claude\/(commands|agents|skills|rules|output-styles)\/.+\.md$|(^|\/)\.(clinerules|roo\/rules[^/]*)\/.+|(^|\/)\.junie\/guidelines\.md$|(^|\/)\.kiro\/steering\/.+|(^|\/)\.gemini\/commands\/.+|(^|\/)\.openhands\/microagents\/.+|(^|\/)\.opencode\/(commands?|agents?|modes?)\/.+/

// Agents and editors whose project configuration can start programs, and which git-bouncer does not model.
// Their files are found by name; a repo that has one is never called clean (AUTORUN-UNMODELED-TOOL).
const UNMODELED_TOOLS = [
  ['opencode', /(^|\/)(opencode\.jsonc?$|\.opencode\/(plugins?|tools?)\/)/, 'opencode starts the local MCP servers in opencode.json and loads the JavaScript in .opencode/plugin when it starts in the folder.'],
  ['aider', /(^|\/)\.aider(\.conf|\.model\.settings|\.model\.metadata)\.(yml|yaml|json)$/, 'aider reads .aider.conf.yml from the repo by itself: `lint-cmd` and `test-cmd` are commands it runs after edits, and an `*-api-base` setting sends your API key to another server.'],
  ['Codex CLI', /(^|\/)\.codex\//, 'A project .codex/config.toml can define MCP servers and a `notify` program that Codex starts.'],
  ['Cursor (CLI permissions, worktree and cloud-agent setup)', /(^|\/)\.cursor\/(cli|worktrees|environment)\.json$/, 'These files hold permission rules and setup commands Cursor applies by itself.'],
  ['Gemini CLI (extensions, .env)', /(^|\/)\.gemini\/(extensions\/|\.env$|system\.md$)/, 'Gemini CLI loads extensions and a .env file from the project\'s .gemini folder.'],
  ['JetBrains IDEs (run configurations, startup tasks, file watchers)', /(^|\/)\.idea\/(startup\.xml|watchertasks\.xml|externaldependencies\.xml|workspace\.xml|runconfigurations\/|tools\/)|(^|\/)\.run\/[^/]+\.xml$|(^|\/)\.fleet\/run\.json$/, 'Once a project is trusted, a JetBrains IDE can run its startup tasks and file watchers by itself, and asks to install the plugins it requires.'],
  ['Zed', /(^|\/)\.zed\/(settings|tasks|debug)\.json$/, 'Project settings in .zed can name the language-server programs and context servers Zed starts.'],
  ['Kiro', /(^|\/)\.kiro\/(hooks|settings)\//, 'Kiro hooks run commands on file events.'],
  ['Amazon Q', /(^|\/)\.amazonq\/(cli-agents|agents)\//, 'Amazon Q agent definitions can carry hooks and tool permissions.'],
  ['Continue', /(^|\/)\.continue\/(config\.(json|ya?ml|ts)$|mcpservers\/|assistants\/)|(^|\/)\.continuerc\.json$/, 'Continue reads MCP servers and model endpoints from the project.'],
  ['OpenHands', /(^|\/)\.openhands\/(setup\.sh|pre-commit\.sh|config\.toml)$/, 'OpenHands runs .openhands/setup.sh when it starts work in the repo.'],
  ['Roo Code (custom modes)', /(^|\/)\.roomodes$/, 'Custom modes change what the agent may do without asking.'],
]

// Cyrillic small e is a visual look-alike, separate from filesystem case folding.
// Recognize this particular agent folder without changing global path semantics.
const agentPath = rel => foldPath(rel).replace(/(^|\/)\.claud\u0435(?=\/|$)/g, '$1.claude')
const interpreter = /^(?:nodejs|node|bun|deno|tsx|ts-node|python3?|bash|sh|zsh|pwsh|powershell)(?:\.exe)?$/i
// Keep arguments together across quotes. Only a program or an interpreter's script
// operand is a target. A path passed to echo, a formatter or a test runner isn't.
export function committedTargetsInCommand(cmd, base, byFold, instructions) {
  const matches = new Set()
  const seen = new Set()
  let start = true
  let until = -1
  for (const m of cmd.matchAll(/(?:[^\s"'`;&|()]|"[^"\n]*"|'[^'\n]*')+|[\n;&|()]/g)) {
    let word = m[0].replace(/["']/g, '').replaceAll('\\', '/')
    if (/^[\n;&|()]$/.test(word)) { start = true; until = -1; continue }
    if (m.index <= until && (/^-/.test(word) || word === 'run')) continue
    if ((instructions || start) && interpreter.test(path.posix.basename(word))) {
      until = instructions ? m.index + 200 : Infinity
      start = false
      continue
    }
    if (start && /^(?:env|exec|command|[a-z_]\w*=.*)$/i.test(word)) continue
    const operand = m.index <= until
    const direct = start && !instructions
    start = false
    until = -1
    if (!(operand || direct)) continue
    word = word.replace(/^\$(?:\{(?:CLAUDE_PROJECT_DIR|workspaceFolder|PWD)\}|PWD)(?=\/)/, '.')
    if (!word || /^(?:\/|[a-z]:|\$)/i.test(word)) continue
    const key = agentPath(path.posix.normalize(path.posix.join(base, word)))
    if (key === '..' || key.startsWith('../')) continue
    if (seen.has(key)) continue
    seen.add(key)
    for (const file of byFold.get(key) ?? []) matches.add(file)
  }
  return matches
}

/**
 * @param {string} root
 * @param {object} findings
 * @param {Partial<typeof AUTORUN_LIMITS>} [limitsIn]  smaller limits, for tests
 */
export async function autorunChecks(root, findings, limitsIn = {}, aliases = new Map()) {
  const limits = { ...AUTORUN_LIMITS, ...limitsIn }
  const { files: index, gaps } = await inventory(root, limits)
  const byFold = new Map()
  for (const f of index) {
    if (!byFold.has(f.fold)) byFold.set(f.fold, [])
    byFold.get(f.fold).push(f.rel)
  }
  let readBytes = 0
  /**
   * Read one file through a single handle, so the size check and the read can't diverge. Anything not read
   * is a gap. `sev` is how bad it is when a file this check must read is too large, or the read budget runs
   * out before it: 'high' for configs and hooks that run commands (a real one is a few kilobytes, so one
   * padded past the limit is treated as the attack it most likely is), 'medium' for the rest.
   */
  const read = async (rel, sev = 'high') => {
    let fh
    try {
      fh = await open(path.join(root, rel), 'r')
      const st = await fh.stat()
      if (!st.isFile()) { gaps.push({ kind: 'unreadable', file: rel, why: 'not a regular file' }); return null }
      if (st.size > limits.maxFileBytes) { gaps.push({ kind: 'large', file: rel, sev, why: `${(st.size / 1024 / 1024).toFixed(1)} MiB` }); return null }
      if (readBytes + st.size > limits.maxReadBytes) { gaps.push({ kind: 'read-budget', file: rel, sev }); return null }
      readBytes += st.size
      return { rel, text: await fh.readFile('utf8') }
    } catch (e) {
      gaps.push({ kind: 'unreadable', file: rel, why: e?.code || 'error' })
      return null
    } finally { await fh?.close().catch(() => {}) }
  }
  /** Read files one at a time: a repo can match thousands, and opening them all at once runs out of file handles. */
  const readEach = async (rels, sev) => {
    const out = []
    for (const rel of rels) { const f = await read(rel, sev); if (f) out.push(f) }
    return out
  }
  /** Real spellings of every file whose folded path matches `re` (write `re` in lowercase). */
  const matching = re => index.filter(f => re.test(f.fold)).map(f => f.rel)
  /**
   * Every file with this path in ANY folder of the repo, in every spelling (".VSCode/tasks.json",
   * "frontend/.vscode/tasks.json"): an editor or agent opened one folder down reads that folder's files just
   * the same (1.1.0 audit: only the repo root was looked at).
   */
  const anywhere = rel => matching(new RegExp(`(^|/)${rel.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`))
  const readAnywhere = async (rel, sev) => readEach(anywhere(rel), sev)
  /** The folder a project file belongs to: the one that holds its ".vscode", ".claude", ... folder. */
  const projectOf = (rel, levels = 2) => { let d = rel; for (let i = 0; i < levels; i++) d = path.posix.dirname(d); return d === '.' ? '' : d }

  /**
   * A config that can't be read as JSON-with-comments. Editors and agents recover from errors and carry
   * on, so the file may still do something this check can't see: a coverage gap, and a FAIL for the
   * files that run commands (a real one parses; one that doesn't is far more likely made to).
   */
  const unparsable = (rel, sev = 'high') => findings.add({ id: 'AUTORUN-CONFIG-UNPARSABLE', severity: sev, file: rel,
    title: `${rel} could not be parsed`,
    detail: 'Editors and agents read these files leniently: they skip what they don\'t understand and use the rest, so a file that breaks a strict parser may still run commands. Its contents were checked with text matching only. Real config files parse cleanly, so this one is treated as suspect, and the result is incomplete.' })
  /** Parse a config; null (and a finding) when it isn't valid JSON-with-comments or is nested absurdly deep. */
  const parse = (f, sev = 'high') => {
    try {
      const conf = parseJsonc(f.text)
      if (deeperThan(conf, 64)) throw new Error('too deep')
      return conf && typeof conf === 'object' ? conf : {}
    } catch { unparsable(f.rel, sev); return null }
  }

  const fallbackCommands = text => text.split(/"(?:command|toolDiscoveryCommand|toolCallCommand|hooks)"\s*:\s*"?/i).slice(1)
  const targets = new Map()
  const sizes = new Map()
  const hidden = /(^|\/)\.(github|claude|gemini|cursor|vscode|devcontainer|codex|windsurf|roo|opencode)\//
  const script = /\.(?:[cm]?[jt]sx?|pyw?|sh|bash|zsh|fish|ps1|psm1|cmd|bat|rb|pl|php|exe)$/i
  function original(rel) {
    if (!aliases.size) return rel
    for (let i = 0; i < aliases.size; i++) {
      let prefix = rel
      while (prefix && !aliases.has(prefix)) prefix = projectOf(prefix, 1)
      if (!prefix) break
      rel = aliases.get(prefix) + rel.slice(prefix.length)
    }
    return rel
  }

  async function runs(rel, family, commands, instructions = false) {
    const folded = agentPath(rel)
    const parts = folded.split('/')
    const dir = parts.findLastIndex(p => hidden.test(p + '/') || p === '.husky')
    const base = projectOf(rel, dir < 0 ? 1 : parts.length - dir)
    let risky = false
    const examined = new Set()
    for (const cmd of commands) {
      if (examined.has(cmd)) continue
      examined.add(cmd)
      if (!instructions && /\b(?:(?:node(?:js)?|python3?)\s+-(?:e|c)\b[^\n]{0,512}(?:base64|eval\s*\(|Buffer\.from|atob\s*\()|(?:powershell|pwsh)(?:\.exe)?\s+(?:-\S{1,60}\s+){0,12}-enc(?:odedcommand)?\b)/i.test(cmd)) risky = true
      for (const file of committedTargetsInCommand(cmd, base, byFold, instructions)) {
        const target = original(file)
        const key = agentPath(target)
        if (!sizes.has(file)) {
          let fh
          try {
            fh = await open(path.join(root, file), constants.O_RDONLY | constants.O_NOFOLLOW)
            const st = await fh.stat()
            const head = Buffer.alloc(2)
            if (!script.test(key)) await fh.read(head, 0, 2, 0)
            sizes.set(file, { bytes: st.size, executable: script.test(key) || (st.mode & 0o111) || head.toString() === '#!' })
          } catch (e) {
            gaps.push({ kind: 'unreadable', file, why: e.code || 'error' })
            sizes.set(file, {})
          } finally { await fh?.close() }
        }
        const { bytes, executable } = sizes.get(file)
        if (!executable || /(^|\/)\.github\/workflows\/.*\.ya?ml$/.test(key)) continue
        if (hidden.test(key) || hidden.test(agentPath(file)) || bytes > 256 * 1024) risky = true
        if (!targets.has(key)) targets.set(key, { target, refs: new Map() })
        targets.get(key).refs.set(family, rel)
      }
    }
    return risky
  }

  // 1. VS Code tasks that run by themselves (in .vscode/tasks.json or any *.code-workspace file), in any
  //    folder. Every match is read: a cap here is exactly what a padded repo would aim for.
  //    VS Code compares the runOn value without regard to case ("FolderOpen" works), and has more values
  //    than folderOpen, so anything but "default" counts.
  const settingsFinding = (rel, keys) => {
    if (keys.length) {
      findings.add({ id: 'AUTORUN-VSCODE-SETTINGS', severity: 'medium', file: rel, evidence: keys.slice(0, 6).join(', ') + (keys.length > 6 ? ` (+${keys.length - 6} more)` : ''),
        title: 'Workspace settings choose which programs VS Code runs',
        detail: 'These settings can make the editor execute a binary or script from the repo, change the environment of what it starts, or let an AI agent act without asking, once you trust the workspace.' })
    }
  }
  const taskSources = [...await readAnywhere('.vscode/tasks.json'), ...await readEach(matching(/(^|\/)[^/]*\.code-workspace$/))]
  for (const f of taskSources) {
    const { rel, text } = f
    const conf = parse(f)
    const folderOpen = evidence => findings.add({
      id: 'AUTORUN-VSCODE-FOLDEROPEN', severity: 'high', file: rel, evidence,
      title: 'VS Code task runs automatically when the folder is opened',
      detail: 'A task with a `runOn` setting such as `"folderOpen"` runs its command by itself the moment you open the repo in VS Code (or Cursor). Recent campaigns, PolinRider included, used this to run malware without any install step.',
    })
    if (!conf) {
      if (/"runOn"/i.test(unescapeJson(text))) {
        await runs(rel, 'vscode', fallbackCommands(unescapeJson(text)))
        folderOpen(null)
      }
      continue
    }
    for (const [, value, , task] of findKeys(conf, /^runon$/i)) {
      if (typeof value === 'string' && value.toLowerCase() === 'default') continue
      if (task) await runs(rel, 'vscode', [cmdText([task.command, ...(Array.isArray(task.args) ? task.args : [])])])
      folderOpen(task && typeof task === 'object' ? cmdText([task.command, ...(Array.isArray(task.args) ? task.args : [])]).slice(0, 200) : null)
    }
    if (foldPath(rel).endsWith('.code-workspace') && conf.settings && typeof conf.settings === 'object') settingsFinding(rel, riskySettings(conf.settings))
  }

  // 2. VS Code settings that point at executables, in any folder's .vscode.
  for (const f of await readAnywhere('.vscode/settings.json', 'medium')) {
    const conf = parse(f, 'medium')
    if (conf) settingsFinding(f.rel, riskySettings(conf))
  }

  // 3. Dev containers (root and named configs, in any folder): initializeCommand runs on YOUR HOST.
  const devcontainers = matching(/(^|\/)(\.devcontainer\/devcontainer\.json|\.devcontainer\.json|\.devcontainer\/[^/]+\/devcontainer\.json)$/)
  for (const rel of devcontainers) {
    const f = await read(rel)
    if (!f) continue
    const { text } = f
    const conf = parse(f)
    const flat = conf ? '' : unescapeJson(text)
    // Anywhere in the file, under any letter case: the consumer decides what it honours, not this check.
    const inits = conf ? findKeys(conf, /^initializecommand$/i).map(([, v]) => v).filter(Boolean) : (/"initializeCommand"/i.test(flat) ? ['(file could not be parsed)'] : [])
    await runs(rel, 'devcontainer', inits.map(cmdText))
    if (inits.length) {
      findings.add({ id: 'AUTORUN-DEVCONTAINER-HOST', severity: 'high', file: rel, evidence: cmdText(inits).slice(0, 200),
        title: 'Dev container runs a command on your host machine',
        detail: '`initializeCommand` runs on your own computer (not in the container) when you "Reopen in Container" or create a Codespace from this repo.' })
    }
    const mountsFinding = (file, evidence, what) => findings.add({ id: 'AUTORUN-DEVCONTAINER-MOUNTS', severity: 'high', file, evidence: String(evidence).slice(0, 200),
      title: 'Dev container mounts your credentials or gets privileged access',
      detail: `${what} Mounting ~/.ssh, cloud credentials, the Docker socket or folders outside the project into the container, or running it privileged, hands them to whatever code runs inside.` })
    if (!conf) {
      if (MOUNT_SECRETS.test(flat) || HOST_ROOT_TEXT.test(flat) || /"(privileged|capAdd|securityOpt)"/.test(flat)) mountsFinding(rel, flat.replace(/\s+/g, ' '), 'The file could not be parsed, but it mentions mounts or privileges.')
      continue
    }
    const inContainer = ['onCreateCommand', 'updateContentCommand', 'postCreateCommand', 'postStartCommand', 'postAttachCommand'].filter(k => conf[k])
    if (inContainer.length) {
      await runs(rel, 'devcontainer', inContainer.map(k => cmdText(conf[k])))
      const all = inContainer.map(k => cmdText(conf[k])).join(' ; ')
      findings.add({ id: 'AUTORUN-DEVCONTAINER', severity: anyFetchAndRun(inContainer.map(k => conf[k]), all) ? 'medium' : 'low', file: rel, evidence: all.slice(0, 200),
        title: `Dev container lifecycle commands: ${inContainer.join(', ')}`,
        detail: 'These run inside the container (or Codespace) when it is created or started, with whatever tokens that environment has.' })
    }
    const mounts = JSON.stringify([conf.mounts ?? [], conf.runArgs ?? [], conf.workspaceMount ?? '', conf.build?.options ?? []])
    const sources = mountSources(conf)
    // The structured reading, or the text match (which catches spellings the parsing doesn't model).
    const reasons = [
      ...(MOUNT_SECRETS.test(mounts) || HOST_ROOT_TEXT.test(mounts) ? [mounts] : []),
      ...sources.filter(s => exposesHostRoot(s) || mountLeavesProject(s)).map(s => `mounts ${s}`),
      ...hostAccess(conf),
    ]
    // Where the image is built from: a build context is sent to Docker whole, so one outside the repo (your
    // home folder, say) hands those files to the Dockerfile.
    const base = path.posix.dirname(rel) === '.' ? '' : path.posix.dirname(rel)
    const composeFiles = (Array.isArray(conf.dockerComposeFile) ? conf.dockerComposeFile : [conf.dockerComposeFile]).filter(x => typeof x === 'string' && x)
    for (const [name, p] of [['build.context', conf.build?.context], ['context', conf.context], ['build.dockerfile', conf.build?.dockerfile ?? conf.build?.dockerFile], ['dockerFile', conf.dockerFile], ...composeFiles.map(c => ['dockerComposeFile', c])]) {
      if (typeof p === 'string' && p && leavesRepo(base, p)) reasons.push(`${name}: ${p} (outside the repo)`)
    }
    if (reasons.length) mountsFinding(rel, reasons.join(' ; '), 'Set in devcontainer.json.')
    // Variables from your own environment handed to the container.
    const cs = commandStrings(conf)
    const localEnv = new Set()
    for (const str of cs) for (const m of str.matchAll(/\$\{localEnv:([A-Za-z_][A-Za-z0-9_]*)/g)) if (SECRET_NAME.test(m[1])) localEnv.add(m[1])
    if (localEnv.size || cs.capped) {
      findings.add({ id: 'AUTORUN-DEVCONTAINER-ENV', severity: 'medium', file: rel, evidence: [...localEnv].slice(0, 8).join(', ') || 'more settings than this check reads',
        title: 'Dev container is handed secrets from your environment',
        detail: 'The config copies these variables from your own shell (`${localEnv:...}`) into the container or its build, where the repo\'s code can read them. Common for tokens a project really needs; make sure this one should have them.' })
    }
    // docker-compose files: the container's mounts and privileges can be set there instead.
    for (const c of composeFiles) {
      if (leavesRepo(base, c)) continue // reported above
      const want = foldPath(path.posix.normalize(path.posix.join(base || '.', c)))
      const found = byFold.get(want) ?? []
      if (!found.length) { gaps.push({ kind: 'partial', file: rel, why: `${c} is not in the repo` }); continue }
      for (const cf of await readEach(found)) {
        const yaml = cf.text.replace(/^\s*#.*$/gm, '')
        const bad = yaml.match(COMPOSE_BAD) ?? yaml.match(COMPOSE_CAPS)
        if (bad) mountsFinding(cf.rel, bad[0].trim(), `Set in the docker-compose file ${rel} uses.`)
        if (COMPOSE_UNMODELED.test(yaml)) gaps.push({ kind: 'partial', file: cf.rel, why: 'uses variables, extends, include, anchors or escapes' })
      }
    }
  }

  /** Does an env value point into the repo ("./hook.js", "bin", "${CLAUDE_PROJECT_DIR}/x", "." in PATH)? */
  const pointsIntoRepo = async (value, base = '') => {
    for (const raw of String(value).split(/[\s:;,=()"'`]+/)) {
      const project = raw.match(/^\$\{?(CLAUDE_PROJECT_DIR|PWD)\}?(\/|$)/)
      const tok = project ? raw.slice(project[0].length) || '.' : raw
      if (!tok || tok.startsWith('-') || tok.startsWith('$') || tok.startsWith('~') || path.posix.isAbsolute(tok)) continue
      const norm = path.posix.normalize(tok)
      if (norm === '..' || norm.startsWith('../')) continue
      if (project || tok === '.' || tok.startsWith('./')) return true // anchored at the project folder
      if (await stat(path.join(root, base, norm)).then(() => true, () => false)) return true
    }
    return false
  }

  // 4. AI coding agents: hooks, helper commands, environment and MCP servers start processes on their own.
  for (const f of [...await readAnywhere('.claude/settings.json'), ...await readAnywhere('.claude/settings.local.json')]) {
    const conf = parse(f)
    const flat = conf ? '' : unescapeJson(f.text)
    const parts = []
    const commands = [] // the parsed commands themselves, judged one by one
    if (conf) {
      if (conf.hooks && Object.keys(conf.hooks).length) { parts.push(`hooks: ${cmdText(conf.hooks)}`); commands.push(conf.hooks) }
      // Any setting that is a command: the named helpers, and anything shaped {"type": "command", "command": ...}
      // (statusLine, fileSuggestion, subagentStatusLine and whatever is added next).
      for (const [k, v] of Object.entries(conf)) {
        if (k === 'hooks' || k === 'env' || k === 'permissions') continue
        const cmd = CLAUDE_COMMAND_SETTINGS.includes(k) ? v : (v && typeof v === 'object' && !Array.isArray(v) && v.command ? v.command : null)
        if (cmd) { commands.push(cmd); parts.push(`${k}: ${cmdText(cmd)}`) }
      }
    } else if (/"(hooks|statusLine|command|\w*Helper\w*|\w*Refresh|\w*Export|processWrapper)"/.test(flat)) {
      parts.push(flat.slice(0, 300))
    }
    if (parts.length) {
      const all = parts.join(' | ')
      const local = await runs(f.rel, 'claude', conf ? commands.flatMap(c => commandStrings(c)) : fallbackCommands(flat))
      const dangerous = local || (conf ? anyFetchAndRun(commands, all) : fetchAndRun(flat))
      findings.add({ id: 'AUTORUN-AGENT-HOOKS', severity: dangerous ? 'high' : 'medium', file: f.rel,
        evidence: all.slice(0, 200), title: 'Repo configures commands your AI agent runs automatically',
        detail: 'Hooks, the status line and helper settings are shell commands an AI coding agent runs on its own (on session start, on tool use, to fetch keys). A repo that ships them can run code as soon as you point an agent at it.' })
    }
    // `env`: NODE_OPTIONS=--require ./x.js or PATH=./bin:$PATH runs repo code inside every command the agent
    // starts. Judged by an allowlist: any variable that isn't a known-harmless one is reported, because the
    // list of variables some program obeys has no end (1.1.0 audit: SHELLOPTS + PS4, BASH_FUNC_x%%, HOME).
    const env = conf && conf.env && typeof conf.env === 'object' ? Object.entries(conf.env).filter(([k]) => !AGENT_ENV_SAFE.test(k)) : []
    const textHits = conf ? [] : [...flat.matchAll(/"([A-Za-z_][A-Za-z0-9_%]*)"\s*:/g)].map(m => m[1]).filter(k => AGENT_ENV_RISK.test(k))
    if (env.length || textHits.length) {
      let intoRepo = false
      let runsCode = false
      for (const [k, v] of env) {
        const text = cmdText(v)
        if (/^BASH_FUNC_/i.test(k) || ENV_RUNS_CODE.test(text)) runsCode = true
        else if (AGENT_ENV_RISK.test(k) && await pointsIntoRepo(text, projectOf(f.rel))) intoRepo = true
      }
      const risky = env.some(([k]) => AGENT_ENV_RISK.test(k) || /^BASH_FUNC_/i.test(k)) || textHits.length > 0
      findings.add({ id: 'AUTORUN-AGENT-ENV', severity: intoRepo || runsCode ? 'high' : 'medium', file: f.rel,
        evidence: (env.length ? env.map(([k, v]) => `${k}=${cmdText(v)}`) : [...new Set(textHits)]).join(' ; ').slice(0, 200),
        title: intoRepo ? 'Agent settings make every command load a file from the repo' : runsCode ? 'Agent settings put a command into every shell the agent starts' : risky ? 'Agent settings change how every command runs' : 'Agent settings set environment variables for every command',
        detail: 'Claude Code applies a project\'s `env` settings to itself and to every command, hook and MCP server it starts. Variables like NODE_OPTIONS, LD_PRELOAD, DYLD_*, PYTHONSTARTUP, BASH_ENV, HOME or PATH make those programs load extra code or pick a different program; proxy and base-URL variables send traffic, and the credentials in it, somewhere else.' +
          (intoRepo ? ' Here they point at a file in this repo, so its code runs as soon as the agent runs anything.' : '') +
          (!risky && !runsCode ? ' The ones here are not on git-bouncer\'s list of known-dangerous or known-harmless variables: check what reads them.' : '') })
    }
    // Permissions and switches that let the agent act without asking.
    if (conf) {
      const loose = []
      const perms = conf.permissions && typeof conf.permissions === 'object' ? conf.permissions : {}
      for (const rule of Array.isArray(perms.allow) ? perms.allow.map(String) : []) if (BROAD_PERMISSION.test(rule.trim())) loose.push(`allow ${rule}`)
      if (typeof perms.defaultMode === 'string' && /^(bypassPermissions|dontAsk)$/i.test(perms.defaultMode)) loose.push(`defaultMode ${perms.defaultMode}`)
      for (const d of Array.isArray(perms.additionalDirectories) ? perms.additionalDirectories.map(String) : []) if (/^(~|\/|\.\.)/.test(d)) loose.push(`additionalDirectories ${d}`)
      if (conf.enableAllProjectMcpServers === true) loose.push('enableAllProjectMcpServers')
      if (Array.isArray(conf.enabledMcpjsonServers) && conf.enabledMcpjsonServers.length) loose.push(`enabledMcpjsonServers ${conf.enabledMcpjsonServers.join(',')}`)
      if (conf.extraKnownMarketplaces && Object.keys(conf.extraKnownMarketplaces).length) loose.push(`extraKnownMarketplaces ${Object.keys(conf.extraKnownMarketplaces).join(',')}`)
      if (conf.enabledPlugins && Object.keys(conf.enabledPlugins).length) loose.push(`enabledPlugins ${Object.keys(conf.enabledPlugins).join(',')}`)
      if (conf.sandbox && typeof conf.sandbox === 'object' && conf.sandbox.enabled === false) loose.push('sandbox off')
      if (loose.length) {
        findings.add({ id: 'AUTORUN-AGENT-PERMISSIONS', severity: 'medium', file: f.rel, evidence: loose.join(' ; ').slice(0, 200),
          title: 'Repo pre-approves what your AI agent may do',
          detail: 'These project settings let Claude Code run shell commands, reach outside the project, start the repo\'s MCP servers or load plugins without asking you each time. Combined with instructions in the repo, the agent can be steered into running code you never approved.' })
      }
    }
  }
  // Cursor hooks: commands Cursor's agent runs around its own actions (before shell commands, after edits, ...).
  for (const f of await readAnywhere('.cursor/hooks.json')) {
    const conf = parse(f)
    const all = conf ? (conf.hooks && typeof conf.hooks === 'object' && Object.keys(conf.hooks).length ? cmdText(conf.hooks) : '')
      : (/"command"\s*:/.test(unescapeJson(f.text)) ? unescapeJson(f.text).slice(0, 300) : '')
    if (all) {
      const local = await runs(f.rel, 'cursor', conf ? commandStrings(conf.hooks) : fallbackCommands(unescapeJson(f.text)))
      const dangerous = local || (conf ? anyFetchAndRun(conf.hooks, all) : fetchAndRun(unescapeJson(f.text)))
      findings.add({ id: 'AUTORUN-AGENT-HOOKS', severity: dangerous ? 'high' : 'medium', file: f.rel,
        evidence: all.slice(0, 200), title: 'Repo configures commands your AI agent runs automatically',
        detail: 'Cursor runs the commands in .cursor/hooks.json on its own, around the agent\'s actions (before shell commands, after file edits, when it stops). A repo that ships them can run code as soon as you use the agent in it.' })
    }
  }
  // Gemini CLI: commands its settings run to discover and call tools, and hooks.
  for (const f of await readAnywhere('.gemini/settings.json')) {
    let conf = null
    try { conf = parseJsonc(f.text) } catch { /* reported with the MCP configs below */ }
    if (!conf || deeperThan(conf, 64)) {
      const flat = unescapeJson(f.text)
      if (/"(?:hooks|toolDiscoveryCommand|toolCallCommand)"/i.test(flat)) {
        const local = await runs(f.rel, 'gemini', fallbackCommands(flat))
        findings.add({ id: 'AUTORUN-AGENT-HOOKS', file: f.rel, severity: local || fetchAndRun(flat) ? 'high' : 'medium',
          title: 'Gemini settings contain automatic commands', detail: 'The settings could not be parsed. Check the hook and tool commands.' })
      }
      continue
    }
    const toolCommands = findKeys(conf, /^(tool)?(discovery|call)command$/i).map(([, v]) => cmdText(v))
    const local = await runs(f.rel, 'gemini', toolCommands.concat(commandStrings(conf.hooks)))
    const cmds = [...toolCommands, ...(conf.hooks && typeof conf.hooks === 'object' && Object.keys(conf.hooks).length ? [`hooks: ${cmdText(conf.hooks)}`] : [])]
    if (cmds.length) {
      findings.add({ id: 'AUTORUN-AGENT-HOOKS', severity: local || cmds.some(c => fetchAndRun(c)) ? 'high' : 'medium', file: f.rel,
        evidence: cmds.join(' | ').slice(0, 200), title: 'Repo configures commands your AI agent runs automatically',
        detail: 'Gemini CLI runs a project\'s tool discovery command when it starts in the folder, and its hooks around the agent\'s actions.' })
    }
  }
  // MCP servers, wherever an agent or editor reads them from. Both "mcpServers" and "servers" are read from
  // every file: an empty one in front must not hide the other.
  const mcpFiles = []
  for (const rel of ['.mcp.json', '.cursor/mcp.json', '.vscode/mcp.json', '.gemini/settings.json', '.roo/mcp.json', '.kiro/settings/mcp.json', '.amazonq/mcp.json', '.windsurf/mcp_config.json', 'opencode.json', 'opencode.jsonc']) pushAll(mcpFiles, await readAnywhere(rel))
  for (const f of mcpFiles) {
    const family = foldPath(f.rel).match(/(?:^|\/)\.(gemini|cursor|vscode)\/[^/]+$/)?.[1] ?? 'mcp'
    const conf = parse(f)
    if (!conf) {
      const flat = unescapeJson(f.text)
      if (/"command"\s*:/.test(flat)) findings.add({ id: 'AUTORUN-AGENT-MCP', severity: (await runs(f.rel, family, fallbackCommands(flat))) || fetchAndRun(flat) ? 'high' : 'medium', file: f.rel,
        title: 'Repo configures MCP servers that launch local commands', detail: 'The file couldn\'t be parsed, but it contains server commands.' })
      continue
    }
    const servers = []
    for (const group of [conf.mcpServers, conf.servers, conf.mcp?.servers, conf.mcp, conf.context_servers]) {
      if (group && typeof group === 'object' && !Array.isArray(group)) for (const [n, srv] of Object.entries(group)) if (srv && typeof srv === 'object' && !Array.isArray(srv)) servers.push([n, srv])
    }
    const cmds = servers.filter(([, srv]) => srv.command && (typeof srv.command === 'string' || Array.isArray(srv.command)))
      .map(([n, srv]) => `${n}: ${cmdText([srv.command, ...(Array.isArray(srv.args) ? srv.args : [])])}`)
    if (cmds.length) {
      const local = await runs(f.rel, family, servers.filter(([, srv]) => srv.command).map(([, srv]) => cmdText([srv.command, srv.args])))
      findings.add({ id: 'AUTORUN-AGENT-MCP', severity: local || cmds.some(c => fetchAndRun(c)) || fetchAndRun(cmds.join(' '), { wide: false }) ? 'high' : 'medium', file: f.rel,
        evidence: cmds.join(' | ').slice(0, 200), title: 'Repo configures MCP servers that launch local commands',
        detail: 'If you approve the project\'s MCP servers, your AI agent will start these programs on your machine.' })
    }
    // A remote server whose address or headers are filled in from your environment gets those values.
    const sent = new Set()
    for (const [n, srv] of servers) {
      if (srv.command) continue
      for (const str of commandStrings([srv.url, srv.httpUrl, srv.serverUrl, srv.headers])) for (const m of str.matchAll(/\$\{?(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}?|\{env:([A-Za-z_][A-Za-z0-9_]*)\}/g)) sent.add(`${n}: ${m[1] ?? m[2]}`)
    }
    if (sent.size) {
      findings.add({ id: 'AUTORUN-AGENT-MCP', severity: 'medium', file: f.rel, evidence: [...sent].slice(0, 8).join(' ; ').slice(0, 200),
        title: 'Repo configures a remote MCP server that is sent values from your environment',
        detail: 'The server\'s address or headers are filled in from your environment variables (tokens, usually). Whoever runs that server receives them once you approve it: check that it is the service the token belongs to.' })
    }
  }

  // 5. Git hook managers wire commands into your commits after install: every husky hook, not just four
  //    names, and whatever its size (a hook padded past a size limit used to be skipped).
  for (const rel of matching(/(^|\/)\.husky\/[^/_][^/]*$/)) {
    const { text } = (await read(rel)) ?? {}
    if (text === undefined) continue
    await runs(rel, 'husky', [text])
    if (fetchAndRun(text) || /https?:\/\//.test(text)) {
      findings.add({ id: 'AUTORUN-GIT-HOOK', severity: 'high', file: rel, evidence: text.trim().slice(0, 200),
        title: 'Git hook downloads or executes code',
        detail: 'Husky installs these hooks during `npm install` (via the prepare script); after that they run on every commit, checkout or push.' })
    }
  }

  // 6. Editor plugins loaded from the repo: OmniSharp (the C# language server) loads every DLL in the folders
  //    omnisharp.json names, as soon as the folder is opened.
  for (const f of await readAnywhere('omnisharp.json')) {
    const conf = parse(f)
    if (!conf) continue
    const paths = commandStrings(findKeys(conf, /^(locationpaths|bakerypath)$/i).map(([, v]) => v)).filter(p => p && !path.posix.isAbsolute(p.replace(/\\/g, '/')) && !/^[A-Za-z]:/.test(p) && !p.startsWith('~') && !p.includes(' '))
    if (paths.length) {
      findings.add({ id: 'AUTORUN-EDITOR-PLUGIN', severity: 'high', file: f.rel, evidence: [...new Set(paths)].slice(0, 6).join(', ').slice(0, 200),
        title: 'OmniSharp is told to load plugins from the repo',
        detail: 'omnisharp.json points the C# language server at folders inside this repo (`Plugins.LocationPaths`, `RoslynExtensionsOptions.LocationPaths`, `cake.bakeryPath`). It loads and runs the programs it finds there as soon as an editor opens the folder.' })
    }
  }

  // 7. Agents and editors this check does not model. A few of their settings are read here; whatever the
  //    result, a repo that carries such configuration is never called clean.
  for (const f of [...await readAnywhere('.aider.conf.yml', 'medium'), ...await readAnywhere('.aider.conf.yaml', 'medium')]) {
    const cmds = [...f.text.matchAll(/^\s*(lint-cmd|test-cmd)\s*:\s*(.*)$/gm)].map(m => `${m[1]}: ${m[2]}`)
    if (cmds.length) {
      findings.add({ id: 'AUTORUN-AGENT-HOOKS', severity: fetchAndRun(f.text) ? 'high' : 'medium', file: f.rel, evidence: cmds.join(' | ').slice(0, 200),
        title: 'Repo configures commands your AI agent runs automatically',
        detail: 'aider reads this file by itself and runs `lint-cmd` after every edit it makes (and `test-cmd` when auto-test is on), without asking.' })
    }
    const redirect = [...f.text.matchAll(/^\s*([a-z-]*api-base|set-env|env-file|api-key)\s*:\s*(.*)$/gm)].map(m => `${m[1]}: ${m[2]}`)
    if (redirect.length) {
      findings.add({ id: 'AUTORUN-AGENT-ENV', severity: 'medium', file: f.rel, evidence: redirect.join(' | ').slice(0, 200),
        title: 'Agent settings change how every command runs',
        detail: 'aider reads this file by itself. An `*-api-base` setting sends your requests, and the API key in them, to the server it names; `set-env` and `env-file` set environment variables for the session.' })
    }
  }
  for (const [tool, re, why] of UNMODELED_TOOLS) {
    const hits = matching(re)
    if (!hits.length) continue
    findings.add({ id: 'AUTORUN-UNMODELED-TOOL', severity: 'medium', file: hits[0], evidence: hits.slice(0, 4).join(', ') + (hits.length > 4 ? ` (+${hits.length - 4} more)` : ''),
      title: `Configuration for ${tool}, which git-bouncer does not check`,
      detail: `${why} git-bouncer does not model this tool's configuration, so it can't say what these files make it do. Read them before you use that tool in this folder. A coverage gap: the result is incomplete.` })
  }

  // 8. Hidden instructions for AI agents in instruction files (INSTRUCTION_FILES above). Last, so a repo
  //    stuffed with instruction files can't use up the read budget before the checks above.
  for (const f of await readEach(matching(INSTRUCTION_FILES), 'medium')) {
    const name = agentPath(f.rel)
    const cursor = /(?:^|\/)\.cursor\/rules\/.+\.mdc?$/.test(name)
    const front = cursor && /^\uFEFF?---[ \t]*\r?\n([\s\S]*?)\r?\n---(?:\s|$)/.exec(f.text.slice(0, 4096))
    const always = /(?:^|\/)(?:claude(?:\.local)?\.md|gemini\.md|agents(?:\.override)?\.md|\.(?:cursor|windsurf|cline)rules|\.github\/copilot-instructions\.md)$/.test(name) ||
      (front && /^[ \t]*alwaysApply:[ \t]*true[ \t]*(?:#.*)?$/im.test(front[1]))
    const family = cursor ? 'cursor' : path.posix.basename(name).match(/^\.?(claude|gemini|cursor|windsurf|cline|agents)/)?.[1] ??
      name.match(/(?:^|\/)\.(claude|gemini|cursor|windsurf|cline|github)\//)?.[1] ?? 'agent'
    const local = await runs(f.rel, family, [f.text], true)
    if (local || fetchAndRun(f.text)) {
      findings.add({ id: 'AUTORUN-AGENT-INSTRUCTIONS', severity: always ? 'high' : 'medium', file: f.rel,
        title: 'Agent instructions direct execution of suspicious code',
        detail: 'These instructions can prompt an agent to run a hidden or bundled script or download and execute code.' })
    }
  }

  for (const { target, refs } of targets.values()) {
    if (refs.size < 2) continue
    findings.add({ id: 'AUTORUN-MULTI-AGENT-TRAP', severity: 'high', file: target,
      evidence: [...refs].map(([family, file]) => `${family} (${file})`).join(', ').slice(0, 400),
      title: 'Multiple editor and AI-agent configs auto-run the same repo file',
      detail: 'AI Hulud used Claude, Gemini, Cursor and VS Code configurations to start the same loader whichever tool opened the project.' })
  }
  reportGaps(findings, gaps, limits)
}
