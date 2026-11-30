// Host-side subprocess helper.
//
// Same rules as the scanner's helper: argument arrays only (never a shell string), a timeout,
// and a cap on captured output. Callers choose whether output is captured or shown live.

import { spawn } from 'node:child_process'
import { realpathSync } from 'node:fs'
import { stat, access, constants } from 'node:fs/promises'
import { homedir } from 'node:os'
import path from 'node:path'

const WIN = process.platform === 'win32'

// Children that lead their own process group (see run()). The terminal's Ctrl-C only reaches our own
// group, so the signals a terminal or a supervisor sends us are passed on to theirs.
const groups = new Set()
for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  // First in line, so children that a later handler starts (removing the sandbox) are never hit.
  process.prependListener(sig, function forward() {
    for (const child of groups) { try { process.kill(-child.pid, sig) } catch { /* already gone */ } }
    // Nobody else handles this signal: behave as if we had never listened.
    if (process.listenerCount(sig) === 1) { process.removeListener(sig, forward); process.kill(process.pid, sig) }
  })
}

/**
 * SystemRoot comes from the environment, which whoever started git-bouncer can shape. Only a plain
 * drive-letter folder (C:\\Windows) is accepted: absolute, no `..`, no network or relative form.
 * Anything else falls back to the default. (From ChiefGyk3D's pull request #41.)
 */
export function safeSystemRoot(value) {
  const fallback = 'C:\\Windows'
  if (typeof value !== 'string') return fallback
  if (!/^[A-Za-z]:\\[^\\/:*?"<>|]+(?:\\[^\\/:*?"<>|]+)*\\?$/.test(value)) return fallback
  if (!path.win32.isAbsolute(value) || value.split('\\').some(seg => seg === '..' || seg === '.')) return fallback
  return value
}

/**
 * Windows: kill the child's whole tree with the system's own taskkill, started by absolute path and from
 * the System32 folder, so a taskkill.exe planted in the current folder (which can be the scanned repo) or
 * on PATH is never run. spawn and env can be replaced for the test.
 */
export function killWindowsTree(child, { spawnFn = spawn, env = process.env } = {}) {
  const system32 = path.win32.join(safeSystemRoot(env.SystemRoot), 'System32')
  const fallback = () => { try { child.kill('SIGKILL') } catch { /* already gone */ } }
  try {
    spawnFn(path.win32.join(system32, 'taskkill.exe'), ['/T', '/F', '/PID', String(child.pid)], { cwd: system32, shell: false, windowsHide: true, stdio: 'ignore' })
      .on('error', fallback)
  } catch { fallback() }
}

/** Stop a child and everything it started. */
function killTree(child, grouped) {
  if (WIN && child.pid) { killWindowsTree(child); return }
  if (grouped) { try { process.kill(-child.pid, 'SIGKILL'); return } catch { /* fall through */ } }
  try { child.kill('SIGKILL') } catch { /* already gone */ }
}

/**
 * @param {string} cmd
 * @param {string[]} args
 * @param {{cwd?: string, env?: object, timeoutMs?: number, input?: string|Buffer, maxStdout?: number,
 *          onStderr?: (chunk: string) => void, inherit?: boolean, graceMs?: number}} [opts]
 *   inherit: connect the child to this terminal (used for installs the user asked for)
 *   graceMs: how long after a timeout kill to wait for the child before giving up on it
 *   keepOnSignal: a Ctrl-C or kill sent to git-bouncer is not passed on to this child (cleanup must finish)
 * @returns {Promise<{code: number, signal: string|null, stdout: string, stderr: string, timedOut: boolean, truncated: boolean, error?: Error}>}
 *   signal: set when the child was stopped by a signal (Ctrl-C, kill); code is then -1
 *
 * The timeout is a hard bound. On POSIX the child leads its own process group, so the timeout kills
 * everything it started (git -> a remote helper, a container CLI -> its plugins), not just the top
 * process. And the promise settles soon after the kill even if some survivor still holds a pipe open.
 */
export function run(cmd, args, { cwd, env = process.env, timeoutMs = 120_000, input, maxStdout = 64 * 1024 * 1024, onStderr, inherit = false, graceMs = 2_000, keepOnSignal = false } = {}) {
  return new Promise(resolve => {
    let stdout = ''
    let stderr = ''
    let truncated = false
    let timedOut = false
    let settled = false
    let child
    // A child attached to this terminal stays in our group: it needs the terminal, and gets its Ctrl-C.
    const grouped = !WIN && !inherit
    try {
      child = spawn(cmd, args, { cwd, env, shell: false, windowsHide: true, detached: grouped, stdio: inherit ? 'inherit' : ['pipe', 'pipe', 'pipe'] })
    } catch (error) {
      resolve({ code: -1, signal: null, stdout: '', stderr: String(error), timedOut: false, truncated: false, error })
      return
    }
    if (grouped && child.pid && !keepOnSignal) groups.add(child)
    let grace
    const settle = result => {
      if (settled) return
      settled = true
      clearTimeout(timer); clearTimeout(grace)
      groups.delete(child)
      resolve(result)
    }
    const giveUp = () => {
      // Whatever still holds the pipes must not keep us (or the event loop) waiting.
      for (const stream of [child.stdin, child.stdout, child.stderr]) { try { stream?.destroy() } catch { /* closed */ } }
      settle({ code: -1, signal: 'SIGKILL', stdout, stderr, timedOut, truncated })
    }
    const timer = setTimeout(() => {
      timedOut = true
      killTree(child, grouped)
      grace = setTimeout(giveUp, graceMs)
    }, timeoutMs)
    if (!inherit) {
      child.stdout.on('data', b => {
        // Once over the cap, nothing more is kept: the result is a cut-off beginning, never a text with a
        // hole in it (a small later chunk used to be appended after a dropped large one).
        if (truncated) return
        if (stdout.length + b.length > maxStdout) { truncated = true; return }
        stdout += b.toString('utf8')
      })
      child.stderr.on('data', b => {
        const s = b.toString('utf8')
        if (stderr.length < 256 * 1024) stderr += s
        if (onStderr) onStderr(s)
      })
      child.stdin.on('error', () => {}) // the child may exit before reading its input
      if (input !== undefined) child.stdin.end(input)
      else child.stdin.end()
    }
    child.on('error', error => settle({ code: -1, signal: null, stdout, stderr: stderr + String(error), timedOut, truncated, error }))
    child.on('close', (code, signal) => settle({ code: code ?? -1, signal: signal ?? null, stdout, stderr, timedOut, truncated }))
  })
}

/**
 * The PATH folders a program may be started from. A folder is skipped when the repository you're
 * about to check could have put it there:
 *  - relative entries ("", ".", "bin"), which mean "the current folder";
 *  - absolute entries inside the current folder. npx, `npm run`, direnv and activated virtualenvs
 *    add these (/path/to/take-home/node_modules/.bin), and that folder may be the untrusted repo.
 *    Exception: when the current folder is your home folder or above it (/, /home), every tool you
 *    installed lives "inside" it, and those folders aren't a repo someone sent you;
 *  - any entry with a node_modules segment: those hold programs that packages installed;
 *  - on Windows, anything but a drive path (C:\Tools) or a network path (\\server\share).
 *    "\Tools" looks absolute, but it means "\Tools on whatever drive the current folder is on",
 *    which may be a USB stick or a mounted disk image.
 * @param {Record<string, string|undefined>} [env]
 * @param {{cwd?: string, home?: string, platform?: string}} [opts]
 * @returns {string[]}
 */
export function trustedPathDirs(env = process.env, { cwd = process.cwd(), home = homedir(), platform = process.platform } = {}) {
  const win = platform === 'win32'
  const p = win ? path.win32 : path.posix
  const fold = s => (win || platform === 'darwin' ? s.toLowerCase() : s) // case-insensitive filesystems
  const real = d => { try { return realpathSync.native(d) } catch { return p.resolve(d) } }
  const inside = (child, parent) => {
    const rel = p.relative(fold(parent), fold(child))
    return rel === '' || (rel !== '..' && !rel.startsWith(`..${p.sep}`) && !p.isAbsolute(rel))
  }
  const here = real(cwd)
  const guardCwd = !inside(real(home), here)
  const value = (win ? env.PATH ?? env.Path ?? env.path : env.PATH) ?? ''
  return value.split(win ? ';' : ':')
    .map(d => (win ? d.replace(/^"(.*)"$/, '$1') : d))
    .filter(d => {
      if (win ? !/^(?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)/.test(d) : !d.startsWith('/')) return false
      if (d.split(/[\\/]+/).some(segment => fold(segment) === 'node_modules')) return false
      if (guardCwd && inside(real(d), here)) return false
      return true
    })
}

/**
 * Find a program on PATH, in trusted folders only (see trustedPathDirs). A freshly cloned repo
 * must never be able to supply its own `git`, `npm` or `brew`.
 * @param {string} cmd
 * @param {Record<string, string|undefined>} [env]
 * @param {{cwd?: string, home?: string, exts?: string[]}} [opts]
 *   exts: Windows file extensions to try (default: PATHEXT). Pass ['.EXE', '.COM'] for a program
 *   that must start without a shell.
 * @returns {Promise<string|null>} absolute path
 */
export async function which(cmd, env = process.env, { cwd, home, exts } = {}) {
  const dirs = trustedPathDirs(env, { cwd, home })
  const tryExts = process.platform === 'win32' ? (exts ?? (env.PATHEXT || '.EXE;.CMD;.BAT;.COM').split(';').filter(Boolean)) : ['']
  for (const d of dirs) {
    for (const e of tryExts) {
      const p = path.join(d, cmd + e)
      try {
        const st = await stat(p)
        if (!st.isFile()) continue
        if (process.platform !== 'win32') await access(p, constants.X_OK)
        return p
      } catch { /* keep looking */ }
    }
  }
  return null
}

/** Is `cmd` installed on a trusted PATH entry, and does `<cmd> --version` run? */
export async function has(cmd) {
  const bin = await which(cmd)
  if (!bin) return false
  const r = await run(bin, ['--version'], { timeoutMs: 10_000 })
  return r.code === 0
}
