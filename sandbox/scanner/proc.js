// Subprocess helper for the in-sandbox scanner.
//
// Every command is spawned with an argument array (never a shell string), a minimal
// environment, a timeout, and a cap on how much output we keep. Nothing from the scanned
// repository is ever passed as the command itself — only as data arguments after "--".

import { spawn } from 'node:child_process'
import http from 'node:http'
import path from 'node:path'
import { StringDecoder } from 'node:string_decoder'

const MAX_OUTPUT = 32 * 1024 * 1024 // 32 MiB: npm/osv JSON for big trees can be large

// The sandbox's egress proxy (http://<address>:<port>), when the host started one (--proxy). The local
// runtime puts the sandbox on a network with no route out, so everything that goes online goes through it.
let proxyUrl = null
const PROXY_URL = /^http:\/\/(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]):[1-9][0-9]{0,4}$/

/**
 * Send this process's fetch() and every command started with cleanEnv() through the proxy at `url`.
 * Only an IPv4 address and a port: the proxy is reached without DNS, which the sandbox doesn't have.
 */
export function useProxy(url, { setGlobalProxy } = {}) {
  if (!PROXY_URL.test(url) || Number(url.slice(url.lastIndexOf(':') + 1)) > 65535) throw new Error('--proxy takes http://<IPv4 address>:<port>')
  proxyUrl = url
  // Node's own fetch: Node 24 (the sandbox image's) routes it through a proxy with setGlobalProxyFromEnv.
  const set = setGlobalProxy ?? http.setGlobalProxyFromEnv
  if (typeof set !== 'function') throw new Error('this Node.js cannot send fetch() through a proxy (http.setGlobalProxyFromEnv is missing)')
  set({ HTTPS_PROXY: url, HTTP_PROXY: url })
}

/** The proxy settings every tool reads, or none. Kept in one place so git, npm, osv-scanner and Node agree. */
function proxyEnv() {
  if (!proxyUrl) return {}
  return {
    HTTPS_PROXY: proxyUrl, https_proxy: proxyUrl, HTTP_PROXY: proxyUrl, http_proxy: proxyUrl,
    // npm reads its own settings first; its Sigstore look-ups (`npm audit signatures`) read HTTPS_PROXY.
    npm_config_https_proxy: proxyUrl, npm_config_proxy: proxyUrl,
    // Fewer parallel connections than npm's default, so a large install stays well inside the proxy's limit.
    npm_config_maxsockets: '16',
    // Nothing bypasses it (there is no other way out anyway); this also outranks a repo .npmrc's noproxy.
    NO_PROXY: '', no_proxy: '', npm_config_noproxy: '',
  }
}

/** A deliberately small environment: no tokens, no proxies we didn't choose, no user config. */
export function cleanEnv(extra = {}) {
  return {
    // The folder of the node running the scanner comes first, so npm is found wherever Node was
    // installed (in the sandbox image that's /usr/local/bin; in a Codespace it's under nvm).
    PATH: `${path.dirname(process.execPath)}:/usr/local/bin:/usr/bin:/bin`,
    HOME: '/tmp',
    LANG: 'C.UTF-8',
    TMPDIR: '/tmp',
    npm_config_cache: '/tmp/npm-cache',
    npm_config_update_notifier: 'false',
    npm_config_fund: 'false',
    GIT_TERMINAL_PROMPT: '0',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_ALLOW_PROTOCOL: 'https',
    // Give up on a stalled transfer instead of hanging the scan (bytes/second over seconds).
    GIT_HTTP_LOW_SPEED_LIMIT: '1000',
    GIT_HTTP_LOW_SPEED_TIME: '60',
    // The same git hardening as clone.js, but through the environment, so it also applies to the
    // git commands npm runs on its own when a dependency comes from a git repository. With a proxy, git's
    // http.proxy is set here too: a repo can't change it (its .git/config is written by the scanner).
    ...gitConfigEnv(proxyUrl ? [...GIT_ENV_HARDENING, ['http.proxy', proxyUrl]] : GIT_ENV_HARDENING),
    ...proxyEnv(),
    ...extra,
  }
}

const GIT_ENV_HARDENING = [
  ['protocol.allow', 'never'], ['protocol.https.allow', 'always'], ['protocol.file.allow', 'never'],
  ['core.hooksPath', '/dev/null'], ['init.templateDir', ''], ['core.symlinks', 'false'], ['core.fsmonitor', 'false'],
  ['core.protectNTFS', 'true'], ['core.protectHFS', 'true'], ['transfer.fsckObjects', 'true'], ['fetch.fsckObjects', 'true'],
  ['credential.helper', ''], ['submodule.recurse', 'false'], ['filter.lfs.smudge', ''], ['filter.lfs.process', ''], ['filter.lfs.required', 'false'],
]

function gitConfigEnv(pairs) {
  const env = { GIT_CONFIG_COUNT: String(pairs.length) }
  pairs.forEach(([k, v], i) => { env[`GIT_CONFIG_KEY_${i}`] = k; env[`GIT_CONFIG_VALUE_${i}`] = v })
  return env
}

/**
 * Run a command and collect its output.
 * Resolves (never rejects) with { code, stdout, stderr, timedOut, error }. With `raw`, stdout is a Buffer
 * of the exact bytes (for binary-safe parsing), otherwise a string.
 */
export function run(cmd, args, { cwd, env = cleanEnv(), timeoutMs = 10 * 60 * 1000, input, raw = false } = {}) {
  return new Promise(resolve => {
    const chunks = []
    let outBytes = 0
    let stdout = ''
    let stderr = ''
    let truncated = false
    let timedOut = false
    // Output arrives in chunks that can end in the middle of a multi-byte character. A decoder per stream
    // keeps the unfinished bytes for the next chunk; decoding each chunk on its own would turn a file
    // name like "café" in `git ls-files` output into replacement characters.
    const decoders = { out: new StringDecoder('utf8'), err: new StringDecoder('utf8') }
    let child
    try {
      // detached: the child leads its own process group, so a timeout can kill everything it started
      // (npm -> git -> ssh ...), not just the top process.
      child = spawn(cmd, args, { cwd, env, stdio: ['pipe', 'pipe', 'pipe'], shell: false, detached: true })
    } catch (error) {
      resolve({ code: -1, stdout: raw ? Buffer.alloc(0) : '', stderr: String(error), timedOut: false, error })
      return
    }
    const timer = setTimeout(() => {
      timedOut = true
      try { process.kill(-child.pid, 'SIGKILL') } catch { child.kill('SIGKILL') }
    }, timeoutMs)
    const take = (buf, which) => {
      if (which === 'out' && raw) {
        if (outBytes + buf.length > MAX_OUTPUT) { truncated = true; return }
        chunks.push(buf)
        outBytes += buf.length
        return
      }
      const s = decoders[which].write(buf)
      if (which === 'out') {
        if (stdout.length + s.length > MAX_OUTPUT) { truncated = true; return }
        stdout += s
      } else if (stderr.length < 1024 * 1024) {
        stderr += s
      }
    }
    const out = () => (raw ? Buffer.concat(chunks) : stdout)
    child.stdout.on('data', b => take(b, 'out'))
    child.stderr.on('data', b => take(b, 'err'))
    child.on('error', error => {
      clearTimeout(timer)
      resolve({ code: -1, stdout: out(), stderr: stderr + String(error), timedOut, error })
    })
    child.on('close', code => {
      clearTimeout(timer)
      resolve({ code: code ?? -1, stdout: out(), stderr, timedOut, truncated })
    })
    // On timeout, the group is killed; 'close' can still wait on a grandchild holding a pipe, so
    // resolve on 'exit' + timeout as well.
    child.on('exit', () => { if (timedOut) { clearTimeout(timer); resolve({ code: -1, stdout: out(), stderr, timedOut, truncated }) } })
    if (input !== undefined) child.stdin.end(input)
    else child.stdin.end()
  })
}
