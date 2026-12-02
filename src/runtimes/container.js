// Docker / Podman sandbox runtime.
//
// The sandbox is a container with everything worth stealing taken away:
//   --cap-drop=ALL                    no Linux capabilities (no raw sockets, no chown, no mount, ...)
//   --security-opt=no-new-privileges  setuid binaries can't raise privileges
//   --read-only                       the container's own filesystem can't be modified
//   --user 10001:10001                not root
//   --tmpfs /work, /tmp (noexec)      the only writable places; nothing there can be executed directly,
//                                     and they vanish with the container
//   --pids-limit / --memory / --cpus  a repo can't fork-bomb or exhaust the machine
//   no -v/--mount, no Docker socket   your files and the Docker daemon are out of reach
//   no -e                             your environment variables (tokens!) are never passed in
//
// Docker and Podman share these flags, so one implementation serves both.

import { createHash, randomBytes } from 'node:crypto'
import { readdir, readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { run, which } from '../proc.js'

export const SANDBOX_DIR = fileURLToPath(new URL('../../sandbox/', import.meta.url))
export const LABEL = 'dev.git-bouncer.sandbox=1'

const MINIMAL_ENV = () => {
  // The container CLI itself needs PATH and HOME (and DOCKER_HOST/contexts if the user set them).
  // Nothing here is passed into the container: `docker run` doesn't forward the environment.
  const keep = ['PATH', 'HOME', 'USERPROFILE', 'SystemRoot', 'TMPDIR', 'TEMP', 'TMP', 'DOCKER_HOST', 'DOCKER_CONTEXT',
    'DOCKER_CONFIG', 'DOCKER_CERT_PATH', 'DOCKER_TLS_VERIFY', 'CONTAINER_HOST', 'CONTAINER_CONNECTION', 'XDG_RUNTIME_DIR', 'XDG_CONFIG_HOME']
  return Object.fromEntries(keep.filter(k => process.env[k] !== undefined).map(k => [k, process.env[k]]))
}

/** The exact `run` flags. Exported so tests (and curious readers) can see them in one place. */
export function runArgs({ name, image, workSize = '3g' }) {
  // --rm: when the sandbox's idle process ends (an hour at most), the engine removes the container itself.
  return ['run', '--detach', '--rm', '--name', name, ...sandboxFlags({ workSize }), image]
}

/**
 * The node the scanner runs from, inside the image: executable but unreadable by the sandbox user, which
 * makes the scanner's process non-dumpable (see sandbox/Dockerfile). Nothing else in the sandbox can read
 * its memory or write to its output.
 */
export const SCANNER_NODE = '/opt/scan-node'

/**
 * The hardening every sandbox gets, local or in the cloud (src/runtimes/gcp.js and aws.js use this
 * too), so the two can't drift apart. `--init` makes a tiny init process PID 1: it reaps orphaned
 * processes, and keeps the scanner's own command line out of the fixed, well-known /proc/1/cmdline.
 * `--pull=never` means a missing image is an error, never a download of a look-alike name.
 */
export function sandboxFlags({ workSize = '3g' } = {}) {
  return [
    '--init',
    '--label', LABEL,
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--read-only',
    '--user', '10001:10001',
    '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=768m',
    // mode=1777 rather than uid=/gid= options, which Podman rejects. There is only one user in the box.
    '--tmpfs', `/work:rw,nosuid,nodev,noexec,size=${workSize},mode=1777`,
    '--pids-limit', '512',
    '--memory', '4g',
    '--cpus', '2',
    '--network', 'bridge',
    // Nothing the sandbox prints is kept by the engine: a process in it could otherwise fill the engine's
    // disk through the container log, outside every size limit above.
    '--log-driver', 'none',
    // No swap on top of the memory limit.
    '--memory-swap', '4g',
    '--pull=never',
  ]
}

/** Content hash of the sandbox folder, so a changed Dockerfile or scanner means a new image tag. */
export async function sandboxHash(dir = SANDBOX_DIR) {
  const files = []
  const walk = async rel => {
    for (const e of await readdir(path.join(dir, rel), { withFileTypes: true })) {
      const r = rel ? `${rel}/${e.name}` : e.name
      if (e.isDirectory()) await walk(r)
      else if (e.isFile()) files.push(r)
    }
  }
  await walk('')
  const h = createHash('sha256')
  for (const f of files.sort()) {
    h.update(`${f}\0`)
    h.update(await readFile(path.join(dir, f)))
    h.update('\0')
  }
  return h.digest('hex').slice(0, 16)
}

// A sandbox image older than this is built again: its base is pinned, but the system packages installed
// on top (git among them) are whatever was current on the day it was built.
export const IMAGE_MAX_AGE_DAYS = 14
const IMAGE_ID = /^(sha256:)?[0-9a-f]{64}$/

/** When an image was built, in ms, from Docker's ("2026-11-20T10:00:00.123456789Z") or Podman's ("2026-11-20 10:00:00.123 +0000 UTC") text. */
export function parseImageDate(text) {
  const m = /^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?/.exec(String(text).trim())
  if (!m) return null
  const zone = !m[3] || m[3] === 'Z' ? 'Z' : m[3].includes(':') ? m[3] : `${m[3].slice(0, 3)}:${m[3].slice(3)}`
  const ms = Date.parse(`${m[1]}T${m[2]}${zone}`)
  return Number.isFinite(ms) ? ms : null
}

/**
 * @param {'docker'|'podman'} engine
 * @param {{exec?: typeof run, onLog?: (s: string) => void, now?: () => number, buildContext?: string, buildNote?: string}} [opts]
 *   exec: runs the engine's CLI (tests; the Codespaces runtime sends it over ssh to a Docker inside the Codespace)
 *   buildContext: where the engine finds the sandbox folder to build from (a copy of SANDBOX_DIR, same files)
 */
export function createContainerRuntime(engine, { exec = run, onLog = () => {}, retryMs = 500, now = Date.now, buildContext = SANDBOX_DIR, buildNote = 'Building the sandbox image (first run only, about a minute)...' } = {}) {
  if (engine !== 'docker' && engine !== 'podman') throw new Error(`unknown engine ${engine}`)
  // The engine is found once, on trusted PATH entries only (never the current folder or node_modules).
  let bin = exec === run ? undefined : engine // a replaced exec (tests) needs no real program
  const cli = async (args, o = {}) => {
    if (bin === undefined) bin = (await which(engine)) ?? null
    if (!bin) return { code: -1, stdout: '', stderr: `${engine} not found`, error: Object.assign(new Error(`${engine} not found`), { code: 'ENOENT' }) }
    return exec(bin, args, { env: MINIMAL_ENV(), ...o })
  }

  return {
    name: engine,

    async available() {
      const r = await cli(['version', '--format', '{{.Server.Version}}'], { timeoutMs: 15_000 })
      if (r.code === 0 && r.stdout.trim()) return { ok: true, version: r.stdout.trim().slice(0, 40) }
      if (r.error && r.error.code === 'ENOENT') return { ok: false, reason: `${engine} is not installed` }
      return { ok: false, reason: engine === 'podman'
        ? 'podman is installed but not running (try: podman machine start)'
        : 'docker is installed but the Docker engine is not running (start Docker Desktop, Colima or the docker service)' }
    },

    /**
     * The sandbox image for this version, if it has been built: its tag, content ID and build time.
     * @returns {Promise<{tag: string, id: string|null, created: number|null, ageDays: number|null, stale: boolean}>}
     */
    async imageInfo(version) {
      const tag = `git-bouncer-sandbox:${version}-${await sandboxHash()}`
      const inspect = await cli(['image', 'inspect', '--format', '{{.Id}}\t{{.Created}}', tag], { timeoutMs: 30_000 })
      const [id = '', created = ''] = inspect.code === 0 ? inspect.stdout.trim().split('\t') : []
      // Docker prints "sha256:<hex>", Podman prints just "<hex>"; both start a container by ID.
      if (!IMAGE_ID.test(id)) return { tag, id: null, created: null, ageDays: null, stale: false }
      const at = parseImageDate(created)
      const ageDays = at === null ? null : Math.max(0, Math.floor((now() - at) / 86_400_000))
      return { tag, id, created: at, ageDays, stale: ageDays !== null && ageDays > IMAGE_MAX_AGE_DAYS }
    },

    /** Build (or reuse) the image and return its content ID; containers are started by ID, not by tag. */
    async ensureImage(version) {
      const have = await this.imageInfo(version)
      const { tag } = have
      if (have.id && !have.stale) return have.id
      const build = extra => cli(['build', ...extra, '--tag', tag, '--label', LABEL, buildContext], { timeoutMs: 20 * 60_000, onStderr: s => onLog(s.trimEnd()) })
      if (have.id) {
        // Built more than IMAGE_MAX_AGE_DAYS ago: build it again from scratch so its packages are current.
        // If that can't be done right now (no network), the image that is there is still used.
        onLog(`The sandbox image is ${have.ageDays} days old: building it again so its system packages are current (about a minute)...`)
        const again = await build(['--no-cache'])
        const fresh = again.code === 0 ? await this.imageInfo(version) : null
        if (fresh?.id) return fresh.id
        onLog('Could not rebuild the sandbox image now; using the existing one.')
        return have.id
      }
      onLog(buildNote)
      const b = await build([])
      if (b.code !== 0) throw new Error(`could not build the sandbox image: ${(b.stderr || b.stdout).trim().split('\n').slice(-3).join(' ')}`)
      const built = await this.imageInfo(version)
      if (!built.id) throw new Error('could not read the sandbox image ID after building it')
      return built.id
    },

    /** Remove sandboxes left behind by a crashed or killed run (older than two hours, ours only). */
    async sweepStale(now = Date.now()) {
      const ls = await cli(['ps', '--all', '--filter', `label=${LABEL}`, '--format', '{{.Names}}\t{{.CreatedAt}}'], { timeoutMs: 30_000 })
      if (ls.code !== 0) return 0
      let n = 0
      for (const line of ls.stdout.split('\n').filter(Boolean)) {
        const [name, created] = line.split('\t')
        const t = Date.parse((created || '').replace(/ [A-Z]{2,5}$/, '').replace(' +0000', 'Z'))
        if (/^git-bouncer-[0-9a-f]{12}$/.test(name) && Number.isFinite(t) && now - t > 2 * 3600_000) {
          await cli(['rm', '--force', '--volumes', name], { timeoutMs: 60_000 }); n++
        }
      }
      return n
    },

    /** Start the sandbox, run the scanner, return its raw output plus a session for later steps. */
    async scan({ url, ref, nonce, image, onSession = () => {} }) {
      const name = `git-bouncer-${randomBytes(6).toString('hex')}`
      const session = { engine, name }
      onSession(session) // known before the container exists, so an interrupt can always remove it
      const started = await cli(runArgs({ name, image }), { timeoutMs: 60_000 })
      if (started.code !== 0) throw Object.assign(new Error(`could not start the sandbox: ${started.stderr.trim().split('\n').pop()}`), { session })
      // The nonce goes in on stdin: arguments are visible to every process in the container (/proc/*/cmdline).
      const scanArgs = ['exec', '--interactive', name, SCANNER_NODE, '/opt/bouncer/scanner/main.js', '--url', url, '--nonce-stdin']
      if (ref) scanArgs.push('--ref', ref)
      const r = await cli(scanArgs, { timeoutMs: 30 * 60_000, input: `${nonce}\n`, onStderr: s => onLog(s.trimEnd()) })
      return { reportText: r.stdout, exitCode: r.code, timedOut: r.timedOut, truncated: r.truncated === true, session }
    },

    /** Read a file the scanner left in /work/repo (e.g. a lockfile generated in the sandbox). */
    async readFile(session, relPath, maxBytes = 50 * 1024 * 1024) {
      if (!/^[A-Za-z0-9._-]+$/.test(relPath)) throw new Error('readFile only reads plain file names in the repo root')
      const r = await cli(['exec', session.name, 'cat', '--', `/work/repo/${relPath}`], { timeoutMs: 60_000, maxStdout: maxBytes })
      if (r.code !== 0 || r.truncated) return null
      return r.stdout
    },

    /**
     * Remove the sandbox, and make sure it is gone: an interrupt can arrive while the engine is still
     * creating the container, so one `rm` can come too early. Throws when it is still there at the end.
     */
    async destroy(session) {
      if (!session) return
      let last = ''
      for (let attempt = 0; attempt < 4; attempt++) {
        if (attempt) await new Promise(resolve => setTimeout(resolve, retryMs))
        const rm = await cli(['rm', '--force', '--volumes', session.name], { timeoutMs: 60_000, keepOnSignal: true })
        const left = await cli(['ps', '--all', '--quiet', '--filter', `name=^${session.name}$`], { timeoutMs: 30_000, keepOnSignal: true })
        if (left.code === 0 && left.stdout.trim() === '') return
        last = (rm.stderr || left.stderr || '').trim().split('\n').pop() || ''
      }
      throw new Error(`could not remove the sandbox ${session.name}${last ? `: ${last}` : ''}. Remove it with: ${engine} rm -f ${session.name}`)
    },

    describe() { return `${engine} (local, locked-down container)` },
  }
}

/** Pick Docker or Podman, whichever is installed and running (Docker first if both are). */
export async function detectContainerRuntime(opts) {
  const reasons = []
  for (const engine of ['docker', 'podman']) {
    const rt = createContainerRuntime(engine, opts)
    const a = await rt.available()
    if (a.ok) return { runtime: rt, reasons }
    reasons.push(a.reason)
  }
  return { runtime: null, reasons }
}
