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
//   its own internal network          no route out: not to this machine, the LAN, a cloud metadata
//                                     server or the internet. The one thing it can reach is an egress
//                                     proxy (sandbox/proxy/proxy.js) in a second locked-down container,
//                                     which tunnels HTTPS to an allowlist of hosts and nothing else.
//
// Docker and Podman share these flags, so one implementation serves both.

import { createHash, randomBytes } from 'node:crypto'
import { readdir, readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { run, which } from '../proc.js'
import { PROXY_PORT, REFUSALS } from '../../sandbox/proxy/proxy.js'

export const SANDBOX_DIR = fileURLToPath(new URL('../../sandbox/', import.meta.url))
export const LABEL = 'dev.git-bouncer.sandbox=1'

/** Hardening shared by the sandbox and its egress proxy (see the top of this file). */
const HARDENING = Object.freeze([
  '--init',
  '--label', LABEL,
  '--cap-drop=ALL',
  '--security-opt=no-new-privileges',
  '--read-only',
  '--user', '10001:10001',
])
const PROXY_LOG = '/tmp/egress.log'
// Sessions whose startSandbox() is still running, with the engine command in flight (see destroy()).
const starting = new WeakMap()
const lastLine = text => String(text ?? '').trim().split('\n').pop()?.slice(0, 300) ?? ''

/** What to type to remove a sandbox, its proxy (while there is one) and its network. */
function removeCommand(engine, s) {
  const steps = [`${engine} rm -f ${[s.name, ...(s.proxy ? [s.proxy] : [])].join(' ')}`]
  if (s.network) steps.push(`${engine} network rm ${s.network}`)
  return steps.join(', then ')
}

/**
 * Hosts the sandbox reaches through its proxy, besides the git host of the repo being scanned. Each is
 * there for one check; anything else is refused. "*.x" is any name under x.
 */
export const EGRESS_HOSTS = Object.freeze([
  'registry.npmjs.org', // npm ci / install, `npm audit signatures`, install-script look-ups (checks/deps.js)
  'tuf-repo-cdn.sigstore.dev', // `npm audit signatures`: Sigstore's trusted root, to verify provenance attestations
  'api.osv.dev', // osv-scanner's vulnerability and malware look-ups
  'nuget.org', '*.nuget.org', // the .NET checks (checks/dotnet.js): service index, packages, search; nuget.org only
])

/** The proxy's allowlist for a scan of `url`: its git host, then EGRESS_HOSTS. */
export function egressAllowlist(url) {
  const host = new URL(url).hostname.toLowerCase()
  const modelHosts = host === 'huggingface.co' ? ['*.huggingface.co', '*.hf.co'] : []
  return [...new Set([host, ...modelHosts, ...EGRESS_HOSTS])]
}

// Names of everything one scan creates. The suffixes are how the stale sweep finds proxies and networks.
const SESSION_NAME = /^git-bouncer-[0-9a-f]{12}$/
const PROXY_NAME = /^git-bouncer-[0-9a-f]{12}-proxy$/
const NETWORK_NAME = /^git-bouncer-[0-9a-f]{12}-net$/
const DOCKER_ISOLATED = 'com.docker.network.bridge.gateway_mode_ipv4=isolated' // Docker 28+
const DOCKER_NO_BRIDGE_ADDRESS = 'com.docker.network.bridge.inhibit_ipv4=true' // older Docker
// The sandbox's DNS server: an address reserved for documentation (RFC 5737), so even an engine that
// forwarded a query from an internal network would send it nowhere. Nothing in the sandbox needs DNS:
// the proxy is reached by its address and resolves names itself.
export const SANDBOX_DNS = '192.0.2.1'

/**
 * `network create` for one scan's network: internal (no route out), and with no address of this machine
 * on it. Docker gives an internal network's bridge an address (its "gateway") by default, and that address
 * IS this machine: services listening on all interfaces answer there. "isolated" (Docker 28+) or
 * inhibit_ipv4 (before) leaves the bridge without one. Podman: no DNS server on the network either.
 */
export function networkCreateArgs(engine, network, { legacy = false } = {}) {
  const common = ['network', 'create', '--internal', '--label', LABEL]
  if (engine === 'podman') return [...common, '--disable-dns', network]
  return [...common, '--ipv6=false', '--opt', legacy ? DOCKER_NO_BRIDGE_ADDRESS : DOCKER_ISOLATED, network]
}

/**
 * What `network inspect` must show before anything joins the network. Docker: internal, no IPv6, and no
 * gateway address. Podman: internal, no IPv6, no DNS. Podman always gives the bridge a gateway address;
 * see "Network egress" in THREAT_MODEL.md for what that leaves open under rootful Podman.
 */
export const NETWORK_INSPECT_FORMAT = {
  docker: '{{.Internal}} {{.EnableIPv6}} {{json .IPAM.Config}}',
  podman: '{{.Internal}} {{.IPv6Enabled}} {{.DNSEnabled}}',
}
export function networkIsIsolated(engine, text) {
  const t = String(text).trim()
  if (engine === 'podman') return t === 'true false false'
  const m = /^true false (\[.*\])$/.exec(t)
  if (!m) return false
  let config
  try { config = JSON.parse(m[1]) } catch { return false }
  return Array.isArray(config) && config.length > 0 && config.every(c => c && typeof c === 'object' && !c.Gateway)
}

/**
 * `run` flags for the egress proxy: the sandbox's hardening, a much smaller allowance, the engine's default
 * network for its own way out, and the allowlist as arguments. It is joined to the sandbox's network after
 * it starts. On Docker, host.docker.internal is named for it so the proxy knows that address and refuses it
 * on every platform (Docker Desktop resolves it anyway, Linux engines only with this).
 */
export function proxyRunArgs({ name, image, allow, engine = 'docker' }) {
  return ['run', '--detach', '--rm', '--name', name, ...HARDENING,
    '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=16m',
    '--pids-limit', '64', '--memory', '256m', '--memory-swap', '256m', '--cpus', '1',
    '--network', 'bridge', ...(engine === 'docker' ? ['--add-host', 'host.docker.internal:host-gateway'] : []),
    '--log-driver', 'none', '--pull=never',
    image, 'node', '/opt/bouncer/proxy/proxy.js', '--port', String(PROXY_PORT), '--log', PROXY_LOG, ...allow.flatMap(h => ['--allow', h])]
}

/** The proxy's log: hosts it tunnelled to, and refusals as {reason, target} (target sanitized by the proxy). */
export function parseEgressLog(text) {
  const out = { ready: false, allowed: [], refused: [], limited: false }
  const token = s => /^[A-Za-z0-9._:=?-]{1,110}$/.test(s ?? '')
  for (const line of String(text).split('\n')) {
    const f = line.split(' ')
    if (f[0] !== 'git-bouncer-proxy') continue
    if (f[1] === 'listening' && f.length === 3) out.ready = true
    else if (f[1] === 'log-limit' && f.length === 2) out.limited = true
    else if (f[1] === 'allowed' && f.length === 3 && token(f[2])) out.allowed.push(f[2])
    else if (f[1] === 'refused' && f.length === 4 && REFUSALS.includes(f[2]) && token(f[3])) out.refused.push({ reason: f[2], target: f[3] })
  }
  return out
}

const MINIMAL_ENV = () => {
  // The container CLI itself needs PATH and HOME (and DOCKER_HOST/contexts if the user set them).
  // Nothing here is passed into the container: `docker run` doesn't forward the environment.
  const keep = ['PATH', 'HOME', 'USERPROFILE', 'SystemRoot', 'TMPDIR', 'TEMP', 'TMP', 'DOCKER_HOST', 'DOCKER_CONTEXT',
    'DOCKER_CONFIG', 'DOCKER_CERT_PATH', 'DOCKER_TLS_VERIFY', 'CONTAINER_HOST', 'CONTAINER_CONNECTION', 'XDG_RUNTIME_DIR', 'XDG_CONFIG_HOME']
  return Object.fromEntries(keep.filter(k => process.env[k] !== undefined).map(k => [k, process.env[k]]))
}

/**
 * The exact `run` flags. Exported so tests (and curious readers) can see them in one place. A local scan
 * always passes its own internal `network`; without one the sandbox is on the engine's default network.
 */
export function runArgs({ name, image, workSize = '3g', network }) {
  // --rm: when the sandbox's idle process ends (an hour at most), the engine removes the container itself.
  return ['run', '--detach', '--rm', '--name', name, ...sandboxFlags({ workSize, network }), image]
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
export function sandboxFlags({ workSize = '3g', network } = {}) {
  return [
    ...HARDENING,
    '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=768m',
    // mode=1777 rather than uid=/gid= options, which Podman rejects. There is only one user in the box.
    '--tmpfs', `/work:rw,nosuid,nodev,noexec,size=${workSize},mode=1777`,
    '--pids-limit', '512',
    '--memory', '4g',
    '--cpus', '2',
    // A local scan's own internal network (see networkCreateArgs), with a DNS server that isn't there. The
    // cloud runtimes keep the default network and their metadata canary (docs/cloud.md).
    ...(network ? ['--network', network, '--dns', SANDBOX_DNS] : ['--network', 'bridge']),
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
 * @param {{exec?: typeof run, onLog?: (s: string) => void, now?: () => number, retryMs?: number, pollMs?: number, buildContext?: string, buildNote?: string}} [opts]
 *   exec: runs the engine's CLI (tests; the Codespaces runtime sends it over ssh to a Docker inside the Codespace)
 *   buildContext: where the engine finds the sandbox folder to build from (a copy of SANDBOX_DIR, same files)
 */
export function createContainerRuntime(engine, { exec = run, onLog = () => {}, retryMs = 500, pollMs = 250, now = Date.now, buildContext = SANDBOX_DIR, buildNote = 'Building the sandbox image (first run only, about a minute)...' } = {}) {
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
      if (r.code === 0 && r.stdout.trim()) {
        // Podman run as root gives every network's bridge an address on this machine and doesn't filter traffic
        // to it, so the sandbox could reach this machine's own services (THREAT_MODEL.md, "Network egress").
        // Only rootless Podman is used; when Podman can't say which it is, it isn't used either.
        if (engine === 'podman') {
          const info = await cli(['info', '--format', '{{.Host.Security.Rootless}}'], { timeoutMs: 30_000 })
          const rootless = info.code === 0 ? info.stdout.trim() : ''
          if (rootless !== 'true') {
            return { ok: false, reason: rootless === 'false'
              ? 'podman runs as root here, and then the sandbox could reach services on this machine; use rootless Podman (the default) or Docker'
              : 'podman did not say whether it runs rootless, so it is not used (git-bouncer only uses rootless Podman)' }
          }
        }
        return { ok: true, version: r.stdout.trim().slice(0, 40) }
      }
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

    /**
     * Remove sandboxes, proxies and networks left behind by a crashed or killed run (older than two hours,
     * ours only). A network that still has a container on it is not removed (the engine refuses).
     */
    async sweepStale(now = Date.now()) {
      const old = created => { const t = parseImageDate(created); return t !== null && now - t > 2 * 3600_000 }
      let n = 0
      const ls = await cli(['ps', '--all', '--filter', `label=${LABEL}`, '--format', '{{.Names}}\t{{.CreatedAt}}'], { timeoutMs: 30_000 })
      for (const line of ls.code === 0 ? ls.stdout.split('\n').filter(Boolean) : []) {
        const [name, created] = line.split('\t')
        if ((SESSION_NAME.test(name) || PROXY_NAME.test(name)) && old(created)) {
          await cli(['rm', '--force', '--volumes', name], { timeoutMs: 60_000 }); n++
        }
      }
      const nets = await cli(['network', 'ls', '--filter', `label=${LABEL}`, '--format', `{{.Name}}\t{{.${engine === 'podman' ? 'Created' : 'CreatedAt'}}}`], { timeoutMs: 30_000 })
      for (const line of nets.code === 0 ? nets.stdout.split('\n').filter(Boolean) : []) {
        const [name, created] = line.split('\t')
        if (NETWORK_NAME.test(name) && old(created) && (await cli(['network', 'rm', name], { timeoutMs: 60_000 })).code === 0) n++
      }
      return n
    },

    /**
     * Create an isolated network (see networkCreateArgs) and check it with `network inspect` before
     * anything joins it. Throws, and leaves nothing behind, when the engine can't make one.
     */
    async createNetwork(network, call = cli) {
      const attempt = async legacy => {
        const c = await call(networkCreateArgs(engine, network, { legacy }), { timeoutMs: 60_000 })
        if (c.code !== 0) return lastLine(c.stderr) || `${engine} network create failed`
        const i = await call(['network', 'inspect', '--format', NETWORK_INSPECT_FORMAT[engine], network], { timeoutMs: 30_000 })
        if (i.code === 0 && networkIsIsolated(engine, i.stdout)) return null
        await cli(['network', 'rm', network], { timeoutMs: 60_000, keepOnSignal: true })
        return engine === 'docker' ? 'the network still had an address of this machine on it, or IPv6' : 'the network still had DNS or IPv6'
      }
      let why = await attempt(false)
      if (why && engine === 'docker') why = await attempt(true)
      if (why) {
        throw new Error(`could not create an isolated network for the sandbox (${why}). git-bouncer does not scan without one${engine === 'docker' ? '; Docker 28 or later can make one' : ''}`)
      }
    },

    /**
     * Start one scan's sandbox: its own isolated network, the egress proxy for `url` (on that network and
     * the default one), then the sandbox container on that network only. Fails closed: if any part can't
     * be set up, this throws and the scan does not run (there is no fallback to the default network).
     * The session (handed to onSession before anything exists, so an interrupt can always clean up) names
     * all three, and `proxyUrl` is how the sandbox reaches the proxy.
     */
    async startSandbox({ url, image, onSession = () => {} }) {
      const name = `git-bouncer-${randomBytes(6).toString('hex')}`
      const session = { engine, name, proxy: `${name}-proxy`, network: `${name}-net`, proxyUrl: null }
      // Each step runs to its end even on Ctrl-C (an interrupted `run` can still create its container in the
      // engine after the CLI is gone), and destroy() waits for the step in flight, then stops the rest.
      const state = { stopped: false, pending: null }
      starting.set(session, state)
      onSession(session)
      const fail = (what, r) => Object.assign(new Error(`${what}${r ? `: ${lastLine(r.stderr) || `exit code ${r.code}`}` : ''}`), { session })
      const step = async (args, opts) => {
        if (state.stopped) throw fail('stopped: the sandbox is being removed')
        state.pending = cli(args, { ...opts, keepOnSignal: true })
        try { return await state.pending } finally { state.pending = null }
      }
      try {
        try {
          await this.createNetwork(session.network, step)
        } catch (e) { throw Object.assign(e, { session }) }
        const proxy = await step(proxyRunArgs({ name: session.proxy, image, allow: egressAllowlist(url), engine }), { timeoutMs: 60_000 })
        if (proxy.code !== 0) throw fail('could not start the sandbox\'s network proxy', proxy)
        const joined = await step(['network', 'connect', session.network, session.proxy], { timeoutMs: 60_000 })
        if (joined.code !== 0) throw fail('could not connect the network proxy to the sandbox\'s network', joined)
        const insp = await step(['inspect', '--format', '{{json .NetworkSettings.Networks}}', session.proxy], { timeoutMs: 30_000 })
        let ip = null
        try { ip = JSON.parse(insp.stdout)?.[session.network]?.IPAddress ?? null } catch { ip = null }
        if (typeof ip !== 'string' || !/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(ip)) throw fail('could not read the network proxy\'s address')
        // The proxy writes "listening" to its log once it accepts connections. Nothing else can write there.
        let ready = false
        for (let i = 0; i < 40 && !ready; i++) {
          if (i) await new Promise(resolve => setTimeout(resolve, pollMs))
          const log = await step(['exec', session.proxy, 'cat', PROXY_LOG], { timeoutMs: 15_000, maxStdout: 256 * 1024 })
          ready = log.code === 0 && parseEgressLog(log.stdout).ready
        }
        if (!ready) throw fail('the sandbox\'s network proxy did not start')
        session.proxyUrl = `http://${ip}:${PROXY_PORT}`
        const started = await step(runArgs({ name, image, network: session.network }), { timeoutMs: 60_000 })
        if (started.code !== 0) throw fail('could not start the sandbox', started)
        return session
      } finally { starting.delete(session) }
    },

    /**
     * Read the proxy's log and remove the proxy. After the scanner has run, the sandbox needs no network
     * (later steps only read files from it), so a sandbox kept with --keep has none at all.
     * @returns {Promise<ReturnType<typeof parseEgressLog> | null>}
     */
    async closeEgress(session) {
      if (!session?.proxy) return null
      const log = await cli(['exec', session.proxy, 'cat', PROXY_LOG], { timeoutMs: 30_000, maxStdout: 256 * 1024, keepOnSignal: true })
      const rm = await cli(['rm', '--force', session.proxy], { timeoutMs: 60_000, keepOnSignal: true })
      if (rm.code === 0) session.proxy = null // gone: nothing left to remove or to mention
      return log.code === 0 ? parseEgressLog(log.stdout) : null
    },

    /** Start the sandbox, run the scanner, return its raw output plus a session for later steps. */
    async scan({ url, ref, nonce, image, onSession = () => {} }) {
      const session = await this.startSandbox({ url, image, onSession })
      // The nonce goes in on stdin: arguments are visible to every process in the container (/proc/*/cmdline).
      // The proxy's address is not a secret, and it comes from here, never from the repo.
      const scanArgs = ['exec', '--interactive', session.name, SCANNER_NODE, '/opt/bouncer/scanner/main.js', '--url', url, '--proxy', session.proxyUrl, '--nonce-stdin']
      if (ref) scanArgs.push('--ref', ref)
      let r
      let egress = null
      try {
        r = await cli(scanArgs, { timeoutMs: 30 * 60_000, input: `${nonce}\n`, onStderr: s => onLog(s.trimEnd()) })
      } finally {
        egress = await this.closeEgress(session).catch(() => null)
      }
      return { reportText: r.stdout, exitCode: r.code, timedOut: r.timedOut, truncated: r.truncated === true, session, egress }
    },

    /**
     * Whether this engine can make the sandbox's isolated network right now: creates one, checks it, and
     * removes it again. Nothing is started. For `bouncer doctor`.
     * @returns {Promise<{ok: true, rootful: boolean} | {ok: false, reason: string}>}
     */
    async egressCheck() {
      const network = `git-bouncer-${randomBytes(6).toString('hex')}-net`
      try {
        await this.createNetwork(network)
      } catch (e) {
        return { ok: false, reason: String(e?.message ?? e) }
      } finally {
        await cli(['network', 'rm', network], { timeoutMs: 60_000 })
      }
      const info = engine === 'podman' ? await cli(['info', '--format', '{{.Host.Security.Rootless}}'], { timeoutMs: 30_000 }) : null
      return { ok: true, rootful: info !== null && info.code === 0 && info.stdout.trim() === 'false' }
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
      // Still being set up (an interrupt during startSandbox): let the step in flight finish, stop the rest.
      const state = starting.get(session)
      if (state) {
        state.stopped = true
        if (state.pending) await Promise.race([state.pending.catch(() => {}), new Promise(resolve => setTimeout(resolve, 90_000).unref())])
      }
      const containers = [session.name, ...(session.proxy ? [session.proxy] : [])]
      const opts = { timeoutMs: 60_000, keepOnSignal: true }
      let last = ''
      for (let attempt = 0; attempt < 4; attempt++) {
        if (attempt) await new Promise(resolve => setTimeout(resolve, retryMs))
        const rm = await cli(['rm', '--force', '--volumes', ...containers], opts)
        const left = await cli(['ps', '--all', '--quiet', ...containers.flatMap(c => ['--filter', `name=^${c}$`])], opts)
        const containersGone = left.code === 0 && left.stdout.trim() === ''
        last = lastLine(rm.stderr || left.stderr)
        if (!containersGone) continue
        if (!session.network) return
        // The network goes last: the engine refuses to remove one that a container is still on.
        const nrm = await cli(['network', 'rm', session.network], opts)
        const still = await cli(['network', 'inspect', '--format', '{{.Name}}', session.network], opts)
        if (still.code !== 0) return
        last = lastLine(nrm.stderr)
      }
      throw new Error(`could not remove the sandbox ${session.name}${last ? `: ${last}` : ''}. Remove it with: ${removeCommand(engine, session)}`)
    },

    /** What to type to remove a kept or stuck sandbox, with its proxy and network. */
    removeCommand(session) { return removeCommand(engine, session) },

    describe() { return `${engine} (local, locked-down container, egress allowlist)` },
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
