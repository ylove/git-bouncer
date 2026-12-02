#!/usr/bin/env node
// git-bouncer egress proxy. Runs in its own locked-down container, next to the sandbox; never on the host.
//
// The sandbox that scans a repo sits on a network with no route out (an "internal" network). The one thing
// it can reach there is this proxy, which is also on the engine's default network. The proxy:
//   - tunnels HTTPS only: `CONNECT host:443`, nothing else (no plain http requests, no other port);
//   - only to host names on its allowlist, matched exactly (no IP addresses, no trailing dot, no user info);
//   - resolves each name itself and refuses when ANY address is loopback, private, link-local, CGNAT,
//     unique-local, multicast, reserved, or on one of this container's own networks (where the engine's
//     host and its gateway are), then connects to an address it checked: there is no second lookup for
//     a DNS rebinding answer to swap;
//   - bounds the number of connections, idle time and lifetimes, and logs every refusal in one fixed form:
//       git-bouncer-proxy refused <reason> <target>
//     with <reason> one of REFUSALS and <target> cut short and reduced to [A-Za-z0-9._:=-].
//
// Everything that arrives here comes from the sandbox, which is assumed to run an attacker's code.
//
//   node proxy.js --allow github.com --allow registry.npmjs.org --allow '*.nuget.org' [--port 3128] [--log /tmp/egress.log]

import net from 'node:net'
import dns from 'node:dns/promises'
import os from 'node:os'
import { appendFileSync, readFileSync, realpathSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { fileURLToPath } from 'node:url'

export const PROXY_PORT = 3128

export const LIMITS = Object.freeze({
  maxConnections: 256,
  // npm keeps idle connections open for reuse, so a big install can briefly want more than that at once.
  // Those wait for a free slot (up to queueWaitMs) instead of being refused.
  maxWaiting: 1024,
  queueWaitMs: 60_000,
  headBytes: 8 * 1024,
  headTimeoutMs: 10_000,
  dnsTimeoutMs: 10_000,
  connectTimeoutMs: 15_000,
  idleMs: 2 * 60_000,
  connectionLifetimeMs: 30 * 60_000, // as long as a whole scan may take
  lifetimeMs: 65 * 60_000, // the sandbox ends on its own within the hour; so does its proxy
  logLines: 300,
})

/** Every <reason> a refusal line can carry. */
export const REFUSALS = Object.freeze(['malformed', 'method', 'port', 'ip-literal', 'userinfo', 'trailing-dot', 'bad-host',
  'not-allowed', 'dns', 'address', 'connect', 'busy', 'head-timeout', 'head-too-large'])

const STATUS = { 403: 'Forbidden', 405: 'Method Not Allowed', 408: 'Request Timeout', 431: 'Request Header Fields Too Large', 502: 'Bad Gateway', 503: 'Service Unavailable' }

/** Text from the sandbox, safe for one log line: at most `max` characters of [A-Za-z0-9._:=-], others become "?". */
export function sanitize(text, max = 100) {
  const s = String(text ?? '')
  if (!s) return '-'
  const cut = s.slice(0, max).replace(/[^A-Za-z0-9._:=-]/g, '?')
  return s.length > max ? `${cut}...` : cut
}

// --- host names ----------------------------------------------------------------------------------------

const ASCII_HOST = /^[A-Za-z0-9.-]{1,253}$/
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/

/**
 * A plain DNS name in lower case, or null. ASCII is checked BEFORE lower-casing: "K" (the Kelvin sign)
 * lower-cases to an ASCII "k", so a name could otherwise become an allowlisted one only after the check.
 * The last label must start with a letter, so no spelling of an IPv4 address (1.2.3.4, 127.1, 0x7f.1) passes.
 */
export function hostName(text) {
  if (typeof text !== 'string' || !ASCII_HOST.test(text)) return null
  const h = text.toLowerCase()
  const labels = h.split('.')
  if (labels.length < 2 || !labels.every(l => LABEL.test(l))) return null
  if (!/^[a-z]/.test(labels[labels.length - 1])) return null
  return h
}

/** "name.example" allows that name only; "*.example" allows any name under example, not example itself. */
export function parseAllowlist(entries) {
  const exact = new Set()
  const suffixes = []
  for (const e of entries) {
    const wild = typeof e === 'string' && e.startsWith('*.')
    const h = hostName(wild ? e.slice(2) : e)
    if (!h) throw new Error(`not a host name: ${sanitize(e)}`)
    if (wild) suffixes.push(`.${h}`)
    else exact.add(h)
  }
  if (!exact.size && !suffixes.length) throw new Error('the allowlist is empty')
  return { exact, suffixes }
}

export const isAllowed = (host, allow) => allow.exact.has(host) || allow.suffixes.some(s => host.endsWith(s))

// One request line: METHOD SP target SP HTTP/1.x. Each part is a bounded run of one character class: linear.
const REQUEST_LINE = /^([A-Za-z]{1,16}) (\S{1,512}) HTTP\/1\.[01]$/
// Starts with a digit and is made of hex digits, "x" and dots: an IPv4 address in some spelling.
const IPV4_SPELLING = /^[0-9][0-9a-fA-FxX.]*$/

/**
 * Decide one request from its head (the text before the blank line, decoded as latin1).
 * @returns {{host: string, port: 443} | {refuse: string, target: string}}
 */
export function parseRequest(head, allow) {
  const end = head.indexOf('\r\n')
  const line = end === -1 ? head : head.slice(0, end)
  const m = REQUEST_LINE.exec(line)
  if (!m) return { refuse: 'malformed', target: line }
  const [, method, target] = m
  if (method !== 'CONNECT') return { refuse: 'method', target: `${method}=${target}` }
  const colon = target.lastIndexOf(':')
  const rawHost = colon === -1 ? target : target.slice(0, colon)
  if (colon === -1 || target.slice(colon + 1) !== '443') return { refuse: 'port', target }
  if (rawHost.startsWith('[') || net.isIP(rawHost)) return { refuse: 'ip-literal', target }
  if (rawHost.includes('@')) return { refuse: 'userinfo', target }
  if (rawHost.endsWith('.')) return { refuse: 'trailing-dot', target }
  const host = hostName(rawHost)
  if (!host) return { refuse: IPV4_SPELLING.test(rawHost) ? 'ip-literal' : 'bad-host', target }
  if (!isAllowed(host, allow)) return { refuse: 'not-allowed', target: host }
  return { host, port: 443 }
}

// --- addresses -----------------------------------------------------------------------------------------

/** Strict dotted-decimal IPv4 as 4 bytes, or null (no "127.1", no leading zeros, no hex). */
export function parseIPv4(s) {
  const parts = String(s).split('.')
  if (parts.length !== 4) return null
  const out = new Uint8Array(4)
  for (let i = 0; i < 4; i++) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(parts[i])) return null
    const n = Number(parts[i])
    if (n > 255) return null
    out[i] = n
  }
  return out
}

/** IPv6 (with "::", an embedded dotted IPv4 tail, or a %zone) as 16 bytes, or null. */
export function parseIPv6(text) {
  let s = String(text)
  const zone = s.indexOf('%')
  if (zone !== -1) s = s.slice(0, zone)
  if (!net.isIPv6(s)) return null
  const last = s.lastIndexOf(':')
  if (s.slice(last + 1).includes('.')) {
    const v4 = parseIPv4(s.slice(last + 1))
    if (!v4) return null
    s = `${s.slice(0, last + 1)}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`
  }
  const halves = s.split('::')
  if (halves.length > 2) return null
  const groups = h => (h === '' ? [] : h.split(':'))
  const head = groups(halves[0])
  const tail = halves.length === 2 ? groups(halves[1]) : []
  const missing = 8 - head.length - tail.length
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null
  const all = [...head, ...Array(missing).fill('0'), ...tail]
  const out = new Uint8Array(16)
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(all[i])) return null
    const n = parseInt(all[i], 16)
    out[2 * i] = n >> 8
    out[2 * i + 1] = n & 0xff
  }
  return out
}

const V4_RULES = [
  ['0.0.0.0', 8, 'this-network'], ['10.0.0.0', 8, 'private'], ['100.64.0.0', 10, 'cgnat'], ['127.0.0.0', 8, 'loopback'],
  ['169.254.0.0', 16, 'link-local'], ['172.16.0.0', 12, 'private'], ['192.0.0.0', 24, 'special'], ['192.0.2.0', 24, 'documentation'],
  ['192.88.99.0', 24, 'special'], ['192.168.0.0', 16, 'private'], ['198.18.0.0', 15, 'benchmark'], ['198.51.100.0', 24, 'documentation'],
  ['203.0.113.0', 24, 'documentation'], ['224.0.0.0', 4, 'multicast'], ['240.0.0.0', 4, 'reserved'],
].map(([a, prefix, label]) => ({ bytes: parseIPv4(a), prefix, label }))

/** Whether the first `prefix` bits of two same-length addresses agree. */
export function inPrefix(addr, base, prefix) {
  if (addr.length !== base.length) return false
  let bits = prefix
  for (let i = 0; i < addr.length && bits > 0; i++, bits -= 8) {
    const mask = bits >= 8 ? 0xff : (0xff << (8 - bits)) & 0xff
    if ((addr[i] & mask) !== (base[i] & mask)) return false
  }
  return true
}

const classifyV4 = b => V4_RULES.find(r => inPrefix(b, r.bytes, r.prefix))?.label ?? null

/** The class of a non-public IPv6 address, or null when it is ordinary global unicast. */
function classifyV6(b) {
  const zero = (from, to) => b.subarray(from, to).every(x => x === 0)
  const v4 = Uint8Array.from(b.subarray(12, 16))
  if (zero(0, 16)) return 'unspecified'
  if (zero(0, 15) && b[15] === 1) return 'loopback'
  if (zero(0, 10) && b[10] === 0xff && b[11] === 0xff) { const c = classifyV4(v4); return c ? `ipv4-mapped-${c}` : null }
  if (zero(0, 12)) return 'ipv4-compatible'
  if (b[0] === 0 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b) {
    // 64:ff9b::/96 is NAT64 to the IPv4 address in the last four bytes; the rest of 64:ff9b::/32 is local use.
    if (!zero(4, 12)) return 'nat64-local'
    const c = classifyV4(v4)
    return c ? `nat64-${c}` : null
  }
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return 'link-local'
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0xc0) return 'site-local'
  if ((b[0] & 0xfe) === 0xfc) return 'unique-local'
  if (b[0] === 0xff) return 'multicast'
  if ((b[0] & 0xe0) !== 0x20) return 'reserved' // outside 2000::/3, the only global unicast space
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) return 'documentation'
  if (b[0] === 0x20 && b[1] === 0x01 && (b[2] & 0xfe) === 0) return 'special' // 2001::/23, Teredo among them
  if (b[0] === 0x20 && b[1] === 0x02) return '6to4'
  if (b[0] === 0x3f && b[1] === 0xff && (b[2] & 0xf0) === 0) return 'documentation'
  return null
}

/**
 * Why an address must not be connected to, or null when it may. `local` lists this container's own
 * addresses, networks and gateways, and the engine host's addresses ({bytes, prefix, label}).
 */
export function addressProblem(address, local = []) {
  const v4 = parseIPv4(address)
  const v6 = v4 ? null : parseIPv6(address)
  if (!v4 && !v6) return 'unparsable'
  const c = v4 ? classifyV4(v4) : classifyV6(v6)
  if (c) return c
  // A mapped or NAT64 form of a local IPv4 address is that address.
  const embedded = v6 && ((v6.subarray(0, 10).every(x => x === 0) && v6[10] === 0xff && v6[11] === 0xff) ||
    (v6[0] === 0 && v6[1] === 0x64 && v6[2] === 0xff && v6[3] === 0x9b)) ? Uint8Array.from(v6.subarray(12, 16)) : null
  for (const l of local) {
    if (inPrefix(v4 ?? v6, l.bytes, l.prefix) || (embedded && inPrefix(embedded, l.bytes, l.prefix))) return l.label
  }
  return null
}

const readText = file => { try { return readFileSync(file, 'utf8') } catch { return '' } }
const popcount = bytes => bytes.reduce((n, b) => { let x = b; while (x) { n += x & 1; x >>= 1 } return n }, 0)

/**
 * This container's own addresses, the networks it is on, and its gateways: where the engine's host and
 * anything else next to this container live. Read for every request, so a network joined after start counts.
 */
export function readLocalNetworks({ interfaces = os.networkInterfaces(), route = readText('/proc/net/route'), route6 = readText('/proc/net/ipv6_route') } = {}) {
  const out = []
  for (const list of Object.values(interfaces)) {
    for (const i of list ?? []) {
      const b = parseIPv4(i.address) ?? parseIPv6(i.address)
      if (b) out.push({ bytes: b, prefix: b.length * 8, label: 'own-address' })
      const [base, len] = String(i.cidr ?? '').split('/')
      const nb = parseIPv4(base) ?? parseIPv6(base)
      if (nb && /^[0-9]{1,3}$/.test(len ?? '')) out.push({ bytes: nb, prefix: Number(len), label: 'local-network' })
    }
  }
  // /proc/net/route: Iface Destination Gateway Flags RefCnt Use Metric Mask ..., addresses as little-endian hex.
  const le = h => { if (!/^[0-9A-Fa-f]{8}$/.test(h ?? '')) return null; const n = parseInt(h, 16); return Uint8Array.of(n & 255, (n >>> 8) & 255, (n >>> 16) & 255, n >>> 24) }
  for (const line of route.split('\n').slice(1)) {
    const f = line.trim().split(/\s+/)
    const [dest, gw, mask] = [le(f[1]), le(f[2]), le(f[7])]
    if (gw && gw.some(Boolean)) out.push({ bytes: gw, prefix: 32, label: 'gateway' })
    if (dest && mask && mask.some(Boolean)) out.push({ bytes: dest, prefix: popcount(mask), label: 'local-network' })
  }
  // /proc/net/ipv6_route: dest plen src splen next-hop metric refcnt use flags iface, addresses as 32 hex digits.
  const h16 = h => (/^[0-9a-fA-F]{32}$/.test(h ?? '') ? Uint8Array.from({ length: 16 }, (_, i) => parseInt(h.slice(2 * i, 2 * i + 2), 16)) : null)
  for (const line of route6.split('\n')) {
    const f = line.trim().split(/\s+/)
    const [dest, hop] = [h16(f[0]), h16(f[4])]
    const plen = /^[0-9a-fA-F]{2}$/.test(f[1] ?? '') ? parseInt(f[1], 16) : 0
    if (hop && hop.some(Boolean)) out.push({ bytes: hop, prefix: 128, label: 'gateway' })
    if (dest && plen > 0 && f[9] !== 'lo') out.push({ bytes: dest, prefix: plen, label: 'local-network' })
  }
  return out
}

// The names engines give their host inside containers. Whatever they resolve to here is refused too.
export const ENGINE_HOST_NAMES = ['host.docker.internal', 'gateway.docker.internal', 'host.containers.internal', 'host.lima.internal']

const withTimeout = (promise, ms) => new Promise((resolve, reject) => {
  const t = setTimeout(() => reject(new Error('timeout')), ms)
  promise.then(v => { clearTimeout(t); resolve(v) }, e => { clearTimeout(t); reject(e) })
})

const systemLookup = host => dns.lookup(host, { all: true, verbatim: true })

/** The engine host's addresses, as seen from this container, as /32 or /128 entries for addressProblem. */
export async function engineHostAddresses(lookup = systemLookup, timeoutMs = 3000) {
  const out = []
  await Promise.all(ENGINE_HOST_NAMES.map(async name => {
    const found = await withTimeout(lookup(name), timeoutMs).catch(() => [])
    for (const a of found) {
      const b = parseIPv4(a.address) ?? parseIPv6(a.address)
      if (b) out.push({ bytes: b, prefix: b.length * 8, label: 'engine-host' })
    }
  }))
  return out
}

// --- the proxy -----------------------------------------------------------------------------------------

/** A log writer that stops after `max` lines (one last line says so), to stderr and optionally a file. */
export function makeLog({ file, max = LIMITS.logLines, write = s => process.stderr.write(s) } = {}) {
  let lines = 0
  return line => {
    if (lines > max) return
    lines++
    const text = lines > max ? 'git-bouncer-proxy log-limit\n' : `${line}\n`
    write(text)
    if (file) { try { appendFileSync(file, text) } catch { /* the log is a convenience; the decision already stands */ } }
  }
}

/**
 * Start the proxy. Resolves with the listening server.
 * @param {{allow: {exact: Set<string>, suffixes: string[]}, port?: number, host?: string, limits?: typeof LIMITS,
 *          log?: (line: string) => void, lookup?: typeof systemLookup, connect?: typeof net.connect,
 *          local?: () => Array<{bytes: Uint8Array, prefix: number, label: string}>, upstreamPort?: number}} opts
 *   lookup, connect, local and upstreamPort are for tests; upstreamPort is always 443 otherwise.
 */
export function startProxy({ allow, port = PROXY_PORT, host = '0.0.0.0', limits = LIMITS, log = makeLog(), lookup = systemLookup,
  connect = net.connect, local = () => readLocalNetworks(), upstreamPort = 443 }) {
  let active = 0
  const allowedSeen = new Set()

  const refuse = (client, status, reason, target) => {
    log(`git-bouncer-proxy refused ${reason} ${sanitize(target)}`)
    if (client.destroyed) return
    client.end(`HTTP/1.1 ${status} ${STATUS[status]}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`)
    setTimeout(() => client.destroy(), 1000).unref()
  }

  const open = address => new Promise((resolve, reject) => {
    const s = connect({ host: address, port: upstreamPort })
    const fail = e => { s.destroy(); reject(e) }
    s.setTimeout(limits.connectTimeoutMs, () => fail(new Error('timeout')))
    s.on('error', fail)
    // `fail` stays attached: an error after this point destroys the socket, and the tunnel's own handlers close the other side.
    s.once('connect', () => { s.setTimeout(0); resolve(s) })
  })

  async function tunnel(client, name, rest) {
    let found
    try { found = await withTimeout(lookup(name), limits.dnsTimeoutMs) } catch { return refuse(client, 502, 'dns', name) }
    if (!Array.isArray(found) || !found.length) return refuse(client, 502, 'dns', name)
    // Every address must pass, not just the one used: a name that answers with a private address at all
    // is not one the sandbox gets to use.
    const nets = local()
    for (const a of found) {
      const why = addressProblem(a.address, nets)
      if (why) return refuse(client, 403, 'address', `${name}=${a.address}=${why}`)
    }
    // Connect to the checked addresses themselves (IPv4 first), never to the name again.
    const ordered = [...found.filter(a => a.family === 4), ...found.filter(a => a.family !== 4)]
    let upstream = null
    for (const a of ordered) {
      if (client.destroyed) return
      upstream = await open(a.address).catch(() => null)
      if (upstream) break
    }
    if (!upstream) return refuse(client, 502, 'connect', name)
    if (client.destroyed) { upstream.destroy(); return }
    if (!allowedSeen.has(name)) { allowedSeen.add(name); log(`git-bouncer-proxy allowed ${name}`) }
    const end = () => { clearTimeout(lifetime); client.destroy(); upstream.destroy() }
    const lifetime = setTimeout(end, limits.connectionLifetimeMs)
    for (const s of [client, upstream]) {
      s.setTimeout(limits.idleMs, end)
      s.on('error', end)
      s.on('close', end)
    }
    client.write('HTTP/1.1 200 Connection established\r\n\r\n')
    if (rest.length) upstream.write(rest)
    client.pipe(upstream)
    upstream.pipe(client)
  }

  const waiting = []
  const next = () => {
    while (active < limits.maxConnections && waiting.length) {
      const w = waiting.shift()
      clearTimeout(w.timer)
      if (!w.client.destroyed) serve(w.client)
    }
  }
  const server = net.createServer(client => {
    client.on('error', () => {})
    if (active < limits.maxConnections) return serve(client)
    if (waiting.length >= limits.maxWaiting) return refuse(client, 503, 'busy', '-')
    const w = { client, timer: setTimeout(() => {
      const i = waiting.indexOf(w)
      if (i !== -1) waiting.splice(i, 1)
      refuse(client, 503, 'busy', '-')
    }, limits.queueWaitMs) }
    client.once('close', () => { const i = waiting.indexOf(w); if (i !== -1) { waiting.splice(i, 1); clearTimeout(w.timer) } })
    waiting.push(w)
  })
  function serve(client) {
    active++
    client.once('close', () => { active--; next() })
    client.setTimeout(limits.headTimeoutMs, () => refuse(client, 408, 'head-timeout', '-'))
    let head = Buffer.alloc(0)
    const onData = chunk => {
      head = Buffer.concat([head, chunk])
      const end = head.indexOf('\r\n\r\n')
      if (end === -1 && head.length <= limits.headBytes) return
      client.off('data', onData)
      client.pause()
      client.setTimeout(0)
      if (end === -1 || end > limits.headBytes) return refuse(client, 431, 'head-too-large', head.subarray(0, 120).toString('latin1'))
      const decision = parseRequest(head.subarray(0, end).toString('latin1'), allow)
      if (decision.refuse) return refuse(client, decision.refuse === 'method' || decision.refuse === 'malformed' ? 405 : 403, decision.refuse, decision.target)
      tunnel(client, decision.host, head.subarray(end + 4)).catch(() => client.destroy())
    }
    client.on('data', onData)
  }
  server.maxConnections = limits.maxConnections + limits.maxWaiting + 64 // a hard ceiling above the queue and its polite 503
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, host, () => { server.off('error', reject); resolve(server) })
  })
}

async function main(argv) {
  const { values } = parseArgs({
    args: argv,
    options: { port: { type: 'string', default: String(PROXY_PORT) }, allow: { type: 'string', multiple: true, default: [] }, log: { type: 'string' } },
    strict: true,
  })
  if (!/^[0-9]{1,5}$/.test(values.port) || Number(values.port) < 1 || Number(values.port) > 65535) throw new Error('--port takes a port number')
  const allow = parseAllowlist(values.allow)
  const log = makeLog({ file: values.log })
  const hostAddrs = await engineHostAddresses()
  await startProxy({ allow, port: Number(values.port), log, local: () => [...readLocalNetworks(), ...hostAddrs] })
  log(`git-bouncer-proxy listening ${values.port}`)
  // A proxy whose sandbox is gone ends on its own, like the sandbox (the host also removes it).
  setTimeout(() => process.exit(0), LIMITS.lifetimeMs)
  for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => process.exit(0))
}

const invoked = (() => { try { return realpathSync(process.argv[1] ?? '') === realpathSync(fileURLToPath(import.meta.url)) } catch { return false } })()
if (invoked) {
  main(process.argv.slice(2)).catch(e => {
    process.stderr.write(`git-bouncer-proxy failed ${sanitize(e?.message ?? e, 200)}\n`)
    process.exit(1)
  })
}
