// The local runtime's egress allowlist (issue #21), with the container engine replaced by a fake: the
// isolated network, the proxy, the order everything is created and removed in, and failing closed.
// No Docker needed; test/integration/ runs the same thing against a real engine.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  createContainerRuntime, runArgs, sandboxFlags, proxyRunArgs, networkCreateArgs, networkIsIsolated, egressAllowlist, parseEgressLog,
  NETWORK_INSPECT_FORMAT, EGRESS_HOSTS, SANDBOX_DNS, LABEL,
} from '../src/runtimes/container.js'
import { PROXY_PORT } from '../sandbox/proxy/proxy.js'

const NOW = Date.parse('2026-12-01T12:00:00Z')
const HOUR = 3600_000
const URL_ = 'https://github.com/octocat/Hello-World.git'
const READY = 'git-bouncer-proxy listening 3128\n'

/**
 * A container engine that keeps track of networks and containers, and answers the way Docker (or Podman)
 * does. `gateway(network, legacy)` says whether a created network would still have a gateway address.
 */
function fakeEngine({ engine = 'docker', gateway = () => false, createFails = () => false, proxyLog = READY, proxyRunFails = false,
  ip = '172.23.0.2', scanner = { code: 0, stdout: 'report' }, rootless = true, leftovers = 0, listing = {} } = {}) {
  const calls = []
  const networks = new Map()
  const containers = new Set()
  let stubborn = leftovers
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const no = (stderr = 'Error: no such object') => ({ code: 1, stdout: '', stderr })
  const exec = async (cmd, args) => {
    calls.push(args)
    const [a, b] = args
    if (a === 'network' && b === 'create') {
      const name = args.at(-1)
      const legacy = args.includes('com.docker.network.bridge.inhibit_ipv4=true')
      if (createFails(legacy)) return no('Error response from daemon: invalid option')
      networks.set(name, { legacy })
      return ok(`${name}\n`)
    }
    if (a === 'network' && b === 'inspect') {
      const name = args.at(-1)
      if (!networks.has(name)) return no()
      if (args.includes(NETWORK_INSPECT_FORMAT.docker)) return ok(`true false [{"Subnet":"172.23.0.0/16"${gateway(name, networks.get(name).legacy) ? ',"Gateway":"172.23.0.1"' : ''}}]\n`)
      if (args.includes(NETWORK_INSPECT_FORMAT.podman)) return ok('true false false\n')
      return ok(`${name}\n`)
    }
    if (a === 'network' && b === 'rm') return networks.delete(args.at(-1)) ? ok() : no()
    if (a === 'network' && b === 'connect') return ok()
    if (a === 'network' && b === 'ls') return ok(listing.networks ?? '')
    if (a === 'run') {
      const name = args[args.indexOf('--name') + 1]
      if (proxyRunFails && name.endsWith('-proxy')) return no('Error: image not known')
      containers.add(name)
      return ok('0123abcd\n')
    }
    if (a === 'inspect') {
      const name = args.at(-1)
      const net = [...networks.keys()][0]
      return containers.has(name) ? ok(`${JSON.stringify({ bridge: { IPAddress: '172.17.0.5' }, [net]: { IPAddress: ip } })}\n`) : no()
    }
    if (a === 'exec' && args.includes('/tmp/egress.log')) return ok(typeof proxyLog === 'function' ? proxyLog() : proxyLog)
    if (a === 'exec') return { timedOut: false, truncated: false, stderr: '', ...scanner }
    if (a === 'rm') {
      if (stubborn > 0) { stubborn--; return no('removal in progress') }
      for (const n of args.slice(1).filter(x => !x.startsWith('-'))) containers.delete(n)
      return ok()
    }
    if (a === 'ps' && args.includes('--quiet')) {
      const names = args.filter((x, i) => args[i - 1] === '--filter').map(f => f.replace(/^name=\^/, '').replace(/\$$/, ''))
      return ok(names.filter(n => containers.has(n)).map(n => `${n.slice(-6)}\n`).join(''))
    }
    if (a === 'ps') return ok(listing.containers ?? '')
    if (a === 'info') return ok(`${rootless}\n`)
    if (a === 'version') return ok(engine === 'podman' ? '5.4.0\n' : '28.3.3\n')
    return ok()
  }
  return { exec, calls, networks, containers, verbs: () => calls.map(c => (c[0] === 'network' ? `network ${c[1]}` : c[0] === 'exec' ? (c.includes('/tmp/egress.log') ? 'exec cat-log' : 'exec scanner') : c[0])) }
}

const runtime = (fake, engine = 'docker') => createContainerRuntime(engine, { exec: fake.exec, retryMs: 1, pollMs: 1, now: () => NOW })

test('the allowlist is the repo\'s own git host plus the hosts the checks need, nothing else', () => {
  assert.deepEqual(egressAllowlist(URL_), ['github.com', ...EGRESS_HOSTS])
  const gl = egressAllowlist('https://gitlab.com/group/sub/repo.git')
  assert.equal(gl[0], 'gitlab.com')
  assert.ok(!gl.includes('github.com'), 'only the host being scanned, not every known git host')
  assert.deepEqual(egressAllowlist('https://GIT.Example.com/a/b'), ['git.example.com', ...EGRESS_HOSTS])
  assert.deepEqual([...EGRESS_HOSTS].sort(), ['*.nuget.org', 'api.osv.dev', 'nuget.org', 'registry.npmjs.org', 'tuf-repo-cdn.sigstore.dev'])
})

test('the sandbox joins its own network, with a DNS server that is not there, and still gets no env or mounts', () => {
  const args = runArgs({ name: 'n', image: 'img:1', network: 'n-net' })
  assert.equal(args[args.indexOf('--network') + 1], 'n-net')
  assert.equal(args[args.indexOf('--dns') + 1], SANDBOX_DNS)
  assert.equal(args.filter(a => a === '--network').length, 1)
  for (const forbidden of ['-v', '--volume', '--mount', '-e', '--env', '--env-file', '--privileged', '--cap-add', 'bridge', 'host']) assert.ok(!args.includes(forbidden), forbidden)
  // Without a network (the cloud runtimes), nothing changes.
  assert.deepEqual(sandboxFlags().slice(sandboxFlags().indexOf('--network'), sandboxFlags().indexOf('--network') + 2), ['--network', 'bridge'])
  assert.ok(!sandboxFlags().includes('--dns'))
})

test('the proxy container has the sandbox\'s hardening, a smaller allowance, and the allowlist as arguments', () => {
  const allow = egressAllowlist(URL_)
  const args = proxyRunArgs({ name: 'p', image: 'img:1', allow })
  const hardening = sandboxFlags().slice(0, sandboxFlags().indexOf('--tmpfs'))
  for (const flag of [...hardening, '--log-driver', 'none', '--pull=never', '--read-only', '--cap-drop=ALL', '--rm']) assert.ok(args.includes(flag), flag)
  assert.equal(args[args.indexOf('--user') + 1], '10001:10001')
  assert.equal(args[args.indexOf('--memory') + 1], '256m')
  assert.equal(args[args.indexOf('--network') + 1], 'bridge')
  assert.equal(args[args.indexOf('--add-host') + 1], 'host.docker.internal:host-gateway')
  for (const forbidden of ['-v', '--volume', '--mount', '-e', '--env', '--env-file', '--privileged', '--cap-add']) assert.ok(!args.includes(forbidden), forbidden)
  const cmd = args.slice(args.indexOf('img:1') + 1)
  assert.deepEqual(cmd.slice(0, 6), ['node', '/opt/bouncer/proxy/proxy.js', '--port', String(PROXY_PORT), '--log', '/tmp/egress.log'])
  assert.deepEqual(cmd.slice(6), allow.flatMap(h => ['--allow', h]))
  assert.ok(!proxyRunArgs({ name: 'p', image: 'i', allow, engine: 'podman' }).includes('--add-host'), 'Podman names host.containers.internal itself')
})

test('networks: internal, labelled, no gateway on Docker (isolated, or inhibit_ipv4 before Docker 28), no DNS on Podman', () => {
  assert.deepEqual(networkCreateArgs('docker', 'x-net'), ['network', 'create', '--internal', '--label', LABEL, '--ipv6=false', '--opt', 'com.docker.network.bridge.gateway_mode_ipv4=isolated', 'x-net'])
  assert.deepEqual(networkCreateArgs('docker', 'x-net', { legacy: true }).slice(-2), ['com.docker.network.bridge.inhibit_ipv4=true', 'x-net'])
  assert.deepEqual(networkCreateArgs('podman', 'x-net'), ['network', 'create', '--internal', '--label', LABEL, '--disable-dns', 'x-net'])
  assert.ok(networkIsIsolated('docker', 'true false [{"Subnet":"172.21.0.0/16"}]\n'))
  assert.ok(!networkIsIsolated('docker', 'true false [{"Subnet":"172.20.0.0/16","Gateway":"172.20.0.1"}]'), 'a gateway is this machine')
  assert.ok(!networkIsIsolated('docker', 'false false [{"Subnet":"172.21.0.0/16"}]'), 'not internal')
  assert.ok(!networkIsIsolated('docker', 'true true [{"Subnet":"172.21.0.0/16"}]'), 'IPv6 on')
  assert.ok(!networkIsIsolated('docker', 'true false []'))
  assert.ok(!networkIsIsolated('docker', 'true false null'))
  assert.ok(!networkIsIsolated('docker', ''))
  assert.ok(networkIsIsolated('podman', 'true false false\n'))
  for (const t of ['true false true', 'false false false', 'true true false', '']) assert.ok(!networkIsIsolated('podman', t), t)
})

test('the proxy log is read line by line in its fixed form; anything else is ignored', () => {
  const log = parseEgressLog([
    'git-bouncer-proxy listening 3128',
    'git-bouncer-proxy allowed github.com',
    'git-bouncer-proxy refused not-allowed example.com',
    'git-bouncer-proxy refused address github.com=10.0.0.1=private',
    'git-bouncer-proxy refused made-up-reason x',
    'git-bouncer-proxy refused not-allowed two words',
    'git-bouncer-proxy allowed bad\u001btext',
    'something else entirely',
    'git-bouncer-proxy log-limit',
  ].join('\n'))
  assert.deepEqual(log, { ready: true, allowed: ['github.com'], refused: [{ reason: 'not-allowed', target: 'example.com' }, { reason: 'address', target: 'github.com=10.0.0.1=private' }], limited: true })
  assert.equal(parseEgressLog('').ready, false)
})

test('scan(): network, then proxy, then sandbox; the scanner gets the proxy\'s address; the proxy is gone afterwards', async () => {
  const fake = fakeEngine({ proxyLog: `${READY}git-bouncer-proxy allowed github.com\ngit-bouncer-proxy refused not-allowed evil.example\n` })
  const seen = []
  const r = await runtime(fake).scan({ url: URL_, nonce: '0'.repeat(32), image: 'sha256:img', onSession: s => seen.push({ ...s }) })
  assert.deepEqual(fake.verbs(), ['network create', 'network inspect', 'run', 'network connect', 'inspect', 'exec cat-log', 'run', 'exec scanner', 'exec cat-log', 'rm'])
  const { name, network } = r.session
  assert.match(name, /^git-bouncer-[0-9a-f]{12}$/)
  assert.equal(network, `${name}-net`)
  assert.deepEqual(seen, [{ engine: 'docker', name, proxy: `${name}-proxy`, network, proxyUrl: null }], 'the names are known before anything is created')
  const [proxyRun, sandboxRun] = fake.calls.filter(c => c[0] === 'run')
  assert.equal(proxyRun[proxyRun.indexOf('--name') + 1], `${name}-proxy`)
  assert.equal(sandboxRun[sandboxRun.indexOf('--network') + 1], network)
  assert.deepEqual(fake.calls.find(c => c[0] === 'network' && c[1] === 'connect'), ['network', 'connect', network, `${name}-proxy`])
  const scan = fake.calls.find(c => c[0] === 'exec' && c.includes('--nonce-stdin'))
  assert.equal(scan[scan.indexOf('--proxy') + 1], `http://172.23.0.2:${PROXY_PORT}`)
  assert.deepEqual(fake.calls.at(-1), ['rm', '--force', `${name}-proxy`])
  assert.equal(r.session.proxy, null, 'a removed proxy is not mentioned again')
  assert.deepEqual(r.egress.refused, [{ reason: 'not-allowed', target: 'evil.example' }])
  assert.equal(r.reportText, 'report')
})

test('Docker: a network that still shows a gateway is removed and made again without a bridge address', async () => {
  const fake = fakeEngine({ gateway: (n, legacy) => !legacy })
  const r = await runtime(fake).scan({ url: URL_, nonce: '0'.repeat(32), image: 'img' })
  assert.deepEqual(fake.verbs().slice(0, 5), ['network create', 'network inspect', 'network rm', 'network create', 'network inspect'])
  assert.ok(fake.calls[3].includes('com.docker.network.bridge.inhibit_ipv4=true'))
  assert.ok(fake.networks.has(r.session.network))
})

test('fail closed: no isolated network, no proxy, an unreadable proxy address or a proxy that never starts means no scan', async () => {
  const noSandbox = fake => assert.ok(!fake.calls.some(c => c[0] === 'run' && !c[c.indexOf('--name') + 1].endsWith('-proxy')), 'the sandbox must never start')
  const cases = [
    [{ gateway: () => true }, /could not create an isolated network.*Docker 28/],
    [{ createFails: () => true }, /could not create an isolated network.*invalid option/],
    [{ proxyRunFails: true }, /could not start the sandbox's network proxy: Error: image not known/],
    [{ ip: '' }, /could not read the network proxy's address/],
    [{ ip: 'fd00::2' }, /could not read the network proxy's address/],
    [{ proxyLog: '' }, /network proxy did not start/],
    [{ proxyLog: 'git-bouncer-proxy failed not a host name\n' }, /network proxy did not start/],
  ]
  for (const [opts, message] of cases) {
    const fake = fakeEngine(opts)
    let session = null
    await assert.rejects(runtime(fake).scan({ url: URL_, nonce: '0'.repeat(32), image: 'img', onSession: s => { session = s } }), e => {
      assert.match(e.message, message)
      assert.equal(e.session, session, 'the error carries the session, so it can be cleaned up')
      return true
    }, JSON.stringify(opts))
    noSandbox(fake)
    if (opts.gateway || opts.createFails) assert.equal(fake.networks.size, 0, 'a network that is not isolated is not left behind')
    // Whatever was created is removed by destroy(), as the CLI does after any error.
    await runtime(fake).destroy(session)
    assert.equal(fake.networks.size, 0)
    assert.equal(fake.containers.size, 0)
  }
})

test('Podman: no DNS on the network, its own inspect format, no --add-host', async () => {
  const fake = fakeEngine({ engine: 'podman' })
  await runtime(fake, 'podman').scan({ url: URL_, nonce: '0'.repeat(32), image: 'img' })
  assert.ok(fake.calls[0].includes('--disable-dns'))
  assert.ok(fake.calls[1].includes(NETWORK_INSPECT_FORMAT.podman))
  assert.ok(!fake.calls.find(c => c[0] === 'run').includes('--add-host'))
})

test('destroy(): both containers, then the network, retried until gone; the error says how to remove them', async () => {
  const fake = fakeEngine()
  const rt = runtime(fake)
  const r = await rt.scan({ url: URL_, nonce: '0'.repeat(32), image: 'img' })
  fake.calls.length = 0
  await rt.destroy(r.session)
  assert.deepEqual(fake.calls, [
    ['rm', '--force', '--volumes', r.session.name],
    ['ps', '--all', '--quiet', '--filter', `name=^${r.session.name}$`],
    ['network', 'rm', r.session.network],
    ['network', 'inspect', '--format', '{{.Name}}', r.session.network],
  ])
  // Interrupted mid-start: the proxy is still there, and the first removal doesn't take.
  const slow = fakeEngine({ leftovers: 1 })
  const s = { engine: 'docker', name: 'git-bouncer-aaaaaaaaaaaa', proxy: 'git-bouncer-aaaaaaaaaaaa-proxy', network: 'git-bouncer-aaaaaaaaaaaa-net' }
  slow.containers.add(s.name); slow.containers.add(s.proxy); slow.networks.set(s.network, {})
  await runtime(slow).destroy(s)
  assert.equal(slow.calls.filter(c => c[0] === 'rm').length, 2)
  assert.deepEqual(slow.calls.find(c => c[0] === 'rm'), ['rm', '--force', '--volumes', s.name, s.proxy])
  assert.equal(slow.containers.size + slow.networks.size, 0)
  const stuck = fakeEngine({ leftovers: 99 })
  stuck.containers.add(s.name)
  await assert.rejects(runtime(stuck).destroy(s), new RegExp(`Remove it with: docker rm -f ${s.name} ${s.proxy}, then docker network rm ${s.network}`))
  assert.equal(runtime(stuck).removeCommand({ name: 'a', proxy: null, network: 'a-net' }), 'docker rm -f a, then docker network rm a-net')
})

test('the stale sweep removes old sandboxes, proxies and networks of ours, and nothing else', async () => {
  const old = '2026-12-01 08:00:00 +0000 UTC'
  const young = '2026-12-01 11:30:00.123456789 +0000 UTC'
  const containers = [`git-bouncer-${'a'.repeat(12)}\t${old}`, `git-bouncer-${'a'.repeat(12)}-proxy\t${old}`, `git-bouncer-${'b'.repeat(12)}-proxy\t${young}`,
    `someone-else\t${old}`, `git-bouncer-${'c'.repeat(12)}-proxyx\t${old}`].join('\n')
  const networks = [`git-bouncer-${'a'.repeat(12)}-net\t${old}`, `git-bouncer-${'b'.repeat(12)}-net\t${young}`, `my-net\t${old}`, `git-bouncer-${'d'.repeat(12)}-net\tnot a date`].join('\n')
  const fake = fakeEngine({ listing: { containers, networks } })
  fake.networks.set(`git-bouncer-${'a'.repeat(12)}-net`, {})
  assert.equal(await runtime(fake).sweepStale(NOW), 3)
  assert.deepEqual(fake.calls.filter(c => c[0] === 'rm' || (c[0] === 'network' && c[1] === 'rm')).map(c => c.at(-1)),
    [`git-bouncer-${'a'.repeat(12)}`, `git-bouncer-${'a'.repeat(12)}-proxy`, `git-bouncer-${'a'.repeat(12)}-net`])
  assert.ok(fake.calls.some(c => c[0] === 'network' && c[1] === 'ls' && c.includes(`label=${LABEL}`) && c.includes('{{.Name}}\t{{.CreatedAt}}')))
  const pod = fakeEngine({ engine: 'podman' })
  await runtime(pod, 'podman').sweepStale(NOW)
  assert.ok(pod.calls.some(c => c[0] === 'network' && c[1] === 'ls' && c.includes('{{.Name}}\t{{.Created}}')))
  assert.ok(NOW - Date.parse('2026-12-01T08:00:00Z') > 2 * HOUR)
})

test('egressCheck() makes and removes one isolated network, and says when Podman runs as root', async () => {
  const fake = fakeEngine()
  assert.deepEqual(await runtime(fake).egressCheck(), { ok: true, rootful: false })
  assert.equal(fake.networks.size, 0)
  assert.deepEqual(await runtime(fakeEngine({ engine: 'podman', rootless: false }), 'podman').egressCheck(), { ok: true, rootful: true })
  const bad = await runtime(fakeEngine({ gateway: () => true })).egressCheck()
  assert.equal(bad.ok, false)
  assert.match(bad.reason, /isolated network/)
})

test('doctor shows whether the egress allowlist can be set up, and an engine that can\'t isolate the sandbox is not "ready"', async () => {
  const { doctor, describeEgress } = await import('../src/commands/doctor.js')
  assert.match(describeEgress({ ok: true, rootful: false }), /^sandbox network: egress allowlist active \(an isolated network; HTTPS only, through git-bouncer's proxy, to the repo's git host, registry\.npmjs\.org, tuf-repo-cdn\.sigstore\.dev, api\.osv\.dev, nuget\.org\)$/)
  assert.match(describeEgress({ ok: true, rootful: true }), /Podman runs as root here, so git-bouncer does not use it/)
  assert.match(describeEgress({ ok: false, reason: 'no luck' }), /NOT available, so scans with this engine stop with an error: no luck/)
  const lines = []
  const out = { line: (s = '') => lines.push(s), c: { bold: s => s, dim: s => s, green: s => s } }
  const engines = { docker: fakeEngine({ gateway: () => true }), podman: fakeEngine({ engine: 'podman', rootless: false }) }
  const code = await doctor({ out, version: '1.1.2', has: async () => false, snykReady: async () => false, codespace: () => ({ available: async () => ({ ok: false, reason: 'not here' }) }),
    container: name => createContainerRuntime(name, { exec: engines[name].exec, now: () => NOW }) })
  const text = lines.join('\n')
  assert.match(text, /· docker {4}running, but cannot isolate the sandbox \(engine /)
  assert.match(text, /sandbox network: NOT available.*could not create an isolated network/)
  // Podman run as root is not used at all (its bridge address is this machine), and says why.
  assert.match(text, /· podman {4}podman runs as root here, and then the sandbox could reach services on this machine; use rootless Podman \(the default\) or Docker/)
  assert.doesNotMatch(text, /✔ podman/)
  assert.equal(code, 2, 'no engine here can run a protected scan')
  assert.equal(engines.docker.networks.size + engines.podman.networks.size, 0, 'the check leaves no network behind')

  // Rootless Podman is ready.
  const lines2 = []
  const out2 = { line: (s = '') => lines2.push(s), c: out.c }
  const rootless = { docker: fakeEngine({ gateway: () => true }), podman: fakeEngine({ engine: 'podman', rootless: true }) }
  const code2 = await doctor({ out: out2, version: '1.1.2', has: async () => false, snykReady: async () => false, codespace: () => ({ available: async () => ({ ok: false, reason: 'not here' }) }),
    container: name => createContainerRuntime(name, { exec: rootless[name].exec, now: () => NOW }) })
  assert.match(lines2.join('\n'), /✔ podman {4}ready \(engine /)
  assert.equal(code2, 0)
})

test('Podman run as root, or Podman that cannot say, is never used to scan', async () => {
  const rootful = await runtime(fakeEngine({ engine: 'podman', rootless: false }), 'podman').available()
  assert.equal(rootful.ok, false)
  assert.match(rootful.reason, /runs as root here/)
  const unknown = await runtime(fakeEngine({ engine: 'podman', rootless: '' }), 'podman').available()
  assert.equal(unknown.ok, false)
  assert.match(unknown.reason, /did not say whether it runs rootless/)
  assert.equal((await runtime(fakeEngine({ engine: 'podman', rootless: true }), 'podman').available()).ok, true)
  assert.equal((await runtime(fakeEngine()).available()).ok, true, 'Docker is not asked')
})

test('an interrupt while the sandbox is being set up waits for the engine command in flight, then removes everything', async () => {
  const fake = fakeEngine()
  let release
  const gate = new Promise(resolve => { release = resolve })
  let entered = false
  // The proxy's `run` is slow: the engine creates the container only after a while (as after a Ctrl-C).
  const exec = async (cmd, args) => {
    if (args[0] === 'run' && args[args.indexOf('--name') + 1].endsWith('-proxy')) { entered = true; await gate }
    return fake.exec(cmd, args)
  }
  const rt = createContainerRuntime('docker', { exec, retryMs: 1, pollMs: 1 })
  let session
  const scanning = rt.scan({ url: URL_, nonce: '0'.repeat(32), image: 'img', onSession: s => { session = s } }).catch(e => e)
  while (!entered) await new Promise(resolve => setImmediate(resolve))
  const removing = rt.destroy(session)
  await new Promise(resolve => setTimeout(resolve, 20))
  release()
  await removing
  const err = await scanning
  assert.match(err.message, /stopped: the sandbox is being removed/)
  assert.ok(!fake.calls.some(c => c[0] === 'run' && c[c.indexOf('--name') + 1] === session.name), 'the sandbox itself was never started')
  assert.equal(fake.containers.size, 0, 'the proxy created after the interrupt is removed too')
  assert.equal(fake.networks.size, 0)
})

test('only Hugging Face scans permit model storage redirects', () => {
  for (const host of ['*.hf.co', '*.huggingface.co']) {
    assert.ok(egressAllowlist('https://huggingface.co/a/b.git').includes(host))
    assert.ok(!egressAllowlist('https://github.com/a/b.git').includes(host))
  }
})
