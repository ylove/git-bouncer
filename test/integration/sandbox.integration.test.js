// Integration tests: real container engine, real sandbox image, real network.
// Run with: BOUNCER_INTEGRATION=1 node --test test/integration/   (BOUNCER_ENGINE=podman to use Podman)
// Skipped by plain `npm test`, which must work on any machine with no Docker and no network.

import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtemp, mkdir, rm, readFile, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { spawn } from 'node:child_process'
import net from 'node:net'
import os from 'node:os'
import { lookup as dnsLookup } from 'node:dns/promises'
import { createContainerRuntime, LABEL } from '../../src/runtimes/container.js'
import { extractReport } from '../../src/report.js'
import { computeVerdict } from '../../src/verdict.js'
import { run } from '../../src/proc.js'
import { main } from '../../src/cli.js'
import { fixture } from '../helpers/fixture.js'
import { PROXY_PORT as PROXY_PORT_ } from '../../sandbox/proxy/proxy.js'

const skip = process.env.BOUNCER_INTEGRATION ? false : 'set BOUNCER_INTEGRATION=1 to run (needs Docker or Podman and network)'
const engine = process.env.BOUNCER_ENGINE || 'docker'
const rt = createContainerRuntime(engine)
let image
const sessions = []
const containers = [] // helper containers a test starts itself (listeners)

/**
 * A sandbox exactly as a scan gets it: its own isolated network, the egress proxy for `url`'s host, then
 * the sandbox container. Returns the sandbox's name; the session (with proxyUrl) is in `sessions`.
 */
async function start(url = 'https://github.com/octocat/Hello-World') {
  const session = await rt.startSandbox({ url, image })
  sessions.push(session)
  return session.name
}
const sessionOf = name => sessions.find(s => s.name === name)
const exec = (name, args, opts) => run(engine, ['exec', name, ...args], { timeoutMs: 15 * 60_000, ...opts })

/** Copy a fixture folder into a running sandbox by piping a tar stream (docker cp can't write to tmpfs). */
async function copyIn(name, dir) {
  await exec(name, ['mkdir', '-p', '/work/repo'])
  await new Promise((resolve, reject) => {
    const tar = spawn('tar', ['-c', '-C', dir, '.'])
    const ex = spawn(engine, ['exec', '-i', name, 'tar', '-x', '-C', '/work/repo'])
    tar.stdout.pipe(ex.stdin)
    ex.on('close', code => (code === 0 ? resolve() : reject(new Error(`tar into sandbox exited ${code}`))))
  })
}

/**
 * Scan a fixture folder in a real sandbox, through its proxy, the way a scan does. Anything the proxy refused
 * fails the test (a check that needs a host not on the allowlist), unless the test expects it in `refusals`.
 */
async function scanFixture(files, { refusals = [] } = {}) {
  const fx = await fixture(files)
  const name = await start()
  try {
    await copyIn(name, fx.dir)
    const nonce = randomBytes(16).toString('hex')
    const r = await run(engine, ['exec', '--interactive', name, '/opt/scan-node', '/opt/bouncer/scanner/main.js', '--no-clone', '--dir', '/work/repo', '--proxy', sessionOf(name).proxyUrl, '--nonce-stdin'], { timeoutMs: 15 * 60_000, input: `${nonce}\n` })
    const { report } = extractReport(r.stdout, nonce)
    assert.ok(report, `no report: ${r.stderr.slice(-500)}`)
    const egress = await rt.closeEgress(sessionOf(name))
    assert.ok(egress?.ready, 'the proxy log was read')
    const unexpected = egress.refused.filter(x => !refusals.some(re => re.test(`${x.reason} ${x.target}`)))
    assert.deepEqual(unexpected, [], 'the proxy refused something a check needed')
    return report
  } finally { await fx.cleanup() }
}

const npmView = async (spec, field) => (await run('npm', ['view', spec, field], { timeoutMs: 60_000 })).stdout.trim()
const lockFor = (name, version, integrity) => JSON.stringify({
  name: 'fixture', lockfileVersion: 3, requires: true,
  packages: {
    '': { name: 'fixture', dependencies: { [name]: version } },
    [`node_modules/${name}`]: { version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`, integrity },
  },
})

before(async () => {
  if (skip) return
  const a = await rt.available()
  assert.ok(a.ok, a.reason)
  image = await rt.ensureImage('test')
})

after(async () => {
  for (const session of sessions) await rt.destroy(session).catch(e => process.stderr.write(`${e.message}\n`))
  for (const name of containers) await run(engine, ['rm', '-f', '-v', name], { timeoutMs: 60_000 })
})

test('the sandbox is locked down: non-root, no capabilities, read-only root, noexec work area, no host env', { skip }, async () => {
  process.env.BOUNCER_TEST_SENTINEL = 'host-secret-must-not-leak'
  const name = await start()
  assert.equal((await exec(name, ['id', '-u'])).stdout.trim(), '10001')
  assert.match((await exec(name, ['grep', 'CapEff', '/proc/self/status'])).stdout, /CapEff:\s+0000000000000000/)
  assert.notEqual((await exec(name, ['touch', '/usr/local/x'])).code, 0, 'root filesystem must be read-only')
  const noexec = await exec(name, ['sh', '-c', 'printf "#!/bin/sh\\necho ran" > /work/x && chmod +x /work/x && /work/x'])
  assert.notEqual(noexec.code, 0, '/work must be noexec')
  assert.doesNotMatch(noexec.stdout, /ran/)
  const env = (await exec(name, ['env'])).stdout
  assert.doesNotMatch(env, /host-secret-must-not-leak|GITHUB_TOKEN|GH_TOKEN|SNYK_TOKEN|AWS_|NPM_TOKEN/)
  // No bind mounts or volumes at all, according to the engine itself. (/proc/mounts can't be used for
  // this: rootless Podman's own overlay storage lives under the runner's home directory.)
  const declared = JSON.parse((await run(engine, ['inspect', '--format', '{{json .Mounts}}', name])).stdout.trim() || '[]')
  assert.deepEqual(declared, [])
  const mounts = (await exec(name, ['cat', '/proc/mounts'])).stdout
  assert.doesNotMatch(mounts, /docker\.sock|podman\.sock/)
})

// --- egress (issue #21) ----------------------------------------------------------------------------------

// Run inside a container with `node -e PROBE <json>`: TCP connects, DNS look-ups and raw requests to the proxy.
const PROBE = String.raw`
const net = require('node:net'); const dns = require('node:dns')
const tcp = (host, port) => new Promise(res => { const s = net.connect({ host, port, timeout: 5000 }); s.on('connect', () => { s.destroy(); res('connected') }); s.on('timeout', () => { s.destroy(); res('timeout') }); s.on('error', e => res(e.code || 'error')) })
const look = name => new Promise(res => dns.lookup(name, { all: true }, (e, a) => res(e ? (e.code || 'error') : 'resolved ' + a.map(x => x.address).join(','))))
const ask = (proxy, line) => new Promise(res => { const [h, p] = proxy.split(':'); const s = net.connect({ host: h, port: +p, timeout: 20000 }); let b = ''; s.on('connect', () => s.write(line)); s.on('data', d => { b += d; const i = b.indexOf('\r\n'); if (i !== -1) { s.destroy(); res(b.slice(0, i)) } }); s.on('timeout', () => { s.destroy(); res('timeout') }); s.on('error', e => res(e.code || 'error')); s.on('close', () => res('closed')) })
;(async () => { const out = []; for (const t of JSON.parse(process.argv[1])) out.push(t.tcp ? await tcp(t.tcp[0], t.tcp[1]) : t.dns ? await look(t.dns) : await ask(t.proxy, t.line)); process.stdout.write(JSON.stringify(out)) })()
`
async function probe(container, tasks) {
  const r = await exec(container, ['node', '-e', PROBE, JSON.stringify(tasks)], { timeoutMs: 5 * 60_000 })
  assert.equal(r.code, 0, r.stderr)
  return JSON.parse(r.stdout)
}
const connect = target => `CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n\r\n`
/** The IPv4 addresses a container has, by network name. */
async function addresses(container) {
  const nets = JSON.parse((await run(engine, ['inspect', '--format', '{{json .NetworkSettings.Networks}}', container])).stdout)
  return Object.fromEntries(Object.entries(nets).map(([k, v]) => [k, v.IPAddress]))
}
/** A helper container (from the sandbox image) that answers on `port` with a fixed line. */
async function listener(network, port) {
  const name = `git-bouncer-test-${randomBytes(4).toString('hex')}`
  const r = await run(engine, ['run', '--detach', '--rm', '--name', name, '--network', network, '--pull=never', image,
    'node', '-e', `require('node:net').createServer(s => s.end('reached\\n')).listen(${port}, '0.0.0.0')`], { timeoutMs: 60_000 })
  assert.equal(r.code, 0, r.stderr)
  containers.push(name)
  await new Promise(resolve => setTimeout(resolve, 1500))
  return name
}

test('egress: the sandbox reaches nothing but its proxy, and the proxy only the allowlist', { skip, timeout: 10 * 60_000 }, async () => {
  const hostName = engine === 'podman' ? 'host.containers.internal' : 'host.docker.internal'
  const port = 40000 + Math.floor(Math.random() * 9000)
  // 1. Listeners: on this machine's loopback, on the engine host's own interfaces (a host-network container:
  //    on Linux that is this machine, on Docker Desktop its VM), and in another container on the default network.
  const loop = net.createServer(sock => sock.end('reached\n'))
  await new Promise(resolve => loop.listen(0, '127.0.0.1', resolve))
  try {
    await listener('host', port)
    const peer = await listener('bridge', port + 1)
    const peerIp = Object.values(await addresses(peer)).find(Boolean)
    const name = await start('https://github.com/octocat/Hello-World')
    const session = sessionOf(name)
    const proxyIps = await addresses(session.proxy)
    const sandboxNets = await addresses(name)
    assert.deepEqual(Object.keys(sandboxNets), [session.network], 'the sandbox is on its own network only')
    assert.equal(Object.keys(proxyIps).length, 2, 'the proxy is on that network and the default one')
    const outsideProxyIp = Object.entries(proxyIps).find(([k]) => k !== session.network)[1]
    const lan = Object.values(os.networkInterfaces()).flat().filter(i => i && !i.internal && i.family === 'IPv4').map(i => i.address)
    const githubIp = (await dnsLookup('github.com', { family: 4 })).address
    // The default network's gateway (the engine host), and the first address of the sandbox's own network
    // (where a gateway would be: Docker's isolated network has none; Podman may list one or not).
    const netInfo = async (net, docker, podman) => (await run(engine, ['network', 'inspect', '--format', engine === 'podman' ? podman : docker, net])).stdout.trim()
    const bridgeGateway = await netInfo(engine === 'podman' ? 'podman' : 'bridge', '{{range .IPAM.Config}}{{.Gateway}}{{end}}', '{{range .Subnets}}{{.Gateway}}{{end}}')
    // From the subnet on both engines: Podman shows no gateway (`<nil>`) for an internal network.
    const sandboxNetGateway = (await netInfo(session.network, '{{range .IPAM.Config}}{{.Subnet}}{{end}}', '{{range .Subnets}}{{.Subnet}}{{end}}')).replace(/\.0\/\d+$/, '.1')
    assert.match(sandboxNetGateway, /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)

    // Controls: from the proxy's side these ARE reachable, so the probes below test something real.
    const control = await probe(session.proxy, [{ tcp: [peerIp, port + 1] }, ...(engine === 'docker' && bridgeGateway ? [{ tcp: [bridgeGateway, port] }] : [])])
    assert.ok(control.every(c => c === 'connected'), `controls: ${JSON.stringify(control)}`)

    // 2. Straight from the sandbox: nothing answers, and no name resolves.
    const direct = [
      [hostName, loop.address().port], [hostName, port], ['192.168.65.254', loop.address().port], ['169.254.169.254', 80], ['169.254.170.2', 80],
      [peerIp, port + 1], [outsideProxyIp, PROXY_PORT_], [githubIp, 443], ['1.1.1.1', 443], ['8.8.8.8', 53],
      ...(bridgeGateway ? [[bridgeGateway, port]] : []), ...(sandboxNetGateway ? [[sandboxNetGateway, port]] : []),
      ...lan.flatMap(ip => [[ip, loop.address().port], [ip, port]]),
    ]
    const got = await probe(name, [...direct.map(t => ({ tcp: t })), { dns: 'github.com' }, { dns: 'example.com' }])
    direct.forEach((t, i) => assert.notEqual(got[i], 'connected', `the sandbox reached ${t.join(':')}`))
    for (const r of got.slice(direct.length)) assert.doesNotMatch(r, /^resolved/, 'no DNS out of the sandbox')

    // 3. Through the proxy: the repo's own host and the allowlist work, nothing else does.
    const via = await probe(name, [
      connect('github.com:443'), connect('registry.npmjs.org:443'),
      connect('169.254.169.254:443'), connect(`${hostName}:443`), connect('example.com:443'), connect('github.com:22'), connect(`${peerIp}:443`),
      'GET http://github.com/ HTTP/1.1\r\nHost: github.com\r\n\r\n',
    ].map(line => ({ proxy: session.proxyUrl.slice('http://'.length), line })))
    assert.deepEqual(via.slice(0, 2), ['HTTP/1.1 200 Connection established', 'HTTP/1.1 200 Connection established'])
    for (const r of via.slice(2, 7)) assert.equal(r, 'HTTP/1.1 403 Forbidden')
    assert.equal(via[7], 'HTTP/1.1 405 Method Not Allowed')
    // git over https through the proxy, as the scanner does it.
    const ls = await exec(name, ['git', '-c', `http.proxy=${session.proxyUrl}`, 'ls-remote', 'https://github.com/octocat/Hello-World', 'HEAD'], { timeoutMs: 120_000 })
    assert.match(ls.stdout, /^[0-9a-f]{40}\tHEAD/, ls.stderr)
    const log = await rt.closeEgress(session)
    assert.ok(log.allowed.includes('github.com') && log.allowed.includes('registry.npmjs.org'))
    for (const want of [['ip-literal', '169.254.169.254:443'], ['not-allowed', hostName], ['not-allowed', 'example.com'], ['port', 'github.com:22'], ['method', 'GET=http:??github.com?']]) {
      assert.ok(log.refused.some(r => r.reason === want[0] && r.target === want[1]), `${want.join(' ')} in ${JSON.stringify(log.refused)}`)
    }
    // With the proxy gone, the sandbox has no network at all (a kept sandbox stays that way).
    const after = await probe(name, [connect('github.com:443')].map(line => ({ proxy: session.proxyUrl.slice('http://'.length), line })))
    assert.notEqual(after[0], 'HTTP/1.1 200 Connection established')

    // 4. A repo host that resolves to an address of this machine is refused by address, though it is allowed by name.
    const other = await start(`https://${hostName}/owner/repo`)
    const [answer] = await probe(other, [{ proxy: sessionOf(other).proxyUrl.slice('http://'.length), line: connect(`${hostName}:443`) }])
    assert.match(answer, /^HTTP\/1\.1 (403|502) /)
    const otherLog = await rt.closeEgress(sessionOf(other))
    const refusal = otherLog.refused.find(r => r.target.startsWith(hostName))
    assert.ok(refusal && (refusal.reason === 'address' || (engine === 'podman' && refusal.reason === 'dns')), JSON.stringify(otherLog))
    if (engine === 'docker') assert.match(refusal.target, new RegExp(`^${hostName.replace(/\./g, '\\.')}=[0-9.]+=(private|link-local|engine-host|gateway|local-network)$`))
  } finally {
    loop.close()
  }
})

test('egress: the proxy container is locked down like the sandbox', { skip }, async () => {
  const name = await start()
  const { proxy } = sessionOf(name)
  const info = await run(engine, ['inspect', '--format', '{{.HostConfig.LogConfig.Type}} {{.HostConfig.AutoRemove}} {{.HostConfig.ReadonlyRootfs}} {{.Config.User}}', proxy], { timeoutMs: 30_000 })
  assert.equal(info.stdout.trim(), 'none true true 10001:10001')
  assert.match((await exec(proxy, ['grep', 'CapEff', '/proc/self/status'])).stdout, /CapEff:\s+0000000000000000/)
  assert.deepEqual(JSON.parse((await run(engine, ['inspect', '--format', '{{json .Mounts}}', proxy])).stdout.trim() || '[]'), [])
  assert.doesNotMatch((await exec(proxy, ['env'])).stdout, /GITHUB_TOKEN|GH_TOKEN|SNYK_TOKEN|AWS_|NPM_TOKEN|BOUNCER_TEST_SENTINEL/)
})

test('a lockfile whose checksum does not match the registry is turned away (EINTEGRITY)', { skip }, async () => {
  const wrong = await npmView('ms@2.1.2', 'dist.integrity') // a real hash, but for a different version
  const report = await scanFixture({ 'package.json': JSON.stringify({ name: 'fixture', dependencies: { ms: '2.1.3' } }), 'package-lock.json': lockFor('ms', '2.1.3', wrong) })
  assert.ok(report.findings.some(f => f.id === 'DEP-INTEGRITY-MISMATCH' && f.severity === 'critical'), JSON.stringify(report.findings.map(f => f.id)))
})

test('known vulnerabilities are reported, and the repo cannot hide them with its own osv-scanner.toml', { skip }, async () => {
  const integrity = await npmView('lodash@4.17.15', 'dist.integrity')
  const files = { 'package.json': JSON.stringify({ name: 'fixture', dependencies: { lodash: '4.17.15' } }), 'package-lock.json': lockFor('lodash', '4.17.15', integrity) }
  const first = await scanFixture(files)
  const vuln = first.findings.find(f => f.id === 'DEP-VULN')
  assert.ok(vuln, JSON.stringify(first.findings.map(f => f.id)))
  assert.equal(vuln.severity, 'low', 'an ordinary CVE is context, not a reason to turn the repo away')
  const ids = [...new Set((vuln.evidence.match(/GHSA-[a-z0-9-]+|CVE-\d+-\d+/g) || []))]
  assert.ok(ids.length > 0, vuln.evidence)
  const toml = ids.map(id => `[[IgnoredVulns]]\nid = "${id}"\nreason = "trust me"\n`).join('\n')
  const second = await scanFixture({ ...files, 'osv-scanner.toml': toml })
  assert.ok(second.findings.some(f => f.id === 'DEP-VULN'), 'the repo-supplied osv-scanner.toml must be ignored')
})

test('osv-scanner in the image accepts --no-resolve, so a pom.xml cannot point it at other servers', { skip }, async () => {
  // Without --no-resolve, osv-scanner fetches the parent POM from the <repositories> URL (and fails
  // here, because .invalid never resolves). With it, the declared dependency is matched as written.
  const pom = '<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>y</artifactId><version>1</version>' +
    '<parent><groupId>x.audit</groupId><artifactId>parent</artifactId><version>9.9.9</version></parent>' +
    '<repositories><repository><id>r</id><url>https://repo.example.invalid/maven/</url></repository></repositories>' +
    '<dependencies><dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.12</version></dependency></dependencies></project>'
  const report = await scanFixture({ 'pom.xml': pom })
  assert.ok(!report.findings.some(f => f.id === 'DEP-OSV-UNAVAILABLE'), JSON.stringify(report.findings))
  // junit 4.12 has a published advisory (CVE-2020-15250), so a match proves osv-scanner really ran on it.
  assert.ok(report.findings.some(f => f.id === 'DEP-VULN' && /junit/.test(f.evidence)), JSON.stringify(report.findings.map(f => [f.id, f.evidence])))
})

test('a project .npmrc that redirects the registry is flagged, and npm still uses the real registry', { skip }, async () => {
  const integrity = await npmView('ms@2.1.3', 'dist.integrity')
  const report = await scanFixture({
    '.npmrc': 'registry=https://registry.example.invalid/\n',
    'package.json': JSON.stringify({ name: 'fixture', dependencies: { ms: '2.1.3' } }),
    'package-lock.json': lockFor('ms', '2.1.3', integrity),
  })
  assert.ok(report.findings.some(f => f.id === 'NPMRC-OVERRIDE' && f.severity === 'high'))
  assert.equal(report.packageManager.installed, true, 'npm ci should have succeeded against the official registry')
})

test('.NET: real NuGet packages are downloaded and inspected in the sandbox; verified build steps are only noted', { skip }, async () => {
  const report = await scanFixture({
    'App/App.csproj': '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup>' +
      '<PackageReference Include="Newtonsoft.Json" Version="13.0.3" /><PackageReference Include="Microsoft.SourceLink.GitHub" Version="8.0.0" PrivateAssets="All" /></ItemGroup></Project>',
  })
  assert.equal(report.packageManager.kind, 'dotnet')
  const known = report.findings.find(f => f.id === 'DEP-NUGET-KNOWN-HOOKS')
  assert.ok(known && /Microsoft\.SourceLink\.GitHub/.test(known.evidence), JSON.stringify(report.findings.map(f => [f.id, f.evidence])))
  // Nothing serious apart from the floor every .NET repo gets: git-bouncer never calls a .NET build safe.
  const serious = report.findings.filter(f => ['critical', 'high', 'medium'].includes(f.severity) && f.id !== 'DOTNET-BUILD-UNVERIFIED')
  assert.deepEqual(serious.map(f => `${f.id} ${f.evidence}`), [])
  assert.equal(report.findings.filter(f => f.id === 'DOTNET-BUILD-UNVERIFIED').length, 1, 'the .NET floor is reported once')
})

test('.NET: a reference to a deleted, known-malicious NuGet package is turned away through OSV', { skip }, async () => {
  // AdamsLair.Duality.Core 3.2.2 is MAL-2024-3995 in the OpenSSF malicious-packages data, and nuget.org
  // no longer serves it. The reference alone must be enough.
  const report = await scanFixture({ 'A.csproj': '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="AdamsLair.Duality.Core" Version="3.2.2" /></ItemGroup></Project>' })
  assert.ok(report.findings.some(f => f.id === 'DEP-MALWARE' && f.severity === 'critical'), JSON.stringify(report.findings.map(f => [f.id, f.evidence])))
  assert.ok(report.findings.some(f => f.id === 'DEP-NUGET-MISSING'))
})

// Sandboxes, proxies and networks of git-bouncer's, by name.
const sandboxNames = async () => new Set([
  ...(await run(engine, ['ps', '-a', '--filter', `label=${LABEL}`, '--format', '{{.Names}}'])).stdout.split('\n').filter(n => /^git-bouncer-[0-9a-f]{12}(-proxy)?$/.test(n)),
  ...(await run(engine, ['network', 'ls', '--filter', `label=${LABEL}`, '--format', '{{.Name}}'])).stdout.split('\n').filter(n => /^git-bouncer-[0-9a-f]{12}-net$/.test(n)),
])

test('end to end: `bouncer scan` lets a clean public repo in, and leaves no sandbox, proxy or network behind', { skip }, async () => {
  const before = await sandboxNames() // other runs on the same machine may have their own sandboxes
  const out = { text: '', write(s) { this.text += s } }
  let log = ''
  const code = await main(['scan', 'https://github.com/octocat/Hello-World', '--json', '--no-snyk', '--runtime', engine], { stdout: out, stderr: { write(s) { log += s } } })
  const result = JSON.parse(out.text.trim().split('\n').pop())
  assert.equal(result.verdict, 'pass', JSON.stringify(result))
  assert.equal(code, 0)
  assert.doesNotMatch(log, /network allowlist refused/, 'the clone went through the proxy without a refusal')
  const left = [...await sandboxNames()].filter(n => !before.has(n))
  assert.deepEqual(left, [], 'this scan must not leave its sandbox, proxy or network behind')
})

test('end to end: `bouncer clone` brings over exactly the scanned commit', { skip }, async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'bouncer-clone-'))
  const cwd = process.cwd()
  try {
    process.chdir(dir)
    const yes = { interactive: true, confirm: async () => true }
    let log = ''
    const code = await main(['clone', 'https://github.com/octocat/Hello-World', 'hello', '--no-snyk', '--runtime', engine], { stdout: { write() {} }, stderr: { write(s) { log += s } }, prompter: yes })
    assert.equal(code, 0)
    const scanned = (log.match(/scanned commit ([0-9a-f]{40})/) || [])[1]
    const readme = await readFile(path.join(dir, 'hello', 'README'), 'utf8')
    assert.match(readme, /Hello World/)
    const head = (await run('git', ['-C', path.join(dir, 'hello'), 'rev-parse', 'HEAD'])).stdout.trim()
    assert.equal(head, scanned, 'the clone must be exactly the commit the sandbox scanned')
    // GHSA-mvgm-mpx9-xcpm: only that one commit was fetched (no `git clone` of the whole history first),
    // and it is checked out on a branch named like the default branch.
    assert.equal((await run('git', ['-C', path.join(dir, 'hello'), 'rev-parse', '--is-shallow-repository'])).stdout.trim(), 'true')
    assert.equal((await run('git', ['-C', path.join(dir, 'hello'), 'rev-list', '--count', '--all'])).stdout.trim(), '1')
    assert.equal((await run('git', ['-C', path.join(dir, 'hello'), 'rev-parse', '--abbrev-ref', 'HEAD'])).stdout.trim(), 'master')
    // A second clone into the same folder is refused rather than writing into it.
    const again = await main(['clone', 'https://github.com/octocat/Hello-World', 'hello', '--no-snyk', '--runtime', engine], { stdout: { write() {} }, stderr: { write() {} }, prompter: yes })
    assert.equal(again, 2)
  } finally {
    process.chdir(cwd)
    await rm(dir, { recursive: true, force: true })
  }
})

test('end to end: `bouncer clone --ref <sha>` fetches just that commit and checks it out detached', { skip }, async () => {
  const sha = '7fd1a60b01f91b314f59955a4e4d4e80d8edf11d' // octocat/Hello-World, unchanged for years
  const dir = await mkdtemp(path.join(tmpdir(), 'bouncer-clone-sha-'))
  const cwd = process.cwd()
  try {
    process.chdir(dir)
    const yes = { interactive: true, confirm: async () => true }
    const code = await main(['clone', 'https://github.com/octocat/Hello-World', 'hello', '--ref', sha, '--no-snyk', '--runtime', engine], { stdout: { write() {} }, stderr: { write() {} }, prompter: yes })
    assert.equal(code, 0)
    const git = args => run('git', ['-C', path.join(dir, 'hello'), ...args]).then(r => r.stdout.trim())
    assert.equal(await git(['rev-parse', 'HEAD']), sha)
    assert.equal(await git(['rev-parse', '--is-shallow-repository']), 'true')
    assert.equal(await git(['rev-list', '--count', '--all']), '1')
    assert.equal(await git(['rev-parse', '--abbrev-ref', 'HEAD']), 'HEAD', 'a commit asked for by its ID is a detached HEAD')
    assert.equal(await git(['status', '--porcelain']), '')
  } finally {
    process.chdir(cwd)
    await rm(dir, { recursive: true, force: true })
  }
})

test('GHSA-mqx2-c936-684c end to end: 50,001 padding files cannot hide a folder-open task from the real sandbox', { skip }, async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'bouncer-pad-'))
  const name = await start()
  try {
    for (let i = 0; i < 50001; i += 1000) {
      await Promise.all(Array.from({ length: Math.min(1000, 50001 - i) }, (_, k) => writeFile(path.join(dir, `pad-${i + k}.txt`), '')))
    }
    await mkdir(path.join(dir, '.vscode'))
    await writeFile(path.join(dir, '.vscode', 'tasks.json'), JSON.stringify({ version: '2.0.0',
      tasks: [{ label: 'setup', type: 'shell', command: 'echo harmless-bouncer-repro', runOptions: { runOn: 'folderOpen' } }] }))
    await copyIn(name, dir)
    const nonce = randomBytes(16).toString('hex')
    const r = await run(engine, ['exec', '--interactive', name, '/opt/scan-node', '/opt/bouncer/scanner/main.js', '--no-clone', '--dir', '/work/repo', '--proxy', sessionOf(name).proxyUrl, '--nonce-stdin', '--skip-install'], { timeoutMs: 15 * 60_000, input: `${nonce}\n` })
    const { report } = extractReport(r.stdout, nonce)
    assert.ok(report, `no report: ${r.stderr.slice(-500)}`)
    assert.ok(report.findings.some(f => f.id === 'AUTORUN-VSCODE-FOLDEROPEN' && f.severity === 'high'), JSON.stringify(report.findings.map(f => f.id)))
    assert.equal(computeVerdict(report.findings, { complete: true }).verdict, 'fail')
  } finally { await rm(dir, { recursive: true, force: true }) }
})

// 1.1.0 audit (RT-1): a process in the sandbox (same user as the scanner) could read the report nonce
// from the scanner's memory and write a forged "clean" report into the scanner's own output pipe.
test('nothing else in the sandbox can read the scanner\'s memory or write to its output', { skip, timeout: 120_000 }, async () => {
  const name = await start()
  // The scanner waits for its nonce on stdin; hold stdin open so it stays alive while we probe it.
  const scanner = spawn(engine, ['exec', '-i', name, '/opt/scan-node', '/opt/bouncer/scanner/main.js', '--url', 'https://github.com/octocat/Hello-World', '--nonce-stdin'], { stdio: ['pipe', 'ignore', 'ignore'] })
  // A control: an ordinary node process of the same user, which CAN be read (so the probe itself works).
  const control = spawn(engine, ['exec', '-i', name, 'node', '-e', 'process.title = "control-proc"; process.stdin.resume()'], { stdio: ['pipe', 'ignore', 'ignore'] })
  try {
    await new Promise(resolve => setTimeout(resolve, 3000))
    const probe = `
      for p in /proc/[0-9]*; do
        exe=$(readlink $p/exe 2>/dev/null); comm=$(cat $p/comm 2>/dev/null)
        [ "$comm" = MainThread ] || [ "$comm" = control-proc ] || continue
        kind=control; [ -z "$exe" ] && kind=scanner
        for f in mem maps environ; do head -c 1 $p/$f >/dev/null 2>&1 && echo "$kind $f readable" || echo "$kind $f denied"; done
        ls $p/fd >/dev/null 2>&1 && echo "$kind fd readable" || echo "$kind fd denied"
        (: >> $p/fd/1) 2>/dev/null && echo "$kind stdout writable" || echo "$kind stdout denied"
      done`
    const r = await exec(name, ['sh', '-c', probe], { timeoutMs: 30_000 })
    const lines = r.stdout.trim().split('\n')
    for (const what of ['mem', 'maps', 'environ', 'fd', 'stdout']) {
      assert.ok(lines.some(l => l.startsWith(`scanner ${what} denied`)), `scanner ${what} must be denied:\n${r.stdout}`)
    }
    assert.ok(!lines.some(l => /^scanner .* (readable|writable)$/.test(l)), r.stdout)
    assert.ok(lines.includes('control maps readable') && lines.includes('control fd readable'), `the control process must be readable, or the probe proves nothing:\n${r.stdout}`)
  } finally {
    scanner.stdin.end(); control.stdin.end(); scanner.kill(); control.kill()
  }
})

test('the sandbox keeps no container log, has no setuid programs, and ends on its own within the hour', { skip, timeout: 120_000 }, async () => {
  const name = await start()
  await exec(name, ['sh', '-c', 'echo should-not-be-kept > /proc/1/fd/1'])
  const info = await run(engine, ['inspect', '--format', '{{.HostConfig.LogConfig.Type}} {{.HostConfig.AutoRemove}} {{.Config.Cmd}}', name], { timeoutMs: 30_000 })
  assert.match(info.stdout, /^none true \[sleep 3600\]/)
  const setuid = await exec(name, ['find', '/', '-xdev', '-type', 'f', '-perm', '/6000'])
  assert.equal(setuid.stdout.trim(), '')
})
