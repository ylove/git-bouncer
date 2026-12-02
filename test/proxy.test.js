// The sandbox's egress proxy (sandbox/proxy/proxy.js): what it lets through and what it refuses.
// Everything that reaches the proxy comes from the sandbox, so every input here is treated as hostile.
// No network: the proxy listens on loopback, names are resolved by a stub, and "upstream" is a local
// echo server reached through a stub connect (so a public-looking address can stand for it).

import { test } from 'node:test'
import assert from 'node:assert/strict'
import net from 'node:net'
import {
  hostName, parseAllowlist, isAllowed, parseRequest, sanitize, parseIPv4, parseIPv6, addressProblem, inPrefix,
  readLocalNetworks, engineHostAddresses, makeLog, startProxy, REFUSALS, LIMITS, ENGINE_HOST_NAMES,
} from '../sandbox/proxy/proxy.js'

const ALLOW = parseAllowlist(['github.com', 'registry.npmjs.org', 'api.osv.dev', 'nuget.org', '*.nuget.org'])
const at = (...parts) => parts.join('@') // email-shaped strings are built at run time (CI hygiene)
const ch = code => String.fromCharCode(code)

test('host names: plain ASCII DNS names only, lower-cased after the check', () => {
  assert.equal(hostName('github.com'), 'github.com')
  assert.equal(hostName('GitHub.COM'), 'github.com')
  assert.equal(hostName('api.nuget.org'), 'api.nuget.org')
  assert.equal(hostName('xn--80ak6aa92e.com'), 'xn--80ak6aa92e.com')
  for (const bad of ['', 'github', 'github.com.', '.github.com', 'git..hub.com', 'git_hub.com', '-github.com', 'github-.com',
    'github.com:443', at('user', 'github.com'), 'github.com/x', '[::1]', '127.0.0.1', '127.1', '0x7f.0.0.1', '0x7f.1', '2130706433',
    '1.2.3.4.5', 'a.123', `${'a'.repeat(64)}.com`, `${'a.'.repeat(127)}com`, 'github com', `github.com${ch(0)}`, null, undefined, 42]) {
    assert.equal(hostName(bad), null, JSON.stringify(bad))
  }
  // U+212A KELVIN SIGN lower-cases to an ASCII "k": the ASCII check comes first, so it can't become a listed name.
  assert.equal(hostName(`${ch(0x212a)}ey.example`), null)
  assert.equal(hostName(`g${ch(0x131)}thub.com`), null) // dotless i
  assert.equal(hostName(`github.com${ch(0x200b)}`), null) // zero-width space
})

test('the allowlist: exact names, and "*.x" for names under x but not x itself', () => {
  assert.ok(isAllowed('github.com', ALLOW))
  assert.ok(isAllowed('api.nuget.org', ALLOW))
  assert.ok(isAllowed('azuresearch-usnc.nuget.org', ALLOW))
  assert.ok(isAllowed('nuget.org', ALLOW))
  for (const no of ['evilnuget.org', 'nuget.org.evil.example', 'gist.github.com', 'github.com.evil.example', 'registry.npmjs.org.evil.example',
    'api.osv.dev.evil.example', 'example.com']) assert.ok(!isAllowed(no, ALLOW), no)
  assert.ok(!isAllowed('example.com', parseAllowlist(['*.example.com'])), 'a wildcard does not cover the domain itself')
  for (const bad of [[], ['*'], ['*.'], ['**.example.com'], ['127.0.0.1'], ['github.com.'], ['exa mple.com'], ['*.com.'], [42]]) {
    assert.throws(() => parseAllowlist(bad), /host name|empty/, JSON.stringify(bad))
  }
})

test('requests: only CONNECT to an allowlisted name on port 443', () => {
  const ok = parseRequest('CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\nUser-Agent: git/2', ALLOW)
  assert.deepEqual(ok, { host: 'github.com', port: 443 })
  assert.deepEqual(parseRequest('CONNECT GitHub.Com:443 HTTP/1.0', ALLOW), { host: 'github.com', port: 443 })
  // A name that starts with a digit and uses only hex letters is still a name when its last label is one.
  assert.deepEqual(parseRequest('CONNECT 1a.cafe:443 HTTP/1.1', parseAllowlist(['1a.cafe'])), { host: '1a.cafe', port: 443 })
  const cases = [
    ['GET http://github.com/ HTTP/1.1', 'method'],
    ['connect github.com:443 HTTP/1.1', 'method'],
    ['POST / HTTP/1.1', 'method'],
    ['CONNECT github.com:80 HTTP/1.1', 'port'],
    ['CONNECT github.com:0443 HTTP/1.1', 'port'],
    ['CONNECT github.com:443x HTTP/1.1', 'port'],
    ['CONNECT github.com HTTP/1.1', 'port'],
    ['CONNECT github.com:22 HTTP/1.1', 'port'],
    ['CONNECT [::1]:443 HTTP/1.1', 'ip-literal'],
    ['CONNECT [::ffff:169.254.169.254]:443 HTTP/1.1', 'ip-literal'],
    ['CONNECT 169.254.169.254:443 HTTP/1.1', 'ip-literal'],
    ['CONNECT 127.1:443 HTTP/1.1', 'ip-literal'],
    ['CONNECT 2130706433:443 HTTP/1.1', 'ip-literal'],
    ['CONNECT 0x7f000001:443 HTTP/1.1', 'ip-literal'],
    ['CONNECT 0x7f.0.0.1:443 HTTP/1.1', 'ip-literal'],
    [`CONNECT ${at('user', 'github.com')}:443 HTTP/1.1`, 'userinfo'],
    [`CONNECT ${at('github.com', 'evil.example')}:443 HTTP/1.1`, 'userinfo'],
    ['CONNECT github.com.:443 HTTP/1.1', 'trailing-dot'],
    ['CONNECT github.com%2eevil.example:443 HTTP/1.1', 'bad-host'],
    ['CONNECT git_hub.com:443 HTTP/1.1', 'bad-host'],
    ['CONNECT host.docker.internal:443 HTTP/1.1', 'not-allowed'],
    ['CONNECT metadata.google.internal:443 HTTP/1.1', 'not-allowed'],
    ['CONNECT github.com.evil.example:443 HTTP/1.1', 'not-allowed'],
    ['CONNECT evilnuget.org:443 HTTP/1.1', 'not-allowed'],
    ['CONNECT github.com:443 HTTP/2.0', 'malformed'],
    ['CONNECT github.com:443  HTTP/1.1', 'malformed'],
    ['CONNECT\tgithub.com:443 HTTP/1.1', 'malformed'],
    ['CONNECT github.com:443', 'malformed'],
    [`CONNECT ${'a'.repeat(600)}.com:443 HTTP/1.1`, 'malformed'],
    ['', 'malformed'],
    [`CONNECT github.com:443 HTTP/1.1${ch(0)}`, 'malformed'],
    [`CONNECT gith${ch(0x131)}b.com:443 HTTP/1.1`, 'bad-host'],
  ]
  for (const [line, reason] of cases) {
    const r = parseRequest(line, ALLOW)
    assert.equal(r.refuse, reason, `${JSON.stringify(line)} -> ${JSON.stringify(r)}`)
    assert.ok(REFUSALS.includes(r.refuse))
  }
})

test('request-line parsing stays linear on long hostile input', () => {
  const t = Date.now()
  for (const head of [`CONNECT ${'a'.repeat(1_000_000)}`, `${'A'.repeat(1_000_000)} x HTTP/1.1`, `CONNECT ${'a:'.repeat(500_000)}443 HTTP/1.1`, ' '.repeat(1_000_000)]) {
    assert.equal(parseRequest(head, ALLOW).refuse, 'malformed')
  }
  assert.ok(Date.now() - t < 2000, `took ${Date.now() - t} ms`)
})

test('log text from the sandbox is one short line of plain characters', () => {
  assert.equal(sanitize('github.com:443'), 'github.com:443')
  assert.equal(sanitize(''), '-')
  assert.equal(sanitize('a\nb\rc d\te'), 'a?b?c?d?e')
  assert.equal(sanitize(`x${ch(0x202e)}y${ch(0x2028)}z${ch(0x1b)}[31m`), 'x?y?z??31m')
  const long = sanitize('a'.repeat(500))
  assert.equal(long, `${'a'.repeat(100)}...`)
  assert.match(sanitize(`${'x'.repeat(50)}\n${'y'.repeat(200)}`), /^[A-Za-z0-9._:=?-]+$/)
})

test('IPv4 and IPv6 parsing is strict', () => {
  assert.deepEqual([...parseIPv4('192.168.1.10')], [192, 168, 1, 10])
  for (const bad of ['192.168.1', '192.168.1.256', '01.2.3.4', '1.2.3.4.5', '0x7f.0.0.1', '1.2.3.-4', ' 1.2.3.4', '']) assert.equal(parseIPv4(bad), null, bad)
  assert.deepEqual([...parseIPv6('::1')], [...Array(15).fill(0), 1])
  assert.deepEqual([...parseIPv6('::ffff:127.0.0.1')].slice(10), [0xff, 0xff, 127, 0, 0, 1])
  assert.deepEqual([...parseIPv6('fe80::1%eth0')].slice(0, 2), [0xfe, 0x80])
  assert.deepEqual([...parseIPv6('2001:db8:0:0:0:0:0:1')], [...parseIPv6('2001:db8::1')])
  for (const bad of ['1:2:3:4:5:6:7:8:9', '::1::', 'gggg::1', '1.2.3.4', '', ':::', '::ffff:1.2.3.256']) assert.equal(parseIPv6(bad), null, bad)
})

test('addresses: loopback, private, link-local, CGNAT, unique-local, multicast and their mapped forms are refused', () => {
  const cases = {
    '127.0.0.1': 'loopback', '127.255.255.254': 'loopback', '10.1.2.3': 'private', '172.16.0.1': 'private', '172.31.255.255': 'private',
    '192.168.65.254': 'private', '169.254.169.254': 'link-local', '169.254.170.2': 'link-local', '100.64.0.1': 'cgnat', '100.127.255.255': 'cgnat',
    '0.0.0.0': 'this-network', '0.1.2.3': 'this-network', '224.0.0.1': 'multicast', '239.255.255.250': 'multicast',
    '255.255.255.255': 'reserved', '240.0.0.1': 'reserved', '192.0.0.170': 'special', '192.0.2.1': 'documentation', '198.18.0.1': 'benchmark',
    '::': 'unspecified', '::1': 'loopback', '::ffff:127.0.0.1': 'ipv4-mapped-loopback', '::ffff:7f00:1': 'ipv4-mapped-loopback',
    '::ffff:169.254.169.254': 'ipv4-mapped-link-local', '::ffff:a9fe:a9fe': 'ipv4-mapped-link-local', '::ffff:10.0.0.1': 'ipv4-mapped-private',
    '::127.0.0.1': 'ipv4-compatible', '::8.8.8.8': 'ipv4-compatible', '64:ff9b::a9fe:a9fe': 'nat64-link-local', '64:ff9b::127.0.0.1': 'nat64-loopback',
    '64:ff9b:1::1': 'nat64-local', 'fe80::1': 'link-local', 'fe80::1%eth0': 'link-local', 'febf::1': 'link-local', 'fec0::1': 'site-local',
    'fc00::1': 'unique-local', 'fd12:3456::1': 'unique-local', 'ff02::1': 'multicast', 'ff05::2': 'multicast', '2001:db8::1': 'documentation',
    '2001::1': 'special', '2001:0:4136:e378::1': 'special', '2002:7f00:1::1': '6to4', '3fff::1': 'documentation', '100::1': 'reserved', '4000::1': 'reserved',
    'not-an-address': 'unparsable', '': 'unparsable',
  }
  for (const [a, want] of Object.entries(cases)) assert.equal(addressProblem(a), want, a)
  for (const ok of ['140.82.112.3', '104.16.1.1', '8.8.8.8', '172.32.0.1', '100.128.0.1', '169.253.255.255', '2606:4700::1111', '2620:1ec:21::14',
    '::ffff:8.8.8.8', '64:ff9b::808:808']) assert.equal(addressProblem(ok), null, ok)
})

test('addresses on the proxy container\'s own networks are refused, in IPv4, mapped and NAT64 forms', () => {
  // A public range on a local network (a custom Docker bridge range, a host with a public subnet).
  const local = [{ bytes: parseIPv4('8.8.0.0'), prefix: 16, label: 'local-network' }, { bytes: parseIPv4('9.9.9.9'), prefix: 32, label: 'gateway' },
    { bytes: parseIPv6('2600:1f18::'), prefix: 32, label: 'local-network' }]
  assert.equal(addressProblem('8.8.8.8', local), 'local-network')
  assert.equal(addressProblem('::ffff:8.8.8.8', local), 'local-network')
  assert.equal(addressProblem('64:ff9b::808:808', local), 'local-network')
  assert.equal(addressProblem('9.9.9.9', local), 'gateway')
  assert.equal(addressProblem('9.9.9.8', local), null)
  assert.equal(addressProblem('2600:1f18:1234::1', local), 'local-network')
  assert.equal(addressProblem('2600:1f19::1', local), null)
  assert.ok(inPrefix(parseIPv4('172.20.5.4'), parseIPv4('172.20.0.0'), 16))
  assert.ok(!inPrefix(parseIPv4('172.21.5.4'), parseIPv4('172.20.0.0'), 16))
  assert.ok(!inPrefix(parseIPv4('1.2.3.4'), parseIPv6('::1'), 8), 'families never match each other')
})

test('the proxy\'s own networks come from its interfaces and route tables', () => {
  const route = [
    'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT',
    'eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0', // default via 172.17.0.1
    'eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0', // 172.17.0.0/16
    'eth1\t000008C8\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0', // 200.8.0.0/16, a public range on a local network
  ].join('\n')
  // 2a01:0:0:40::/64 on eth0, and a default route via 2a01::1.
  const route6 = '2a010000000000400000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n' +
    '00000000000000000000000000000000 00 00000000000000000000000000000000 00 2a010000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n'
  const nets = readLocalNetworks({ interfaces: { eth0: [{ address: '172.17.0.3', family: 'IPv4', cidr: '172.17.0.3/16' }] }, route, route6 })
  assert.equal(addressProblem('172.17.0.1', nets), 'private', 'private wins over the local labels')
  assert.equal(addressProblem('200.8.1.2', nets), 'local-network')
  assert.equal(addressProblem('2a01::1', nets), 'gateway')
  assert.equal(addressProblem('2a01:0:0:40::9', nets), 'local-network')
  assert.equal(addressProblem('2a01:0:0:41::9', nets), null, 'a /64 route only covers its own /64')
  assert.equal(addressProblem('200.9.1.2', nets), null)
  // Unreadable tables are no networks, not a crash.
  assert.deepEqual(readLocalNetworks({ interfaces: {}, route: 'garbage\nx y z', route6: 'nope' }), [])
})

test('the engine host\'s own names are looked up and refused', async () => {
  const lookup = async name => (name === 'host.docker.internal' ? [{ address: '203.0.113.9', family: 4 }] : name === 'host.containers.internal' ? [{ address: '9.9.9.9', family: 4 }] : Promise.reject(new Error('ENOTFOUND')))
  const found = await engineHostAddresses(lookup, 1000)
  assert.ok(ENGINE_HOST_NAMES.includes('host.docker.internal') && ENGINE_HOST_NAMES.includes('host.containers.internal'))
  assert.equal(addressProblem('9.9.9.9', found), 'engine-host')
  const slow = await engineHostAddresses(() => new Promise(() => {}), 50)
  assert.deepEqual(slow, [], 'a lookup that never answers does not hold the proxy up')
})

test('the log stops after its limit, with one line saying so', () => {
  const lines = []
  const log = makeLog({ max: 3, write: s => lines.push(s) })
  for (let i = 0; i < 10; i++) log(`git-bouncer-proxy refused not-allowed h${i}.example`)
  assert.deepEqual(lines, ['git-bouncer-proxy refused not-allowed h0.example\n', 'git-bouncer-proxy refused not-allowed h1.example\n',
    'git-bouncer-proxy refused not-allowed h2.example\n', 'git-bouncer-proxy log-limit\n'])
})

// --- the running proxy, on loopback -----------------------------------------------------------------------

const PUBLIC = '140.82.112.3' // stands for github.com; connect() is a stub, so nothing goes out

async function harness({ lookup, limits = {}, local = () => [] } = {}) {
  const echo = net.createServer(s => s.pipe(s))
  await new Promise(resolve => echo.listen(0, '127.0.0.1', resolve))
  const lines = []
  const connects = []
  const lookups = []
  const server = await startProxy({
    allow: ALLOW, port: 0, host: '127.0.0.1', limits: { ...LIMITS, ...limits }, log: l => lines.push(l), local,
    lookup: async name => { lookups.push(name); return lookup ? lookup(name) : [{ address: PUBLIC, family: 4 }] },
    connect: opts => { connects.push(opts.host); return net.connect({ host: '127.0.0.1', port: echo.address().port }) },
  })
  const port = server.address().port
  /** Send raw bytes, return everything the proxy answers before it closes (or `waitMs` passes). */
  const talk = (bytes, { waitMs = 3000, after } = {}) => new Promise(resolve => {
    const s = net.connect({ host: '127.0.0.1', port })
    let got = ''
    s.on('connect', () => { s.write(bytes); if (after) setTimeout(() => s.write(after), 100) })
    s.on('data', d => { got += d.toString('latin1') })
    const done = () => { s.destroy(); resolve(got) }
    s.on('close', done); s.on('error', done)
    setTimeout(done, waitMs)
  })
  const close = async () => { server.close(); echo.close() }
  return { talk, lines, connects, lookups, close, port }
}

test('an allowed name is tunnelled to the address the proxy checked, with no second lookup', async () => {
  const h = await harness()
  try {
    const got = await h.talk('CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\nhello-before-200', { waitMs: 800, after: '|more' })
    assert.ok(got.startsWith('HTTP/1.1 200 Connection established\r\n\r\n'), JSON.stringify(got))
    assert.ok(got.includes('hello-before-200') && got.includes('|more'), 'bytes before and after the 200 both reach upstream')
    assert.deepEqual(h.connects, [PUBLIC], 'connected to the checked address, not the name')
    assert.deepEqual(h.lookups, ['github.com'])
    assert.ok(h.lines.includes('git-bouncer-proxy allowed github.com'))
  } finally { await h.close() }
})

test('a name that resolves to ANY private address is refused, even next to a public one (DNS rebinding)', async () => {
  const answers = {
    'github.com': [{ address: PUBLIC, family: 4 }, { address: '169.254.169.254', family: 4 }],
    'registry.npmjs.org': [{ address: '2606:4700::6810:1', family: 6 }, { address: '::ffff:127.0.0.1', family: 6 }],
    'api.osv.dev': [{ address: '10.0.0.5', family: 4 }],
    'api.nuget.org': [],
  }
  const h = await harness({ lookup: name => answers[name] ?? Promise.reject(new Error('ENOTFOUND')) })
  try {
    for (const name of ['github.com', 'registry.npmjs.org', 'api.osv.dev']) {
      assert.match(await h.talk(`CONNECT ${name}:443 HTTP/1.1\r\n\r\n`), /^HTTP\/1\.1 403 /, name)
    }
    assert.match(await h.talk('CONNECT api.nuget.org:443 HTTP/1.1\r\n\r\n'), /^HTTP\/1\.1 502 /)
    assert.match(await h.talk('CONNECT www.nuget.org:443 HTTP/1.1\r\n\r\n'), /^HTTP\/1\.1 502 /)
    assert.deepEqual(h.connects, [], 'nothing was connected to')
    assert.ok(h.lines.includes('git-bouncer-proxy refused address github.com=169.254.169.254=link-local'), h.lines.join('\n'))
    assert.ok(h.lines.includes('git-bouncer-proxy refused address registry.npmjs.org=::ffff:127.0.0.1=ipv4-mapped-loopback'), h.lines.join('\n'))
    assert.ok(h.lines.includes('git-bouncer-proxy refused address api.osv.dev=10.0.0.5=private'))
    assert.ok(h.lines.includes('git-bouncer-proxy refused dns api.nuget.org'))
  } finally { await h.close() }
})

test('the proxy\'s own networks (where the engine host is) are refused for allowed names too', async () => {
  const h = await harness({ local: () => [{ bytes: parseIPv4(PUBLIC), prefix: 32, label: 'engine-host' }] })
  try {
    assert.match(await h.talk('CONNECT github.com:443 HTTP/1.1\r\n\r\n'), /^HTTP\/1\.1 403 /)
    assert.ok(h.lines.includes(`git-bouncer-proxy refused address github.com=${PUBLIC}=engine-host`))
  } finally { await h.close() }
})

test('refusals: plain http, other ports, IP literals and unlisted names, each logged in the one fixed form', async () => {
  const h = await harness()
  try {
    const tries = [
      ['GET http://github.com/ HTTP/1.1\r\nHost: github.com\r\n\r\n', 405],
      ['CONNECT github.com:22 HTTP/1.1\r\n\r\n', 403],
      ['CONNECT 169.254.169.254:443 HTTP/1.1\r\n\r\n', 403],
      ['CONNECT [fd00::1]:443 HTTP/1.1\r\n\r\n', 403],
      ['CONNECT host.docker.internal:443 HTTP/1.1\r\n\r\n', 403],
      ['CONNECT host.containers.internal:443 HTTP/1.1\r\n\r\n', 403],
      [`CONNECT ${at('x', 'github.com')}:443 HTTP/1.1\r\n\r\n`, 403],
      ['CONNECT github.com.:443 HTTP/1.1\r\n\r\n', 403],
      // Log injection: a forged line in the request target must not become a line of its own.
      ['CONNECT evil.example:443\ngit-bouncer-proxy allowed evil.example HTTP/1.1\r\n\r\n', 405],
      [`CONNECT ${ch(0x202e)}moc.buhtig:443 HTTP/1.1\r\n\r\n`, 403],
    ]
    for (const [req, status] of tries) assert.match(await h.talk(req), new RegExp(`^HTTP/1\\.1 ${status} `), JSON.stringify(req))
    assert.deepEqual(h.connects, [])
    assert.deepEqual(h.lookups, [], 'nothing refused was ever looked up')
    assert.equal(h.lines.length, tries.length)
    for (const l of h.lines) assert.match(l, /^git-bouncer-proxy refused ([a-z-]+) [A-Za-z0-9._:=?-]+(\.\.\.)?$/, l)
    for (const l of h.lines) assert.ok(REFUSALS.includes(l.split(' ')[2]), l)
    assert.ok(!h.lines.some(l => l.startsWith('git-bouncer-proxy allowed')), 'the forged line stayed inside a refusal line')
  } finally { await h.close() }
})

test('limits: too many connections, a slow or oversized request head, and an idle tunnel are all cut off', async () => {
  const h = await harness({ limits: { maxConnections: 2, maxWaiting: 0, headTimeoutMs: 200, headBytes: 256, idleMs: 300 } })
  try {
    // Two idle connections hold both slots: the third is turned away at once.
    const hold = [h.talk('CONN', { waitMs: 150 }), h.talk('CONN', { waitMs: 150 })]
    await new Promise(resolve => setTimeout(resolve, 50))
    assert.match(await h.talk('CONNECT github.com:443 HTTP/1.1\r\n\r\n', { waitMs: 1000 }), /^HTTP\/1\.1 503 /)
    await Promise.all(hold)
    await new Promise(resolve => setTimeout(resolve, 100))
    assert.match(await h.talk('CONNECT github.com:443 HTTP/1.1\r\n', { waitMs: 2000 }), /^HTTP\/1\.1 408 /, 'a head that never ends')
    assert.match(await h.talk(`CONNECT github.com:443 HTTP/1.1\r\nX: ${'a'.repeat(400)}\r\n\r\n`), /^HTTP\/1\.1 431 /)
    const t = Date.now()
    const got = await h.talk('CONNECT github.com:443 HTTP/1.1\r\n\r\n', { waitMs: 5000 })
    assert.match(got, /^HTTP\/1\.1 200 /)
    assert.ok(Date.now() - t < 3000, 'an idle tunnel is closed after the idle limit')
    for (const r of ['busy', 'head-timeout', 'head-too-large']) assert.ok(h.lines.some(l => l.startsWith(`git-bouncer-proxy refused ${r} `)), r)
  } finally { await h.close() }
})

test('a connection over the limit waits for a free slot instead of being refused, and only a full queue is "busy"', async () => {
  const h = await harness({ limits: { maxConnections: 1, maxWaiting: 1, queueWaitMs: 2_000, headTimeoutMs: 1_000 } })
  try {
    const { connect } = await import('node:net')
    const open = () => new Promise(resolve => { const s = connect(h.port, '127.0.0.1', () => resolve(s)) })
    const first = await open() // holds the only slot (its request never completes until it closes)
    const second = await open() // waits
    const third = await open() // queue full: refused at once
    const reply = await new Promise(resolve => { let b = ''; third.on('data', d => { b += d }); third.on('close', () => resolve(b)) })
    assert.match(reply, /^HTTP\/1\.1 503/)
    let secondGot = ''
    second.on('data', d => { secondGot += d })
    first.destroy() // frees the slot: the waiting one is served (its head times out, so it gets an answer)
    await new Promise(resolve => second.on('close', resolve))
    assert.match(secondGot, /^HTTP\/1\.1 408/, 'the waiting connection was served, not refused as busy')
  } finally { await h.close() }
})
