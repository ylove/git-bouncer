import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { shQuote, setupScript, createArgs, createCodespaceRuntime, DEVCONTAINER, DEVCONTAINER_SHA256, SSH_OPTIONS, validBranch, sandboxCopyScript, dockerOverSsh,
  CODESPACES_DIR, TOKEN_FILES, LOCKDOWN_FAILED, LOCKDOWN_OK, LOCKDOWN_LOST, tokenSweep, sweepJs, lockCheckScript, lockdownScript, lockStepScript } from '../src/runtimes/codespace.js'
import { runArgs, LABEL, SCANNER_NODE, networkCreateArgs, NETWORK_INSPECT_FORMAT, SANDBOX_DNS, proxyRunArgs, egressAllowlist } from '../src/runtimes/container.js'

// The real sandbox config as committed (a Windows checkout may have turned its LFs into CRLFs; GitHub serves
// the committed bytes), and as GitHub's contents API returns it (base64, wrapped).
const CONFIG = Buffer.from((await readFile(new URL(`../${DEVCONTAINER}`, import.meta.url), 'utf8')).replace(/\r\n/g, '\n'))
const CONFIG_B64 = CONFIG.toString('base64').replace(/.{60}/g, '$&\n')
const isConfigLookup = args => args[0] === 'api' && String(args[1]).startsWith('repos/ylove/git-bouncer/contents/')
const isHeadLookup = args => args[0] === 'api' && String(args[1]).startsWith('repos/ylove/git-bouncer/commits/')
const HEAD = 'c'.repeat(40)
/** Answers the branch-head and sandbox-config lookups (the real file, at HEAD), and passes everything else to exec. */
const withConfig = (exec, b64 = CONFIG_B64, head = () => HEAD) => async (cmd, args, o) => (
  isHeadLookup(args) ? { code: 0, stdout: `${head()}\n`, stderr: '' }
    : isConfigLookup(args) ? (String(args[1]).endsWith(`?ref=${HEAD}`) ? { code: 0, stdout: `${b64}\n`, stderr: '' } : { code: 1, stdout: '', stderr: 'HTTP 404' })
      : exec(cmd, args, o))

test('shQuote makes any value a single inert shell word', () => {
  assert.equal(shQuote("it's"), "'it'\\''s'")
  if (process.platform !== 'win32') {
    for (const v of ['$(touch /tmp/x)', '`id`', 'a b', "'; rm -rf ~; '", '\\n', '$HOME']) {
      assert.equal(execFileSync('sh', ['-c', `printf %s ${shQuote(v)}`], { encoding: 'utf8' }), v)
    }
  }
})

/** The words of a command built with shQuote (what the remote shell will see). */
const words = cmd => {
  const out = []
  let i = 0
  while (i < cmd.length) {
    if (cmd[i] === ' ') { i++; continue }
    let w = ''
    while (i < cmd.length && cmd[i] !== ' ') {
      if (cmd[i] === "'") { const j = cmd.indexOf("'", i + 1); w += cmd.slice(i + 1, j); i = j + 1 } else if (cmd[i] === '\\') { w += cmd[i + 1]; i += 2 } else w += cmd[i++]
    }
    out.push(w)
  }
  return out
}

test('engine commands go to the Codespace over ssh as `docker` plus quoted words, with nothing from the local environment', async () => {
  const sent = []
  const exec = dockerOverSsh(async (command, o) => { sent.push({ command, o }); return { code: 0, stdout: 'ok', stderr: '' } })
  const tricky = ['exec', "it's", '$(touch /tmp/x)', 'a b', '`id`', '{{.Id}}\t{{.Created}}']
  assert.equal((await exec('docker', tricky, { env: { SECRET_TOKEN: 'x' }, input: 'n\n', timeoutMs: 5 })).stdout, 'ok')
  assert.deepEqual(words(sent[0].command), ['docker', ...tricky])
  assert.deepEqual(sent[0].o, { input: 'n\n', timeoutMs: 5 }, 'the local environment is dropped')
  if (process.platform !== 'win32') {
    const printed = execFileSync('sh', ['-c', `docker() { printf '%s\\0' "$@"; }; ${sent[0].command}`], { encoding: 'utf8' })
    assert.deepEqual(printed.split('\0').slice(0, -1), tricky, 'each argument arrives as one inert word')
  }
})

test('the Codespace is created from git-bouncer itself with the pinned sandbox devcontainer', () => {
  const args = createArgs()
  assert.equal(args[args.indexOf('--repo') + 1], 'ylove/git-bouncer')
  assert.equal(args[args.indexOf('--devcontainer-path') + 1], DEVCONTAINER)
  assert.ok(args.includes('--retention-period') && args.includes('--idle-timeout'))
})

test('the sandbox devcontainer has a pinned image and no lifecycle commands', async () => {
  const text = await readFile(new URL(`../${DEVCONTAINER}`, import.meta.url), 'utf8')
  const conf = JSON.parse(text.replace(/^\s*\/\/.*$/gm, ''))
  assert.match(conf.image, /@sha256:[0-9a-f]{64}$/)
  // Two features, both from the devcontainers project and pinned by digest: the SSH server (gh codespace ssh
  // needs it) and Docker, without Compose (the sandbox container runs in it).
  assert.deepEqual(Object.keys(conf.features ?? {}).map(k => k.replace(/@sha256:[0-9a-f]{64}$/, '@sha256')),
    ['ghcr.io/devcontainers/features/sshd@sha256', 'ghcr.io/devcontainers/features/docker-in-docker@sha256'])
  assert.deepEqual(Object.values(conf.features), [{}, { dockerDashComposeVersion: 'none' }])
  for (const k of ['initializeCommand', 'onCreateCommand', 'updateContentCommand', 'postCreateCommand', 'postStartCommand', 'postAttachCommand', 'mounts', 'runArgs']) {
    assert.equal(conf[k], undefined, k)
  }
})

test('available() explains exactly what is missing', async () => {
  const fake = responses => async (cmd, args) => responses[args.slice(0, 2).join(' ')] ?? { code: 0, stdout: '', stderr: '' }
  const noScope = createCodespaceRuntime({ exec: fake({ 'api user/codespaces?per_page=1': { code: 1, stdout: '', stderr: 'This API operation needs the "codespace" scope.' } }) })
  assert.match((await noScope.available()).reason, /gh auth refresh -h github\.com -s codespace/)
  const notInstalled = createCodespaceRuntime({ exec: async () => ({ code: -1, stdout: '', stderr: '', error: Object.assign(new Error('x'), { code: 'ENOENT' }) }) })
  assert.match((await notInstalled.available()).reason, /not installed/)
  assert.equal((await createCodespaceRuntime({ exec: fake({ 'api repos/ylove/git-bouncer': { code: 0, stdout: 'false\n', stderr: '' } }) }).available()).ok, true)
})

test('a failed setup still reports the Codespace so it gets deleted', async () => {
  const calls = []
  const exec = async (cmd, args) => {
    calls.push(args.slice(0, 2).join(' '))
    if (args[1] === 'create') return { code: 0, stdout: 'crispy-space-xyz\n', stderr: '' }
    if (args[0] === 'api' && args[1] === 'user/codespaces/crispy-space-xyz') return { code: 0, stdout: 'Available\n', stderr: '' }
    if (args[1] === 'ssh') return { code: 1, stdout: '', stderr: 'boom' }
    return { code: 0, stdout: '', stderr: '' }
  }
  const rt = createCodespaceRuntime({ exec: withConfig(exec) })
  await assert.rejects(rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), e => e.session?.name === 'crispy-space-xyz')
  await rt.destroy({ name: 'crispy-space-xyz' })
  assert.ok(calls.includes('codespace delete'))
})

test('left-behind git-bouncer Codespaces (ours, stopped, not brand new) are swept; running and other ones are left alone', async () => {
  const now = Date.parse('2026-11-29T12:00:00Z')
  const list = [
    { name: 'old-ours', displayName: 'git-bouncer sandbox', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T08:00:00Z', state: 'Shutdown' },
    { name: 'old-ours-run', displayName: 'git-bouncer sandbox 0a1b2c3d', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T11:00:00Z', state: 'Shutdown' },
    { name: 'new-ours', displayName: 'git-bouncer sandbox 1a1b2c3d', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T11:50:00Z', state: 'Shutdown' },
    { name: 'kept-in-use', displayName: 'git-bouncer sandbox 2a1b2c3d', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T08:00:00Z', state: 'Available' },
    { name: 'scan-starting', displayName: 'git-bouncer sandbox 3a1b2c3d', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T08:00:00Z', state: 'Provisioning' },
    { name: 'no-state', displayName: 'git-bouncer sandbox', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T08:00:00Z' },
    { name: 'renamed', displayName: 'git-bouncer sandbox kept', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T08:00:00Z', state: 'Shutdown' },
    { name: 'someone-elses', displayName: 'my work', repository: 'me/app', createdAt: '2026-11-01T08:00:00Z', state: 'Shutdown' },
    { name: 'same-name-other-repo', displayName: 'git-bouncer sandbox', repository: 'me/app', createdAt: '2026-11-01T08:00:00Z', state: 'Shutdown' },
  ]
  const deleted = []
  const exec = async (cmd, args) => {
    if (args[1] === 'list') return { code: 0, stdout: JSON.stringify(list), stderr: '' }
    if (args[1] === 'delete') { deleted.push(args[args.indexOf('--codespace') + 1]); return { code: 0, stdout: '', stderr: '' } }
    return { code: 0, stdout: '', stderr: '' }
  }
  assert.equal(await createCodespaceRuntime({ exec }).sweepStale(now), 2)
  assert.deepEqual(deleted, ['old-ours', 'old-ours-run'])
})

test('a Codespace that fails to delete is reported, with the command to delete it', async () => {
  const logs = []
  const rt = createCodespaceRuntime({ exec: async () => ({ code: 1, stdout: '', stderr: 'nope' }), onLog: s => logs.push(s) })
  await assert.rejects(rt.destroy({ name: 'crispy-space-xyz' }))
  assert.match(logs.join('\n'), /gh codespace delete --codespace crispy-space-xyz/)
})

test('the scan waits until the Codespace is Available, and gives up clearly if it never starts', async () => {
  const states = ['Provisioning', 'Starting', 'Available']
  const seen = []
  const exec = async (cmd, args) => {
    seen.push(args.slice(0, 2).join(' '))
    if (args[1] === 'create') return { code: 0, stdout: 'slow-start\n', stderr: '' }
    if (args[0] === 'api' && args[1] === 'user/codespaces/slow-start') return { code: 0, stdout: `${states.shift() ?? 'Available'}\n`, stderr: '' }
    if (args[1] === 'ssh') return { code: 1, stdout: '', stderr: 'stop here' }
    return { code: 0, stdout: '', stderr: '' }
  }
  const slept = []
  const rt = createCodespaceRuntime({ exec: withConfig(exec), pollMs: 5, sleep: async ms => { slept.push(ms) } })
  await assert.rejects(rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), /could not prepare/)
  assert.equal(slept.length, 2, 'polled until Available, then went on to set up')
  assert.ok(seen.indexOf('codespace ssh') > seen.lastIndexOf('api user/codespaces/slow-start'))

  const failed = createCodespaceRuntime({ exec: withConfig(async (cmd, args) => (args[1] === 'create' ? { code: 0, stdout: 'bad\n', stderr: '' } : args[0] === 'api' ? { code: 0, stdout: 'Failed\n', stderr: '' } : { code: 0, stdout: '', stderr: '' })), sleep: async () => {} })
  await assert.rejects(failed.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), /did not start \(state: Failed\)/)

  let clock = 0
  const stuck = createCodespaceRuntime({ exec: withConfig(async (cmd, args) => (args[1] === 'create' ? { code: 0, stdout: 'stuck\n', stderr: '' } : args[0] === 'api' ? { code: 0, stdout: 'Provisioning\n', stderr: '' } : { code: 0, stdout: '', stderr: '' })),
    startTimeoutMs: 50, pollMs: 10, now: () => clock, sleep: async ms => { clock += ms; if (clock > 1000) throw new Error('never gave up') } })
  await assert.rejects(stuck.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), /did not start within/)
})

test('git-bouncer\'s sandbox folder is copied in over ssh as base64, not with scp (small images have none)', async () => {
  const { mkdtemp, mkdir, writeFile, rm } = await import('node:fs/promises')
  const { tmpdir } = await import('node:os')
  const p = (await import('node:path')).default
  const dir = await mkdtemp(p.join(tmpdir(), 'bouncer-scanner-'))
  const home = await mkdtemp(p.join(tmpdir(), 'bouncer-copy-'))
  const text = "console.log('a $HOME `x` \\'q\\' BOUNCER_EOF')\n"
  try {
    await mkdir(p.join(dir, 'checks'), { recursive: true })
    await writeFile(p.join(dir, 'main.js'), text)
    await writeFile(p.join(dir, 'checks', 'x.js'), Buffer.from([0, 1, 2, 255]))
    const script = await sandboxCopyScript(dir)
    assert.doesNotMatch(script, /console\.log/, 'file contents only ever travel as base64')
    if (process.platform !== 'win32') {
      execFileSync('sh', ['-s'], { input: script, env: { ...process.env, HOME: home } })
      assert.equal(await readFile(p.join(home, 'bouncer', 'sandbox', 'main.js'), 'utf8'), text)
      assert.deepEqual([...await readFile(p.join(home, 'bouncer', 'sandbox', 'checks', 'x.js'))], [0, 1, 2, 255])
    }
  } finally { await rm(dir, { recursive: true, force: true }); await rm(home, { recursive: true, force: true }) }
})

test('DEVCONTAINER_SHA256 is the hash of the sandbox config this version ships', async () => {
  assert.equal(createHash('sha256').update(CONFIG).digest('hex'), DEVCONTAINER_SHA256)
})

test('no Codespace is created when the sandbox config on GitHub is not the one this version was released with', async () => {
  for (const answer of [
    { code: 0, stdout: `${Buffer.from('{"image":"evil","postCreateCommand":"x"}').toString('base64')}\n`, stderr: '' },
    { code: 1, stdout: '', stderr: 'HTTP 404' },
    { code: 0, stdout: 'not base64 at all\n', stderr: '' },
  ]) {
    const calls = []
    const exec = async (cmd, args) => { calls.push(args.slice(0, 2).join(' ')); return isHeadLookup(args) ? { code: 0, stdout: `${HEAD}\n`, stderr: '' } : isConfigLookup(args) ? answer : { code: 0, stdout: 'x\n', stderr: '' } }
    await assert.rejects(createCodespaceRuntime({ exec, startTimeoutMs: 0, sleep: async () => {} }).scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), /not the one this version/)
    assert.ok(!calls.includes('codespace create'), 'nothing created')
  }
  // The lookup names the branch being used.
  const seen = []
  const exec = withConfig(async (cmd, args) => { seen.push(args); return { code: 1, stdout: '', stderr: 'stop' } })
  await assert.rejects(createCodespaceRuntime({ exec: async (c, a, o) => { seen.push(a); return exec(c, a, o) }, branch: 'feature/x' }).scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }))
  assert.ok(seen.some(a => isHeadLookup(a) && a[1].endsWith('/commits/feature%2Fx')), 'the branch head is looked up')
  assert.ok(seen.some(a => isConfigLookup(a) && a[1].endsWith(`?ref=${HEAD}`)), 'and the config is checked at that commit')
})

test('people who can push to git-bouncer are not offered a Codespace created from it (unless they opt in)', async () => {
  const exec = push => async (cmd, args) => (args[0] === 'api' && args[1] === 'repos/ylove/git-bouncer' ? { code: 0, stdout: `${push}\n`, stderr: '' } : { code: 0, stdout: '[]', stderr: '' })
  const maintainer = await createCodespaceRuntime({ exec: exec('true') }).available()
  assert.equal(maintainer.ok, false)
  assert.match(maintainer.reason, /can push to ylove\/git-bouncer/)
  assert.equal((await createCodespaceRuntime({ exec: exec('false') }).available()).ok, true)
  process.env.BOUNCER_CODESPACE_ALLOW_MAINTAINER = '1'
  try { assert.equal((await createCodespaceRuntime({ exec: exec('true') }).available()).ok, true) } finally { delete process.env.BOUNCER_CODESPACE_ALLOW_MAINTAINER }
})

test('every ssh session turns off agent, X11 and port forwarding, whatever ~/.ssh/config says', async () => {
  const sshCalls = []
  const rt = createCodespaceRuntime({ exec: scanExec({ sshCalls }) })
  const r = await rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) })
  await rt.readFile(r.session, 'package.json')
  assert.ok(sshCalls.length >= 10)
  for (const a of sshCalls) {
    const i = a.indexOf('--')
    assert.deepEqual(a.slice(i + 1, i + 1 + SSH_OPTIONS.length), SSH_OPTIONS)
    assert.equal(a.length, i + 2 + SSH_OPTIONS.length, 'then exactly one command word')
  }
  for (const flag of ['-a', '-x', 'ClearAllForwardings=yes']) assert.ok(SSH_OPTIONS.includes(flag))
})

test('an interrupt while the Codespace is being created still finds and deletes it, by this run\'s name', async () => {
  let session = null
  let release
  const created = new Promise(r => { release = r })
  const deleted = []
  const exec = withConfig(async (cmd, args) => {
    if (args[1] === 'create') { await created; return { code: 130, stdout: '', stderr: 'interrupted' } }
    if (args[1] === 'list') return { code: 0, stdout: JSON.stringify([{ name: 'someone-else', displayName: 'git-bouncer sandbox 00000000', repository: 'ylove/git-bouncer' }, { name: 'ours-xyz', displayName: session.displayName, repository: 'ylove/git-bouncer' }]), stderr: '' }
    if (args[1] === 'delete') { deleted.push(args[args.indexOf('--codespace') + 1]); return { code: 0, stdout: '', stderr: '' } }
    return { code: 0, stdout: '', stderr: '' }
  })
  const rt = createCodespaceRuntime({ exec })
  const scanning = rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32), onSession: s => { session = s } })
  await new Promise(r => setImmediate(r))
  assert.ok(session && session.name === null && /^git-bouncer sandbox [0-9a-f]{8}$/.test(session.displayName), 'registered before create returns')
  await rt.destroy(session) // what the interrupt handler does
  assert.deepEqual(deleted, ['ours-xyz'])
  release()
  await assert.rejects(scanning)
})

test('create output with extra lines still yields the Codespace name; no name at all is looked up by display name', async () => {
  const run = async stdout => {
    let session
    const exec = withConfig(async (cmd, args) => {
      if (args[1] === 'create') return { code: 0, stdout, stderr: '' }
      if (args[1] === 'list') return { code: 0, stdout: JSON.stringify([{ name: 'by-display-name', displayName: session.displayName, repository: 'ylove/git-bouncer' }]), stderr: '' }
      if (args[0] === 'api') return { code: 0, stdout: 'Available\n', stderr: '' }
      return { code: 1, stdout: '', stderr: 'stop' }
    })
    return createCodespaceRuntime({ exec }).scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32), onSession: s => { session = s } }).catch(e => e.session?.name)
  }
  assert.equal(await run('named-xyz\nhttps://github.com/codespaces/named-xyz\n'), 'named-xyz')
  assert.equal(await run('https://github.com/codespaces/whatever\n'), 'by-display-name')
})

test('BOUNCER_CODESPACE_BRANCH must be a plain branch of git-bouncer; a bad one makes the runtime unavailable, not a crash', async () => {
  for (const ok of ['main', '8-codespaces', 'feature/x', 'v1.1']) assert.ok(validBranch(ok), ok)
  for (const bad of ['refs/pull/1/head', 'a'.repeat(40).replace(/a/g, 'f'), '../../x', 'a..b', 'x.lock', '/main', 'main/', 'a//b', '-x', 'my branch', '', 'a'.repeat(101)]) assert.ok(!validBranch(bad), bad)
  let calls = 0
  const rt = createCodespaceRuntime({ exec: async () => { calls++; return { code: 0, stdout: '', stderr: '' } }, branch: 'refs/pull/1/head' })
  const a = await rt.available()
  assert.equal(a.ok, false)
  assert.match(a.reason, /BOUNCER_CODESPACE_BRANCH/)
  await assert.rejects(rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), /BOUNCER_CODESPACE_BRANCH/)
  assert.equal(calls, 0, 'gh never called')
})

test('a branch that moves while the Codespace is being created means its config was not checked: refused, and deleted', async () => {
  let heads = [HEAD, 'd'.repeat(40)]
  const calls = []
  const exec = withConfig(async (cmd, args) => {
    calls.push(args.slice(0, 2).join(' '))
    if (args[1] === 'create') return { code: 0, stdout: 'moved-xyz\n', stderr: '' }
    if (args[0] === 'api') return { code: 0, stdout: 'Available\n', stderr: '' }
    return { code: 0, stdout: '', stderr: '' }
  }, CONFIG_B64, () => heads.shift() ?? 'd'.repeat(40))
  const rt = createCodespaceRuntime({ exec })
  await assert.rejects(rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), e => /changed while the Codespace was being created/.test(e.message) && e.session?.name === 'moved-xyz')
  assert.ok(!calls.includes('codespace ssh'), 'nothing ran in it')
  // A branch head that can't be looked up at all: nothing is created.
  const none = []
  const unknown = createCodespaceRuntime({ exec: async (cmd, args) => { none.push(args.slice(0, 2).join(' ')); return isHeadLookup(args) ? { code: 1, stdout: '', stderr: 'HTTP 502' } : { code: 0, stdout: '', stderr: '' } } })
  await assert.rejects(unknown.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), /could not look up branch/)
  assert.ok(!none.includes('codespace create'))
})

test('when GitHub does not say whether you can push to git-bouncer, the Codespace runtime is refused (fail closed)', async () => {
  for (const answer of [{ code: 1, stdout: '', stderr: 'HTTP 502: Bad Gateway' }, { code: 0, stdout: 'null\n', stderr: '' }, { code: 0, stdout: '\n', stderr: '' }]) {
    const exec = async (cmd, args) => (args[0] === 'api' && args[1] === 'repos/ylove/git-bouncer' ? answer : { code: 0, stdout: '[]', stderr: '' })
    const a = await createCodespaceRuntime({ exec }).available()
    assert.equal(a.ok, false, JSON.stringify(answer))
    assert.match(a.reason, /could not check your access/)
  }
})

// --- The scan runs in git-bouncer's hardened sandbox container, inside the Codespace (THREAT_MODEL T9) ---

// Built at run time, so no token-shaped string is ever in the source.
const fakeToken = () => ['gh', 'u_', 'Q'.repeat(36)].join('')
const IMAGE = `sha256:${'e'.repeat(64)}`

/**
 * A fake gh for a whole run. Each ssh session is told apart by its command; engine commands are answered as
 * Docker would. `log` gets one entry per ssh session, `sshCalls` the gh arguments of each.
 */
function scanExec({ setup = { code: 0, stdout: 'BOUNCER-HOME=/var/cs-home\n', stderr: '' }, lock = { code: 0, stdout: `${LOCKDOWN_OK}\n`, stderr: '' }, check = () => ({ code: 0, stdout: `${LOCKDOWN_OK}\n`, stderr: '' }),
  build = { code: 0, stdout: '', stderr: '' }, start = { code: 0, stdout: 'cid\n', stderr: '' }, scan = { code: 0, stdout: 'REPORT', stderr: '' }, log = [], sshCalls = [], docker = [],
  // The Codespace's Docker: which isolated networks it can make ('isolated' = gateway_mode_ipv4, 'legacy' = inhibit_ipv4),
  // and what the egress proxy's log says.
  networkCreate = () => ({ code: 0, stdout: '', stderr: '' }), networkInspect = () => 'true false [{"Subnet":"172.30.0.0/16"}]\n', proxyLog = 'git-bouncer-proxy listening 3128\n' } = {}) {
  let built = false
  let mode = null
  return withConfig(async (cmd, args, o = {}) => {
    if (args[1] === 'create') return { code: 0, stdout: 'locked-xyz\n', stderr: '' }
    if (args[0] === 'api') return { code: 0, stdout: 'Available\n', stderr: '' }
    if (args[1] !== 'ssh') return { code: 0, stdout: '', stderr: '' }
    sshCalls.push(args)
    const command = args[args.length - 1]
    if (command === setupScript()) { log.push('setup'); return setup }
    if (command === 'sh -s') { log.push('copy'); return { code: 0, stdout: '', stderr: '' } }
    if (command === lockStepScript()) { log.push('lock'); return lock }
    if (command === lockCheckScript()) { log.push('check'); return check() }
    const w = words(command)
    if (w[0] !== 'docker') { log.push(`other ${command.slice(0, 20)}`); return { code: 1, stdout: '', stderr: 'unexpected' } }
    const a = w.slice(1)
    docker.push({ args: a, input: o.input })
    const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
    const runName = a[0] === 'run' ? a[a.indexOf('--name') + 1] : ''
    // The main steps are logged by name; the egress allowlist's network and proxy steps (when container.js
    // runs one) as "docker other", or "docker run proxy".
    log.push(a[0] === 'image' ? 'docker image inspect' : a[0] === 'build' ? 'docker build' : a[0] === 'run' ? (runName.endsWith('-proxy') ? 'docker run proxy' : 'docker run')
      : a[0] === 'exec' && a.includes(SCANNER_NODE) ? 'docker exec' : a[0] === 'exec' && a.includes('/work/repo/package.json') ? 'docker exec cat'
        : a[0] === 'exec' && a.some(x => x.startsWith('/work/repo/')) ? 'docker exec cat' : 'docker other')
    if (a[0] === 'image') return built ? ok(`${IMAGE}\t2026-12-01T10:00:00Z\n`) : { code: 1, stdout: '', stderr: 'No such image' }
    if (a[0] === 'build') { if (build.code === 0) built = true; return build }
    if (a[0] === 'run') return runName.endsWith('-proxy') ? ok('pid\n') : start
    if (a[0] === 'network' && a[1] === 'create') { mode = a.includes('com.docker.network.bridge.inhibit_ipv4=true') ? 'legacy' : 'isolated'; return networkCreate(mode) }
    if (a[0] === 'network' && a[1] === 'inspect') return ok(networkInspect(mode))
    if (a[0] === 'network') return ok()
    if (a[0] === 'inspect') return ok(`${JSON.stringify({ bridge: { IPAddress: '172.17.0.5' }, [a.at(-1).replace(/-proxy$/, '-net')]: { IPAddress: '172.30.0.2' } })}\n`)
    if (a[0] === 'exec' && a.includes('/tmp/egress.log')) return ok(proxyLog)
    if (a[0] === 'exec' && a.some(x => x.startsWith('/work/repo/'))) return ok('{"name":"x"}')
    if (a[0] === 'exec') { if (o.onStderr && scan.stderr) o.onStderr(scan.stderr); return scan }
    return ok()
  })
}

/** The main steps of a run, without the egress allowlist's network and proxy steps. */
const mainSteps = log => log.filter(l => l !== 'docker other' && l !== 'docker run proxy')

test('the scan builds git-bouncer\'s sandbox image in the Codespace and runs the scanner in that hardened container, as locally', async () => {
  const log = []
  const docker = []
  const rt = createCodespaceRuntime({ exec: scanExec({ log, docker }) })
  await rt.ensureImage('9.9.9')
  const nonce = 'f'.repeat(32)
  const r = await rt.scan({ url: 'https://github.com/a/b.git', ref: 'v1.0.0', nonce })
  assert.deepEqual(mainSteps(log), ['setup', 'copy', 'docker image inspect', 'docker build', 'docker image inspect', 'lock', 'docker run', 'docker exec', 'check'])
  const build = docker.find(d => d.args[0] === 'build')
  const run = docker.find(d => d.args[0] === 'run' && !d.args[d.args.indexOf('--name') + 1].endsWith('-proxy'))
  const exec = docker.find(d => d.args[0] === 'exec' && d.args.includes(SCANNER_NODE))
  // Built from the copy of the sandbox folder in the Codespace, tagged like a local image.
  assert.deepEqual(build.args.slice(-5), ['--tag', build.args[build.args.indexOf('--tag') + 1], '--label', LABEL, '/var/cs-home/bouncer/sandbox'])
  assert.match(build.args[build.args.indexOf('--tag') + 1], /^git-bouncer-sandbox:9\.9\.9-[0-9a-f]{16}$/)
  // Started by image ID with exactly the local runtime's flags: no mounts, no environment, nothing privileged.
  const name = run.args[run.args.indexOf('--name') + 1]
  assert.match(name, /^git-bouncer-[0-9a-f]{12}$/)
  // On its own network when container.js gives it one (the egress allowlist), as locally; otherwise the default.
  const network = run.args[run.args.indexOf('--network') + 1]
  assert.deepEqual(run.args, runArgs({ name, image: IMAGE, ...(network === 'bridge' ? {} : { network }) }))
  for (const flag of ['-v', '--volume', '--mount', '-e', '--env', '--env-file', '--privileged', '--network=host']) assert.ok(!run.args.includes(flag), flag)
  // The scanner, from the non-dumpable node, with the nonce on stdin only.
  const proxy = exec.args.includes('--proxy') ? exec.args[exec.args.indexOf('--proxy') + 1] : null
  if (proxy !== null) assert.match(proxy, /^http:\/\/172\.30\.0\.2:\d+$/)
  assert.deepEqual(exec.args.filter((x, i, all) => x !== '--proxy' && all[i - 1] !== '--proxy'),
    ['exec', '--interactive', name, SCANNER_NODE, '/opt/bouncer/scanner/main.js', '--url', 'https://github.com/a/b.git', '--nonce-stdin', '--ref', 'v1.0.0'])
  assert.equal(exec.input, `${nonce}\n`)
  assert.ok(!docker.some(d => d.args.some(x => x.includes(nonce))), 'the nonce is never on a command line')
  assert.deepEqual({ reportText: r.reportText, exitCode: r.exitCode, problems: r.problems }, { reportText: 'REPORT', exitCode: 0, problems: [] })
  assert.equal(r.session.name, 'locked-xyz')
  assert.equal(r.session.container.name, name)
})

test('the scanned repo\'s URL and ref reach the container as single words, whatever they contain', async () => {
  const docker = []
  const ref = "v1'; touch /tmp/pwned; echo '$(id)"
  await createCodespaceRuntime({ exec: scanExec({ docker }) }).scan({ url: 'https://github.com/a/b.git', ref, nonce: 'f'.repeat(32) })
  const exec = docker.find(d => d.args[0] === 'exec' && d.args.includes(SCANNER_NODE))
  assert.equal(exec.args[exec.args.indexOf('--ref') + 1], ref)
})

test('every way a Codespace scan fails before the scanner runs deletes the Codespace, even with --keep, and says why', async () => {
  const cases = [
    [{ setup: { code: 1, stdout: '', stderr: 'Docker did not start in the Codespace\n' } }, /could not prepare the Codespace: Docker did not start in the Codespace/, ['setup']],
    [{ setup: { code: 0, stdout: 'BOUNCER-HOME=/home/../etc\n', stderr: '' } }, /home folder is not a plain path/, ['setup']],
    [{ setup: { code: 0, stdout: 'no home line\n', stderr: '' } }, /home folder is not a plain path/, ['setup']],
    [{ build: { code: 1, stdout: '', stderr: 'E: Unable to locate package git' } }, /could not build the sandbox image/, ['setup', 'copy', 'docker image inspect', 'docker build']],
    [{ lock: { code: LOCKDOWN_FAILED, stdout: '', stderr: 'git-bouncer: sudo still works in the Codespace' } }, /could not lock the Codespace's own GitHub token and sudo away \(sudo still works in the Codespace\), so nothing was scanned/, ['setup', 'copy', 'docker image inspect', 'docker build', 'docker image inspect', 'lock']],
    [{ lock: { code: 1, stdout: '', stderr: 'Codespaces did not finish setting up the Codespace' } }, /could not lock .*\(Codespaces did not finish setting up the Codespace\)/, ['setup', 'copy', 'docker image inspect', 'docker build', 'docker image inspect', 'lock']],
    [{ start: { code: 125, stdout: '', stderr: 'docker: Error response from daemon: something' } }, /could not start the sandbox/, ['setup', 'copy', 'docker image inspect', 'docker build', 'docker image inspect', 'lock', 'docker run']],
  ]
  for (const [answers, message, steps] of cases) {
    const log = []
    await assert.rejects(createCodespaceRuntime({ exec: scanExec({ ...answers, log }) }).scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }),
      e => message.test(e.message) && e.discardSandbox === true && e.session?.name === 'locked-xyz', message.source)
    assert.deepEqual(mainSteps(log), steps, message.source)
  }
})

test('the lockdown is checked again after the scan; a run after which it no longer holds says so', async () => {
  for (const check of [() => ({ code: LOCKDOWN_FAILED, stdout: '', stderr: 'git-bouncer: sudo still works in the Codespace' }), () => ({ code: 0, stdout: '', stderr: '' }), () => ({ code: 255, stdout: `${LOCKDOWN_OK}\n`, stderr: 'connection closed' })]) {
    const lost = await createCodespaceRuntime({ exec: scanExec({ check }) }).scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) })
    assert.deepEqual(lost.problems, [LOCKDOWN_LOST])
    assert.equal(lost.session.problem, LOCKDOWN_LOST)
    assert.equal(lost.reportText, 'REPORT', 'the report is still returned, and made incomplete by the problem')
  }
  // A scan the container ended badly is returned as such (and made incomplete by the caller).
  const failed = await createCodespaceRuntime({ exec: scanExec({ scan: { code: 137, stdout: '', stderr: 'killed' } }) }).scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) })
  assert.equal(failed.exitCode, 137)
})

test('readFile re-checks the lockdown, then reads from the sandbox container; once a check fails it reads nothing more', async () => {
  let holds = true
  const log = []
  const docker = []
  const rt = createCodespaceRuntime({ exec: scanExec({ log, docker, check: () => (holds ? { code: 0, stdout: `${LOCKDOWN_OK}\n`, stderr: '' } : { code: LOCKDOWN_FAILED, stdout: '', stderr: 'x' }) }) })
  const session = { name: 'locked-xyz', container: { engine: 'docker', name: 'git-bouncer-0123456789ab' } }
  assert.equal(await rt.readFile(session, 'package.json'), '{"name":"x"}')
  assert.deepEqual(log, ['check', 'docker exec cat'])
  assert.deepEqual(docker[0].args, ['exec', 'git-bouncer-0123456789ab', 'cat', '--', '/work/repo/package.json'])
  holds = false
  assert.equal(await rt.readFile(session, 'package-lock.json'), null)
  assert.deepEqual(log, ['check', 'docker exec cat', 'check'], 'nothing read once the check failed')
  assert.equal(session.problem, LOCKDOWN_LOST)
  holds = true
  assert.equal(await rt.readFile(session, 'package.json'), null, 'and nothing more, even if a later check would pass')
  assert.equal(await rt.readFile({ name: 'locked-xyz' }, 'package.json'), null, 'no sandbox container: nothing to read')
  assert.deepEqual(log, ['check', 'docker exec cat', 'check'])
  await assert.rejects(rt.readFile(session, '../etc/passwd'), /plain file names/)
})

test('a Codespace may be kept only after a clean run with the lockdown in place', () => {
  const rt = createCodespaceRuntime({ exec: async () => ({ code: 1, stdout: '', stderr: '' }) })
  assert.equal(rt.keepRefusal({ name: 'x' }, { complete: true }), null)
  assert.match(rt.keepRefusal({ name: 'x' }, { complete: false }), /did not end normally/)
  assert.equal(rt.keepRefusal({ name: 'x', problem: LOCKDOWN_LOST }, { complete: true }), LOCKDOWN_LOST)
})

// --- Defence in depth: the Codespace's own user loses the token and sudo too ---

test('setup only prepares and waits for Docker; the lockdown waits for Codespaces to finish, then takes sudo away last', () => {
  const setup = setupScript()
  assert.ok(setup.startsWith('set -eu\n'))
  assert.doesNotMatch(setup, /sudo/, 'nothing privileged before the image is built')
  assert.match(setup, /until docker version --format '\{\{\.Server\.Version\}\}'/)
  assert.match(setup, /printf "BOUNCER-HOME=%s\\n" "\$HOME"$/)
  const s = lockStepScript()
  const at = needle => { const i = s.indexOf(needle); assert.ok(i >= 0, `missing: ${needle}`); return i }
  const order = [
    at(`grep -qs 'Finished configuring codespace' ${shQuote(`${CODESPACES_DIR}/.persistedshare/creation.log`)} && [ -e ${shQuote(`${CODESPACES_DIR}/shared/.environmentConfigurationCompleted`)} ]`),
    at(`for f in ${TOKEN_FILES.map(f => shQuote(`${CODESPACES_DIR}/${f}`)).join(' ')}; do`),
    at('sudo -n truncate -s 0 -- "$f"'),
    at(`sudo -n "$(command -v node)" -e ${shQuote(sweepJs())} empty ${shQuote(CODESPACES_DIR)} >/dev/null`),
    at('sudo -n chown -R root:root /workspaces'),
    at('sudo -n chmod -R go-w /workspaces'),
    at(`sudo -n chmod 0700 ${shQuote(CODESPACES_DIR)}`),
    at('sudo -n chmod 0755 "$(command -v sudo)"'),
    at('if sudo -n true 2>/dev/null; then'),
    at(`echo ${LOCKDOWN_OK}`),
  ]
  assert.deepEqual(order, [...order].sort((a, b) => a - b), 'in this order')
  assert.ok(s.startsWith('set -eu\n'), 'any failed step stops it')
  assert.ok(s.endsWith(lockCheckScript()), 'and the check of all of it comes last')
  assert.ok(s.indexOf('sudo') > s.indexOf('Finished configuring codespace'), 'nothing is locked before Codespaces is done')
  // After sudo loses its setuid bit, sudo appears only in the check that it no longer works.
  const after = s.slice(s.indexOf('sudo -n chmod 0755 "$(command -v sudo)"')).split('\n').slice(1)
  assert.deepEqual(after.filter(l => /sudo/.test(l)), [`if sudo -n true 2>/dev/null; then { echo 'git-bouncer: sudo still works in the Codespace' >&2; exit ${LOCKDOWN_FAILED}; }; fi`])
  for (const f of ['shared/.env', 'shared/.env-secrets', 'shared/.user-secrets.json', 'shared/user-secrets-envs.json', '.persistedshare/.docker/config.json']) assert.ok(TOKEN_FILES.includes(f), f)
})

test('the setup, lock and check scripts are valid shell, and every path in them is quoted', () => {
  if (process.platform === 'win32') return
  for (const sh of ['sh', 'bash', 'zsh']) {
    try { execFileSync('sh', ['-c', `command -v ${sh}`], { stdio: 'ignore' }) } catch { continue }
    for (const script of [setupScript(), lockStepScript(), lockCheckScript()]) execFileSync(sh, ['-n', '-c', script])
  }
  const odd = "/tmp/a b/it's"
  const text = lockStepScript({ root: odd })
  assert.ok(!text.includes(` ${odd}`) && !text.includes(`${odd}/shared`), 'never unquoted')
  assert.ok(text.includes(shQuote(odd)) && text.includes(shQuote(`${odd}/shared/.env`)) && text.includes(shQuote(`${odd}/.persistedshare/creation.log`)))
  assert.equal(lockdownScript({ root: odd }).includes(shQuote(odd)), true)
})

/** Runs lockCheckScript against a fake Codespaces folder, with a fake sudo that works or doesn't. */
async function runCheck({ sudoWorks = false, files = {}, unreadable = [] } = {}) {
  const { mkdtemp, mkdir, writeFile, chmod, rm } = await import('node:fs/promises')
  const { tmpdir } = await import('node:os')
  const p = (await import('node:path')).default
  const { spawnSync } = await import('node:child_process')
  const base = await mkdtemp(p.join(tmpdir(), 'bouncer-lock-'))
  const root = p.join(base, 'codespaces dir')
  const bin = p.join(base, 'bin')
  try {
    await mkdir(bin, { recursive: true })
    await writeFile(p.join(bin, 'sudo'), `#!/bin/sh\nexit ${sudoWorks ? 0 : 1}\n`, { mode: 0o755 })
    for (const f of TOKEN_FILES) { await mkdir(p.dirname(p.join(root, f)), { recursive: true }); await writeFile(p.join(root, f), '') }
    for (const [f, text] of Object.entries(files)) { await mkdir(p.dirname(p.join(root, f)), { recursive: true }); await writeFile(p.join(root, f), text) }
    for (const f of unreadable) await chmod(p.join(root, f), 0o000)
    const r = spawnSync('sh', ['-c', lockCheckScript({ root })], { encoding: 'utf8', env: { PATH: `${bin}:${p.dirname(process.execPath)}:/usr/bin:/bin`, HOME: base } })
    return { code: r.status, stdout: r.stdout, stderr: r.stderr }
  } finally { await rm(base, { recursive: true, force: true }) }
}

test('the lockdown check passes only when sudo is gone and the Codespace\'s user can read no token', async () => {
  if (process.platform === 'win32') return
  const ok = await runCheck()
  assert.equal(ok.code, 0, ok.stderr)
  assert.match(ok.stdout, new RegExp(`^${LOCKDOWN_OK}$`, 'm'))

  const sudo = await runCheck({ sudoWorks: true })
  assert.equal(sudo.code, LOCKDOWN_FAILED)
  assert.match(sudo.stderr, /sudo still works/)
  assert.doesNotMatch(sudo.stdout, new RegExp(LOCKDOWN_OK))

  // A token anywhere under the folder, not only in the known files.
  const anywhere = await runCheck({ files: { 'shared/new-place.json': `{"t":"${fakeToken()}"}` } })
  assert.equal(anywhere.code, LOCKDOWN_FAILED)
  assert.match(anywhere.stderr, /GitHub token in the Codespace is readable/)

  // Base64-encoded, the way a Docker config stores it.
  const docker = await runCheck({ files: { '.persistedshare/.docker/config.json': JSON.stringify({ auths: { 'ghcr.io': { auth: Buffer.from(`someone:${fakeToken()}`).toString('base64') } } }) } })
  assert.equal(docker.code, LOCKDOWN_FAILED)

  // A known credential file that isn't empty fails even without a GitHub token in it (Codespaces secrets).
  const secret = await runCheck({ files: { 'shared/.env-secrets': 'MY_SECRET=c2VjcmV0\n' } })
  assert.equal(secret.code, LOCKDOWN_FAILED)
  assert.match(secret.stderr, /credential file is readable/)

  // A file the user can't read is out of its reach (root can read anything, so not testable as root).
  if (process.getuid?.() !== 0) {
    const closed = await runCheck({ files: { 'shared/.env': `GITHUB_TOKEN=${fakeToken()}\n` }, unreadable: ['shared/.env'] })
    assert.equal(closed.code, 0, closed.stderr)
  }
})

test('the token sweep finds tokens as written and base64-encoded, empties only those files, and never follows a symlink', async () => {
  const { mkdtemp, mkdir, writeFile, readFile: rf, symlink, rm } = await import('node:fs/promises')
  const { tmpdir } = await import('node:os')
  const p = (await import('node:path')).default
  const base = await mkdtemp(p.join(tmpdir(), 'bouncer-sweep-'))
  const root = p.join(base, 'root')
  const tok = fakeToken()
  const pat = ['github', 'pat', `11AAAAAAA0${'x'.repeat(30)}`].join('_')
  try {
    await mkdir(p.join(root, 'deep', 'er'), { recursive: true })
    await writeFile(p.join(root, 'a.env'), `GITHUB_TOKEN=${tok}\n`)
    await writeFile(p.join(root, 'deep', 'er', 'b.json'), JSON.stringify({ auth: Buffer.from(`user:${tok}`).toString('base64') }))
    await writeFile(p.join(root, 'deep', 'pat.txt'), pat)
    await writeFile(p.join(root, 'plain.txt'), 'nothing to see; ghu_short; Z2h1X')
    await writeFile(p.join(base, 'outside.txt'), tok)
    let linked = false
    if (process.platform !== 'win32') { await symlink(p.join(base, 'outside.txt'), p.join(root, 'link.txt')); linked = true }
    const expected = [p.join(root, 'a.env'), p.join(root, 'deep', 'er', 'b.json'), p.join(root, 'deep', 'pat.txt')].sort()
    assert.deepEqual(tokenSweep('check', root).sort(), expected)
    assert.ok((await rf(p.join(root, 'a.env'), 'utf8')).length > 0, 'check empties nothing')
    assert.deepEqual(tokenSweep('empty', root).sort(), expected)
    for (const f of expected) assert.equal((await rf(f, 'utf8')).length, 0, f)
    assert.equal(await rf(p.join(root, 'plain.txt'), 'utf8'), 'nothing to see; ghu_short; Z2h1X')
    assert.equal(await rf(p.join(base, 'outside.txt'), 'utf8'), tok, 'the symlink was not followed')
    if (linked) assert.ok(!tokenSweep('check', root).length)
    assert.deepEqual(tokenSweep('check', p.join(base, 'missing')), [], 'a missing folder holds nothing')
    // The same function as the node -e program the Codespace runs.
    await writeFile(p.join(root, 'a.env'), tok)
    const { spawnSync } = await import('node:child_process')
    const check = spawnSync(process.execPath, ['-e', sweepJs(), 'check', root], { encoding: 'utf8' })
    assert.equal(check.status, 3)
    assert.match(check.stderr, /readable files holding a GitHub token: 1/)
    const empty = spawnSync(process.execPath, ['-e', sweepJs(), 'empty', root], { encoding: 'utf8' })
    assert.equal(empty.status, 0)
    assert.equal(empty.stdout.trim(), 'emptied 1')
    assert.equal(spawnSync(process.execPath, ['-e', sweepJs(), 'check', root]).status, 0)
  } finally { await rm(base, { recursive: true, force: true }) }
})

test('the scanner\'s progress is shown, but not the Docker client\'s complaint about its config once the lockdown closed it', async () => {
  const logs = []
  const stderr = 'WARNING: Error loading config file: open /var/cs-home/.docker/config.json: permission denied\n[scanner] content checks\n'
  await createCodespaceRuntime({ exec: scanExec({ scan: { code: 0, stdout: 'REPORT', stderr } }), onLog: s => logs.push(s) }).scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) })
  assert.ok(logs.some(l => l.includes('[scanner] content checks')), logs.join('|'))
  assert.ok(!logs.some(l => /Error loading config file/.test(l)), logs.join('|'))
})

// --- The egress allowlist, in the Codespace as locally (THREAT_MODEL T11) ---

test('the Codespaces scan uses the egress allowlist: its own isolated network, checked first, the proxy, and the sandbox on that network only', async () => {
  const docker = []
  const url = 'https://github.com/a/b.git'
  const r = await createCodespaceRuntime({ exec: scanExec({ docker }) }).scan({ url, nonce: 'f'.repeat(32) })
  const { name, network, proxy } = { ...r.session.container, proxy: `${r.session.container.name}-proxy` }
  assert.equal(network, `${name}-net`)
  const at = pred => { const i = docker.findIndex(pred); assert.ok(i >= 0, 'missing step'); return i }
  const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i])
  const order = [
    at(d => same(d.args, networkCreateArgs('docker', network))),
    at(d => same(d.args, ['network', 'inspect', '--format', NETWORK_INSPECT_FORMAT.docker, network])),
    at(d => same(d.args, proxyRunArgs({ name: proxy, image: IMAGE, allow: egressAllowlist(url), engine: 'docker' }))),
    at(d => same(d.args, ['network', 'connect', network, proxy])),
    at(d => same(d.args, runArgs({ name, image: IMAGE, network }))),
    at(d => d.args[0] === 'exec' && d.args.includes(SCANNER_NODE)),
    at(d => same(d.args, ['rm', '--force', proxy])),
  ]
  assert.deepEqual(order, [...order].sort((a, b) => a - b), 'in this order')
  const sandbox = docker.find(d => same(d.args, runArgs({ name, image: IMAGE, network })))
  assert.deepEqual(sandbox.args.slice(sandbox.args.indexOf('--network'), sandbox.args.indexOf('--network') + 4), ['--network', network, '--dns', SANDBOX_DNS])
  assert.ok(!sandbox.args.includes('bridge'), 'never on the default network')
  const scan = docker.find(d => d.args[0] === 'exec' && d.args.includes(SCANNER_NODE))
  assert.equal(scan.args[scan.args.indexOf('--proxy') + 1], 'http://172.30.0.2:3128')
  assert.equal(r.session.container.proxy, null, 'the proxy is gone once the scanner has finished')
  assert.deepEqual(r.egress, { ready: true, allowed: [], refused: [], limited: false })
})

test('a Codespace whose Docker cannot isolate the sandbox\'s network is never scanned in: the scan fails closed and the Codespace is deleted', async () => {
  for (const [label, answers] of [
    ['the bridge keeps an address either way', { networkInspect: () => 'true false [{"Subnet":"172.30.0.0/16","Gateway":"172.30.0.1"}]\n' }],
    ['not internal', { networkInspect: () => 'false false [{"Subnet":"172.30.0.0/16"}]\n' }],
    ['neither option is supported', { networkCreate: () => ({ code: 1, stdout: '', stderr: 'Error response from daemon: invalid option' }) }],
  ]) {
    const docker = []
    const log = []
    await assert.rejects(createCodespaceRuntime({ exec: scanExec({ ...answers, docker, log }) }).scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }),
      e => /could not create an isolated network for the sandbox/.test(e.message) && e.discardSandbox === true && e.session?.name === 'locked-xyz', label)
    const creates = docker.filter(d => d.args[0] === 'network' && d.args[1] === 'create')
    assert.equal(creates.length, 2, `${label}: gateway_mode_ipv4=isolated, then inhibit_ipv4`)
    assert.ok(creates[0].args.includes('com.docker.network.bridge.gateway_mode_ipv4=isolated') && creates[1].args.includes('com.docker.network.bridge.inhibit_ipv4=true'), label)
    assert.ok(!docker.some(d => d.args[0] === 'run'), `${label}: neither the proxy nor the sandbox started`)
    assert.ok(!docker.some(d => d.args.includes(SCANNER_NODE)), `${label}: nothing scanned`)
  }
  // An older Docker that only knows inhibit_ipv4 is fine: that network is checked and used.
  const docker = []
  const r = await createCodespaceRuntime({ exec: scanExec({ docker, networkCreate: m => (m === 'isolated' ? { code: 1, stdout: '', stderr: 'invalid option' } : { code: 0, stdout: '', stderr: '' }) }) })
    .scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) })
  assert.equal(r.exitCode, 0)
  assert.ok(docker.some(d => d.args[0] === 'network' && d.args.includes('com.docker.network.bridge.inhibit_ipv4=true')))
})

test('what the Codespace sandbox\'s proxy allowed and refused comes back with the result', async () => {
  const proxyLog = ['git-bouncer-proxy listening 3128', 'git-bouncer-proxy allowed github.com', 'git-bouncer-proxy refused not-allowed example.org:443', 'git-bouncer-proxy refused ip-literal 169.254.169.254:80', ''].join('\n')
  const r = await createCodespaceRuntime({ exec: scanExec({ proxyLog }) }).scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) })
  assert.deepEqual(r.egress.allowed, ['github.com'])
  assert.deepEqual(r.egress.refused, [{ reason: 'not-allowed', target: 'example.org:443' }, { reason: 'ip-literal', target: '169.254.169.254:80' }])
})
