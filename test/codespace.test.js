import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { shQuote, scanCommand, setupScript, createArgs, createCodespaceRuntime, OSV, DEVCONTAINER, DEVCONTAINER_SHA256, SSH_OPTIONS, validBranch, scannerCopyScript,
  CODESPACES_DIR, TOKEN_FILES, LOCKDOWN_FAILED, LOCKDOWN_OK, LOCKDOWN_LOST, tokenSweep, sweepJs, lockCheckScript, lockdownScript } from '../src/runtimes/codespace.js'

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

test('the scan command starts from an empty environment and quotes every input', () => {
  const cmd = scanCommand({ url: 'https://github.com/a/b.git', ref: 'v1.0.0' })
  assert.ok(cmd.includes('--nonce-stdin') && !/[0-9a-f]{32}/.test(cmd), 'the nonce must not be on the command line')
  assert.ok(cmd.startsWith('env -i '), 'starts from an empty environment')
  assert.ok(cmd.includes("--url 'https://github.com/a/b.git'"))
  assert.ok(cmd.includes("--ref 'v1.0.0'"))
  assert.ok(cmd.includes('--osv-config "$HOME/bouncer/osv-scanner.toml"'))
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
  // One feature only: the devcontainers SSH server (gh codespace ssh needs it), pinned by digest.
  assert.deepEqual(Object.keys(conf.features ?? {}).map(k => k.replace(/@sha256:[0-9a-f]{64}$/, '@sha256')), ['ghcr.io/devcontainers/features/sshd@sha256'])
  for (const k of ['initializeCommand', 'onCreateCommand', 'updateContentCommand', 'postCreateCommand', 'postStartCommand', 'postAttachCommand', 'mounts', 'runArgs']) {
    assert.equal(conf[k], undefined, k)
  }
})

test('osv-scanner pins match the Dockerfile', async () => {
  const df = await readFile(new URL('../sandbox/Dockerfile', import.meta.url), 'utf8')
  assert.ok(df.includes(`OSV_VERSION=${OSV.version}`))
  assert.ok(df.includes(`OSV_SHA256_amd64=${OSV.sha256.amd64}`))
  assert.ok(df.includes(`OSV_SHA256_arm64=${OSV.sha256.arm64}`))
  assert.ok(setupScript().includes(OSV.sha256.amd64) && setupScript().includes('sha256sum -c'))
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

test('the scanner starts from an empty environment: no Codespace token reaches it', () => {
  const cmd = scanCommand({ url: 'https://github.com/a/b.git' })
  assert.match(cmd, /^env -i PATH="\$PATH" HOME="\$HOME" LANG=C\.UTF-8 node /)
  assert.ok(!/GITHUB_TOKEN|GH_TOKEN/.test(cmd))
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

test('the scanner is copied in over ssh as base64, not with scp (small images have none)', async () => {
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
    const script = await scannerCopyScript(dir)
    assert.doesNotMatch(script, /console\.log/, 'file contents only ever travel as base64')
    if (process.platform !== 'win32') {
      execFileSync('sh', ['-s'], { input: script, env: { ...process.env, HOME: home } })
      assert.equal(await readFile(p.join(home, 'bouncer', 'scanner', 'main.js'), 'utf8'), text)
      assert.deepEqual([...await readFile(p.join(home, 'bouncer', 'scanner', 'checks', 'x.js'))], [0, 1, 2, 255])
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
  const exec = withConfig(async (cmd, args) => {
    if (args[1] === 'create') return { code: 0, stdout: 'fwd-test\n', stderr: '' }
    if (args[0] === 'api') return { code: 0, stdout: 'Available\n', stderr: '' }
    if (args[1] === 'ssh') { sshCalls.push(args); return { code: 0, stdout: '', stderr: '' } }
    return { code: 0, stdout: '', stderr: '' }
  })
  const rt = createCodespaceRuntime({ exec })
  const r = await rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) })
  await rt.readFile(r.session, 'package.json')
  assert.ok(sshCalls.length >= 4)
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

// --- The lockdown: the Codespace's own GitHub token, secrets and sudo are kept from the scanner (THREAT_MODEL T9) ---

// Built at run time, so no token-shaped string is ever in the source.
const fakeToken = () => ['gh', 'u_', 'Q'.repeat(36)].join('')

test('setup locks the Codespace\'s own credentials away as its last steps, and takes sudo away last of all', () => {
  const s = setupScript()
  const at = needle => { const i = s.indexOf(needle); assert.ok(i >= 0, `missing: ${needle}`); return i }
  const order = [
    at('sha256sum -c'),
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
  assert.ok(s.startsWith('set -eu\n'), 'any failed step stops the setup')
  assert.ok(s.endsWith(lockCheckScript()), 'and the check of all of it comes last')
  // After sudo loses its setuid bit, sudo appears only in the check that it no longer works.
  const after = s.slice(s.indexOf('sudo -n chmod 0755 "$(command -v sudo)"')).split('\n').slice(1)
  assert.deepEqual(after.filter(l => /sudo/.test(l)), ['if sudo -n true 2>/dev/null; then { echo \'git-bouncer: sudo still works in the Codespace\' >&2; exit 97; }; fi'])
  for (const f of ['shared/.env', 'shared/.env-secrets', 'shared/.user-secrets.json', 'shared/user-secrets-envs.json', '.persistedshare/.docker/config.json']) assert.ok(TOKEN_FILES.includes(f), f)
  assert.equal(LOCKDOWN_FAILED, 97)
})

test('the setup and check scripts are valid shell, and every path in them is quoted', () => {
  if (process.platform === 'win32') return
  for (const sh of ['sh', 'bash', 'zsh']) {
    try { execFileSync('sh', ['-c', `command -v ${sh}`], { stdio: 'ignore' }) } catch { continue }
    execFileSync(sh, ['-n', '-c', setupScript()])
    execFileSync(sh, ['-n', '-c', lockCheckScript()])
  }
  // A root with spaces and quotes stays one word everywhere it appears.
  const odd = "/tmp/a b/it's"
  const text = lockdownScript({ root: odd })
  assert.ok(!text.includes(` ${odd}`) && !text.includes(`${odd}/shared`), 'never unquoted')
  assert.ok(text.includes(shQuote(odd)) && text.includes(shQuote(`${odd}/shared/.env`)))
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

test('the lockdown check passes only when sudo is gone and the scanner can read no token', async () => {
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

  // A file the scanner can't read is out of its reach (root can read anything, so not testable as root).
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

/** A fake gh for a whole run: each ssh session is told apart by its command. */
function scanExec({ setup = { code: 0, stdout: '', stderr: '' }, check = () => ({ code: 0, stdout: `${LOCKDOWN_OK}\n`, stderr: '' }), log = [] } = {}) {
  return withConfig(async (cmd, args) => {
    if (args[1] === 'create') return { code: 0, stdout: 'locked-xyz\n', stderr: '' }
    if (args[0] === 'api') return { code: 0, stdout: 'Available\n', stderr: '' }
    if (args[1] === 'ssh') {
      const command = args[args.length - 1]
      const kind = command === setupScript() ? 'setup' : command === 'sh -s' ? 'copy' : command.startsWith('env -i ') ? 'scan' : command === lockCheckScript() ? 'check' : command.startsWith('cat -- ') ? 'cat' : 'other'
      log.push(kind)
      if (kind === 'setup') return setup
      if (kind === 'check') return check()
      if (kind === 'cat') return { code: 0, stdout: '{"name":"x"}', stderr: '' }
      return { code: 0, stdout: 'REPORT', stderr: '' }
    }
    return { code: 0, stdout: '', stderr: '' }
  })
}

test('a setup whose lockdown does not hold is refused: nothing is scanned, and the Codespace is deleted even with --keep', async () => {
  const log = []
  const rt = createCodespaceRuntime({ exec: scanExec({ log, setup: { code: LOCKDOWN_FAILED, stdout: '', stderr: 'git-bouncer: sudo still works in the Codespace\n' } }) })
  await assert.rejects(rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }),
    e => /could not lock the Codespace's own GitHub token and sudo away from the scanner \(sudo still works in the Codespace\)/.test(e.message) && e.discardSandbox === true && e.session?.name === 'locked-xyz')
  assert.deepEqual(log, ['setup'], 'no scanner copied, nothing scanned')
  // Any other failure inside the Codespace is also never kept.
  const other = createCodespaceRuntime({ exec: scanExec({ setup: { code: 1, stdout: '', stderr: 'curl: (6) no network' } }) })
  await assert.rejects(other.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), e => /could not prepare/.test(e.message) && e.discardSandbox === true)
})

test('the lockdown is checked again after the scan; a run after which it no longer holds says so', async () => {
  const log = []
  const ok = await createCodespaceRuntime({ exec: scanExec({ log }) }).scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) })
  assert.deepEqual(log, ['setup', 'copy', 'scan', 'check'])
  assert.deepEqual(ok.problems, [])
  assert.equal(ok.session.problem, undefined)
  for (const check of [() => ({ code: LOCKDOWN_FAILED, stdout: '', stderr: 'git-bouncer: sudo still works in the Codespace' }), () => ({ code: 0, stdout: '', stderr: '' }), () => ({ code: 255, stdout: `${LOCKDOWN_OK}\n`, stderr: 'connection closed' })]) {
    const lost = await createCodespaceRuntime({ exec: scanExec({ check }) }).scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) })
    assert.deepEqual(lost.problems, [LOCKDOWN_LOST])
    assert.equal(lost.session.problem, LOCKDOWN_LOST)
    assert.equal(lost.reportText, 'REPORT', 'the report is still returned, and made incomplete by the problem')
  }
})

test('readFile re-checks the lockdown before every read, and reads nothing once it fails', async () => {
  let holds = true
  const log = []
  const rt = createCodespaceRuntime({ exec: scanExec({ log, check: () => (holds ? { code: 0, stdout: `${LOCKDOWN_OK}\n`, stderr: '' } : { code: LOCKDOWN_FAILED, stdout: '', stderr: 'x' }) }) })
  const session = { name: 'locked-xyz' }
  assert.equal(await rt.readFile(session, 'package.json'), '{"name":"x"}')
  assert.deepEqual(log, ['check', 'cat'])
  holds = false
  assert.equal(await rt.readFile(session, 'package-lock.json'), null)
  assert.deepEqual(log, ['check', 'cat', 'check'], 'nothing read once the check failed')
  assert.equal(session.problem, LOCKDOWN_LOST)
  holds = true
  assert.equal(await rt.readFile(session, 'package.json'), null, 'and nothing more, even if a later check would pass')
  assert.deepEqual(log, ['check', 'cat', 'check'])
})

test('a Codespace may be kept only after a clean run with the lockdown in place', () => {
  const rt = createCodespaceRuntime({ exec: async () => ({ code: 1, stdout: '', stderr: '' }) })
  assert.equal(rt.keepRefusal({ name: 'x' }, { complete: true }), null)
  assert.match(rt.keepRefusal({ name: 'x' }, { complete: false }), /did not end normally/)
  assert.equal(rt.keepRefusal({ name: 'x', problem: LOCKDOWN_LOST }, { complete: true }), LOCKDOWN_LOST)
})
