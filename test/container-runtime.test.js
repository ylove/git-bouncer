// The local container runtime and `bouncer doctor`, with the engine replaced by a stub: no Docker needed.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createContainerRuntime, parseImageDate, IMAGE_MAX_AGE_DAYS } from '../src/runtimes/container.js'
import { pinnedToGitHub, createCodespaceRuntime, SSH_OPTIONS } from '../src/runtimes/codespace.js'
import { doctor, describeImage } from '../src/commands/doctor.js'

const NOW = Date.parse('2026-11-29T12:00:00Z')
const DAY = 86_400_000
const ID = `sha256:${'ab'.repeat(32)}`
const ID2 = `sha256:${'cd'.repeat(32)}`
const iso = ms => new Date(ms).toISOString()

/** An engine that holds one image (or none), and records what it was asked to do. */
function engine({ id = null, created = null, buildFails = false, version = '28.0.0' } = {}) {
  const calls = []
  const state = { id, created }
  const exec = async (cmd, args) => {
    calls.push(args)
    if (args[0] === 'version') return { code: 0, stdout: `${version}\n`, stderr: '' }
    if (args[0] === 'info') return { code: 0, stdout: 'true\n', stderr: '' } // rootless Podman
    if (args[0] === 'image' && args[1] === 'inspect') return state.id ? { code: 0, stdout: `${state.id}\t${state.created}\n`, stderr: '' } : { code: 1, stdout: '', stderr: 'No such image' }
    if (args[0] === 'build') {
      if (buildFails) return { code: 1, stdout: '', stderr: 'network unreachable' }
      state.id = ID2; state.created = iso(NOW)
      return { code: 0, stdout: '', stderr: '' }
    }
    return { code: 0, stdout: '', stderr: '' }
  }
  return { exec, calls, builds: () => calls.filter(a => a[0] === 'build') }
}

test('parseImageDate reads Docker\'s and Podman\'s build times', () => {
  assert.equal(parseImageDate('2026-11-20T10:00:00.123456789Z'), Date.parse('2026-11-20T10:00:00Z'))
  assert.equal(parseImageDate('2026-11-20 10:00:00.123456789 +0000 UTC'), Date.parse('2026-11-20T10:00:00Z'))
  assert.equal(parseImageDate('2026-11-20T12:00:00+02:00'), Date.parse('2026-11-20T10:00:00Z'))
  for (const bad of ['', 'yesterday', '<no value>', undefined]) assert.equal(parseImageDate(bad), null)
})

test('the sandbox image is reused while it is fresh and built again once it is older than two weeks', async () => {
  const fresh = engine({ id: ID, created: iso(NOW - 3 * DAY) })
  assert.equal(await createContainerRuntime('docker', { exec: fresh.exec, now: () => NOW }).ensureImage('1.1.0'), ID)
  assert.equal(fresh.builds().length, 0)

  const old = engine({ id: ID, created: iso(NOW - (IMAGE_MAX_AGE_DAYS + 1) * DAY) })
  const logs = []
  assert.equal(await createContainerRuntime('docker', { exec: old.exec, now: () => NOW, onLog: s => logs.push(s) }).ensureImage('1.1.0'), ID2)
  assert.equal(old.builds().length, 1)
  assert.ok(old.builds()[0].includes('--no-cache'), 'a rebuild must not reuse the old layers')
  assert.match(logs.join('\n'), /15 days old/)

  // No network for the rebuild: the image that is there is still used, and the log says so.
  const offline = engine({ id: ID, created: iso(NOW - 40 * DAY), buildFails: true })
  const said = []
  assert.equal(await createContainerRuntime('podman', { exec: offline.exec, now: () => NOW, onLog: s => said.push(s) }).ensureImage('1.1.0'), ID)
  assert.match(said.join('\n'), /using the existing one/)

  // A build time that can't be read never causes a rebuild on every run.
  const unknown = engine({ id: ID, created: '<no value>' })
  assert.equal(await createContainerRuntime('docker', { exec: unknown.exec, now: () => NOW }).ensureImage('1.1.0'), ID)
  assert.equal(unknown.builds().length, 0)
})

test('the first build still fails loudly, and a missing image is built without --no-cache', async () => {
  const none = engine()
  assert.equal(await createContainerRuntime('docker', { exec: none.exec, now: () => NOW }).ensureImage('1.1.0'), ID2)
  assert.equal(none.builds().length, 1)
  assert.ok(!none.builds()[0].includes('--no-cache'))
  const broken = engine({ buildFails: true })
  await assert.rejects(createContainerRuntime('docker', { exec: broken.exec, now: () => NOW }).ensureImage('1.1.0'), /could not build the sandbox image: network unreachable/)
})

test('scan() reports scanner output that was cut off, so the result can never be a pass', async () => {
  for (const truncated of [true, false]) {
    // Just enough of an engine for the sandbox's network and proxy to come up (test/egress-runtime.test.js has the rest).
    const exec = async (cmd, args) => {
      if (args[0] === 'network' && args[1] === 'inspect') return { code: 0, stdout: 'true false [{"Subnet":"172.23.0.0/16"}]\n', stderr: '' }
      if (args[0] === 'inspect') return { code: 0, stdout: JSON.stringify({ [args.at(-1).replace(/-proxy$/, '-net')]: { IPAddress: '172.23.0.2' } }), stderr: '' }
      if (args[0] === 'exec' && args.includes('/tmp/egress.log')) return { code: 0, stdout: 'git-bouncer-proxy listening 3128\n', stderr: '' }
      if (args[0] === 'exec') return { code: 0, stdout: 'report', stderr: '', timedOut: false, truncated }
      return { code: 0, stdout: '', stderr: '' }
    }
    const r = await createContainerRuntime('docker', { exec, pollMs: 1 }).scan({ url: 'https://github.com/a/b.git', nonce: '0'.repeat(32), image: ID })
    assert.equal(r.truncated, truncated)
  }
})

test('doctor shows the sandbox image tag, ID and build date, and says when it will be rebuilt', async () => {
  const lines = []
  const out = { line: (s = '') => lines.push(s), c: { bold: s => s, dim: s => s, green: s => s } }
  const images = { docker: engine({ id: ID, created: iso(NOW - 20 * DAY) }), podman: engine() }
  await doctor({ out, version: '1.1.0', has: async () => false, snykReady: async () => false, codespace: () => ({ available: async () => ({ ok: false, reason: 'not here' }) }), container: name => createContainerRuntime(name, { exec: images[name].exec, now: () => NOW }) })
  const text = lines.join('\n')
  assert.match(text, /sandbox image git-bouncer-sandbox:1\.1\.0-[0-9a-f]{16}: ID abababababab, built 2026-11-09, 20 days ago; older than 14 days, so the next check builds it again/)
  assert.match(text, /sandbox image git-bouncer-sandbox:1\.1\.0-[0-9a-f]{16}: not built yet/)
  assert.equal(describeImage({ tag: 't:1', id: ID, created: NOW, ageDays: 0, stale: false }), 'sandbox image t:1: ID abababababab, built 2026-11-29, today')
  assert.equal(describeImage({ tag: 't:1', id: ID, created: null, ageDays: null, stale: false }), 'sandbox image t:1: ID abababababab, build date unknown')
})

test('every gh call of the Codespaces runtime is pinned to github.com', async () => {
  assert.deepEqual(pinnedToGitHub(['api', 'user/codespaces?per_page=1'], { GH_HOST: 'ghe.example.com', HOME: '/h' }),
    { args: ['api', 'user/codespaces?per_page=1', '--hostname', 'github.com'], env: { GH_HOST: 'github.com', HOME: '/h' } })
  assert.deepEqual(pinnedToGitHub(['auth', 'status'], {}).args, ['auth', 'status', '--hostname', 'github.com'])
  assert.deepEqual(pinnedToGitHub(['codespace', 'list'], {}).args, ['codespace', 'list'])
  const seen = []
  const exec = async (cmd, args, o) => { seen.push({ args, env: o.env }); return { code: 0, stdout: 'false\n', stderr: '' } }
  await createCodespaceRuntime({ exec }).available()
  assert.ok(seen.length >= 3)
  for (const call of seen) {
    assert.equal(call.env.GH_HOST, 'github.com', call.args.join(' '))
    if (call.args[0] === 'api' || call.args[0] === 'auth') assert.deepEqual(call.args.slice(-2), ['--hostname', 'github.com'], call.args.join(' '))
  }
})

test('ssh into the Codespace sends no SetEnv from the user\'s config', () => {
  const at = SSH_OPTIONS.indexOf('SetEnv=GIT_BOUNCER=1')
  assert.ok(at > 0 && SSH_OPTIONS[at - 1] === '-o')
})

test('the build context and its log line can be set (the Codespaces runtime builds from its copy of the sandbox folder)', async () => {
  const fresh = engine()
  const said = []
  assert.equal(await createContainerRuntime('docker', { exec: fresh.exec, now: () => NOW, onLog: s => said.push(s), buildContext: '/var/cs-home/bouncer/sandbox', buildNote: 'building over there' }).ensureImage('1.1.2'), ID2)
  assert.equal(fresh.builds()[0].at(-1), '/var/cs-home/bouncer/sandbox')
  assert.ok(said.includes('building over there'))
  const local = engine()
  await createContainerRuntime('docker', { exec: local.exec, now: () => NOW }).ensureImage('1.1.2')
  assert.match(local.builds()[0].at(-1), /sandbox[\\/]?$/, 'locally, the packaged sandbox folder')
})
