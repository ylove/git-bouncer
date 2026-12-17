// Contract for `--json` (docs/json-output.md). If a field, an outcome or an exit code changes, these fail:
// wrappers parse this output, so a change has to be deliberate (bump "schema" and the docs).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { main } from '../src/cli.js'
import { run as runCli } from '../src/run.js'
import { EXIT } from '../src/verdict.js'
import { OUTCOMES, REASON_CODES, GAP_CODES, HOST_CODES, reasonCodes, reasonsFor, jsonResult } from '../src/json-result.js'
import { COVERAGE_GAPS, DOTNET_FLOOR_ID, BUILD_FLOOR_PREFIX, isGap, isFloor } from '../sandbox/scanner/findings.js'
import { BUILD_FLOOR_KEYS, buildFloorId } from '../sandbox/scanner/checks/build-floor.js'

const ESC = String.fromCharCode(27)
const sink = () => ({ text: '', write(s) { this.text += s } })
const run = (args, deps, entry = main) => { const out = sink(); const err = sink(); return entry(args, { stdout: out, stderr: err, prompter: { interactive: false, confirm: async () => false }, ...deps }).then(code => ({ code, json: out.text.trim() ? JSON.parse(out.text) : null, raw: out.text, err: err.text })) }
const COMMIT = 'a'.repeat(40)
const TREE = 'b'.repeat(40)
const cleanId = async () => ({ findings: [], facts: {}, complete: true })
const frame = (nonce, { findings = [], extra = {} } = {}) => {
  const report = { schema: 1, status: 'ok', target: { url: 'https://github.com/owner/repo.git', commit: COMMIT, tree: TREE },
    packageManager: { kind: 'none' }, scanner: { version: '9.8.7', iocSnapshot: '2026-01-01' },
    timings: { clone: 1, git: 1, content: 1, autorun: 1, model: 1, dotnet: 1, dependencies: 1 }, findings, ...extra }
  return `-----BEGIN BOUNCER REPORT ${nonce}-----\n${JSON.stringify(report)}\n-----END BOUNCER REPORT ${nonce}-----\n`
}
const runtimeFor = text => ({ name: 'stub', describe: () => 'stub', available: async () => ({ ok: true }), scan: async ({ nonce }) => ({ reportText: typeof text === 'function' ? text(nonce) : text, session: { name: 'x' } }), readFile: async () => null, destroy: async () => {} })
const crashRuntime = { ...runtimeFor(''), scan: async () => { throw new Error(`queue failed ${ESC}[31m`) } }
const scan = deps => run(['scan', 'owner/repo', '--no-snyk', '--json'], deps)

const ROOT_VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version
const KEYS = ['commit', 'outcome', 'reason_codes', 'sandbox_only', 'schema', 'scanner_version', 'target', 'tree', 'verdict']
const assertEnvelope = (j, { outcome, verdict, reasons, sandboxOnly = false }) => {
  for (const k of KEYS) assert.ok(k in j, `missing field ${k}`)
  assert.equal(j.schema, 1)
  assert.ok(OUTCOMES.includes(j.outcome))
  assert.equal(j.outcome, outcome)
  assert.equal(j.verdict, verdict)
  assert.equal(j.sandbox_only, sandboxOnly)
  assert.deepEqual(j.reason_codes, reasons)
  assert.ok(j.reason_codes.every(c => REASON_CODES.includes(c)))
  for (const k of ['commit', 'tree', 'scanner_version']) assert.ok(j[k] === null || typeof j[k] === 'string')
  assert.ok(j.target === null || typeof j.target === 'string')
}

test('the exit codes and outcomes are the documented ones', () => {
  assert.deepEqual({ ...EXIT }, { PASS: 0, FAIL: 1, ERROR: 2, WARN: 3 })
  assert.deepEqual([...OUTCOMES], ['pass', 'warn', 'fail', 'incomplete', 'error'])
})

test('pass: schema, tree, commit, scanner_version, no reasons, exit 0', async () => {
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(frame) })
  assertEnvelope(r.json, { outcome: 'pass', verdict: 'pass', reasons: [] })
  assert.equal(r.json.commit, COMMIT); assert.equal(r.json.tree, TREE)
  // The report says 9.8.7, but the report comes from the sandbox: the version printed is git-bouncer's own.
  assert.equal(r.json.scanner_version, ROOT_VERSION)
  assert.equal(r.code, 0)
})

test('warn: exit 3', async () => {
  const f = [{ id: 'SOME-WARNING', severity: 'medium', title: 't' }]
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { findings: f })) })
  assertEnvelope(r.json, { outcome: 'warn', verdict: 'warn', reasons: [] })
  assert.equal(r.code, 3)
})

test('fail from the pat-down: exit 1', async () => {
  const f = [{ id: 'SOME-ATTACK', severity: 'high', title: 't' }]
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { findings: f })) })
  assertEnvelope(r.json, { outcome: 'fail', verdict: 'fail', reasons: [] })
  assert.equal(r.json.tree, TREE)
  assert.equal(r.code, 1)
})

test('incomplete (a check did not finish) is "incomplete", exit 2, with the gap as a reason', async () => {
  const f = [{ id: 'SCAN-UNREADABLE', severity: 'medium', title: 't' }]
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { findings: f })) })
  assertEnvelope(r.json, { outcome: 'incomplete', verdict: 'incomplete', reasons: ['SCAN-UNREADABLE'] })
  assert.equal(r.code, 2)
})

test('a .NET repo is incomplete with DOTNET-BUILD-UNVERIFIED', async () => {
  const f = [{ id: 'DOTNET-BUILD-UNVERIFIED', severity: 'medium', title: 't' }]
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { findings: f })) })
  assertEnvelope(r.json, { outcome: 'incomplete', verdict: 'incomplete', reasons: ['DOTNET-BUILD-UNVERIFIED'], sandboxOnly: true })
  assert.equal(r.code, 2)
})

test('an ID check that could not run is incomplete with ID-CHECK-FAILED', async () => {
  const idCheck = async () => { throw new Error('boom') }
  const r = await scan({ idCheck, runtime: runtimeFor(frame) })
  assertEnvelope(r.json, { outcome: 'incomplete', verdict: 'incomplete', reasons: ['ID-API-UNAVAILABLE', 'ID-CHECK-FAILED'] })
  assert.equal(r.code, 2)
})

test('error: the sandbox reports it could not scan (exit 2, outcome "error", not "incomplete")', async () => {
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { extra: { status: 'error', error: 'clone failed' } })) })
  assert.equal(r.json.outcome, 'error')
  assert.equal(r.json.verdict, 'incomplete')
  assert.ok(r.json.reason_codes.includes('SANDBOX-ERROR') && r.json.reason_codes.includes('SCAN-INCOMPLETE'))
  assert.equal(r.code, 2)
})

test('error: no report at all', async () => {
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor('garbage') })
  assert.equal(r.json.outcome, 'error')
  assert.equal(r.json.tree, null); assert.equal(r.json.commit, null); assert.equal(r.json.scanner_version, null)
  assert.equal(r.code, 2)
})

test('sandbox crash path: schema, outcome "error", SANDBOX-ERROR, exit 2', async () => {
  const r = await scan({ idCheck: cleanId, runtime: crashRuntime })
  assertEnvelope(r.json, { outcome: 'error', verdict: 'incomplete', reasons: ['SANDBOX-ERROR'] })
  assert.equal(r.json.stage, 'sandbox')
  assert.equal(r.json.tree, null)
  assert.equal(r.code, 2)
})

test('ID-check turn-away path: schema, outcome "fail", ID-CHECK-FAILED, exit 1, nothing downloaded', async () => {
  const idCheck = async () => ({ findings: [{ id: 'ID-LOOKALIKE-OWNER', severity: 'high', title: 'x' }], facts: {}, complete: true })
  const r = await scan({ idCheck, runtime: { ...runtimeFor(''), scan: async () => { throw new Error('must not start') } } })
  assertEnvelope(r.json, { outcome: 'fail', verdict: 'fail', reasons: ['ID-CHECK-FAILED'] })
  assert.equal(r.json.stage, 'id-check')
  assert.equal(r.code, 1)
})

test('every JSON output is exactly one line', async () => {
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(frame) })
  assert.equal(r.raw.trimEnd().split('\n').length, 1)
})

test('reason_codes are fixed program strings: repo-supplied ids and text never get through', async () => {
  const f = [{ id: 'EVIL-ID-FROM-REPO', severity: 'medium', title: 't' }, { id: 'SCAN-UNREADABLE', severity: 'medium', title: 't' }]
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { findings: f, extra: { scanner: { version: `x${ESC}[31m evil text`, iocSnapshot: 's' } } })) })
  assert.deepEqual(r.json.reason_codes, ['SCAN-UNREADABLE'])
  assert.equal(r.json.scanner_version, ROOT_VERSION, 'the report\'s version text is never printed')
  assert.doesNotMatch(r.raw, /evil text/)
  // negative: the guard itself bites
  assert.deepEqual(reasonCodes(['EVIL', 'sandbox-error', 42, null, 'SANDBOX-ERROR', 'SANDBOX-ERROR']), ['SANDBOX-ERROR'])
})

test('a commit or tree that is not 40 hex characters is printed as null', () => {
  const j = JSON.parse(jsonResult({ verdict: 'pass', outcome: 'pass', target: 't', commit: 'nothex', tree: 'Z'.repeat(40) }))
  assert.equal(j.commit, null); assert.equal(j.tree, null)
})

test('scanner_version is git-bouncer\'s own version, never the scanner placeholder 0.0.0', async () => {
  const root = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { extra: { scanner: { version: '0.0.0', iocSnapshot: 's' } } })) })
  assert.notEqual(r.json.scanner_version, '0.0.0')
  assert.equal(r.json.scanner_version, root)
  const none = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { extra: { scanner: null } })) })
  assert.equal(none.json.scanner_version, root)
  const noReport = await scan({ idCheck: cleanId, runtime: runtimeFor('garbage') })
  assert.equal(noReport.json.scanner_version, null)
})

// --- Ported onto 1.1.1 (#45): the paths 1.1.1 added, the floors, and sandbox_only ---------------------

const ch = String.fromCharCode
const RLO = ch(0x202e)
const LS = ch(0x2028)
const CSI8 = ch(0x9b)
// Raw characters --json must never print (built here, so this file holds none of them itself).
const RAW_UNSAFE = new RegExp(`[${ch(0)}-${ch(0x1f)}${ch(0x7f)}-${ch(0x9f)}${ch(0x200b)}-${ch(0x200f)}${ch(0x202a)}-${ch(0x202e)}${ch(0x2066)}-${ch(0x2069)}${LS}${ch(0x2029)}]`)
/** Exactly one line, escaped, and it parses. */
const oneLine = r => {
  assert.match(r.raw, /^[^\n]+\n$/, `expected one line, got ${JSON.stringify(r.raw.slice(0, 200))}`)
  assert.doesNotMatch(r.raw.slice(0, -1), RAW_UNSAFE)
  return r.json
}
const F = (id, severity = 'medium') => ({ id, severity, title: 't' })
const withFindings = list => scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { findings: list })) })
const CARGO = buildFloorId('CARGO')
const noRuntime = { detectLocal: async () => ({ runtime: null, reasons: ['docker is not installed'] }), createCodespace: () => ({ available: async () => ({ ok: false, reason: 'gh is not installed' }) }), cloud: {} }
const imageFails = { ...runtimeFor(frame), ensureImage: async () => { throw new Error('could not build the sandbox image: no space left') } }

test('usage errors and an empty command line carry the envelope: outcome "error", no reasons, no target', async () => {
  for (const args of [['scan', 'owner/repo', '--yolo', '--json'], ['scan', '--json'], ['--json'], ['scan', 'owner/repo', '--json', '-h'], ['bogus', '--json'], ['scan', 'owner/repo', `--x${RLO}${LS}`, '--json']]) {
    const r = await run(args, {})
    const j = oneLine(r)
    assertEnvelope(j, { outcome: 'error', verdict: 'incomplete', reasons: [] })
    assert.deepEqual([j.stage, j.target, j.commit, j.tree, j.scanner_version], ['usage', null, null, null, null], args.join(' '))
    assert.equal(typeof j.error, 'string')
    assert.equal(r.code, EXIT.ERROR)
  }
})

test('an internal error carries the envelope, escaped', async () => {
  const runtime = { ...runtimeFor(frame), describe: () => { throw new Error(`boom${RLO}${LS}${CSI8}`) } }
  const r = await run(['scan', 'owner/repo', '--no-snyk', '--json'], { idCheck: cleanId, runtime }, runCli)
  assertEnvelope(oneLine(r), { outcome: 'error', verdict: 'incomplete', reasons: [] })
  assert.deepEqual([r.json.stage, r.json.target, r.code], ['internal', null, EXIT.ERROR])
})

test('no runtime, a failed image build and a dry run carry the envelope: outcome "error"', async () => {
  const none = await run(['scan', 'owner/repo', '--no-snyk', '--json'], { idCheck: cleanId, ...noRuntime })
  assertEnvelope(oneLine(none), { outcome: 'error', verdict: 'incomplete', reasons: ['SANDBOX-ERROR'] })
  assert.deepEqual([none.json.stage, none.json.target, none.json.scanner_version, none.code], ['sandbox', 'github.com/owner/repo', null, EXIT.ERROR])

  const build = await scan({ idCheck: cleanId, runtime: imageFails })
  assertEnvelope(oneLine(build), { outcome: 'error', verdict: 'incomplete', reasons: ['SANDBOX-ERROR'] })
  assert.deepEqual([build.json.stage, build.code], ['sandbox', EXIT.ERROR])
  assert.match(build.json.error, /could not build the sandbox image/)

  const dry = await run(['scan', 'owner/repo', '--runtime', 'gcp', '--dry-run', '--no-snyk', '--json'], { idCheck: cleanId })
  assertEnvelope(oneLine(dry), { outcome: 'error', verdict: 'incomplete', reasons: [] })
  assert.deepEqual([dry.json.stage, dry.json.plan.runtime, dry.code], ['dry-run', 'gcp', EXIT.ERROR])

  const wrong = await run(['scan', 'owner/repo', '--dry-run', '--no-snyk', '--json'], { idCheck: cleanId })
  assertEnvelope(oneLine(wrong), { outcome: 'error', verdict: 'incomplete', reasons: [] })
  assert.deepEqual([wrong.json.stage, wrong.code], ['dry-run', EXIT.ERROR])
})

test('an ID check that could not finish is a reason on the early exits too', async () => {
  const r = await scan({ idCheck: async () => { throw new Error('boom') }, runtime: imageFails })
  assertEnvelope(oneLine(r), { outcome: 'error', verdict: 'incomplete', reasons: ['ID-API-UNAVAILABLE', 'ID-CHECK-FAILED', 'SANDBOX-ERROR'] })
})

test('floors only: outcome "incomplete", sandbox_only true, the floors as reasons, exit 2', async () => {
  const one = await withFindings([F(CARGO)])
  assertEnvelope(oneLine(one), { outcome: 'incomplete', verdict: 'incomplete', reasons: [CARGO], sandboxOnly: true })
  assert.equal(one.code, EXIT.ERROR)
  // Several floors, with a warning beside them: still sandbox_only (the warnings are in findings).
  const more = await withFindings([F(CARGO), F(DOTNET_FLOOR_ID), F(buildFloorId('PYTHON')), F('SOME-WARNING')])
  assertEnvelope(more.json, { outcome: 'incomplete', verdict: 'incomplete', reasons: [CARGO, buildFloorId('PYTHON'), DOTNET_FLOOR_ID].sort(), sandboxOnly: true })
  assert.equal(more.code, EXIT.ERROR)
})

test('sandbox_only is false when anything but a floor stands in the way', async () => {
  const gap = await withFindings([F(CARGO), F('SCAN-UNREADABLE')])
  assertEnvelope(gap.json, { outcome: 'incomplete', verdict: 'incomplete', reasons: [CARGO, 'SCAN-UNREADABLE'] })
  const attack = await withFindings([F(CARGO), F('SOME-ATTACK', 'high')])
  assertEnvelope(attack.json, { outcome: 'fail', verdict: 'fail', reasons: [CARGO] })
  assert.equal(attack.code, EXIT.FAIL)
  const id = await scan({ idCheck: async () => { throw new Error('boom') }, runtime: runtimeFor(n => frame(n, { findings: [F(CARGO)] })) })
  assertEnvelope(id.json, { outcome: 'incomplete', verdict: 'incomplete', reasons: [CARGO, 'ID-API-UNAVAILABLE', 'ID-CHECK-FAILED'] })
  const cut = await scan({ idCheck: cleanId, runtime: { ...runtimeFor(''), scan: async ({ nonce }) => ({ reportText: frame(nonce, { findings: [F(CARGO)] }), truncated: true, session: { name: 'x' } }) } })
  assertEnvelope(cut.json, { outcome: 'incomplete', verdict: 'incomplete', reasons: [CARGO, 'SCAN-INCOMPLETE'] })
  const failed = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { findings: [F(CARGO)], extra: { status: 'error', error: 'clone failed' } })) })
  assertEnvelope(failed.json, { outcome: 'error', verdict: 'incomplete', reasons: [CARGO, 'SANDBOX-ERROR', 'SCAN-INCOMPLETE'] })
  for (const r of [await withFindings([]), await withFindings([F('SOME-WARNING')]), await scan({ idCheck: cleanId, runtime: crashRuntime })]) assert.equal(r.json.sandbox_only, false)
})

test('sandbox_only says what the verdict line says: "BUILD IT IN A SANDBOX"', async () => {
  for (const list of [[F(CARGO)], [F(DOTNET_FLOOR_ID), F('SOME-WARNING')], [F(CARGO), F('SCAN-UNREADABLE')], [F('SCAN-UNREADABLE')], [F(CARGO), F('SOME-ATTACK', 'high')], []]) {
    const deps = () => ({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { findings: list })) })
    const j = (await scan(deps())).json
    const human = await run(['scan', 'owner/repo', '--no-snyk'], deps())
    assert.equal(j.sandbox_only, /BUILD IT IN A SANDBOX/.test(human.err), list.map(f => f.id).join(' ') || 'no findings')
  }
})

test('a finding never becomes a host code, and a floor-shaped ID git-bouncer does not have is not printed', async () => {
  const forged = await withFindings([F('SANDBOX-ERROR', 'low'), F('ID-CHECK-FAILED', 'low')])
  assertEnvelope(forged.json, { outcome: 'pass', verdict: 'pass', reasons: [] })
  // The verdict still treats it as a floor (never a pass), but its text never reaches reason_codes.
  const unknown = await withFindings([F(`${BUILD_FLOOR_PREFIX}FROM-THE-REPO`)])
  assertEnvelope(unknown.json, { outcome: 'incomplete', verdict: 'incomplete', reasons: [], sandboxOnly: true })
  assert.equal(unknown.code, EXIT.ERROR)
  assert.deepEqual(reasonsFor([{ id: 'SANDBOX-ERROR' }, { id: CARGO }, { id: 'EVIL' }, null, { id: 42 }], ['NOT-A-HOST-CODE', 'ID-CHECK-FAILED']), [CARGO, 'ID-CHECK-FAILED'])
  assert.deepEqual(reasonsFor('not a list'), [])
})

test('the envelope only describes the verdict: outcome never says more, and older fields cannot replace it', () => {
  const j = o => JSON.parse(jsonResult(o))
  assert.equal(j({ verdict: 'fail', outcome: 'pass' }).outcome, 'fail')
  assert.equal(j({ verdict: 'incomplete', outcome: 'pass' }).outcome, 'error')
  assert.equal(j({ verdict: 'incomplete' }).outcome, 'error')
  assert.equal(j({ verdict: 'incomplete', outcome: 'incomplete' }).outcome, 'incomplete')
  assert.deepEqual([j({ verdict: 'nonsense', outcome: 'pass' }).verdict, j({ verdict: 'nonsense', outcome: 'pass' }).outcome], ['incomplete', 'error'])
  assert.equal(j({ verdict: 'pass', outcome: 'pass', sandboxOnly: true }).sandbox_only, false)
  assert.equal(j({ verdict: 'incomplete', outcome: 'error', sandboxOnly: true }).sandbox_only, false)
  assert.equal(j({ verdict: 'incomplete', outcome: 'incomplete', sandboxOnly: 'yes' }).sandbox_only, false)
  const over = j({ verdict: 'fail', outcome: 'fail', target: 't', extra: { schema: 9, outcome: 'pass', verdict: 'pass', sandbox_only: true, reason_codes: ['EVIL'], scanner_version: 'x', commit: COMMIT, stage: 'id-check' } })
  assert.deepEqual([over.schema, over.outcome, over.verdict, over.sandbox_only, over.reason_codes, over.scanner_version, over.commit, over.stage], [1, 'fail', 'fail', false, [], null, null, 'id-check'])
  assert.deepEqual(Object.keys(over).slice(0, 9), ['schema', 'outcome', 'verdict', 'sandbox_only', 'reason_codes', 'target', 'commit', 'tree', 'scanner_version'])
})

test('the reason-code allowlist is every gap and floor ID plus the host codes, and nothing else', () => {
  for (const id of [...COVERAGE_GAPS, DOTNET_FLOOR_ID, ...BUILD_FLOOR_KEYS.map(buildFloorId)]) assert.ok(REASON_CODES.includes(id), id)
  for (const id of GAP_CODES) assert.ok(isGap(id), `${id} is on the allowlist but is not a gap`)
  for (const id of HOST_CODES) assert.ok(!isGap(id) && REASON_CODES.includes(id), id)
  assert.equal(REASON_CODES.length, GAP_CODES.length + HOST_CODES.length)
  assert.ok(BUILD_FLOOR_KEYS.every(k => isFloor(buildFloorId(k))))
})

test('no gap or floor ID anywhere in the source is one reason_codes would drop', () => {
  // Every string literal shaped like a finding ID (or an ID prefix), in the host and the scanner. A gap or
  // floor added anywhere without reaching the allowlist fails here.
  const ids = new Set()
  const prefixes = new Set()
  const walk = dir => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = new URL(e.name + (e.isDirectory() ? '/' : ''), dir)
      if (e.isDirectory()) { if (e.name !== 'node_modules') walk(p); continue }
      if (!/\.(m?js|cjs)$/.test(e.name)) continue
      for (const m of readFileSync(p, 'utf8').matchAll(/['"`]([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*(-?))['"`]/g)) (m[2] ? prefixes : ids).add(m[1])
    }
  }
  walk(new URL('../src/', import.meta.url))
  walk(new URL('../sandbox/', import.meta.url))
  assert.ok(ids.has('SCAN-UNREADABLE') && ids.has(DOTNET_FLOOR_ID) && prefixes.has(BUILD_FLOOR_PREFIX), 'the source scan finds what it should')
  assert.deepEqual([...ids].filter(id => isGap(id) && !REASON_CODES.includes(id)), [])
  // A family of IDs built from a prefix must be one the allowlist lists in full (BUILD-UNVERIFIED-<ECOSYSTEM>).
  assert.deepEqual([...prefixes].filter(p => isGap(`${p}PROBE`)), [BUILD_FLOOR_PREFIX])
})
