// What the command line promises around a check (1.1.0 audit): exit codes that never look like a result
// when nothing was checked, one JSON object on every way out of --json, output that the repo's text can't
// reshape, and a default clone folder the repo can't aim at a place other tools load code from.
// No network, no container: the ID check and the sandbox are stubs.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { main, parseCommand, validateDir, riskyDefaultDir } from '../src/cli.js'
import { run as runCli } from '../src/run.js'
import { runtimeProblems } from '../src/commands/check.js'
import { createOutput } from '../src/ui/output.js'
import { safeJson, field, wrap } from '../src/ui/sanitize.js'
import { UsageError } from '../src/url.js'
import { EXIT } from '../src/verdict.js'

const ch = String.fromCharCode
const CSI8 = ch(0x9b) // a one-byte "ESC [" on terminals that honour C1 controls
const RLO = ch(0x202e)
const LS = ch(0x2028)
const PS = ch(0x2029)
const DEL = ch(0x7f)
const NBSP = ch(0xa0)
const BRAILLE_BLANK = ch(0x2800)
const TAG_A = String.fromCodePoint(0xe0041) // an invisible "tag" character, outside the BMP
// Everything --json must not print raw (the line feed that ends the output is checked separately).
const RAW_UNSAFE = new RegExp(`[${ch(0)}-${ch(0x1f)}${DEL}-${ch(0x9f)}${ch(0x200b)}-${ch(0x200f)}${ch(0x202a)}-${ch(0x202e)}${ch(0x2066)}-${ch(0x2069)}${LS}${PS}]|${TAG_A}`, 'u')

const sink = () => ({ text: '', write(s) { this.text += s } })
const stubRuntime = {
  name: 'stub', describe: () => 'stub', available: async () => ({ ok: true }),
  scan: async ({ nonce }) => ({ reportText: frame(nonce), session: { name: 'x' } }),
  readFile: async () => null, destroy: async () => {},
}
const cleanId = async () => ({ findings: [], facts: {}, complete: true })
const go = (args, deps = {}, entry = main) => {
  const out = sink(); const err = sink()
  return entry(args, { stdout: out, stderr: err, prompter: { interactive: false, confirm: async () => false }, idCheck: cleanId, ...deps })
    .then(code => ({ code, out: out.text, err: err.text }))
}
function frame(nonce, findings = []) {
  const report = { schema: 1, status: 'ok', target: { url: 'https://github.com/owner/repo.git', commit: 'a'.repeat(40), tree: 'b'.repeat(40) },
    packageManager: { kind: 'none' }, timings: { clone: 1, git: 1, content: 1, autorun: 1, model: 1, dotnet: 1, dependencies: 1 }, findings }
  return `-----BEGIN BOUNCER REPORT ${nonce}-----\n${JSON.stringify(report)}\n-----END BOUNCER REPORT ${nonce}-----\n`
}
/** --json printed exactly one line, and it is one JSON object. */
const oneObject = text => {
  assert.match(text, /^[^\n]+\n$/, `expected one line of JSON, got ${JSON.stringify(text.slice(0, 200))}`)
  const value = JSON.parse(text)
  assert.equal(typeof value, 'object')
  return value
}

// --- HOST-05: the repo's name must not pick a folder other tools load code from -------------------

test('the clone folder never defaults to a name other tools load code from; you can still choose it', () => {
  for (const name of ['node_modules', 'Node_Modules', 'bin', 'sbin', 'vendor', 'site-packages']) {
    assert.throws(() => parseCommand(['clone', `github.com/evil/${name}`]), e => e instanceof UsageError && /folder name you choose/.test(e.message), name)
    assert.equal(parseCommand(['clone', `github.com/evil/${name}`, 'my-copy']).dir, 'my-copy')
    assert.equal(parseCommand(['scan', `github.com/evil/${name}`]).command, 'scan') // a scan writes nothing
  }
  assert.equal(parseCommand(['clone', 'github.com/someone/take-home']).dir, 'take-home')
})

test('the clone folder never defaults to a folder that is, or holds, a PATH entry', () => {
  const at = (dir, PATH, platform = 'linux') => riskyDefaultDir(dir, { env: { PATH }, cwd: '/home/u', platform })
  assert.match(at('tools', '/usr/bin:/home/u/tools'), /PATH/)
  assert.match(at('tools', '/home/u/tools/bin:/usr/bin'), /PATH/)
  assert.match(at('Tools', '/home/u/tools', 'darwin'), /PATH/)
  assert.equal(at('Tools', '/home/u/tools'), null) // a different folder on a case-sensitive system
  assert.equal(at('tools', '/usr/bin:/home/u/tools-old:tools:'), null)
  assert.match(riskyDefaultDir('tools', { env: { Path: 'C:\\Windows;C:\\Users\\u\\Tools\\bin' }, cwd: 'C:\\Users\\u', platform: 'win32' }), /PATH/)
})

test('Windows device names are never a destination folder', () => {
  for (const name of ['aux', 'AUX', 'con', 'nul', 'prn', 'com1', 'lpt9', 'nul.txt', 'Con.tar.gz', 'ok/aux', 'aux.']) assert.throws(() => validateDir(name), UsageError, name)
  assert.throws(() => parseCommand(['clone', 'https://github.com/evil/CON']), UsageError)
  for (const name of ['console', 'auxiliary', 'com10', 'nullable']) assert.equal(validateDir(name), name)
})

// --- V-05: help and an empty command line ---------------------------------------------------------

test('help exits 0 only when it is all that was asked for', async () => {
  for (const args of [['--help'], ['-h'], ['help'], ['help', '--help']]) {
    const r = await go(args)
    assert.equal(r.code, EXIT.PASS, args.join(' '))
    assert.match(r.out, /Usage:/)
  }
  for (const args of [['scan', 'owner/repo', '-h'], ['clone', 'owner/repo', '--help'], ['-h', 'scan', 'owner/repo'], ['scan', '--help']]) {
    const r = await go(args, { runtime: stubRuntime })
    assert.equal(r.code, EXIT.ERROR, args.join(' '))
    assert.equal(r.out, '', 'nothing on stdout that could pass for a result')
    assert.match(r.err, /can't be combined with a command/)
  }
})

test('an empty command line is a usage error: help on stderr, exit 2', async () => {
  for (const entryOpts of [{}, { asGitSubcommand: true }]) {
    const r = await go([], entryOpts)
    assert.equal(r.code, EXIT.ERROR)
    assert.equal(r.out, '')
    assert.match(r.err, /Usage:/)
  }
})

// --- V-06: --json prints one JSON object on every way out ----------------------------------------

test('--json: usage errors, an empty command and a crash each print one "incomplete" object', async () => {
  for (const args of [['scan', 'owner/repo', '--yolo', '--json'], ['scan', '--json'], ['--json'], ['scan', 'https://user:pw' + '@github.com/a/b', '--json'], ['scan', 'owner/repo', '--json', '-h']]) {
    const r = await go(args)
    const j = oneObject(r.out)
    assert.equal(r.code, EXIT.ERROR, args.join(' '))
    assert.deepEqual([j.verdict, j.stage], ['incomplete', 'usage'], args.join(' '))
    assert.equal(typeof j.error, 'string')
  }
  // "--json" after "--" is an argument, not the option.
  assert.equal((await go(['scan', '--', '--json'])).out, '')
  const crash = await go(['scan', 'owner/repo', '--no-snyk', '--json'], { runtime: { ...stubRuntime, describe: () => { throw new Error('boom') } } }, runCli)
  assert.equal(crash.code, EXIT.ERROR)
  assert.deepEqual([oneObject(crash.out).verdict, oneObject(crash.out).stage], ['incomplete', 'internal'])
})

test('--json: no runtime, a failed image build, a sandbox that cannot start and a dry run each print one object', async () => {
  const none = await go(['scan', 'owner/repo', '--no-snyk', '--json'], {
    detectLocal: async () => ({ runtime: null, reasons: ['docker is not installed'] }),
    createCodespace: () => ({ available: async () => ({ ok: false, reason: 'gh is not installed' }) }),
    cloud: {},
  })
  assert.equal(none.code, EXIT.ERROR)
  assert.deepEqual([oneObject(none.out).verdict, oneObject(none.out).stage], ['incomplete', 'sandbox'])
  assert.match(oneObject(none.out).error, /no sandbox runtime/)

  const build = await go(['scan', 'owner/repo', '--no-snyk', '--json'], { runtime: { ...stubRuntime, ensureImage: async () => { throw new Error('could not build the sandbox image: no space left') } } })
  assert.equal(build.code, EXIT.ERROR)
  assert.deepEqual([oneObject(build.out).verdict, oneObject(build.out).stage], ['incomplete', 'sandbox'])
  assert.match(oneObject(build.out).error, /could not build the sandbox image/)
  // Without --json the same failure is a plain message, not an "internal error".
  const plain = await go(['scan', 'owner/repo', '--no-snyk'], { runtime: { ...stubRuntime, ensureImage: async () => { throw new Error('could not build the sandbox image: no space left') } } })
  assert.equal(plain.code, EXIT.ERROR)
  assert.match(plain.err, /The sandbox could not run: could not build the sandbox image/)

  const start = await go(['scan', 'owner/repo', '--no-snyk', '--json'], { runtime: { ...stubRuntime, scan: async () => { throw new Error('could not start the sandbox') } } })
  assert.deepEqual([oneObject(start.out).verdict, oneObject(start.out).stage], ['incomplete', 'sandbox'])

  const dry = await go(['scan', 'owner/repo', '--runtime', 'gcp', '--dry-run', '--no-snyk', '--json'])
  assert.equal(dry.code, EXIT.ERROR)
  const d = oneObject(dry.out)
  assert.deepEqual([d.verdict, d.stage, d.plan.runtime], ['incomplete', 'dry-run', 'gcp'])
  const wrong = await go(['scan', 'owner/repo', '--dry-run', '--no-snyk', '--json'])
  assert.equal(wrong.code, EXIT.ERROR)
  assert.deepEqual([oneObject(wrong.out).verdict, oneObject(wrong.out).stage], ['incomplete', 'dry-run'])
})

// --- V-04: --json carries the repo's text without raw control or direction characters -----------

test('--json escapes C1 controls, bidi overrides, line separators and invisible characters, and loses nothing', async () => {
  const evidence = `a${CSI8}2Jb${RLO}c${LS}d${PS}e${DEL}f${TAG_A}g${ch(0x1b)}[1Ah`
  const finding = { id: 'CONTENT-TEST', severity: 'low', title: `title${RLO}`, file: `dir/${CSI8}31mname`, evidence, detail: `x${LS}y` }
  const runtime = { ...stubRuntime, scan: async ({ nonce }) => ({ reportText: frame(nonce, [finding]), session: { name: 'x' } }) }
  const r = await go(['scan', 'owner/repo', '--no-snyk', '--json'], { runtime })
  assert.doesNotMatch(r.out.slice(0, -1), RAW_UNSAFE)
  const back = oneObject(r.out).findings.find(f => f.id === 'CONTENT-TEST')
  assert.equal(back.evidence, evidence)
  assert.equal(back.file, finding.file)
  assert.equal(back.title, finding.title)
  // The same for the ID check's early exit.
  const idCheck = async () => ({ findings: [{ id: 'ID-IOC-REPO', severity: 'critical', title: `bad${RLO}${CSI8}` }], facts: {}, complete: true })
  const early = await go(['scan', 'owner/repo', '--no-snyk', '--json'], { idCheck, runtime: stubRuntime })
  assert.doesNotMatch(early.out.slice(0, -1), RAW_UNSAFE)
  assert.equal(oneObject(early.out).findings[0].title, `bad${RLO}${CSI8}`)
})

test('safeJson: valid JSON that parses back to the same value, in printable characters only', () => {
  const value = { text: `${CSI8}${RLO}${LS}${PS}${DEL}${TAG_A}${ch(0xfeff)}${ch(0xd800)} plain \u00e9 \u4e2d`, list: [1, null, true] }
  const text = safeJson(value)
  assert.doesNotMatch(text, RAW_UNSAFE)
  assert.deepEqual(JSON.parse(text), value)
  assert.ok(text.includes('\u00e9') && text.includes('\u4e2d'), 'ordinary letters stay readable')
  assert.deepEqual(JSON.parse(safeJson(value, 2)), value)
})

// --- V-08: cut-off scanner output is never the whole story ---------------------------------------

test('scanner output that was cut off makes the result incomplete, even around a clean report', async () => {
  assert.deepEqual(runtimeProblems({ exitCode: 0, timedOut: false, truncated: true }), ['the scanner printed more output than git-bouncer reads'])
  assert.deepEqual(runtimeProblems({ exitCode: 0, timedOut: false, truncated: false }), [])
  const runtime = { ...stubRuntime, scan: async ({ nonce }) => ({ reportText: frame(nonce), exitCode: 0, timedOut: false, truncated: true, session: { name: 'x' } }) }
  const r = await go(['scan', 'owner/repo', '--no-snyk', '--json'], { runtime })
  const j = oneObject(r.out)
  assert.equal(r.code, EXIT.ERROR)
  assert.equal(j.verdict, 'incomplete')
  assert.ok(j.findings.some(f => f.id === 'SCAN-INCOMPLETE' && /more output/.test(f.detail)))
})

// --- V-07: a padded field can't draw a line that looks like ours ---------------------------------

const FAKE = '\u2714 LET IN  No known red flags.'
const padded = [
  `src/a.js${' '.repeat(400)}${FAKE}`,
  `src/a.js${NBSP.repeat(400)}${FAKE}`,
  `src/a.js${BRAILLE_BLANK.repeat(400)}${FAKE}`,
  `src/a.js${`${ch(0x3000)}\t `.repeat(150)}${FAKE}`,
]
const stripAnsi = s => s.replace(new RegExp(`${ch(0x1b)}\\[[0-9;]*m`, 'g'), '')

test('finding fields: runs of blanks collapse, so padding cannot push text to the start of a terminal line', () => {
  for (const columns of [40, 80, 120, 200]) {
    for (const pad of padded) {
      const stream = { isTTY: true, columns, text: '', write(s) { this.text += s } }
      const out = createOutput(stream)
      out.findings([{ id: 'CONTENT-TEST', severity: 'medium', title: pad, file: pad, evidence: pad, detail: `${pad} ${'word '.repeat(80)}` }])
      out.progress(pad)
      const lines = stripAnsi(stream.text).split('\n').filter(Boolean)
      for (const line of lines) {
        assert.ok(line.length < columns, `a ${line.length}-character line would wrap at ${columns} columns`)
        assert.match(line, /^ {2}(\[|\u2502 )|^ {6,}\S/, 'every line starts with our own prefix or deep indent')
        assert.doesNotMatch(line.replace(/^ +(where:|what: |why: )? */, ''), /\s{3,}/, 'no run of blanks is left inside a field')
      }
      assert.ok(!lines.some(l => /^\s?\u2714 LET IN/.test(l)))
    }
  }
})

test('finding fields without a terminal: one line per field, blanks collapsed, nothing dropped', () => {
  const stream = sink()
  createOutput(stream).findings([{ id: 'CONTENT-TEST', severity: 'high', title: 'A  title', file: padded[1], evidence: 'e', detail: 'd' }])
  const lines = stream.text.split('\n').filter(Boolean)
  assert.equal(lines.length, 4)
  assert.equal(lines[0], '  [high] A title CONTENT-TEST')
  assert.equal(lines[1], `      where: src/a.js ${FAKE.replace('  ', ' ')}`)
})

test('field() and wrap()', () => {
  assert.equal(field(` a${NBSP}${NBSP} b\t\n c${BRAILLE_BLANK} `), 'a b c')
  assert.equal(field(`x${ch(0x1b)}[2Ky`), 'x<ESC>y')
  assert.equal(field(null), '')
  assert.deepEqual(wrap('aaa bbb ccc', 7), wrap('aaa bbb ccc', 20)) // the width never goes below 20
  assert.deepEqual(wrap(`one two ${'x'.repeat(45)} end`, 20), ['one two', 'x'.repeat(20), 'x'.repeat(20), 'xxxxx end'])
  assert.deepEqual(wrap('', 30), [''])
})
