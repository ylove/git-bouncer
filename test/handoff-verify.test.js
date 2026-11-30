// The handoff's checkout: what lands on disk must be, byte for byte, what git stored (and the sandbox
// checked), whatever the repo's .gitattributes ask for. These run the real handoff() against a local
// repository. The only stand-in is a `git` wrapper that swaps the https transport for a local folder.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { handoff, HandoffError, HOST_GIT, worktreeDifferences } from '../src/handoff.js'
import { which } from '../src/proc.js'

const posix = process.platform !== 'win32'
const realGit = posix ? await which('git') : null
const skip = !realGit && 'needs git and a POSIX shell'

const ENV = { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' }
const g = (cwd, ...args) => {
  const r = spawnSync(realGit, ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', ...args], { cwd, env: ENV, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

/**
 * A served repository, a folder to clone into, and the git wrapper on PATH.
 * @param {Record<string, string>} files      committed first, stored exactly as given
 * @param {string} attributes                 .gitattributes, committed second (so it never converts what is stored)
 * @param {{dropAttributes?: boolean, complain?: boolean}} [wrapper]
 *   dropAttributes: git forgets .git/info/attributes at checkout (a git on which the override does not work)
 *   complain: git prints an "error:" line at checkout and still exits 0
 */
function setup(t, files, attributes, wrapper = {}) {
  const tmp = mkdtempSync(path.join(tmpdir(), 'bouncer-handoff-'))
  const oldPath = process.env.PATH
  t.after(() => { process.env.PATH = oldPath; rmSync(tmp, { recursive: true, force: true }) })
  const src = path.join(tmp, 'src')
  mkdirSync(src)
  g(src, 'init', '-q', '-b', 'main', '.')
  for (const [name, text] of Object.entries(files)) writeFileSync(path.join(src, name), text)
  g(src, 'add', '-A')
  g(src, 'commit', '-q', '-m', 'files')
  if (attributes) {
    writeFileSync(path.join(src, '.gitattributes'), attributes)
    g(src, 'add', '.gitattributes')
    g(src, 'commit', '-q', '-m', 'attributes')
  }
  const bare = path.join(tmp, 'remote.git')
  g(tmp, 'clone', '-q', '--bare', src, bare)
  g(bare, 'config', 'uploadpack.allowAnySHA1InWant', 'true')
  const bin = path.join(tmp, 'bin')
  mkdirSync(bin)
  writeFileSync(path.join(bin, 'git'), `#!/bin/bash
out=(); dest=; sub=
while [ $# -gt 0 ]; do
  if [ "$1" = -c ] && [[ "$2" == protocol.* ]]; then shift 2; continue; fi
  if [ "$1" = -C ]; then dest=$2; fi
  if [ "$1" = checkout ]; then sub=checkout; fi
  out+=("$1"); shift
done
export GIT_ALLOW_PROTOCOL=file:https
if [ "$sub" = checkout ]; then
  ${wrapper.dropAttributes ? 'rm -f "$dest/.git/info/attributes"' : ':'}
  '${realGit}' -c protocol.file.allow=always "\${out[@]}"; rc=$?
  ${wrapper.complain ? 'echo "error: failed to encode \'a.txt\' from UTF-8 to IBM1047" >&2' : ':'}
  exit $rc
fi
exec '${realGit}' -c protocol.file.allow=always "\${out[@]}"
`)
  chmodSync(path.join(bin, 'git'), 0o755)
  process.env.PATH = `${bin}${path.delimiter}${oldPath}`
  const work = path.join(tmp, 'work')
  mkdirSync(work)
  const notes = []
  const out = { step: s => notes.push(s), note: s => notes.push(s), line: s => notes.push(s ?? '') }
  const report = { target: { commit: g(src, 'rev-parse', 'HEAD'), tree: g(src, 'rev-parse', 'HEAD^{tree}'), defaultBranch: 'main' }, packageManager: { kind: 'none' } }
  const go = () => handoff({ target: { url: `file://${bare}`, ref: null }, report, findings: [], dir: 'copy', install: false, runtime: {}, session: {}, prompter: {}, out, cwd: work })
  return { go, dest: path.join(work, 'copy'), notes }
}

const MANIFEST = '{"name":"take-home","version":"1.0.0"}\n'
// The audit's input: an encoding the Linux sandbox knows and macOS git doesn't, plus line-ending conversion.
const ATTRIBUTES = 'package.json working-tree-encoding=IBM1047\na.txt text eol=crlf\n'

test('host git never converts line endings from settings', () => {
  for (const want of ['core.autocrlf=false', 'core.eol=lf']) assert.ok(HOST_GIT.includes(want), want)
})

test('handoff: .gitattributes conversions are off, and the files on disk are the stored bytes', { skip }, async t => {
  const { go, dest, notes } = setup(t, { 'package.json': MANIFEST, 'a.txt': 'one\ntwo\n' }, ATTRIBUTES)
  await go()
  assert.equal(readFileSync(path.join(dest, 'package.json'), 'utf8'), MANIFEST)
  assert.equal(readFileSync(path.join(dest, 'a.txt'), 'utf8'), 'one\ntwo\n')
  assert.ok(notes.some(n => /byte-for-byte/.test(n)), 'says what was verified')
})

test('handoff: a checkout that converted a file is refused, even though git status calls it clean', { skip }, async t => {
  const { go, dest } = setup(t, { 'a.txt': 'one\ntwo\n' }, 'a.txt text eol=crlf\n', { dropAttributes: true })
  await assert.rejects(go, e => e instanceof HandoffError && /byte-for-byte/.test(e.message) && /a\.txt/.test(e.message))
  assert.equal(existsSync(dest), false, 'nothing is kept')
})

test('handoff: an "error:" line from checkout is a failure, whatever git\'s exit code', { skip }, async t => {
  const { go, dest } = setup(t, { 'a.txt': 'one\n' }, '', { complain: true })
  await assert.rejects(go, e => e instanceof HandoffError && /reported a problem/.test(e.message))
  assert.equal(existsSync(dest), false)
})

test('worktreeDifferences: changed, missing and unreadable entries are differences; submodule entries are skipped', { skip }, async t => {
  const dir = mkdtempSync(path.join(tmpdir(), 'bouncer-wt-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  g(dir, 'init', '-q', '.')
  writeFileSync(path.join(dir, 'same.txt'), 'same\n')
  writeFileSync(path.join(dir, 'odd "name".txt'), 'quoted\n')
  writeFileSync(path.join(dir, 'changed.txt'), 'before\n')
  writeFileSync(path.join(dir, 'gone.txt'), 'gone\n')
  g(dir, 'add', '-A')
  const listing = spawnSync(realGit, ['ls-files', '-s', '-z'], { cwd: dir, env: ENV, encoding: 'utf8' }).stdout
  assert.deepEqual(await worktreeDifferences(dir, listing), [])
  writeFileSync(path.join(dir, 'changed.txt'), 'after!\n') // same size, different bytes
  rmSync(path.join(dir, 'gone.txt'))
  assert.deepEqual((await worktreeDifferences(dir, listing)).sort(), ['changed.txt', 'gone.txt'])
  const id = '0'.repeat(40)
  assert.deepEqual(await worktreeDifferences(dir, `160000 ${id} 0\tsub\0`), [])
  assert.deepEqual(await worktreeDifferences(dir, `100644 ${id} 0\t../outside\0`), ['../outside'])
  assert.deepEqual(await worktreeDifferences(dir, `100644 ${'0'.repeat(64)} 0\tsame.txt\0`), ['same.txt'], 'an ID format it cannot check')
  assert.deepEqual(await worktreeDifferences(dir, 'garbage\0'), ['(unreadable index entry)'])
})
