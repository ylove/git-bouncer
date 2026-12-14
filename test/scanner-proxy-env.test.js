// The scanner's side of the egress proxy (sandbox/scanner/proc.js useProxy, main.js --proxy): every tool the
// scanner starts, and its own fetch(), are pointed at the proxy the host chose, and only at a plain
// http://<IPv4>:<port>. This file runs in its own process (node --test), so the module state is fresh.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { cleanEnv, useProxy } from '../sandbox/scanner/proc.js'

const MAIN = fileURLToPath(new URL('../sandbox/scanner/main.js', import.meta.url))
const PROXY = 'http://172.23.0.2:3128'
const gitConfig = env => Object.fromEntries(Array.from({ length: Number(env.GIT_CONFIG_COUNT) }, (_, i) => [env[`GIT_CONFIG_KEY_${i}`], env[`GIT_CONFIG_VALUE_${i}`]]))

test('without a proxy, the environment names none (the Codespaces runtime, and tests)', () => {
  const env = cleanEnv()
  for (const k of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'npm_config_https_proxy', 'npm_config_proxy']) assert.equal(env[k], undefined, k)
  assert.equal(gitConfig(env)['http.proxy'], undefined)
})

test('only http://<IPv4 address>:<port> is accepted as the proxy', () => {
  const bad = ['http://example.com:3128', 'https://172.23.0.2:3128', 'http://172.23.0.2', 'http://172.23.0.2:0', 'http://172.23.0.2:70000',
    'http://172.23.0.2:3128/', 'http://[::1]:3128', 'http://256.1.1.1:3128', 'http://01.2.3.4:3128', `${PROXY}\n`, ` ${PROXY}`, 'http://1.2.3:3128',
    'http://172.23.0.2:03128', 'socks5://172.23.0.2:1080', '', 'http://u:p@172.23.0.2:3128']
  for (const url of bad) assert.throws(() => useProxy(url, { setGlobalProxy: () => assert.fail('must not be set') }), /--proxy takes/, JSON.stringify(url))
  assert.throws(() => useProxy(PROXY, { setGlobalProxy: 'nope' }), /cannot send fetch\(\) through a proxy/)
})

test('with a proxy, git, npm, osv-scanner and Node\'s fetch all use it, and nothing bypasses it', () => {
  const calls = []
  useProxy(PROXY, { setGlobalProxy: env => calls.push(env) })
  assert.deepEqual(calls, [{ HTTPS_PROXY: PROXY, HTTP_PROXY: PROXY }])
  const env = cleanEnv({ npm_config_registry: 'https://registry.npmjs.org/' })
  for (const k of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'npm_config_https_proxy', 'npm_config_proxy']) assert.equal(env[k], PROXY, k)
  for (const k of ['NO_PROXY', 'no_proxy', 'npm_config_noproxy']) assert.equal(env[k], '', k)
  const git = gitConfig(env)
  assert.equal(git['http.proxy'], PROXY)
  assert.equal(git['protocol.allow'], 'never', 'the git hardening is all still there')
  assert.equal(git['credential.helper'], '')
  assert.equal(env.npm_config_registry, 'https://registry.npmjs.org/')
})

test('main.js refuses a bad --proxy before doing anything', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'bouncer-proxy-arg-'))
  try {
    const r = spawnSync(process.execPath, [MAIN, '--no-clone', '--dir', dir, '--nonce-stdin', '--skip-install', '--proxy', 'http://evil.example:3128'], { input: `${'a'.repeat(32)}\n`, encoding: 'utf8', timeout: 60_000 })
    assert.equal(r.status, 2)
    assert.match(r.stderr, /--proxy takes http:\/\/<IPv4 address>:<port>/)
    assert.doesNotMatch(r.stdout, /BEGIN BOUNCER REPORT/)
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('main.js with a good --proxy still writes its report (this Node can route fetch through a proxy)', { skip: typeof http.setGlobalProxyFromEnv === 'function' ? false : 'this Node.js has no http.setGlobalProxyFromEnv (the sandbox image\'s Node 24 has it)' }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'bouncer-proxy-arg-'))
  try {
    const nonce = 'b'.repeat(32)
    const r = spawnSync(process.execPath, [MAIN, '--no-clone', '--dir', dir, '--nonce-stdin', '--skip-install', '--proxy', PROXY, '--osv', 'osv-scanner-not-installed-here'], { input: `${nonce}\n`, encoding: 'utf8', timeout: 120_000 })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, new RegExp(`-----BEGIN BOUNCER REPORT ${nonce}-----`))
  } finally { rmSync(dir, { recursive: true, force: true }) }
})
