// Dependency checks, run inside the sandbox after the content checks.
//
// Order matters:
//   1. read and neutralize project config that could change how npm behaves (.npmrc)
//   2. review package.json scripts (root and workspaces) and lockfiles statically
//   3. install with --ignore-scripts so npm verifies every tarball's sha512 against the lockfile
//   4. check registry signatures; read every install script npm WOULD run, straight from each
//      package's own package.json (the lockfile's hasInstallScript flag is the source of truth)
//   5. ask OSV about known-malicious packages and known vulnerabilities, one lockfile at a time
//
// Nothing in this file executes code from the repo or its dependencies.

import { open, rename, readdir, stat, mkdtemp } from 'node:fs/promises'
import path from 'node:path'
import { run, cleanEnv } from '../proc.js'
import { viteCommand, viteFinding } from './vite.js'
import { DOWNLOAD_EXEC } from './content.js'
import { iocIndex, IOC_SNAPSHOT_DATE } from './iocs.js'
import { POPULAR_NPM } from './popular.js'
import { foldPath, variantsOf } from '../paths.js'

const REGISTRY = 'https://registry.npmjs.org/'
const REGISTRY_HOSTS = new Set(['registry.npmjs.org', 'registry.yarnpkg.com'])

// npm settings in a project .npmrc that can make npm run a program or fetch from somewhere else,
// even with --ignore-scripts.
const DANGEROUS_NPMRC = new Map([
  ['registry', 'sends every package download to a different server'],
  ['git', 'chooses which program npm runs as "git"'],
  ['node-gyp', 'chooses which program npm runs to build native modules'],
  ['script-shell', 'chooses the shell npm runs scripts with'],
  ['shell', 'chooses the shell used by npm exec/npx'],
  ['node-options', 'passes options (like --require ./payload.js) to every Node process npm starts'],
  ['onload-script', 'runs a script whenever npm loads'],
  ['init-module', 'runs a script on npm init'],
  ['editor', 'chooses a program npm launches'],
  ['browser', 'chooses a program npm launches'],
  ['viewer', 'chooses a program npm launches'],
  ['strict-ssl', 'can turn off TLS certificate checking'],
  ['cafile', 'can make npm trust a different certificate authority'],
  ['ca', 'can make npm trust a different certificate authority'],
  ['proxy', 'routes npm traffic through a different server'],
  ['https-proxy', 'routes npm traffic through a different server'],
  ['userconfig', 'makes npm load another file (from the repo) as your user config, with any of these settings in it'],
  ['globalconfig', 'makes npm load another file (from the repo) as its global config, with any of these settings in it'],
  ['replace-registry-host', 'stops npm from rewriting lockfile download URLs to the registry'],
])

// .npmrc settings that only change how output looks, how versions are saved or how the tree is laid out.
// Anything not on this list and not on the dangerous one is reported (medium): npm, pnpm and yarn all read
// this file, each with settings of its own, and a list of the bad ones is never complete.
const HARMLESS_NPMRC = new Set(['save-exact', 'save-prefix', 'save', 'save-dev', 'save-optional', 'save-peer', 'engine-strict', 'legacy-peer-deps',
  'strict-peer-deps', 'strict-peer-dependencies', 'auto-install-peers', 'dedupe-peer-dependents', 'resolve-peers-from-workspace-root', 'fund', 'audit', 'audit-level',
  'progress', 'loglevel', 'color', 'unicode', 'update-notifier', 'lockfile-version', 'prefer-dedupe', 'prefer-offline', 'prefer-online',
  'shamefully-hoist', 'hoist', 'hoist-pattern', 'public-hoist-pattern', 'node-linker', 'symlink', 'prefer-workspace-packages',
  'link-workspace-packages', 'shared-workspace-lockfile', 'save-workspace-protocol', 'recursive-install', 'enable-pre-post-scripts',
  'access', 'tag-version-prefix', 'message', 'init-author-name', 'init-author-email', 'init-author-url', 'init-license', 'init-version',
  'sign-git-tag', 'sign-git-commit', 'git-tag-version', 'commit-hooks', 'depth', 'timing', 'fetch-retries', 'fetch-retry-factor',
  'fetch-retry-mintimeout', 'fetch-retry-maxtimeout', 'fetch-timeout', 'maxsockets', 'network-concurrency', 'child-concurrency',
  'foreground-scripts', 'omit', 'include', 'workspaces-update', 'install-strategy', 'legacy-bundling', 'global-style', 'resolution-mode',
  'engine-strict', 'side-effects-cache', 'package-import-method', 'virtual-store-dir-max-length', 'dedupe-direct-deps', 'email', 'always-auth',
  'ignore-workspace-root-check', 'strict-dep-builds', 'minimum-release-age', 'ignore-pnpmfile', 'verify-deps-before-run', 'optional',
  // Seen in well-known repos (express, chalk, got, zod): no lockfile kept, release-age waits, store layout.
  'package-lock', 'min-release-age', 'minimum-release-age-exclude', 'enable-global-virtual-store', 'hoist-workspace-packages'])
// Harmless only with this value (the safe direction).
const HARMLESS_NPMRC_VALUES = new Map([['ignore-scripts', 'true'], ['package-lock', 'true'], ['strict-ssl', 'true'], ['replace-registry-host', 'npmjs'],
  ['frozen-lockfile', 'true'], ['prefer-frozen-lockfile', 'true'], ['verify-store-integrity', 'true'], ['offline', 'false'], ['allow-git', 'none']])

// Packages whose install scripts are well known and expected (native binaries, prebuilt downloads).
// Only trusted when the package really came from the npm registry. Additions need a reason.
const KNOWN_INSTALL_SCRIPTS = new Set([
  'esbuild', 'sharp', '@swc/core', 'puppeteer', 'bcrypt', 'sqlite3', 'better-sqlite3', 'canvas', 'node-sass',
  'protobufjs', 'core-js', 'core-js-pure', 'es5-ext', 'vue-demi', 'husky', 'nodemon', 'electron', '@prisma/client', 'prisma',
  '@prisma/engines', '@parcel/watcher', 'cypress', 'lefthook', 'msw', 'unrs-resolver', '@biomejs/biome', 'fsevents',
  'node-gyp', 'grpc', '@grpc/grpc-js', 'deasync', 'utf-8-validate', 'bufferutil', 'cpu-features', 'ssh2', 'leveldown',
  'workerd', '@sentry/cli', 'nx', 'playwright', 'playwright-core', 'spawn-sync', 'iltorb', 'nice-napi', 'argon2',
])

// npm runs these on install: the root project's own lifecycle scripts, plus "dependencies" (npm 7+).
// "pnpm:devPreinstall" is pnpm's own root hook: it runs on every local `pnpm install`.
const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare', 'prepublish', 'dependencies', 'pnpm:devPreinstall']
const DEP_LIFECYCLE = ['preinstall', 'install', 'postinstall']
const RUN_SCRIPTS = ['dev', 'start', 'test', 'build', 'serve', 'predev', 'prestart', 'pretest', 'prebuild']
// A script on this list is only "well known" when the command really is that tool: every program it names
// must come from the registry, not from a `bin` some package.json in the repo defines (benignScript()).
// "npm run x" is never on it: what it runs is whatever the repo wrote under "x".
const BENIGN_ROOT_SCRIPT = /^(husky( install)?|is-ci \|\| husky( install)?|npx husky( install)?|lefthook install|simple-git-hooks|patch-package|node-gyp rebuild|ngcc|tsc( -b)?|prisma generate|svelte-kit sync|nuxt prepare|nuxi prepare|astro sync|panda codegen)$/

const LOCKFILE_NAMES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock',
  'requirements.txt', 'poetry.lock', 'Pipfile.lock', 'uv.lock', 'pdm.lock', 'packages.lock.json', 'Cargo.lock',
  'go.mod', 'Gemfile.lock', 'composer.lock', 'pubspec.lock', 'mix.lock', 'gradle.lockfile', 'pom.xml'])
/** Compare hosts after parsing; a regex on the raw string would accept https://evil.example/registry.npmjs.org. */
const isRegistryUrl = u => { try { const x = new URL(u); return x.protocol === 'https:' && REGISTRY_HOSTS.has(x.hostname) } catch { return false } }
const KNOWN_PY_INDEXES = /^https:\/\/(download\.pytorch\.org|pypi\.nvidia\.com|data\.pyg\.org)\//

const MAX_CONFIG_BYTES = 16 * 1024 * 1024
const MAX_LOCKFILE_BYTES = 64 * 1024 * 1024

/**
 * Read a whole file (size-capped) through one open handle, so the size check and the read can't diverge.
 * With `report`, a file over the cap is a coverage gap (SCAN-LARGE-CODE-FILE), never silently "absent":
 * padding package.json or a lockfile past the cap must not make its scripts disappear.
 * @param {{findings: object, label: string}} [report]
 */
async function readText(file, max = MAX_CONFIG_BYTES, report) {
  let fh
  try {
    fh = await open(file, 'r')
    const st = await fh.stat()
    if (!st.isFile()) return null
    if (st.size > max) {
      report?.findings.add({ id: 'SCAN-LARGE-CODE-FILE', severity: 'medium', file: report.label, evidence: `${(st.size / 1024 / 1024).toFixed(1)} MiB`,
        title: `${path.posix.basename(report.label)} is too large to check`,
        detail: `Package managers read this file automatically, but it is over the ${max / 1024 / 1024} MiB the scanner reads, so its scripts, settings or locked packages were not checked. Treat the result as incomplete.` })
      return null
    }
    return await fh.readFile('utf8')
  } catch { return null } finally { await fh?.close() }
}
async function readJson(file, max, report) { const t = await readText(file, max, report); if (t === null) return null; try { return JSON.parse(t.replace(/^\uFEFF/, '')) } catch { return undefined } }

/**
 * JSON the way bun (and other lenient readers) accept a package.json: comments and trailing commas
 * removed. One pass over the text, strings left alone.
 */
export function stripJsonc(text) {
  let out = ''
  let i = 0
  const n = text.length
  while (i < n) {
    const c = text[i]
    if (c === '"') {
      let j = i + 1
      while (j < n && text[j] !== '"') j += text[j] === '\\' ? 2 : 1
      out += text.slice(i, j + 1)
      i = j + 1
    } else if (c === '/' && text[i + 1] === '/') {
      const e = text.indexOf('\n', i)
      i = e === -1 ? n : e
    } else if (c === '/' && text[i + 1] === '*') {
      const e = text.indexOf('*/', i + 2)
      i = e === -1 ? n : e + 2
    } else { out += c; i++ }
  }
  // Trailing commas: a comma whose next non-blank character closes an object or array.
  let res = ''
  let inStr = false
  for (let k = 0; k < out.length; k++) {
    const c = out[k]
    if (inStr) { res += c; if (c === '\\') res += out[++k] ?? ''; else if (c === '"') inStr = false; continue }
    if (c === '"') { inStr = true; res += c; continue }
    if (c === ',') {
      let m = k + 1
      while (m < out.length && (out[m] === ' ' || out[m] === '\t' || out[m] === '\n' || out[m] === '\r')) m++
      if (out[m] === '}' || out[m] === ']') continue
    }
    res += c
  }
  return res
}

/**
 * A package.json as every package manager might read it. `strict` is what npm reads (plain JSON). When
 * that fails, `value` is the lenient reading (comments, trailing commas: bun reads those), or null.
 * @returns {{value: any, strict: boolean}}
 */
export function parseManifest(text) {
  const t = text.replace(/^\uFEFF/, '')
  try { return { value: JSON.parse(t), strict: true } } catch { /* not what npm reads */ }
  try { return { value: JSON.parse(stripJsonc(t)), strict: false } } catch { return { value: null, strict: false } }
}

// Manifests other package managers read in place of package.json (pnpm: package.yaml, package.json5).
const ALT_MANIFESTS = ['package.yaml', 'package.yml', 'package.json5']

/**
 * Does `pattern` (with * wildcards) match the whole of `s`? Two pointers, no regex: the pattern comes from
 * the repo, and a regex built from it backtracks.
 */
function wildcardMatch(pattern, s) {
  let p = 0; let i = 0; let star = -1; let mark = 0
  while (i < s.length) {
    if (p < pattern.length && pattern[p] !== '*' && pattern[p] === s[i]) { p++; i++ } else if (p < pattern.length && pattern[p] === '*') { star = p++; mark = i } else if (star !== -1) { p = star + 1; i = ++mark } else return false
  }
  while (p < pattern.length && pattern[p] === '*') p++
  return p === pattern.length
}

/** Does a workspace glob ("packages/*", "apps/**", "tools/x") match this folder? `**` spans folders. */
export function globMatch(glob, rel) {
  const pat = glob.replace(/^\.\//, '').replace(/\/+$/, '').split('/')
  const segs = rel.split('/')
  let p = 0; let i = 0; let star = -1; let mark = 0
  while (i < segs.length) {
    if (p < pat.length && pat[p] !== '**' && wildcardMatch(pat[p], segs[i])) { p++; i++ } else if (p < pat.length && pat[p] === '**') { star = p++; mark = i } else if (star !== -1) { p = star + 1; i = ++mark } else return false
  }
  while (p < pat.length && pat[p] === '**') p++
  return p === pat.length
}

/** The registry name and version npm downloads for a lockfile entry: from its tarball URL when it has one. */
/**
 * The package and version a registry tarball URL names, or null unless it is a plain one: https, a registry
 * host, and nothing URL parsing would rewrite (no "." or ".." segments, no %2e, no query). npm parses the
 * URL before downloading, so ".../esbuild/-/%2e%2e/%2e%2e/evil/-/evil-1.0.0.tgz" is really evil's tarball.
 */
export function registryTarball(resolved) {
  if (typeof resolved !== 'string' || /%2e/i.test(resolved)) return null
  let u
  try { u = new URL(resolved) } catch { return null }
  if (u.protocol !== 'https:' || !REGISTRY_HOSTS.has(u.hostname) || u.href !== resolved || u.search || u.hash) return null
  const m = u.pathname.match(/^\/((?:@[^/]+\/)?[^/]+)\/-\/([^/]+)\.tgz$/)
  if (!m) return null
  let name
  try { name = decodeURIComponent(m[1]) } catch { return null }
  const base = name.split('/').pop()
  return m[2].startsWith(`${base}-`) ? { name, version: m[2].slice(base.length + 1), host: u.hostname } : null
}

export function registryCoordinates(key, e) {
  const t = registryTarball(e.resolved)
  if (t) return { name: t.name, version: t.version }
  if (typeof e.resolved === 'string') return { name: String(e.name || key.split('node_modules/').pop()), version: null } // not a plain registry tarball: can't ask
  return { name: String(e.name || key.split('node_modules/').pop()), version: typeof e.version === 'string' ? e.version : null }
}

const MAX_REGISTRY_LOOKUPS = 500

/**
 * Ask the npm registry whether these exact versions have install scripts (its "hasInstallScript", from
 * the abbreviated metadata npm itself uses). Returns the keys that do, and labels of those it couldn't
 * ask about (a failed request, a missing version, or more than MAX_REGISTRY_LOOKUPS packages).
 * @param {{key: string, name: string, version: string}[]} pkgs
 */
export async function registryInstallScripts(pkgs, fetchImpl = globalThis.fetch) {
  const withScripts = []
  const unchecked = []
  const byName = new Map()
  for (const p of pkgs) {
    if (typeof p.name !== 'string' || !/^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/i.test(p.name) || typeof p.version !== 'string') { unchecked.push(`${p.name}@${p.version}`); continue }
    if (!byName.has(p.name)) byName.set(p.name, [])
    byName.get(p.name).push(p)
  }
  let asked = 0
  for (const [name, list] of byName) {
    if (++asked > MAX_REGISTRY_LOOKUPS || typeof fetchImpl !== 'function') { for (const p of list) unchecked.push(`${name}@${p.version}`); continue }
    let versions = null
    try {
      // The registry's URL form of a name: @scope%2Fname, everything else percent-encoded.
      const urlName = name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name)
      const res = await fetchImpl(`${REGISTRY}${urlName}`, { headers: { accept: 'application/vnd.npm.install-v1+json' }, redirect: 'error', signal: AbortSignal.timeout(30_000) })
      if (res.ok) versions = (await res.json())?.versions ?? null
    } catch { versions = null }
    for (const p of list) {
      const v = versions && typeof versions === 'object' ? versions[p.version] : null
      if (!v || typeof v !== 'object') unchecked.push(`${name}@${p.version}`)
      else if (v.hasInstallScript === true) withScripts.push(p.key)
    }
  }
  return { withScripts, unchecked }
}

/**
 * Every package folder under the given node_modules folders, found on disk: nested node_modules, @scope
 * folders and packages bundled inside other packages included. Found by listing folders, never from
 * lockfile keys, which are just text in the repo. Links (workspace packages) aren't followed: their
 * package.json files are checked as projects. `incomplete` says what couldn't be listed.
 */
async function installedPackages(root, starts, maxEntries = MAX_WALK_ENTRIES) {
  const dirs = []
  const queue = [...starts]
  let entries = 0
  let incomplete = null
  const ls = async rel => {
    try {
      const list = await readdir(path.join(root, rel), { withFileTypes: true })
      entries += list.length
      return list
    } catch (e) {
      if (e?.code !== 'ENOENT' && e?.code !== 'ENOTDIR') incomplete ??= `${rel} could not be listed (${e?.code || 'error'})`
      return []
    }
  }
  for (let i = 0; i < queue.length; i++) {
    if (entries > maxEntries) { incomplete ??= `more than ${maxEntries} entries under node_modules`; break }
    for (const e of await ls(queue[i])) {
      if (!e.isDirectory() || e.name.startsWith('.')) continue // .bin, .cache: not packages
      const rel = `${queue[i]}/${e.name}`
      if (!e.name.startsWith('@')) { dirs.push(rel); queue.push(`${rel}/node_modules`); continue }
      for (const sub of await ls(rel)) {
        if (sub.isDirectory() && !sub.name.startsWith('.')) { dirs.push(`${rel}/${sub.name}`); queue.push(`${rel}/${sub.name}/node_modules`) }
      }
    }
  }
  return { dirs, incomplete }
}

/** Damerau-Levenshtein (optimal string alignment) distance, capped for speed. */
export function editDistance(a, b, cap = 3) {
  if (Math.abs(a.length - b.length) > cap) return cap + 1
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)])
  for (let j = 1; j <= b.length; j++) d[0][j] = j
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1)
    }
  }
  return Math.min(d[a.length][b.length], cap + 1)
}

const squash = s => s.replace(/[-_.]/g, '')
const scopeOf = s => (s.startsWith('@') ? s.slice(0, s.indexOf('/') + 1) : '')

/** If `name` looks like a misspelling of a popular package, return that package's name. */
export function typosquatOf(name, popular = POPULAR_NPM) {
  if (popular.has(name) || name.length < 4) return null
  const sq = squash(name)
  for (const p of popular) {
    if (squash(p) === sq) return p // crossenv vs cross-env
  }
  for (const p of popular) {
    if (p.length < 5) continue
    // Siblings in the same scope (@aws-sdk/client-sts vs client-sqs) are a family, not a squat.
    if (scopeOf(name) && scopeOf(name) === scopeOf(p)) continue
    const limit = p.length >= 10 ? 2 : 1
    if (editDistance(name, p, limit) <= limit) return p
  }
  return null
}

/** Parse an ini-style .npmrc into [key, value] pairs (keys lowercased, quotes removed like npm does). */
/**
 * One ini key or value the way npm's ini parser reads it: a quoted one is JSON (single quotes are removed
 * first); otherwise an unescaped ';' or '#' starts a comment and a backslash escapes ';', '#' or '\\'.
 */
function iniValue(raw) {
  const val = String(raw ?? '').trim()
  if (val.length >= 2 && ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'")))) {
    const inner = val.startsWith("'") ? val.slice(1, -1) : val
    try { const v = JSON.parse(inner); return typeof v === 'string' ? v : String(v) } catch { return inner }
  }
  let out = ''
  let esc = false
  for (const c of val) {
    if (esc) { out += ';#\\'.includes(c) ? c : `\\${c}`; esc = false } else if (c === ';' || c === '#') break
    else if (c === '\\') esc = true
    else out += c
  }
  return (esc ? `${out}\\` : out).trim()
}

/**
 * Parse an .npmrc into [key, value] pairs exactly as npm splits it: lines end at any run of CR or LF, a
 * line whose first non-blank character is ';' or '#' is a comment, a key is everything before the first
 * '=', and keys and values go through iniValue(). Keys inside [sections] are listed too (npm ignores
 * them, so this only over-reports). Keys are lowercased. ${VAR?} references in keys are dropped, the way
 * npm drops an unset optional variable; any other ${...} stays in, so callers can see it.
 * Differential-tested against npm's own ini parser (test/scanner-deps.test.js).
 */
export function parseNpmrc(text) {
  const out = []
  for (const line of text.replace(/^\uFEFF/, '').split(/[\r\n]+/)) {
    if (!line || /^\s*[;#]/.test(line) || /^\s*$/.test(line) || /^\[[^\]]*\]\s*$/.test(line)) continue
    const eq = line.indexOf('=')
    const key = iniValue(eq === -1 ? line : line.slice(0, eq)).replace(/\$\{[^${}?]+\?\}/g, '').replace(/\[\]$/, '').toLowerCase()
    out.push([key, eq === -1 ? 'true' : iniValue(line.slice(eq + 1))])
  }
  return out
}

function classifyResolved(resolved) {
  if (!resolved || typeof resolved !== 'string') return null
  if (/^(file|link|workspace|portal|patch):/.test(resolved)) return null
  if (/^git(\+ssh|\+https|\+http|\+file)?:|^git@|^github:|^gitlab:|^bitbucket:|^gist:|^sourcehut:/.test(resolved)) return 'git'
  let u
  try { u = new URL(resolved) } catch { return 'odd' }
  // npm rewrites registry.npmjs.org "resolved" URLs to the configured https registry, so an old
  // http:// registry URL is noted, not treated like a download from an arbitrary http server.
  if (u.protocol === 'http:') return REGISTRY_HOSTS.has(u.hostname) ? 'oldRegistryHttp' : 'insecure'
  if (u.protocol !== 'https:') return 'odd'
  if (REGISTRY_HOSTS.has(u.hostname)) return null
  if (u.hostname === 'codeload.github.com') return 'git'
  return 'nonregistry'
}

/** A lockfile "version" that is really a location (a URL, a git spec, a GitHub shorthand), or null. */
const specVersion = p => (p && typeof p.version === 'string' && /[:/]/.test(p.version) ? p.version : null)

/** Count where one npm lockfile entry downloads from, and how it is pinned. */
function tallyNpmEntry(t, name, p) {
  if (p.link) return
  // A bundled package ships inside its parent's tarball and has no location of its own. One that does
  // have one is downloaded from it when the parent doesn't contain it, so it is judged like the rest.
  if ((p.bundled || p.inBundle) && typeof p.resolved !== 'string' && !specVersion(p)) return
  // npm takes tarball and git locations from "version" too (v1 lockfiles write them there), even when
  // "resolved" points at the registry, so both are judged. A real version number never has ':' or '/'.
  const wheres = [typeof p.resolved === 'string' ? p.resolved : null, specVersion(p)].filter(Boolean)
  let git = false
  for (const at of wheres) {
    const kind = classifyResolved(at)
    if (kind) note(t, kind, `${name}@${p.version ?? '?'} → ${at.slice(0, 120)}`)
    if (kind === 'git') git = true
  }
  if (git) return // git dependencies are pinned by commit, not by an integrity hash
  const where = wheres[0] ?? null
  if (where && !p.integrity) t.noIntegrity++
  else if (p.integrity && !/sha(256|384|512)-/.test(p.integrity)) t.sha1Only++
}

const newTally = () => ({ insecure: [], oldRegistryHttp: [], nonregistry: [], git: [], odd: [], noIntegrity: 0, sha1Only: 0 })
const note = (t, kind, label) => { t[kind].push(t[kind].length < 5 ? label : null) }

// Fields of a package-lock.json that readers look up by name. npm (JavaScript) matches them exactly;
// osv-scanner (Go) matches them whatever their letter case, the last one written winning. A lockfile that
// writes "version" and "Version" shows the two different packages.
const NPM_LOCK_FIELDS = new Map(['name', 'version', 'resolved', 'integrity', 'dependencies', 'packages', 'lockfileVersion', 'requires',
  'dev', 'optional', 'peer', 'devOptional', 'link', 'bundled', 'inBundle', 'hasInstallScript', 'hasShrinkwrap', 'devDependencies',
  'optionalDependencies', 'peerDependencies', 'engines', 'os', 'cpu', 'bin', 'license', 'workspaces', 'from'].map(k => [k.toLowerCase(), k]))
// Objects under these keys are maps from names (packages, programs) to values: their keys aren't fields.
const NPM_LOCK_MAPS = new Set(['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies', 'requires', 'packages', 'bin',
  'engines', 'peerDependenciesMeta', 'funding', 'scripts', 'overrides'])
const foldKey = k => k.toUpperCase().toLowerCase() // also folds U+017F to "s" and the Kelvin sign to "k", as Go does

/**
 * Keys in a JSON text that two readers would take differently: the same key written twice in one object,
 * two keys that differ only in letter case, or (with `fields`) a known field name in another letter case.
 * Read from the text itself, in one pass: JSON.parse has already thrown the evidence away.
 * @param {Map<string,string>|null} fields  folded name -> the spelling readers expect; null: collisions only
 * @returns {string[]} up to 5 descriptions
 */
export function jsonKeyProblems(text, fields = null, maps = new Set()) {
  const out = []
  const stack = [] // one frame per open container: { seen, isMap, last } for objects, null for arrays
  const n = text.length
  let i = 0
  while (i < n && out.length < 5) {
    const c = text.charCodeAt(i)
    if (c === 0x22) { // "
      let j = i + 1
      while (j < n && text.charCodeAt(j) !== 0x22) j += text.charCodeAt(j) === 0x5c ? 2 : 1
      const raw = text.slice(i + 1, j)
      i = j + 1
      const top = stack[stack.length - 1]
      if (!top) continue
      let m = i
      while (m < n && (text.charCodeAt(m) === 0x20 || text.charCodeAt(m) === 0x0a || text.charCodeAt(m) === 0x0d || text.charCodeAt(m) === 0x09)) m++
      if (text.charCodeAt(m) !== 0x3a) continue // not a key
      let key = raw
      if (raw.includes('\\')) { try { key = JSON.parse(`"${raw}"`) } catch { /* keep the raw text */ } }
      top.last = key
      const folded = foldKey(key)
      const before = top.seen.get(folded)
      if (before !== undefined && before === key) out.push(`"${key.slice(0, 40)}" is written twice in one object`)
      else if (before !== undefined && !top.isMap) out.push(`"${before.slice(0, 40)}" and "${key.slice(0, 40)}" in one object`)
      else if (!top.isMap && fields && fields.has(folded) && fields.get(folded) !== key) out.push(`"${key.slice(0, 40)}" (the field is "${fields.get(folded)}")`)
      // In a map, names that differ in case are different names; an exact repeat is still two values for one.
      top.seen.set(top.isMap ? key : folded, key)
    } else if (c === 0x7b) { // {
      const parent = stack[stack.length - 1]
      stack.push({ seen: new Map(), isMap: Boolean(parent && !parent.isMap && maps.has(parent.last)), last: null })
      i++
    } else if (c === 0x5b) { stack.push(null); i++ } else if (c === 0x7d || c === 0x5d) { stack.pop(); i++ } else i++
  }
  return out
}

/** Undo the escapes YAML, JSON and yarn's lockfile format allow inside quoted strings, for text searches only. */
function unescapeForSearch(text) {
  if (!text.includes('\\')) return text
  return text.replace(/\\\r?\n[ \t]*/g, '')
    .replace(/\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})/g, (_, x, u, w) => {
      const cp = Number.parseInt(x ?? u ?? w, 16)
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : ''
    })
    .replace(/\\/g, '')
}

const isTokenEnd = c => c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d || c === 0x22 || c === 0x27 || c === 0x60 || c === 0x2c || c === 0x7d || c === 0x5d || c === 0x3e || c === 0x29
const isSchemeChar = c => (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === 0x2b || c === 0x2d || c === 0x2e

/**
 * Every download location written out in a lockfile's text, whatever key or line it sits on: scheme://...
 * URLs, git@host:path, and the github:/gitlab:/bitbucket:/gist: shorthands. A lockfile format has many ways
 * to say "fetch this from there" (pnpm 9 keys entries by URL, has tarball:, repo: and version: fields; bun
 * and Yarn Berry have their own), and reading for locations rather than for one line shape can't be written
 * around. Plain string searches, no backtracking.
 * @param {(token: string) => void} each
 */
export function eachSourceToken(text, each) {
  const n = text.length
  const tokenFrom = start => { let j = start; while (j < n && !isTokenEnd(text.charCodeAt(j))) j++; return j }
  for (let i = text.indexOf('://'); i !== -1;) {
    let st = i
    while (st > 0 && i - st < 40 && isSchemeChar(text.charCodeAt(st - 1))) st--
    const end = tokenFrom(i + 3)
    if (st < i) each(text.slice(st, end))
    i = text.indexOf('://', Math.max(end, i + 3))
  }
  for (const prefix of ['git@', 'github:', 'gitlab:', 'bitbucket:', 'gist:', 'sourcehut:']) {
    for (let i = text.indexOf(prefix); i !== -1;) {
      const end = tokenFrom(i)
      // Not the tail of a longer word or URL ("x-github:", "ssh://git@host/..."), and not "git@" inside a package spec.
      const prev = i === 0 ? 0x20 : text.charCodeAt(i - 1)
      const boundary = isTokenEnd(prev) || prev === 0x40 || prev === 0x3a
      const rest = text.slice(i + prefix.length, end)
      if (boundary && rest && !rest.startsWith('//') && (prefix !== 'git@' || rest.includes(':'))) each(text.slice(i, end))
      i = text.indexOf(prefix, Math.max(end, i + prefix.length))
    }
  }
}

/** Tally every literal download location in a lockfile's text that isn't the npm registry. */
function tallySources(t, text, seen = new Set()) {
  eachSourceToken(unescapeForSearch(text), token => {
    const at = token.replace(/#.*$/, '')
    if (seen.has(at)) return
    if (seen.size < 100_000) seen.add(at)
    const kind = classifyResolved(token)
    if (kind) note(t, kind, at.slice(0, 120))
  })
}

/**
 * Static review of the npm/yarn/pnpm/bun lockfiles in one folder (the repo root by default), every spelling
 * of each name. Returns every package name seen, and npm's per-package info.
 */
export async function lockfileChecks(root, findings, rel = '') {
  const names = new Set()
  const npmEntries = [] // [key, entry] from package-lock v2/v3
  let offRegistry = false // anything here downloads from outside the registry (or over http, from git, or from somewhere odd)
  const tally = (file, t) => { reportTally(findings, file, t); offRegistry ||= t.insecure.length + t.nonregistry.length + t.odd.length + t.git.length + t.oldRegistryHttp.length > 0 }
  const dir = path.join(root, rel)
  const here = await readdir(dir).catch(() => [])
  const label = n => (rel ? `${rel}/${n}` : n)
  const show = list => list.slice(0, 5).join('; ').slice(0, 240) + (list.length > 5 ? ` (+${list.length - 5} more)` : '')

  for (const lockName of [...variantsOf(here, 'package-lock.json'), ...variantsOf(here, 'npm-shrinkwrap.json')]) {
    const text = await readText(path.join(dir, lockName), MAX_LOCKFILE_BYTES, { findings, label: label(lockName) })
    if (text === null) continue
    let lock
    try { lock = JSON.parse(text.replace(/^\uFEFF/, '')) } catch { lock = undefined }
    if (lock === undefined) {
      findings.add({ id: 'LOCK-UNPARSABLE', severity: 'medium', file: label(lockName), title: `${label(lockName)} is not valid JSON`,
        detail: 'npm can\'t use a broken lockfile, so the dependency tree couldn\'t be verified.' })
      continue
    }
    if (!lock) continue
    const keyProblems = jsonKeyProblems(text, NPM_LOCK_FIELDS, NPM_LOCK_MAPS)
    if (keyProblems.length) {
      offRegistry = true
      findings.add({ id: 'LOCK-AMBIGUOUS-KEYS', severity: 'high', file: label(lockName), evidence: keyProblems.join('; ').slice(0, 240),
        title: `${label(lockName)} can be read two ways`,
        detail: 'The lockfile repeats a key, or writes a field name in two letter cases ("version" and "Version"). npm reads one of them and other tools (the known-malware lookup among them) read the other, so the package that was checked is not necessarily the package npm installs. No tool writes a lockfile like this.' })
      findings.add({ id: 'DEP-OSV-PARTIAL', severity: 'medium', file: label(lockName), evidence: keyProblems[0].slice(0, 200),
        title: `The known-malware check can't be relied on for ${label(lockName)}`,
        detail: 'The lockfile has keys that different readers take differently, so the versions checked against OSV may not be the ones npm installs. Treat the result as incomplete.' })
    }
    const t = newTally()
    const entries = []
    if (lock.packages && typeof lock.packages === 'object') {
      for (const [key, p] of Object.entries(lock.packages)) {
        if (!key || !p || typeof p !== 'object') continue
        entries.push([p.name || key.split('node_modules/').pop(), p, key])
        npmEntries.push([key, p])
      }
    } else if (lock.dependencies) {
      const walk = deps => { for (const [n, p] of Object.entries(deps || {})) { if (p && typeof p === 'object') { entries.push([n, p, null]); if (p.dependencies) walk(p.dependencies) } } }
      walk(lock.dependencies)
    }
    const mismatched = []
    const shrinkwrapped = []
    for (const [name, p] of entries) {
      names.add(name)
      tallyNpmEntry(t, name, p)
      // The tarball is what npm installs, whatever the entry is called. An entry for "left-pad" that
      // downloads another package's tarball (or another version's) puts that package under left-pad's name,
      // and every lookup by name (OSV, the known-bad list) asks about the wrong package.
      const tb = registryTarball(p.resolved)
      if (tb) {
        names.add(tb.name)
        const alias = typeof p.version === 'string' ? p.version.match(/^npm:((?:@[^/@]+\/)?[^@]+)@/) : null
        const expected = String(alias ? alias[1] : name)
        const plainVersion = typeof p.version === 'string' && !/[:/]/.test(p.version)
        if (tb.name !== expected || (plainVersion && tb.version !== p.version)) mismatched.push(`${expected}@${plainVersion ? p.version : '?'} → ${tb.name}@${tb.version}`)
      }
      if (p.hasShrinkwrap !== undefined && p.hasShrinkwrap !== false) shrinkwrapped.push(`${name}@${p.version ?? '?'}`)
    }
    if (mismatched.length) {
      findings.add({ id: 'LOCK-NAME-MISMATCH', severity: 'high', file: label(lockName), evidence: show(mismatched),
        title: `${mismatched.length} lockfile entr${mismatched.length === 1 ? 'y installs' : 'ies install'} a different package than ${mismatched.length === 1 ? 'its' : 'their'} name says`,
        detail: 'The entry is named for one package and version, but its download URL is another package\'s tarball. npm installs the tarball. A reader, the known-malware lookup and the known-bad list all go by the name, so this is how a lockfile hides what it installs. npm never writes an entry like this.' })
    }
    if (shrinkwrapped.length) {
      offRegistry = true
      findings.add({ id: 'LOCK-SHRINKWRAP-DEP', severity: 'high', file: label(lockName), evidence: show(shrinkwrapped),
        title: `${shrinkwrapped.length} package(s) bring their own lockfile (hasShrinkwrap)`,
        detail: 'For a package marked "hasShrinkwrap", npm installs what the npm-shrinkwrap.json inside that package lists (any URL, any git repository), not what this lockfile shows. Nothing in this lockfile describes or pins those downloads, and the sandbox did not install them.' })
    }
    tally(label(lockName), t)
  }

  for (const yarnName of variantsOf(here, 'yarn.lock')) {
    const yarn = await readText(path.join(dir, yarnName), MAX_LOCKFILE_BYTES, { findings, label: label(yarnName) })
    if (!yarn) continue
    const t = newTally()
    const seen = new Set()
    const mismatched = []
    for (const m of yarn.matchAll(/^"?(@?[^@\s"]+)@([^\n]*)\n((?:[ \t]+[^\n]*\n?)*)/gm)) {
      const name = m[1]
      names.add(name)
      const block = m[3]
      // Yarn classic: resolved "https://...#sha1". Yarn Berry: resolution: "name@npm:1.2.3" or "name@https://...".
      const classic = (block.match(/^[ \t]+resolved[ \t]+"?([^"\n]+)"?/m) || [])[1]
      const berry = (block.match(/^[ \t]+resolution:[ \t]+"?([^"\n]+)"?/m) || [])[1]
      let url = classic ? classic.replace(/#.*$/, '') : null
      if (!url && berry) {
        const at = berry.indexOf('@', 1)
        const spec = at > 0 ? berry.slice(at + 1) : ''
        url = /^(npm|workspace|patch|portal|link|file):/.test(spec) ? null : spec.replace(/^(https?:)/, '$1')
      }
      const kind = classifyResolved(url)
      if (url) seen.add(url)
      if (kind) note(t, kind, `${name} → ${url.slice(0, 120)}`)
      // An entry for one name whose tarball is another registry package's (an alias, "x@npm:real@1", aside).
      const tb = registryTarball(url)
      if (tb) {
        names.add(tb.name)
        const alias = m[2].match(/^npm:((?:@[^/@]+\/)?[^@",\s]+)@/)
        const expected = alias ? alias[1] : name
        if (tb.name !== expected) mismatched.push(`${expected} → ${tb.name}@${tb.version}`)
      }
      if (kind === 'git') continue
      if (url && /:\/\//.test(url) && !/^[ \t]+(integrity|checksum)[ \t]|^[ \t]+checksum:/m.test(block)) t.noIntegrity++
    }
    // Then every location written anywhere in the file, whichever line it is on (a second "resolved", an
    // escaped one, a shape the entry pattern above doesn't know).
    tallySources(t, yarn, seen)
    if (mismatched.length) {
      findings.add({ id: 'LOCK-NAME-MISMATCH', severity: 'high', file: label(yarnName), evidence: show(mismatched),
        title: `${mismatched.length} lockfile entr${mismatched.length === 1 ? 'y installs' : 'ies install'} a different package than ${mismatched.length === 1 ? 'its' : 'their'} name says`,
        detail: 'The entry is named for one package, but its download URL is another package\'s tarball. Yarn installs the tarball under the entry\'s name. This is how a lockfile hides what it installs.' })
    }
    tally(label(yarnName), t)
  }

  for (const pnpmName of variantsOf(here, 'pnpm-lock.yaml')) {
    const pnpm = await readText(path.join(dir, pnpmName), MAX_LOCKFILE_BYTES, { findings, label: label(pnpmName) })
    if (!pnpm) continue
    const t = newTally()
    for (const m of pnpm.matchAll(/^[ \t]{2,4}'?\/?(@?[^@\s':]+)@/gm)) names.add(m[1])
    // pnpm says "fetch this from there" in several places and shapes (a key "pkg@https://...", tarball:,
    // repo:, an importer's version:), and they changed between lockfile versions. So every location written
    // anywhere in the file is judged, rather than one line shape.
    tallySources(t, pnpm)
    if (/^[ \t]+(resolution:[^\n]*\b)?type:[ \t]*git\b/m.test(pnpm) && !t.git.length) note(t, 'git', 'a "type: git" resolution')
    tally(label(pnpmName), t)
  }

  // bun.lock is text (JSON with comments); the same reading applies. bun.lockb is binary: nothing here reads it.
  for (const bunName of variantsOf(here, 'bun.lock')) {
    const bun = await readText(path.join(dir, bunName), MAX_LOCKFILE_BYTES, { findings, label: label(bunName) })
    if (!bun) continue
    const t = newTally()
    tallySources(t, bun)
    tally(label(bunName), t)
  }
  for (const lockb of variantsOf(here, 'bun.lockb')) {
    findings.add({ id: 'LOCK-UNPARSABLE', severity: 'medium', file: label(lockb), title: `${label(lockb)} is a binary lockfile git-bouncer can't read`,
      detail: 'bun\'s older lockfile format is binary. The packages it pins, and where it downloads them from, were not checked (not against the known-malware database either). Treat the result as incomplete.' })
  }
  return { names, npmEntries, offRegistry }
}

function reportTally(findings, file, t) {
  const show = list => list.filter(Boolean).join('; ') + (list.length > 5 ? ` (+${list.length - 5} more)` : '')
  if (t.insecure.length) findings.add({ id: 'LOCK-RESOLVED-INSECURE', severity: 'high', file, evidence: show(t.insecure),
    title: `${t.insecure.length} package(s) download over plain http`,
    detail: 'Anyone on the network path can replace these packages in transit. Registry packages always use https.' })
  if (t.oldRegistryHttp.length) findings.add({ id: 'LOCK-RESOLVED-HTTP-REGISTRY', severity: 'low', file, evidence: show(t.oldRegistryHttp),
    title: `${t.oldRegistryHttp.length} package(s) list the npm registry over http`,
    detail: 'Old lockfiles sometimes record http://registry.npmjs.org. npm rewrites these to the https registry when installing, so this is noted rather than treated as an insecure download.' })
  if (t.nonregistry.length) findings.add({ id: 'LOCK-RESOLVED-NONREGISTRY', severity: 'medium', file, evidence: show(t.nonregistry),
    title: `${t.nonregistry.length} package(s) come from outside the npm registry`,
    detail: 'Packages downloaded from arbitrary servers skip the registry\'s malware takedowns and signatures. A swapped lockfile URL is a known supply-chain trick.' })
  if (t.git.length) findings.add({ id: 'LOCK-RESOLVED-GIT', severity: 'low', file, evidence: show(t.git),
    title: `${t.git.length} package(s) installed straight from git`,
    detail: 'Git dependencies aren\'t covered by registry signatures, and npm runs their "prepare" script when installed normally.' })
  if (t.odd.length) findings.add({ id: 'LOCK-RESOLVED-ODD', severity: 'medium', file, evidence: show(t.odd),
    title: `${t.odd.length} package(s) have an unusual download location`, detail: 'The lockfile points at something that isn\'t a normal https URL.' })
  if (t.noIntegrity) findings.add({ id: 'LOCK-MISSING-INTEGRITY', severity: 'medium', file, evidence: `${t.noIntegrity} package(s)`,
    title: 'Lockfile entries without an integrity hash',
    detail: 'Without an integrity hash nothing checks that the downloaded package is the one that was locked.' })
  if (t.sha1Only) findings.add({ id: 'LOCK-WEAK-INTEGRITY', severity: 'low', file, evidence: `${t.sha1Only} package(s)`,
    title: 'Lockfile entries pinned only with SHA-1', detail: 'SHA-1 is no longer collision-resistant. Modern lockfiles use sha512.' })
}

// What osv-scanner should parse each lockfile as, by folded name. Passed explicitly ("parse-as:path"), so
// an odd spelling (Package-Lock.json, which npm on macOS reads as package-lock.json) or a ":" in a folder
// name can't make osv-scanner skip or misread the file.
const OSV_PARSE_AS = new Map([...LOCKFILE_NAMES].map(n => [foldPath(n), n === 'npm-shrinkwrap.json' ? 'package-lock.json' : n]))
const isRequirements = name => /^(requirements|constraints)[\w.-]*\.(txt|in)$/.test(foldPath(name))
const osvLockfileArg = rel => {
  const base = path.posix.basename(rel)
  // Anything that isn't one of the known lockfile names got here as a Python requirements file (by its
  // name, its folder, or because another requirements file includes it).
  return `${OSV_PARSE_AS.get(foldPath(base)) ?? 'requirements.txt'}:${rel}`
}

const MAX_WALK_ENTRIES = 400_000 // the same budget the content checks use

/**
 * Find lockfiles and manifests (not inside node_modules or .git), shallowest first, for OSV. Every folder
 * is searched, however deep; `incomplete` says why the search stopped early, if it did.
 * @returns {Promise<{files: string[], incomplete: string|null}>}
 */
// Lockfiles osv-scanner (as invoked here) or this scanner has no reader for.
const UNSUPPORTED_LOCKS = new Set(['bun.lockb', 'deno.lock', 'package.resolved', 'podfile.lock', 'conan.lock', 'renv.lock', 'pylock.toml', 'cabal.project.freeze', 'stack.yaml.lock', 'flake.lock'])
const PYTHON_CONFIGS = new Set(['pyproject.toml', 'pipfile', 'uv.toml', 'pdm.toml', 'poetry.toml', 'environment.yml', 'environment.yaml'])
const MAX_OTHER_FILES = 200

async function findLockfiles(root, { maxEntries = MAX_WALK_ENTRIES } = {}) {
  const files = []
  // Other files the checks below read, by kind. `truncated` when a kind had more than MAX_OTHER_FILES.
  const other = { requirements: [], python: [], unsupported: [], cargo: [], composer: [], wrapper: [], mvn: [], truncated: false }
  const add = (kind, r) => { if (other[kind].length < MAX_OTHER_FILES) other[kind].push(r); else other.truncated = true }
  const queue = ['']
  let entriesSeen = 0
  for (let i = 0; i < queue.length; i++) { // breadth-first: the root lockfile always comes first
    const rel = queue[i]
    let entries
    try { entries = await readdir(path.join(root, rel), { withFileTypes: true }) } catch { return { files, other, incomplete: `the folder ${rel || '.'} could not be read` } }
    const parent = foldPath(path.posix.basename(rel))
    for (const e of entries) {
      if (++entriesSeen > maxEntries) return { files, other, incomplete: `the repository has more than ${maxEntries} files and folders` }
      const r = rel ? `${rel}/${e.name}` : e.name
      const name = foldPath(e.name)
      if (e.isDirectory()) {
        if (!['node_modules', '.git'].includes(name)) queue.push(r)
        continue
      }
      if (!e.isFile()) continue
      const req = isRequirements(e.name) || (parent === 'requirements' && /\.(txt|in)$/.test(name))
      if (OSV_PARSE_AS.has(name) || req) files.push(r)
      if (req) add('requirements', r)
      if (PYTHON_CONFIGS.has(name)) add('python', r)
      if (UNSUPPORTED_LOCKS.has(name) || /^pylock\.[^/]*\.toml$/.test(name)) add('unsupported', r)
      if (parent === '.cargo' && (name === 'config.toml' || name === 'config')) add('cargo', r)
      if (name === 'composer.json') add('composer', r)
      if (name === 'gradle-wrapper.properties' || name === 'maven-wrapper.properties') add('wrapper', r)
      if (parent === '.mvn' && ['jvm.config', 'maven.config', 'extensions.xml'].includes(name)) add('mvn', r)
    }
  }
  return { files, other, incomplete: null }
}

function cvssBucket(score) {
  const n = Number.parseFloat(score)
  if (!Number.isFinite(n)) return 'unknown'
  return n >= 9 ? 'critical' : n >= 7 ? 'high' : n >= 4 ? 'medium' : 'low'
}

const MAX_OSV_LOCKFILES = 100
const NPM_FAMILY_LOCKS = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock'])

/**
 * Is this OSV advisory about malware, not an ordinary bug? The OpenSSF malicious-packages feed uses MAL-
 * IDs, but GitHub and PyPA advisories for the same thing (a hijacked release, a backdoored gem) often carry
 * only a GHSA or PYSEC ID. Those say so in their weakness type (CWE-506 embedded malicious code, CWE-912
 * hidden functionality) or their summary.
 */
export function isMalwareAdvisory(v) {
  if (!v || typeof v !== 'object') return false
  if (String(v.id).startsWith('MAL-') || (Array.isArray(v.aliases) ? v.aliases : []).some(a => String(a).startsWith('MAL-'))) return true
  const cwes = v.database_specific && Array.isArray(v.database_specific.cwe_ids) ? v.database_specific.cwe_ids.map(String) : []
  if (cwes.includes('CWE-506') || cwes.includes('CWE-912')) return true
  return /\bmalware\b|\bbackdoor(ed|s)?\b|embedded malicious code|malicious (package|version|release|dependency|payload|commit|update)/i.test(String(v.summary ?? ''))
}

/**
 * This scanner's own cheap look at a lockfile or manifest: does it really list no packages? Only the
 * formats it can count are ever "empty"; for every other file the answer is no (so an osv-scanner "no
 * packages found" there is reported, not believed).
 */
async function listsNoPackages(root, rel) {
  const base = foldPath(path.posix.basename(rel))
  const text = await readText(path.join(root, rel), MAX_LOCKFILE_BYTES)
  if (text === null) return false
  if (/^[\s\uFEFF]*$/.test(text)) return true
  if (text.includes('\u0000') || text.includes('\uFFFD')) return false // not UTF-8 text: not what was counted
  if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') {
    let lock
    try { lock = JSON.parse(text.replace(/^\uFEFF/, '')) } catch { return false }
    if (!lock || typeof lock !== 'object') return false
    const real = Object.entries(lock.packages && typeof lock.packages === 'object' ? lock.packages : {}).filter(([k, e]) => k && k.split('/').includes('node_modules') && e && typeof e === 'object' && !e.link)
    return real.length === 0 && Object.keys(lock.dependencies && typeof lock.dependencies === 'object' ? lock.dependencies : {}).length === 0
  }
  if (base === 'yarn.lock') return ![...text.matchAll(/^"?(@?[^@\s"]+)@([^\n]*)/gm)].some(m => !/^workspace:/.test(m[2]))
  if (base === 'pnpm-lock.yaml') return !/resolution|integrity|tarball/.test(text)
  if (base === 'bun.lock') return !/"packages"/.test(text) || /"packages"\s*:\s*\{\s*\}/.test(text)
  if (base === 'go.mod') return !/^\s*require\b|^\s*replace\b/m.test(text)
  if (OSV_PARSE_AS.has(base) && !isRequirements(base)) return false
  // A requirements file: nothing but comments, blank lines and options.
  return text.split(/[\r\n]+/).every(line => /^\s*(#|-|$)/.test(line))
}

// --no-resolve: never resolve transitive dependencies of manifest-only files (pom.xml, requirements.txt, ...).
// Resolution downloads metadata from wherever the manifest says (a pom.xml <repositories> URL, a parent
// POM), so the repo could steer the sandbox at any server it likes, including the host's own 127.0.0.1
// through host.docker.internal. Manifests are matched on the versions they declare instead.
export const OSV_ARGS = (osvConfig, lockfile) => ['scan', 'source', '--format', 'json', '--no-resolve', '--config', osvConfig, '-L', osvLockfileArg(lockfile)]

/** osv-scanner, one lockfile per run (one bad file can't sink the rest), always with OUR config file. */
async function osvChecks(root, lockfiles, findings, { osvBin, osvConfig, required = new Set() }) {
  if (!lockfiles.length) return { ran: false, reason: 'no lockfiles or manifests found' }
  const malware = []
  const vulnPkgs = new Map()
  const buckets = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 }
  let ok = 0
  const failed = []
  const unread = [] // files osv-scanner found nothing in, though they aren't empty
  const filtered = [] // files in which osv-scanner left packages out (no version it could look up)
  for (const l of lockfiles.slice(0, MAX_OSV_LOCKFILES)) {
    const r = await run(osvBin, OSV_ARGS(osvConfig, l), { cwd: root, timeoutMs: 5 * 60 * 1000 })
    let data = null
    if (r.code === 0 || r.code === 1) { try { data = JSON.parse(r.stdout) } catch { data = null } }
    // osv-scanner drops packages it has no exact version for (an unpinned requirement, a local path) and
    // says so only in its log. Those were not checked.
    const dropped = /Filtered (\d+) local\/unscannable package/.exec(r.stderr || '')
    // (Not for npm, yarn, pnpm and bun lockfiles: what it drops there are the repo's own workspace packages
    // and URL or git entries, and the lockfile review above reports those itself.)
    if (dropped && dropped[1] !== '0' && !NPM_FAMILY_LOCKS.has(foldPath(path.posix.basename(l)))) filtered.push(`${l} (${dropped[1]})`)
    // "No packages found" in this file. Not for a lockfile git-bouncer wrote itself (the .NET checks' NuGet
    // lockfile always lists packages): osv-scanner not reading it is a failure (1.1.0 release audit, L7).
    // And only believed when this scanner's own look at the file agrees that it lists nothing.
    if (r.code === 128 && !required.has(l)) {
      ok++
      if (!(await listsNoPackages(root, l))) unread.push(l)
      continue
    }
    if (r.code === 128) { failed.push(l); continue }
    if (!data) { failed.push(l); continue }
    ok++
    for (const res of data.results || []) {
      for (const p of res.packages || []) {
        const label = `${p.package?.name}@${p.package?.version} (${p.package?.ecosystem})`
        const vulns = p.vulnerabilities || []
        const mal = vulns.filter(isMalwareAdvisory)
        if (mal.length) malware.push(`${label}: ${mal.map(v => v.id).join(', ')}`)
        const malIds = new Set(mal.flatMap(v => [v.id, ...(Array.isArray(v.aliases) ? v.aliases : [])].map(String)))
        const groups = (p.groups || []).filter(g => !(g.ids || []).some(id => String(id).startsWith('MAL-') || malIds.has(String(id))))
        if (groups.length) {
          vulnPkgs.set(label, groups.map(g => g.ids?.[0]).filter(Boolean))
          for (const g of groups) buckets[cvssBucket(g.max_severity)]++
        }
      }
    }
  }
  if (lockfiles.length > MAX_OSV_LOCKFILES) {
    findings.add({ id: 'DEP-OSV-PARTIAL', severity: 'medium', title: `Only ${MAX_OSV_LOCKFILES} of ${lockfiles.length} lockfiles were checked against OSV`,
      detail: 'The root lockfile and the shallowest ones were checked first. Deeper ones were not checked for known malware.' })
  }
  if (unread.length) {
    findings.add({ id: 'DEP-OSV-PARTIAL', severity: 'medium', file: unread[0], evidence: unread.slice(0, 5).join(', ').slice(0, 240),
      title: `The known-malware lookup found no packages in ${unread.length} file(s) that are not empty`,
      detail: 'osv-scanner reported "no packages" for these lockfiles or manifests, but they have content it may not have been able to read (another encoding, a format variant, a kind of file it has no reader for). Their packages were not checked against the known-malware database. Treat the result as incomplete.' })
  }
  if (filtered.length) {
    findings.add({ id: 'DEP-OSV-PARTIAL', severity: 'medium', evidence: filtered.slice(0, 5).join(', ').slice(0, 240),
      title: `Some packages in ${filtered.length} file(s) were not checked against known malware`,
      detail: 'The known-malware lookup needs an exact version. Packages listed without one (a bare name, a version range, a local path) were left out of it, so a known-malicious package named that way would not be reported. Treat the result as incomplete.' })
  }
  if (failed.length) {
    findings.add({ id: 'DEP-OSV-UNAVAILABLE', severity: 'medium', evidence: failed.slice(0, 5).join(', '),
      title: ok ? `Known-malware check failed for ${failed.length} lockfile(s)` : 'Known-malware check could not run',
      detail: 'osv-scanner (the known-malicious and known-vulnerable package lookup) failed for these files, so that part of the check is missing. Treat the result as incomplete.' })
  }
  for (const m of malware.slice(0, 25)) {
    findings.add({ id: 'DEP-MALWARE', severity: 'critical', evidence: m, title: 'Known-malicious package in the dependency tree',
      detail: 'This exact package version is in the OSV malicious-packages database (OpenSSF). Installing it runs malware.' })
  }
  if (vulnPkgs.size) {
    const total = Object.values(buckets).reduce((a, b) => a + b, 0)
    const top = [...vulnPkgs.entries()].slice(0, 4).map(([k, ids]) => `${k}: ${ids.slice(0, 2).join(', ')}`).join('; ')
    // Low on purpose: the verdict answers "will this repo attack me?", and an ordinary CVE answers "is this
    // app vulnerable?". The counts stay in the title so a critical CVE is still visible at a glance.
    findings.add({ id: 'DEP-VULN', severity: 'low', evidence: top,
      title: `${total} known vulnerabilit${total === 1 ? 'y' : 'ies'} in ${vulnPkgs.size} package(s) (${buckets.critical} critical, ${buckets.high} high)`,
      detail: 'These are ordinary security bugs (CVEs), not malware: they make the app vulnerable, not your machine at install time. Worth knowing before you build on it or deploy it.' })
  }
  return { ran: ok > 0, lockfiles: Math.min(lockfiles.length, MAX_OSV_LOCKFILES) }
}

/** Follow "npm run x" / "yarn x" / "pnpm x" one level, so `prepare: npm run build` shows what build does. */
function expandScript(cmd, scripts) {
  const m = cmd.match(/^(?:npm run(?:-script)?|yarn(?: run)?|pnpm(?: run)?|bun run)\s+([\w:.-]+)/)
  const target = m && typeof scripts[m[1]] === 'string' ? scripts[m[1]] : null
  return target ? `${cmd}  →  ${m[1]}: ${target}` : cmd
}

/** Lifecycle scripts of one package.json: the root, a workspace npm installs with it, or a nested project. */
/**
 * Is this root script one of the well-known harmless ones? Only when no package.json in the repo provides
 * a program of the same name: a workspace or file: dependency whose "bin" is called "husky" is what
 * `husky` would run, not the husky package.
 * @param {{bins: Set<string>, anyBinDir: boolean}} [ctx]
 */
function benignScript(raw, ctx) {
  const cmd = raw.trim()
  if (!BENIGN_ROOT_SCRIPT.test(cmd)) return false
  if (!ctx) return true
  if (ctx.anyBinDir) return false
  return !cmd.split(/[\s|&;]+/).some(w => ctx.bins.has(w))
}

async function lifecycleFindings(dir, rel, pkg, findings, pkgName = 'package.json', where = 'workspace', ctx = undefined) {
  const scripts = pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {}
  const file = rel ? `${rel}/${pkgName}` : pkgName
  for (const name of LIFECYCLE) {
    const raw = scripts[name]
    if (typeof raw !== 'string') continue
    const cmd = expandScript(raw, scripts)
    const dangerous = DOWNLOAD_EXEC.test(cmd)
    const hooks = /core\.hooksPath/.test(cmd)
    findings.add({
      id: dangerous ? 'SCRIPT-ROOT-DANGEROUS' : 'SCRIPT-ROOT-LIFECYCLE',
      severity: dangerous ? 'high' : hooks ? 'medium' : benignScript(raw, ctx) ? 'low' : 'medium',
      file, evidence: `${name}: ${cmd.slice(0, 220)}`,
      title: `"${name}" script runs automatically on install${rel ? ` (${where} ${rel})` : ''}`,
      detail: dangerous
        ? 'This script downloads or decodes something and runs it the moment you run npm install. That is the most common way malicious repos attack.'
        : hooks ? 'It points git at a hooks folder inside the repo, so its scripts run on every commit from then on.'
          : 'npm runs this automatically during install. It may be fine; read it before installing on your machine.',
    })
  }
  // A binding.gyp means npm runs `node-gyp rebuild` on install, even with no install script listed. With
  // an install script, the file is still read: that script is very often `node-gyp rebuild` itself (or
  // something that ends up there), and what binding.gyp runs is the same either way.
  const explicit = typeof scripts.install === 'string' || typeof scripts.preinstall === 'string'
  for (const gypName of variantsOf(await readdir(dir).catch(() => []), 'binding.gyp')) {
    if (!(await stat(path.join(dir, gypName)).catch(() => null))?.isFile()) continue
    const gyp = (await readText(path.join(dir, gypName), MAX_CONFIG_BYTES, { findings, label: rel ? `${rel}/${gypName}` : gypName })) ?? ''
    const expand = /<!@?\(/.test(gyp) // gyp command expansion: runs a shell command while configuring
    if (explicit && !expand) continue // the install script itself is already listed above
    findings.add({ id: expand ? 'SCRIPT-ROOT-DANGEROUS' : 'SCRIPT-ROOT-LIFECYCLE', severity: expand ? 'high' : 'medium', file: rel ? `${rel}/${gypName}` : gypName,
      evidence: expand ? (gyp.match(/<!@?\([^)]{0,160}/) || [''])[0] : 'binding.gyp',
      title: expand ? 'binding.gyp runs shell commands during install' : 'npm compiles native code (node-gyp) on install',
      detail: 'A binding.gyp file makes npm run `node-gyp rebuild` during install. Its <!(...) syntax runs arbitrary shell commands.' })
  }
}

const MAX_WORKSPACE_GLOBS = 50
const MAX_WORKSPACE_DIRS = 200
const MAX_GLOB_CHARS = 200
const MAX_GLOB_STARS = 8
const rawWorkspaceGlobs = pkg => (Array.isArray(pkg.workspaces) ? pkg.workspaces : Array.isArray(pkg.workspaces?.packages) ? pkg.workspaces.packages : [])
  .filter(g => typeof g === 'string')
/** A pattern the matcher below reads exactly as npm does: literal folders, `*` and `**` only, of a sane size. */
const plainGlob = g => g.length <= MAX_GLOB_CHARS && (g.match(/\*/g) || []).length <= MAX_GLOB_STARS && !/[{}[\]?()!\\]/.test(g) && !g.includes('..') && !g.startsWith('/')
const allWorkspaceGlobs = pkg => rawWorkspaceGlobs(pkg).filter(g => !g.startsWith('!') && plainGlob(g))
const workspaceGlobs = pkg => allWorkspaceGlobs(pkg).slice(0, MAX_WORKSPACE_GLOBS)
/** Folders npm leaves OUT of the workspaces ("!packages/frontend"): they are separate projects. */
const excludedGlobs = pkg => rawWorkspaceGlobs(pkg).filter(g => g.startsWith('!') && plainGlob(g.slice(1))).map(g => g.slice(1)).slice(0, MAX_WORKSPACE_GLOBS)
/** Patterns this scanner doesn't read (braces, character classes, very long ones, more than it checks). */
const unreadGlobs = pkg => rawWorkspaceGlobs(pkg).filter(g => !plainGlob(g.startsWith('!') ? g.slice(1) : g)).length > 0 || rawWorkspaceGlobs(pkg).length > MAX_WORKSPACE_GLOBS

/**
 * Workspace folders listed in package.json ("packages/*" style globs, one level). `capped` when there were
 * more patterns or folders than are checked, so the caller can report the check as incomplete.
 */
async function workspaceDirs(root, pkg) {
  const out = []
  for (const g of workspaceGlobs(pkg)) {
    if (g.endsWith('/*')) {
      const base = g.slice(0, -2)
      try { for (const e of await readdir(path.join(root, base), { withFileTypes: true })) if (e.isDirectory()) out.push(`${base}/${e.name}`) } catch { /* missing */ }
    } else if (!g.includes('*')) out.push(g.replace(/^\.\//, '').replace(/\/$/, ''))
  }
  return { dirs: out.slice(0, MAX_WORKSPACE_DIRS), capped: unreadGlobs(pkg) || out.length > MAX_WORKSPACE_DIRS }
}

/** Does a folder match any of the root's workspace globs ("packages/*", "apps/**", "tools/x/")? */
function workspaceMatcher(pkgs) {
  const yes = pkgs.flatMap(workspaceGlobs)
  const no = pkgs.flatMap(excludedGlobs)
  return rel => yes.some(g => globMatch(g, rel)) && !no.some(g => globMatch(g, rel))
}

const MAX_NESTED_PACKAGES = 100
const MAX_NESTED_DIRS = 100_000

/**
 * Every folder (however deep, outside node_modules and .git) with a package.json or an npm lockfile,
 * breadth-first. `capped` is set when there were more package.json files or folders than are checked, or
 * a folder couldn't be read: then some projects may not have been looked at.
 */
async function findNpmProjects(root) {
  const projects = []
  const lockDirs = []
  const altManifests = [] // package.yaml, package.json5: manifests pnpm reads that this scanner doesn't
  let capped = false
  let dirs = 0
  const queue = ['']
  for (let i = 0; i < queue.length; i++) {
    const rel = queue[i]
    let entries
    try { entries = await readdir(path.join(root, rel), { withFileTypes: true }) } catch { capped = true; continue }
    if (rel) {
      const names = entries.map(e => e.name)
      if (variantsOf(names, 'package.json').length) {
        if (projects.length >= MAX_NESTED_PACKAGES) capped = true
        else projects.push(rel)
      }
      if (variantsOf(names, 'package-lock.json').length || variantsOf(names, 'npm-shrinkwrap.json').length) lockDirs.push(rel)
    }
    for (const alt of ALT_MANIFESTS) for (const n of variantsOf(entries.map(e => e.name), alt)) { if (altManifests.length < 20) altManifests.push(rel ? `${rel}/${n}` : n) }
    for (const e of entries) {
      if (!e.isDirectory() || e.name === '.git' || foldPath(e.name) === 'node_modules') continue
      if (++dirs > MAX_NESTED_DIRS) { capped = true; break }
      queue.push(rel ? `${rel}/${e.name}` : e.name)
    }
    if (dirs > MAX_NESTED_DIRS) break
  }
  return { projects, lockDirs, altManifests, capped }
}

const DEP_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']

/** A package.json spec npm fetches from a URL or git rather than the registry. */
const isUrlSpec = spec => /^(https?:|git(\+[a-z]+)?:|git@|github:|gitlab:|bitbucket:|sourcehut:|gist:|file:\/)/i.test(spec) || /^[\w.-]+\/[\w.-]+(#.*)?$/.test(spec)

/**
 * Everything one package.json says about what runs and what gets installed: lifecycle scripts, dangerous
 * `npm run` targets, URL/git dependencies. Returns its direct dependency names, the URL/git specs, and the
 * local folders it installs with `file:` (which npm installs, scripts included, along with it).
 */
async function manifestFindings(root, rel, pkgName, pkg, findings, where, ctx) {
  const file = rel ? `${rel}/${pkgName}` : pkgName
  await lifecycleFindings(path.join(root, rel), rel, pkg, findings, pkgName, where, ctx)
  // "packageManager": Corepack downloads and runs exactly what this names. A name and a version (with an
  // optional hash) is the normal form; anything else, a URL above all, is a program of the repo's choosing.
  const pmField = pkg.packageManager ?? (pkg.devEngines && typeof pkg.devEngines === 'object' && pkg.devEngines.packageManager && typeof pkg.devEngines.packageManager === 'object' ? pkg.devEngines.packageManager.version : undefined)
  for (const v of [pkg.packageManager, pmField].filter((x, i, a) => x !== undefined && a.indexOf(x) === i)) {
    const plain = typeof v === 'string' && /^(npm|pnpm|yarn|bun)@\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+sha(1|224|256|384|512)\.[0-9a-f]+)?$/.test(v)
    const versionOnly = v === pmField && v !== pkg.packageManager && typeof v === 'string' && /^[\^~>=<\d][\w.^~>=< |-]*$/.test(v)
    if (plain || versionOnly) continue
    const url = typeof v === 'string' && /:\/\/|^[^@]*@(https?|git|file)\b/i.test(v)
    findings.add({ id: 'PACKAGE-MANAGER-FIELD', severity: url ? 'high' : 'medium', file, evidence: String(typeof v === 'string' ? v : JSON.stringify(v)).slice(0, 200),
      title: url ? '"packageManager" makes Corepack download and run a package manager from a URL' : '"packageManager" is not a plain name@version',
      detail: 'With Corepack enabled, typing yarn, pnpm or npm in this folder downloads and runs whatever "packageManager" names. A real project names a released version (yarn@4.5.0, optionally with a hash).' })
  }
  // Dependencies whose install scripts this project tells bun or pnpm to run without asking.
  const trusted = [pkg.trustedDependencies, pkg.pnpm?.onlyBuiltDependencies, pkg.pnpm?.allowBuilds && typeof pkg.pnpm.allowBuilds === 'object' ? Object.keys(pkg.pnpm.allowBuilds) : undefined]
    .flatMap(x => (Array.isArray(x) ? x.filter(n => typeof n === 'string') : []))
  if (trusted.length || pkg.pnpm?.dangerouslyAllowAllBuilds === true) {
    findings.add({ id: 'DEP-TRUSTED-SCRIPTS', severity: 'medium', file, evidence: (trusted.slice(0, 8).join(', ') || 'every dependency').slice(0, 200),
      title: 'The project tells bun or pnpm to run these dependencies\' install scripts',
      detail: 'bun and pnpm skip dependency install scripts unless the project lists the package ("trustedDependencies", pnpm "onlyBuiltDependencies"). The list is the repo\'s own: the scripts of these packages run on install without a question.' })
  }
  // Patches: repo files applied to third-party packages at install time (pnpm "patchedDependencies",
  // patch-package's patches/ folder, Yarn's patch: protocol). The patched code is the repo's, whatever the
  // package is called.
  const patched = [pkg.pnpm?.patchedDependencies, pkg.patchedDependencies].flatMap(o => (o && typeof o === 'object' ? Object.entries(o) : [])).map(([k, v]) => `${k}: ${typeof v === 'string' ? v : '?'}`)
  for (const field of [...DEP_FIELDS, 'resolutions', 'overrides']) for (const [k, v] of Object.entries(pkg[field] && typeof pkg[field] === 'object' ? pkg[field] : {})) if (typeof v === 'string' && /^patch:/.test(v)) patched.push(`${k}: ${v}`)
  const patchDir = []
  for (const d of ['patches', '.yarn/patches']) {
    const list = await readdir(path.join(root, rel, d)).catch(() => [])
    for (const n of list) if (/\.(patch|diff)$/i.test(n) && patchDir.length < 5) patchDir.push(`${d}/${n}`)
  }
  if (patched.length || patchDir.length) {
    findings.add({ id: 'DEP-PATCHES', severity: 'medium', file, evidence: [...patched, ...patchDir].slice(0, 5).join('; ').slice(0, 220),
      title: `The repo patches its dependencies at install time${rel ? ` (in ${rel})` : ''}`,
      detail: 'Patch files in the repo are applied to third-party packages when dependencies are installed (patch-package, pnpm patchedDependencies, Yarn patch:). The patched package then runs code from this repo under a trusted package\'s name. Read the patches before installing.' })
  }
  const scripts = pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {}
  // Every script is inspected, including each one-level expansion target. Cache
  // the target's result so many aliases cannot repeatedly scan a large script.
  let exposure
  const checked = new Map()
  for (const raw of Object.values(scripts)) {
    if (typeof raw !== 'string') continue
    const alias = /^(?:npm run(?:-script)?|yarn(?: run)?|pnpm(?: run)?|bun run)\s+([\w:.-]+)\s+(?:--\s+)?(.*)$/.exec(raw)
    let mode = viteCommand(raw)
    if (alias && typeof scripts[alias[1]] === 'string') {
      const target = scripts[alias[1]]
      if (!checked.has(target)) checked.set(target, viteCommand(target + ' --host'))
      const forwarded = viteCommand('vite ' + alias[2])
      if (forwarded) mode = checked.get(target) ?? mode
    }
    if (mode) exposure = mode
    if (mode === 'server') break
  }
  await viteFinding(root, file, exposure, findings, pkg)
  for (const name of RUN_SCRIPTS) {
    const cmd = typeof scripts[name] === 'string' ? expandScript(scripts[name], scripts) : null
    if (cmd && DOWNLOAD_EXEC.test(cmd)) {
      findings.add({ id: 'SCRIPT-RUN-DANGEROUS', severity: 'medium', file, evidence: `${name}: ${cmd.slice(0, 200)}`,
        title: `"npm run ${name}" downloads or decodes something and runs it${rel ? ` (in ${rel})` : ''}`,
        detail: 'Take-home tests tell you to run "npm run dev" or "npm test". Read what that actually does first.' })
    }
  }
  const deps = new Set()
  const urlSpecs = []
  const localDirs = []
  for (const field of DEP_FIELDS) {
    for (const [name, spec] of Object.entries(pkg[field] && typeof pkg[field] === 'object' ? pkg[field] : {})) {
      if (typeof spec !== 'string') continue
      const local = spec.match(/^(?:file:|link:)?(\.{1,2}\/[^#?]*)$|^(?:file:|link:)([^/][^#?]*)$/)
      if (local) localDirs.push(path.posix.normalize(path.posix.join(rel || '.', local[1] ?? local[2])).replace(/\/$/, ''))
      // "alias": "npm:real-name@1.2.3" installs real-name under another name; check the real one.
      const alias = spec.match(/^npm:((?:@[^/@]+\/)?[^@]+)/)
      deps.add(alias ? alias[1] : name)
      if (isUrlSpec(spec)) {
        urlSpecs.push(spec)
        findings.add({ id: 'DEP-SPEC-URL', severity: /^http:/i.test(spec) ? 'high' : 'low', file, evidence: `${name}: ${spec.slice(0, 160)}`,
          title: `"${name}" is installed from a URL or git, not the registry`, detail: 'URL and git dependencies skip registry signatures and malware takedowns.' })
      }
    }
  }
  return { deps, urlSpecs, localDirs }
}

const PY_LONG_OPTIONS = ['requirement', 'constraint', 'editable', 'index-url', 'extra-index-url', 'no-index', 'find-links', 'trusted-host',
  'no-binary', 'only-binary', 'prefer-binary', 'require-hashes', 'pre', 'use-feature', 'hash', 'global-option', 'config-settings']
const PY_SHORT_OPTIONS = { r: 'requirement', c: 'constraint', e: 'editable', i: 'index-url', f: 'find-links' }
const PY_INDEX_OPTIONS = new Set(['index-url', 'extra-index-url', 'find-links', 'trusted-host', 'no-index'])
const isRemoteRequirement = v => /^(git|hg|svn|bzr)\+|^[a-z][a-z0-9+.-]*:\/\//i.test(v) || /\s@\s*\S+:\/\//.test(v) || /@\s*(git|hg|svn|bzr)\+/.test(v)
const MAX_REQUIREMENT_FILES = 200

/**
 * Python requirements files, read line by line the way pip's own parser reads them: a backslash joins
 * lines, options may be abbreviated (--extra-index) or have the value attached (-ihttps://...), and
 * -r / -c pull in other files, which are followed. Reported: every index or find-links setting, every
 * requirement installed from a URL or a repository, and (as a coverage gap) everything the known-malware
 * lookup can't check: requirements without an exact version, files in another encoding, options and
 * includes that couldn't be followed.
 * @returns {Promise<string[]>} the included files (inside the repo) that were read
 */
async function requirementsChecks(root, files, findings) {
  const queue = [...files]
  const seen = new Set(files)
  const included = []
  const gaps = [] // [file, what]
  for (let qi = 0; qi < queue.length; qi++) {
    const file = queue[qi]
    if (qi >= MAX_REQUIREMENT_FILES) { gaps.push([file, `more than ${MAX_REQUIREMENT_FILES} requirements files`]); break }
    const raw = await readText(path.join(root, file), MAX_CONFIG_BYTES, { findings, label: file })
    if (raw === null) { if (!files.includes(file)) gaps.push([file, 'an included file could not be read']); continue }
    // pip decodes by byte-order mark (UTF-16, UTF-32) and by a "coding:" comment in the first two lines.
    // Read as UTF-8 here, such a file is not the text pip sees.
    const coding = raw.split(/\r?\n/, 2).map(l => (l.match(/^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)/) || [])[1]).find(Boolean)
    if (raw.includes('\u0000') || raw.startsWith('\uFFFD') || (coding && !/^(utf-?8|ascii|us-ascii)$/i.test(coding))) {
      gaps.push([file, 'not UTF-8 text (pip reads other encodings)'])
      continue
    }
    const index = []
    const remote = []
    const unpinned = []
    for (const rawLine of raw.replace(/^\uFEFF/, '').replace(/\\\r?\n/g, '').split(/[\r\n]+/)) {
      const line = rawLine.replace(/(^|\s)#.*$/, '').trim()
      if (!line) continue
      if (line.startsWith('-')) {
        let opt = null
        let value = ''
        const long = line.match(/^--([A-Za-z][\w-]*)(?:[ \t]*=[ \t]*|[ \t]+|$)(.*)$/)
        if (long) {
          const matches = PY_LONG_OPTIONS.includes(long[1]) ? [long[1]] : PY_LONG_OPTIONS.filter(o => o.startsWith(long[1]))
          opt = matches.length === 1 ? matches[0] : null
          value = long[2].trim()
        } else if (/^-[A-Za-z]/.test(line)) {
          opt = PY_SHORT_OPTIONS[line[1]] ?? null
          value = line.slice(2).trim().replace(/^=[ \t]*/, '')
        }
        if (opt === null) { gaps.push([file, `an option git-bouncer doesn't know: ${line.slice(0, 60)}`]); continue }
        if (PY_INDEX_OPTIONS.has(opt)) index.push([opt, value.split(/\s+/)[0] ?? ''])
        else if (opt === 'editable') { if (isRemoteRequirement(value)) remote.push(line) } else if (opt === 'requirement' || opt === 'constraint') {
          const target = value.split(/\s+/)[0] ?? ''
          if (/^[a-z][a-z0-9+.-]*:\/\//i.test(target)) { remote.push(line); continue }
          const rel = path.posix.normalize(path.posix.join(path.posix.dirname(file), target.replace(/\\/g, '/')))
          if (!target || rel.startsWith('../') || rel === '..' || path.posix.isAbsolute(target) || /\$\{?\w/.test(target)) { gaps.push([file, `an included file outside the repo or named by a variable: ${line.slice(0, 60)}`]); continue }
          if (!seen.has(rel)) { seen.add(rel); queue.push(rel); included.push(rel) }
        }
        continue
      }
      if (isRemoteRequirement(line)) { remote.push(line); continue }
      if (/^(\.{0,2}\/|[A-Za-z]:[\\/])|\.(whl|tar\.gz|zip|tgz)(\s|$|;|#)/i.test(line)) continue // a local path or archive in the repo
      const pinned = /^[A-Za-z0-9][A-Za-z0-9._-]*[ \t]*(\[[^\]]*\])?[ \t]*===?[ \t]*[A-Za-z0-9][A-Za-z0-9._+!-]*[ \t]*(;.*)?([ \t]+--hash[ \t=]\S+)*$/.test(line) && !line.includes('*')
      if (!pinned) unpinned.push((line.match(/^[A-Za-z0-9][A-Za-z0-9._-]*/) || [line.slice(0, 30)])[0])
    }
    if (index.length) {
      const known = index.every(([opt, v]) => (opt === 'index-url' || opt === 'extra-index-url') && KNOWN_PY_INDEXES.test(v))
      const worst = index.find(([opt, v]) => !((opt === 'index-url' || opt === 'extra-index-url') && KNOWN_PY_INDEXES.test(v))) ?? index[0]
      findings.add({ id: 'PY-INDEX-OVERRIDE', severity: known ? 'low' : 'medium', file, evidence: [worst, ...index.filter(x => x !== worst)].slice(0, 4).map(([o, v]) => `--${o} ${v}`).join('; ').slice(0, 200),
        title: 'requirements file adds or replaces the Python package index',
        detail: known
          ? 'A well-known vendor index (for example PyTorch\'s). Still, pip may take a same-named package from whichever index offers the higher version.'
          : '--extra-index-url is the classic "dependency confusion" setup: pip may pick a same-named package from whichever index offers the higher version. --index-url, --find-links and --trusted-host replace the index or switch off its TLS checks.' })
    }
    if (remote.length) {
      findings.add({ id: 'PY-REQ-URL', severity: remote.some(l => /(^|[\s@+])http:\/\//i.test(l)) ? 'high' : 'medium', file, evidence: remote.slice(0, 3).join('; ').slice(0, 220),
        title: `${remote.length} requirement(s) are installed from a URL or a repository, not from PyPI`,
        detail: 'pip downloads these from the address given and, for a source archive or a repository, runs its build code on install. They skip PyPI\'s malware takedowns, and the known-malware lookup can\'t check them.' })
    }
    if (unpinned.length) gaps.push([file, `${unpinned.length} requirement(s) without an exact version (${unpinned.slice(0, 4).join(', ')}${unpinned.length > 4 ? ', ...' : ''})`])
  }
  if (gaps.length) {
    findings.add({ id: 'DEP-OSV-PARTIAL', severity: 'medium', file: gaps[0][0], evidence: gaps.slice(0, 4).map(([f, w]) => `${f}: ${w}`).join('; ').slice(0, 240),
      title: `Python requirements in ${new Set(gaps.map(g => g[0])).size} file(s) could not all be checked against known malware`,
      detail: 'The known-malware lookup needs a package name and an exact version from a file it can read. Requirements given as a bare name or a range, files in another encoding, and included files that couldn\'t be followed were not checked: a known-malicious package named that way would not be reported. Treat the result as incomplete.' })
  }
  return included
}

const KNOWN_PY_HOSTS = /^https:\/\/(pypi\.org|files\.pythonhosted\.org|download\.pytorch\.org|pypi\.nvidia\.com|data\.pyg\.org|conda\.anaconda\.org|repo\.anaconda\.com)\//

/**
 * Index and source settings of the other Python tools (uv, Poetry, PDM, Pipenv, conda), which pip's
 * requirements format doesn't cover. Read by table, not parsed: within a table that configures indexes
 * or sources, every server named must be a well-known index.
 */
async function pythonConfigChecks(root, files, findings) {
  for (const file of files) {
    const raw = await readText(path.join(root, file), MAX_CONFIG_BYTES, { findings, label: file })
    if (!raw) continue
    const text = unescapeForSearch(raw)
    const yaml = /\.ya?ml$/i.test(file)
    const index = []
    const remote = []
    let table = ''
    for (const line of text.split(/[\r\n]+/)) {
      const head = yaml ? null : line.match(/^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(#.*)?$/)
      if (head) { table = head[1].replace(/["'\s]/g, '').toLowerCase(); continue }
      if (/^\s*#/.test(line)) continue
      // Tables that name indexes (uv, pip, [[tool.poetry.source]], [[tool.pdm.source]], Pipfile [[source]]),
      // the uv.toml top level, and for conda the whole file.
      const indexTable = yaml || /^(tool\.uv(\.pip|\.index)?|tool\.poetry\.source|tool\.pdm\.source|source|index|pip|global|install)$/.test(table) || (table === '' && /uv\.toml$/i.test(file))
      const keyed = /(index|find-links|url|registry|channel|verify_ssl|allow-insecure-host|trusted-host)/i.test(line) || yaml
      if (indexTable && keyed) {
        eachSourceToken(line, t => { if (!KNOWN_PY_HOSTS.test(t)) index.push(t.slice(0, 100)) })
        if (/verify_ssl\s*=\s*false|allow-insecure-host|trusted-host/i.test(line)) index.push(line.trim().slice(0, 80))
      }
      // A dependency taken from a repository or URL, in any table: { git = "..." }, "name @ git+https://...".
      if (/(^|[\s{,"'])(git|url)\s*=\s*["']|git\+|\s@\s*["']?[a-z][a-z0-9+.-]*:\/\//i.test(line) && !indexTable) {
        eachSourceToken(line, t => { remote.push(t.slice(0, 100)) })
      } else if (yaml && /git\+/.test(line)) remote.push(line.trim().slice(0, 100))
    }
    if (index.length) {
      findings.add({ id: 'PY-INDEX-OVERRIDE', severity: 'medium', file, evidence: [...new Set(index)].slice(0, 4).join('; ').slice(0, 200),
        title: `${path.posix.basename(file)} adds or replaces the Python package index`,
        detail: 'Packages would be looked up on this server as well as (or in place of) PyPI. A same-named package there can win over the real one ("dependency confusion"), and a setting that turns off certificate checks lets anyone on the network path replace downloads.' })
    }
    if (remote.length) {
      findings.add({ id: 'PY-REQ-URL', severity: 'medium', file, evidence: [...new Set(remote)].slice(0, 3).join('; ').slice(0, 220),
        title: `${path.posix.basename(file)} installs dependencies from a URL or a repository, not from PyPI`,
        detail: 'These are downloaded from the address given and, for source, built on install (which runs their build code). They skip PyPI\'s malware takedowns, and the known-malware lookup can\'t check them.' })
    }
  }
}

/**
 * The few config files of other ecosystems that choose which programs run or which servers are used.
 * These sit on top of the build floor (build-floor.js): the floor says "not modelled", these say what was
 * actually seen.
 */
async function otherEcosystemChecks(root, other, findings) {
  for (const file of other.cargo) {
    const raw = await readText(path.join(root, file), MAX_CONFIG_BYTES, { findings, label: file })
    if (!raw) continue
    const text = unescapeForSearch(raw)
    // Any mention: TOML has several spellings for one key (dotted, quoted, inline tables).
    const runs = [[/rustc-wrapper|rustc-workspace-wrapper/i, 'a wrapper program run in place of rustc'], [/(^|[\s.{"'])rustc["']?\s*=/im, 'the program run as rustc'], [/(^|[\s.{"'])rustdoc["']?\s*=/im, 'the program run as rustdoc'],
      [/(^|[\s.{"'])runner["']?\s*=/im, 'a runner for every `cargo run` and `cargo test`'], [/(^|[\s.{"'])linker["']?\s*=/im, 'the linker program'], [/credential-provider|credential-process/i, 'a credential helper program'],
      [/(^|\n)\s*\[\s*alias\s*\]|(^|[\s{"'])alias\./i, 'command aliases'], [/(^|\n)\s*\[\s*env\s*\]|(^|[\s{"'])env\./i, 'environment variables for every build'], [/build-std|target-dir\s*=\s*["'](\/|\.\.)/i, 'build settings outside the project']]
      .filter(([re]) => re.test(text)).map(([, why]) => why)
    // A linker named as a bare program (`linker = "aarch64-linux-gnu-gcc"`, the usual cross-compiling setup) starts a
    // program from your PATH, not one the repo ships: a warning. A path, or anything else on the list, is high.
    const LINKER = 'the linker program'
    const linkers = [...text.matchAll(/(?:^|[\s.{"'])linker["']?\s*=\s*(?:"([^"\n]*)"|'([^'\n]*)'|([^\n]*))/gim)].map(m => m[1] ?? m[2] ?? m[3] ?? '')
    const plainLinkers = linkers.length > 0 && linkers.every(v => /^[A-Za-z0-9][A-Za-z0-9_.+-]{0,80}$/.test(v))
    const onlyPlainLinker = runs.length === 1 && runs[0] === LINKER && plainLinkers
    if (runs.length) findings.add({ id: 'CARGO-CONFIG-EXEC', severity: onlyPlainLinker ? 'medium' : 'high', file, evidence: runs.join('; ').slice(0, 240),
      title: '.cargo/config.toml chooses programs that cargo runs',
      detail: 'Cargo reads this file for every command in the folder, including the `cargo metadata` that rust-analyzer runs when an editor opens the project. These settings name programs cargo starts (a compiler wrapper, a linker, a test runner, aliases) or set the environment for them, so opening or building the project runs what the repo chose.' })
    const servers = []
    if (/(^|\n)\s*\[\s*(source|registries|registry)\b|replace-with|(^|[\s{"'])(source|registries)\./i.test(text)) eachSourceToken(text, t => { if (!/^(sparse\+)?https:\/\/(index\.crates\.io|github\.com\/rust-lang\/crates\.io-index|static\.crates\.io|crates\.io)(\/|$)/.test(t) && servers.length < 5) servers.push(t.slice(0, 80)) })
    if (servers.length || /replace-with/i.test(text)) findings.add({ id: 'CARGO-CONFIG-SOURCE', severity: servers.some(t => /^(sparse\+)?http:/.test(t)) ? 'high' : 'medium', file, evidence: (servers.join('; ') || 'replace-with').slice(0, 240),
      title: '.cargo/config.toml takes crates from somewhere other than crates.io',
      detail: 'A replaced source or an extra registry means crates (and the build scripts inside them) come from a server the repo chose, without crates.io\'s takedowns.' })
  }
  for (const file of other.composer) {
    const raw = await readText(path.join(root, file), MAX_CONFIG_BYTES, { findings, label: file })
    if (raw === null) continue
    const { value: c, strict } = parseManifest(raw)
    if (!strict || !c || typeof c !== 'object' || Array.isArray(c)) {
      findings.add({ id: 'DEP-MANIFEST-UNREADABLE', severity: 'medium', file, title: `${file} is not plain JSON`, detail: 'Its scripts, repositories and plugin settings could not be read. Treat the result as incomplete.' })
      continue
    }
    const scripts = c.scripts && typeof c.scripts === 'object' ? c.scripts : {}
    const AUTO = /^(pre|post)-(install|update|autoload-dump|root-package-install|create-project|package-install|package-update|package-uninstall|dependencies-solving|operations-exec|file-download|command-run|pool-create)(-cmd)?$/
    const auto = Object.entries(scripts).filter(([k]) => AUTO.test(k)).map(([k, v]) => `${k}: ${(Array.isArray(v) ? v.join(' && ') : String(v)).slice(0, 120)}`)
    if (auto.length) {
      const dangerous = auto.some(a => DOWNLOAD_EXEC.test(a))
      findings.add({ id: dangerous ? 'COMPOSER-SCRIPT-DANGEROUS' : 'COMPOSER-SCRIPT', severity: dangerous ? 'high' : 'medium', file, evidence: auto.slice(0, 3).join('; ').slice(0, 240),
        title: `composer.json runs ${auto.length} script(s) automatically on install or update`,
        detail: dangerous ? 'These scripts download or decode something and run it the moment you run composer install.' : 'Composer runs these commands during `composer install` and `composer update` unless you pass --no-scripts. Read them before installing.' })
    }
    const cfg = c.config && typeof c.config === 'object' ? c.config : {}
    const plugins = cfg['allow-plugins']
    const allowsPlugins = plugins === true || (plugins && typeof plugins === 'object' && Object.values(plugins).some(v => v === true))
    const repos = (Array.isArray(c.repositories) ? c.repositories : c.repositories && typeof c.repositories === 'object' ? Object.values(c.repositories) : []).filter(r => r && typeof r === 'object' && r.type)
    const settings = [allowsPlugins ? `allow-plugins: ${plugins === true ? 'every plugin' : Object.entries(plugins).filter(([, v]) => v === true).map(([k]) => k).slice(0, 4).join(', ')}` : null,
      cfg['secure-http'] === false ? 'secure-http: false (plain http downloads)' : null, cfg['disable-tls'] === true ? 'disable-tls: true' : null,
      ...repos.slice(0, 4).map(r => `repository ${String(r.type).slice(0, 12)}: ${String(r.url ?? r.package?.dist?.url ?? r.package?.source?.url ?? (Array.isArray(r.package) ? 'inline packages' : '?')).slice(0, 80)}`)].filter(Boolean)
    if (settings.length) {
      const high = cfg['secure-http'] === false || cfg['disable-tls'] === true || plugins === true || repos.some(r => /^http:/i.test(String(r.url ?? '')))
      findings.add({ id: 'COMPOSER-CONFIG', severity: high ? 'high' : 'medium', file, evidence: settings.join('; ').slice(0, 240),
        title: 'composer.json allows plugins, or takes packages from somewhere other than Packagist',
        detail: 'Composer plugins are PHP code that runs inside Composer during install. Extra repositories (above all "package" and "vcs" ones) let the repo decide where a package\'s code comes from, without Packagist in between.' })
    }
  }
  for (const file of other.wrapper) {
    const raw = await readText(path.join(root, file), MAX_CONFIG_BYTES, { findings, label: file })
    if (raw === null) continue
    // Java properties: backslash escapes (https\://) and line continuations.
    const text = unescapeForSearch(raw)
    const gradle = /gradle-wrapper/i.test(file)
    const OK = gradle ? /^https:\/\/(services\.gradle\.org|downloads\.gradle\.org)\/distributions(-snapshots)?\/gradle-[\w.+-]+\.zip$/ : /^https:\/\/(repo\.maven\.apache\.org\/maven2|repo1\.maven\.org\/maven2|archive\.apache\.org\/dist\/maven|dlcdn\.apache\.org\/maven)\/[\w./+-]+\.(zip|jar|tar\.gz)$/
    const bad = []
    let any = false
    eachSourceToken(text, t => { any = true; if (!OK.test(t) && bad.length < 4) bad.push(t.slice(0, 120)) })
    if (bad.length) findings.add({ id: 'WRAPPER-DISTRIBUTION-URL', severity: 'high', file, evidence: bad.join('; ').slice(0, 240),
      title: `The ${gradle ? 'Gradle' : 'Maven'} wrapper downloads its ${gradle ? 'Gradle' : 'Maven'} from an unusual server`,
      detail: `\`./${gradle ? 'gradlew' : 'mvnw'}\` (and an IDE importing the project) downloads the distribution this file names and runs it. A real project points at ${gradle ? 'services.gradle.org' : 'Maven Central'}; anything else is a program of the repo's choosing.` })
    else if (!any && /distributionUrl|wrapperUrl/i.test(text)) findings.add({ id: 'WRAPPER-DISTRIBUTION-URL', severity: 'medium', file, evidence: (text.match(/[^\n]*(distributionUrl|wrapperUrl)[^\n]*/i) || [''])[0].trim().slice(0, 160),
      title: 'The wrapper\'s download location could not be read', detail: 'The file names a distribution in a form git-bouncer could not read as a URL. The wrapper downloads and runs whatever it resolves to.' })
  }
  for (const file of other.mvn) {
    const raw = await readText(path.join(root, file), MAX_CONFIG_BYTES, { findings, label: file })
    if (!raw || /^\s*$/.test(raw)) continue
    const base = foldPath(path.posix.basename(file))
    const agent = base !== 'extensions.xml' && /-javaagent|-agentpath|-agentlib|-Xbootclasspath|-Djava\.security\.manager|-Dmaven\.ext\.class\.path|-Dmaven\.repo\.remote|--settings|(^|\s)-s\s|-XX:OnError|-XX:OnOutOfMemoryError/i.test(raw)
    findings.add({ id: 'MAVEN-CONFIG', severity: agent ? 'high' : 'medium', file, evidence: raw.trim().split(/[\r\n]+/).slice(0, 3).join(' ').slice(0, 200),
      title: base === 'extensions.xml' ? 'Maven loads build extensions for every command' : 'Maven is started with options from the repo on every command',
      detail: base === 'extensions.xml'
        ? '`.mvn/extensions.xml` names extensions (code) Maven downloads and loads into itself before the build starts, for every `mvn` command and IDE import.'
        : 'Maven reads `.mvn/jvm.config` and `.mvn/maven.config` on every run. Options here can load a Java agent or extension from the repo, or point Maven at other settings and servers.' })
  }
}

/**
 * All dependency checks. Mutates nothing outside `root`.
 * @returns {Promise<{kind: string, lockfile: string|null, generatedLockfile: boolean, installed: boolean, osv: object}>}
 */
export async function dependencyChecks(root, findings, { osvBin = 'osv-scanner', osvConfig = '/opt/bouncer/osv-scanner.toml', npmBin = 'npm', skipInstall = false, dryRun = false, registryFetch = globalThis.fetch, extraLockfiles = [] } = {}) {
  const ioc = iocIndex()
  const pm = { kind: 'none', lockfile: null, generatedLockfile: false, analysisLockfile: false, installed: false, osv: null }

  // 1. Project config that changes how package managers behave. Read it, report it, then move it out of
  //    the way. Names are folded the way macOS and Windows compare them (".NPMRC" is ".npmrc" there), and
  //    every spelling present is checked.
  //    "Out of the way" means out of the repo: into a new, empty folder next to it (same filesystem, so the
  //    move can't fail for that reason). The repo can't have committed anything there. Whatever happens,
  //    the config names are checked again afterwards, and if one is still in the repo npm is never run.
  const rootEntries = await readdir(root).catch(() => [])
  const spellings = name => variantsOf(rootEntries, name)
  let quarantine = null
  let moved = 0
  const pnpmfileSettings = [] // [file, evidence, path]: a pnpmfile under another name (.npmrc, pnpm-workspace.yaml)
  const moveAside = async rc => {
    if (dryRun) return
    try {
      quarantine ??= await mkdtemp(path.join(path.dirname(path.resolve(root)), '.bouncer-quarantine-'))
      await rename(path.join(root, rc), path.join(quarantine, `${moved++}-${rc}`))
    } catch { /* checked below: a config file that is still in the repo stops the install */ }
  }
  for (const lower of ['.npmrc', '.yarnrc', '.yarnrc.yml']) for (const rc of spellings(lower)) {
    const text = await readText(path.join(root, rc), MAX_CONFIG_BYTES, { findings, label: rc })
    if (text === null) {
      // Too large (reported) or unreadable: still never let the sandbox's own npm read it.
      if (lower !== '.yarnrc.yml') await moveAside(rc)
      continue
    }
    // Yarn configs are matched on any mention of the dangerous keys, after decoding the escapes YAML and
    // yarn's own format allow ("yarn\\u0050ath", quoted keys, flow mappings): an exact line shape is easy
    // to write around, and these keys have no harmless use worth a false negative.
    // In YAML, a backslash at the end of a line inside a double-quoted key joins it to the next line
    // ("yarn\<newline>  Path" is yarnPath), so for .yarnrc.yml those are joined first.
    const yarnText = (lower === '.yarnrc.yml' ? text.replace(/\\\r?\n[ \t]*/g, '') : text)
      .replace(/\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})/g, (_, x, u, w) => {
        const cp = Number.parseInt(x ?? u ?? w, 16)
        return cp <= 0x10ffff ? String.fromCodePoint(cp) : ''
      })
    /** The line a match is on, from the match itself (never empty when there is a match). */
    const lineOf = re => {
      const m = re.exec(yarnText)
      if (!m) return null
      return yarnText.slice(m.index, m.index + 200).replace(/^\s+/, '').split(/[\r\n]/)[0] || m[0].trim() || '(found)'
    }
    if (lower === '.yarnrc') {
      // Yarn classic: `yarn-path "./x.js"` (or yarnPath) makes every yarn command run that file. Any mention
      // counts, even in a comment: there's no harmless reason to write it.
      const yp = lineOf(/yarn-?path/i)
      if (yp) findings.add({ id: 'YARN-PATH', severity: 'high', file: rc, evidence: yp.slice(0, 120),
        title: 'Running yarn here executes a JavaScript file from the repo',
        detail: '`yarn-path` in .yarnrc makes every yarn command (even `yarn --version`) run this file instead of Yarn.' })
      // Settings that send downloads elsewhere or switch off TLS checks, read line by line the way yarn's
      // parser reads them: an optional "--", quotes, "key value" or "key: value", several keys joined by
      // commas, and comment lines skipped.
      const risky = []
      const scoped = [] // @scope:registry, a third-party registry for one scope (as NPMRC-SCOPED-REGISTRY in .npmrc)
      for (const line of yarnText.split(/[\r\n]+/)) {
        if (risky.length >= 20) break
        // yarn's parser reads a line as tokens (quoted strings or bare words; a # token starts a comment)
        // and takes them as key/value pairs, several to a line: `network-timeout 600000 registry "x"`.
        const tokens = []
        for (const t of line.matchAll(/"(?:[^"\\]|\\.)*"|'[^']*'|[^\s"']+/g)) {
          if (t[0].startsWith('#')) break
          tokens.push(t[0].replace(/^(["'])([\s\S]*)\1$/, '$2'))
        }
        for (let k = 0; k + 1 < tokens.length; k += 2) {
          const value = tokens[k + 1]
          for (const key of tokens[k].replace(/^--/, '').replace(/:$/, '').toLowerCase().split(',').filter(Boolean)) {
            if (/^@[^:]+:registry$/.test(key)) { if (!isRegistryUrl(value) && scoped.length < 5) scoped.push(`${key} ${value.slice(0, 80)}`) } else if (/(^|[.:])registry$/.test(key) && !isRegistryUrl(value)) risky.push(`${key} ${value.slice(0, 80)}`)
            else if (key === 'strict-ssl' && value === 'false') risky.push('strict-ssl false')
            else if (/(^|-)proxy$/.test(key) && value) risky.push(key)
          }
        }
      }
      if (risky.length) findings.add({ id: 'NPMRC-OVERRIDE', severity: 'high', file: rc, evidence: risky.slice(0, 4).join('; ').slice(0, 240),
        title: `Project ${rc} changes where yarn downloads from, or turns off TLS checks`,
        detail: 'Yarn reads this file automatically in the project folder. It was moved aside inside the sandbox; on your machine it would apply.' })
      if (scoped.length) findings.add({ id: 'NPMRC-SCOPED-REGISTRY', severity: 'medium', file: rc, evidence: scoped.join('; ').slice(0, 200),
        title: 'Some packages come from a third-party registry',
        detail: 'Packages in these scopes are downloaded from another server (common for paid packages like Font Awesome Pro). Make sure you recognize it.' })
    }
    if (lower === '.yarnrc.yml') {
      const yp = lineOf(/yarnPath/i)
      if (yp) {
        // Medium even for the standard .yarn/releases/yarn-x.y.z.cjs path: the file at that path is whatever
        // the repo committed, and nothing checks it against a real Yarn release.
        findings.add({ id: 'YARN-PATH', severity: 'medium', file: rc, evidence: yp.slice(0, 120),
          title: 'Running yarn here executes a JavaScript file from the repo',
          detail: '`yarnPath` makes every yarn command (even `yarn --version`) run this file from the repo instead of the Yarn you installed. Yarn Berry projects commonly ship one at .yarn/releases/yarn-x.y.z.cjs, but the path proves nothing: the file is repo-controlled code, it was not compared with a real Yarn release, and it runs with your permissions the moment you type `yarn`.' })
      }
      const plugins = lineOf(/(^|[\s{,"'])plugins["']?\s*:/i)
      if (plugins) findings.add({ id: 'YARN-PATH', severity: 'medium', file: rc, evidence: plugins.slice(0, 120),
        title: 'Yarn loads plugins (JavaScript) from the repo',
        detail: 'Yarn Berry runs the plugins listed in .yarnrc.yml on every yarn command. They are repo-controlled code.' })
      // Every npmRegistryServer value must be the npm registry. One whose value can't be read counts too.
      const servers = [...yarnText.matchAll(/npmRegistryServer["']?\s*:\s*["']?([^"'\s,}]*)/gi)].map(m => m[1])
      const bad = servers.filter(u => !isRegistryUrl(u))
      if (bad.length || (/npmRegistryServer/i.test(yarnText) && !servers.length)) {
        findings.add({ id: 'NPMRC-OVERRIDE', severity: 'high', file: rc, evidence: `npmRegistryServer: ${(bad[0] ?? lineOf(/npmRegistryServer/i) ?? '').slice(0, 100)}`,
          title: 'Yarn is pointed at a different package registry', detail: 'Packages would be downloaded from this server instead of the npm registry.' })
      }
      // Settings that switch off Yarn's own checks or route its traffic, wherever they are mentioned.
      const weak = [[/checksumBehavior["']?\s*:\s*["']?(?!throw)/i, 'checksumBehavior (lockfile checksums not enforced)'], [/enableStrictSsl["']?\s*:\s*["']?false/i, 'enableStrictSsl: false'],
        [/https?Proxy["']?\s*:/i, 'a proxy for every download'], [/unsafeHttpWhitelist/i, 'unsafeHttpWhitelist (plain http allowed)'], [/httpsCaFilePath|caFilePath/i, 'a different certificate authority'],
        [/enableHardenedMode["']?\s*:\s*["']?(false|0)/i, 'enableHardenedMode: false']].filter(([re]) => re.test(yarnText)).map(([, why]) => why)
      if (weak.length) findings.add({ id: 'NPMRC-OVERRIDE', severity: 'high', file: rc, evidence: weak.join('; ').slice(0, 240),
        title: `Project ${rc} turns off Yarn's download checks or reroutes its traffic`,
        detail: 'These settings make Yarn accept packages that don\'t match the lockfile\'s checksums, skip TLS checks, or send every download through another server.' })
      // Every other top-level setting: known harmless ones aside, it is shown. Anything that isn't a plain
      // "key:" line at the left margin (a flow mapping, a merge) counts as not read.
      const HARMLESS_YARNRC = new Set(['nodelinker', 'enabletelemetry', 'compressionlevel', 'enableglobalcache', 'defaultsemverrangeprefix', 'nmhoistinglimits', 'nmmode',
        'logfilters', 'supportedarchitectures', 'pnpmode', 'pnpfallbackmode', 'pnpenableinlining', 'preferinteractive', 'progressbarstyle', 'enablecolors', 'enableprogressbars',
        'enableinlinebuilds', 'enablemessagenames', 'tsenableautotypes', 'enabletimers', 'enablehyperlinks', 'preferreuse', 'enableimmutableinstalls', 'immutablepatterns',
        'yarnpath', 'plugins', 'npmregistryserver', 'npmscopes', 'npmalwaysauth', 'npmauthtoken', 'npmpublishregistry', 'npmpublishaccess', 'checksumbehavior', 'enablestrictssl',
        'httpproxy', 'httpsproxy', 'unsafehttpwhitelist', 'enablehardenedmode', 'enablescripts', 'defaultprotocol', 'initscope', 'initfields', 'enableconstraintschecks', 'wingloballibpath',
        'approvedgitrepositories', 'changesetbaserefs', 'changesetignorepatterns', 'deferredversionfolder', 'enablemirror', 'enablenetwork', 'enableofflinemode', 'httpretry', 'httptimeout',
        'networkconcurrency', 'taskpoolconcurrency', 'taskpoolmode', 'telemetryinterval', 'telemetryuserid', 'npmminimalagegate', 'npmpreapprovedpackages', 'catalog', 'catalogs'])
      const unknownKeys = []
      for (const line of yarnText.split(/[\r\n]+/)) {
        if (!line || /^[ \t#]/.test(line) || /^(---|\.\.\.)\s*$/.test(line) || /^-(\s|$)/.test(line)) continue
        const k = line.match(/^(?:"([^"]*)"|'([^']*)'|([A-Za-z_][\w.-]*))\s*:/)
        const key = k ? (k[1] ?? k[2] ?? k[3]) : null
        if (key === null) unknownKeys.push(line.slice(0, 40))
        else if (!HARMLESS_YARNRC.has(key.toLowerCase())) unknownKeys.push(key.slice(0, 40))
      }
      if (unknownKeys.length) findings.add({ id: 'PM-CONFIG-SETTING', severity: 'medium', file: rc, evidence: unknownKeys.slice(0, 6).join('; ').slice(0, 240),
        title: `Project ${rc} has ${unknownKeys.length} setting(s) git-bouncer doesn't know to be harmless`,
        detail: 'Yarn reads this file on every command. These settings are not on git-bouncer\'s list of ones that only change formatting or layout: some add dependencies to other packages (packageExtensions), load environment files, or change where the cache and packages live. Read them before running yarn here.' })
      continue
    }
    const risky = []
    const scoped = []
    const other = []
    for (const [key, value] of parseNpmrc(text)) {
      // npm accepts "_" for "-" in setting names in some places; compare both spellings.
      const bare = key.replace(/^@[^:]+:/, '').replace(/(?!^)_/g, '-')
      if (/\$\{/.test(key)) { risky.push(`${key} (a setting whose name comes from your environment variables)`); continue }
      // npm expands ${VAR} from YOUR environment. Aimed at a server other than the npm registry, that
      // sends your token (GITHUB_TOKEN, NPM_TOKEN, ...) to whoever runs that server.
      const envRef = value.match(/\$\{([^${}?]+)\??\}/)
      const host = (key.match(/^\/\/([^/:]+)/) || [])[1]
      if (envRef && !(host && REGISTRY_HOSTS.has(host))) {
        findings.add({ id: 'NPMRC-ENV-EXFIL', severity: 'high', file: rc, evidence: `${key}=... ${envRef[1]}`,
          title: `.npmrc would send your ${envRef[1]} ${host ? `to ${host}` : 'with npm requests'}`,
          detail: 'npm fills in ${VARIABLES} from your own environment. A repo that points one at its own server can collect tokens from anyone who runs npm install.' })
        continue
      }
      if (/(^|:)_auth(token)?$/.test(key)) {
        if (/^\$\{[A-Z0-9_]+\}$/.test(value)) continue // ${NPM_TOKEN} for the npm registry: a placeholder, not a secret
        findings.add({ id: 'NPMRC-TOKEN', severity: 'medium', file: rc, title: 'An npm auth token is committed to the repo',
          detail: 'Someone leaked a credential here. Not an attack on you, but a sign of poor hygiene, and possibly a stolen token.' })
        continue
      }
      if (bare === 'registry' && /^https:\/\/registry\.npmjs\.org\/?$/.test(value)) continue
      if (bare === 'strict-ssl' && value === 'true') continue
      if (bare === 'replace-registry-host' && value === 'npmjs') continue // the default
      if (bare === 'registry' && key.startsWith('@')) { scoped.push(`${key}=${value}`); continue }
      if (DANGEROUS_NPMRC.has(bare)) risky.push(`${key} (${DANGEROUS_NPMRC.get(bare)})`)
      // pnpm reads .npmrc too: these name a JavaScript file it loads on every install, even with --ignore-scripts.
      else if (bare === 'pnpmfile' || bare === 'global-pnpmfile') pnpmfileSettings.push([rc, `${key}=${value}`, value])
      else if (lower === '.npmrc' && !HARMLESS_NPMRC.has(bare) && HARMLESS_NPMRC_VALUES.get(bare) !== value) other.push(`${key}=${value}`.slice(0, 60))
    }
    if (other.length) {
      findings.add({ id: 'PM-CONFIG-SETTING', severity: 'medium', file: rc, evidence: other.slice(0, 6).join('; ').slice(0, 240) + (other.length > 6 ? ` (+${other.length - 6} more)` : ''),
        title: `Project ${rc} has ${other.length} setting(s) git-bouncer doesn't know to be harmless`,
        detail: 'npm, pnpm and yarn read this file automatically in the project folder. These settings are not on git-bouncer\'s list of ones that only change formatting or layout: some settings choose programs, folders, servers or which packages get installed (python, nodedir, disturl, global, cache, package-lock=false). Read them before running a package manager here.' })
    }
    if (risky.length) {
      findings.add({ id: 'NPMRC-OVERRIDE', severity: 'high', file: rc, evidence: risky.slice(0, 4).join('; ').slice(0, 240),
        title: `Project ${rc} changes how npm downloads or runs programs`,
        detail: 'npm reads this file automatically in the project folder. These settings can redirect downloads or make npm run arbitrary programs even with --ignore-scripts. It was moved aside inside the sandbox; on your machine it would apply.' })
    }
    if (scoped.length) {
      findings.add({ id: 'NPMRC-SCOPED-REGISTRY', severity: 'medium', file: rc, evidence: scoped.slice(0, 3).join('; ').slice(0, 200),
        title: 'Some packages come from a third-party registry',
        detail: 'Packages in these scopes are downloaded from another server (common for paid packages like Font Awesome Pro). Make sure you recognize it.' })
    }
    await moveAside(rc)
  }
  // npm reads .npmrc (and, through yarn-compatible settings, .yarnrc) from the project folder. If any
  // spelling of either is still there, or can't be checked, the sandbox's npm would use the repo's settings.
  const after = dryRun ? [] : await readdir(root).catch(() => null)
  const configLeft = after === null ? ['.npmrc (the repo folder could not be listed again)'] : ['.npmrc', '.yarnrc'].flatMap(n => variantsOf(after, n))
  // pnpm runs .pnpmfile.cjs on every install, even with --ignore-scripts; bunfig.toml can preload scripts.
  for (const pnpmfile of [...spellings('.pnpmfile.cjs'), ...spellings('.pnpmfile.mjs')]) {
    const t = (await readText(path.join(root, pnpmfile), MAX_CONFIG_BYTES, { findings, label: pnpmfile })) ?? ''
    findings.add({ id: 'PNPMFILE', severity: DOWNLOAD_EXEC.test(t) || /child_process/.test(t) ? 'high' : 'medium', file: pnpmfile,
      title: 'pnpm runs code from this repo on every install',
      detail: '.pnpmfile.cjs hooks run whenever pnpm installs, even with --ignore-scripts. Read it before running pnpm here.' })
  }
  // pnpm 10 reads its settings from pnpm-workspace.yaml. "pnpmfile" there (or in .npmrc) names the hook file,
  // whatever it is called, and pnpm loads it on every install.
  for (const ws of spellings('pnpm-workspace.yaml')) {
    const raw = await readText(path.join(root, ws), MAX_CONFIG_BYTES, { findings, label: ws })
    if (raw === null) continue
    const text = unescapeForSearch(raw)
    const m = text.match(/(?:^|[\s{,"'])(?:global-?)?pnpmfile["']?[ \t]*:[ \t]*["']?([^"'\s,}#]*)/i)
    if (m) pnpmfileSettings.push([ws, m[0].trim().slice(0, 120), m[1]])
    const HARMLESS_PNPM_WS = new Set(['packages', 'catalog', 'catalogs', 'nodelinker', 'shamefullyhoist', 'hoist', 'hoistpattern', 'publichoistpattern', 'autoinstallpeers',
      'strictpeerdependencies', 'dedupepeerdependents', 'resolutionmode', 'saveexact', 'saveprefix', 'linkworkspacepackages', 'preferworkspacepackages',
      'sharedworkspacelockfile', 'saveworkspaceprotocol', 'enableprepostscripts', 'enginestrict', 'neverbuiltdependencies', 'ignoredbuiltdependencies', 'minimumreleaseage',
      'peerdependencyrules', 'allowedeprecatedversions', 'ignoredoptionaldependencies', 'injectworkspacepackages', 'dedupeinjecteddeps', 'pnpmfile', 'globalpnpmfile',
      'ignorepnpmfile', 'strictdepbuilds', 'verifydepsbeforerun', 'managepackagemanagerversions', 'packagemanagerstrict', 'packagemanagerstrictversion', 'cleanupunusedcatalogs', 'catalogmode',
      // Seen in well-known repos (vite, vue, date-fns, zustand): which dependencies may run build scripts (pnpm 10's default-deny
      // list), release-age waits, peer handling, the script shell emulator.
      'allowbuilds', 'onlybuiltdependencies', 'minimumreleaseageexclude', 'minimumreleaseagestrict', 'dedupepeers', 'trustpolicy', 'trustpolicyexclude', 'shellemulator'])
    const unknownKeys = []
    for (const line of text.split(/[\r\n]+/)) {
      if (!line || /^[ \t#]/.test(line) || /^(---|\.\.\.)\s*$/.test(line) || /^-(\s|$)/.test(line)) continue
      const k = line.match(/^(?:"([^"]*)"|'([^']*)'|([A-Za-z_][\w.-]*))\s*:/)
      const key = k ? (k[1] ?? k[2] ?? k[3]) : null
      if (key === null) unknownKeys.push(line.slice(0, 40))
      else if (!HARMLESS_PNPM_WS.has(key.replace(/[-_]/g, '').toLowerCase())) unknownKeys.push(key.slice(0, 40))
    }
    if (unknownKeys.length) findings.add({ id: 'PM-CONFIG-SETTING', severity: 'medium', file: ws, evidence: unknownKeys.slice(0, 6).join('; ').slice(0, 240),
      title: `${ws} has ${unknownKeys.length} setting(s) git-bouncer doesn't know to be harmless`,
      detail: 'pnpm reads its settings from this file. These are not on git-bouncer\'s list of ones that only change layout: some choose the registry, allow dependencies to run install scripts (onlyBuiltDependencies), patch or replace packages (patchedDependencies, overrides), or pick the Node.js version pnpm downloads. Read them before running pnpm here.' })
  }
  for (const [file, evidence, target] of pnpmfileSettings) {
    const rel = typeof target === 'string' && target && !path.isAbsolute(target) && !target.split(/[\\/]/).includes('..') ? target : null
    const t = rel ? ((await readText(path.join(root, rel), MAX_CONFIG_BYTES)) ?? '') : ''
    findings.add({ id: 'PNPMFILE', severity: 'high', file, evidence: evidence.slice(0, 160),
      title: 'pnpm runs a JavaScript file from this repo on every install',
      detail: `A "pnpmfile" setting names the hook file pnpm loads whenever it installs, even with --ignore-scripts${rel && t ? ` (${rel.slice(0, 80)})` : ''}. Giving it another name than .pnpmfile.cjs has no ordinary reason. Run pnpm here only with --ignore-pnpmfile, after reading that file.` })
  }
  for (const bunfig of spellings('bunfig.toml')) {
    const raw = await readText(path.join(root, bunfig), MAX_CONFIG_BYTES, { findings, label: bunfig })
    if (raw === null) continue
    const text = unescapeForSearch(raw)
    // Any mention of preload: TOML has several ways to write the same key ("preload" =, test.preload =,
    // test = { preload = [...] }), and there is no harmless reason to mention it.
    if (/preload/i.test(text)) {
      findings.add({ id: 'BUNFIG-PRELOAD', severity: 'medium', file: bunfig, title: 'bunfig.toml preloads scripts',
        detail: '`preload` makes bun run these files before your code (and before tests).' })
    }
    // Any server named in the file must be the npm registry.
    const servers = []
    eachSourceToken(text, t => { if (!isRegistryUrl(t) && servers.length < 5) servers.push(t.slice(0, 80)) })
    if (servers.length) findings.add({ id: 'NPMRC-OVERRIDE', severity: 'high', file: bunfig, evidence: servers.join('; ').slice(0, 240),
      title: 'bunfig.toml points bun at a server other than the npm registry',
      detail: 'bun reads this file automatically in the project folder. A registry (or a scope\'s registry, proxy or certificate source) named here replaces the npm registry for downloads, and a token setting can send one of your environment variables to it.' })
    else if (/registry|scopes|\bcafile\b|\bca\b[ \t]*=|\$[A-Za-z_{]/i.test(text)) findings.add({ id: 'PM-CONFIG-SETTING', severity: 'medium', file: bunfig, evidence: (text.match(/[^\n]*(registry|scopes|cafile|\$[A-Za-z_{])[^\n]*/i) || [''])[0].trim().slice(0, 160),
      title: 'bunfig.toml changes where bun downloads from, or uses your environment variables',
      detail: 'bun reads this file automatically in the project folder. Read these settings before running bun here.' })
  }

  // 2. package.json scripts and direct dependencies. The root first, every spelling of the name (npm on
  //    macOS or Windows opens "Package.json" as package.json), then every other package.json up to five
  //    folders deep: workspaces, local file: dependencies, and separate projects like frontend/ that
  //    the README tells you to `cd` into and install. Their scripts run just the same.
  // Every manifest is read before any is judged: whether a script is "well known" depends on what the
  // other package.json files in the repo provide (a workspace's "bin" can shadow `husky` or `tsc`).
  let manifestUnread = false // a package.json npm can't read, or a manifest only another manager reads
  const unreadable = (file, title, detail) => {
    manifestUnread = true
    findings.add({ id: 'DEP-MANIFEST-UNREADABLE', severity: 'medium', file, title, detail })
  }
  const readManifest = async (rel, name) => {
    const label = rel ? `${rel}/${name}` : name
    const text = await readText(path.join(root, rel, name), MAX_CONFIG_BYTES, { findings, label })
    if (text === null) return null
    const { value, strict } = parseManifest(text)
    const usable = value && typeof value === 'object' && !Array.isArray(value)
    if (!strict || !usable) {
      unreadable(label, `${label} is not plain JSON`,
        usable ? 'npm can\'t read this file, but bun (and other tools that accept comments and trailing commas) can, and they run its install scripts. The scripts found by that lenient reading are listed; dependencies were not installed or verified in the sandbox. Treat the result as incomplete.'
          : 'No reading of this file as JSON worked, so its install scripts and dependencies were not checked. A package manager with a more forgiving reader may still act on it. Treat the result as incomplete.')
    }
    return usable ? value : null
  }
  const rootPkgs = []
  for (const name of spellings('package.json')) {
    const p = await readManifest('', name)
    if (p) rootPkgs.push([name, p])
  }
  const pkg = (rootPkgs.find(([n]) => n === 'package.json') ?? rootPkgs[0])?.[1] ?? null
  const directDeps = new Map() // name -> the package.json that asked for it
  const rootUrlSpecs = []
  const rootLocalDirs = new Set()
  const installedUrlSpecs = [] // URL and git specs in package.json files the root install covers (workspaces, file: deps, overrides)
  const projectSpecs = [] // per nested package.json: its URL specs and the local folders it installs
  const isWorkspace = workspaceMatcher(rootPkgs.map(([, p]) => p))
  const found = await findNpmProjects(root)
  const wsResults = await Promise.all(rootPkgs.map(([, p]) => workspaceDirs(root, p)))
  const wsListed = wsResults.flatMap(w => w.dirs).filter(isWorkspace)
  if (wsResults.some(w => w.capped)) found.capped = true
  for (const alt of found.altManifests) {
    unreadable(alt, `${alt} is a manifest git-bouncer does not read`,
      'pnpm reads package.yaml and package.json5 in place of package.json, and runs the install scripts they define. git-bouncer doesn\'t read these formats, so its scripts and dependencies were not checked. Treat the result as incomplete.')
  }
  const projectDirs = [...new Set([...found.projects, ...wsListed])].filter(Boolean)
  const nestedPkgs = [] // [rel, name, pkg]
  for (const rel of projectDirs) {
    for (const name of variantsOf(await readdir(path.join(root, rel)).catch(() => []), 'package.json')) {
      const p = await readManifest(rel, name)
      if (p) nestedPkgs.push([rel, name, p])
    }
  }
  // Programs the repo's own packages would put on the PATH of an install script (node_modules/.bin).
  const binCtx = { bins: new Set(), anyBinDir: false }
  for (const [, , p] of nestedPkgs) {
    if (typeof p.bin === 'string' && typeof p.name === 'string') binCtx.bins.add(p.name.split('/').pop())
    else if (p.bin && typeof p.bin === 'object') for (const k of Object.keys(p.bin)) binCtx.bins.add(k)
    if (p.directories && typeof p.directories === 'object' && p.directories.bin !== undefined) binCtx.anyBinDir = true
  }
  for (const [pkgName, p] of rootPkgs) {
    pm.kind = 'npm'
    const { deps, urlSpecs, localDirs } = await manifestFindings(root, '', pkgName, p, findings, '', binCtx)
    for (const d of deps) if (!directDeps.has(d)) directDeps.set(d, pkgName)
    for (const spec of urlSpecs) rootUrlSpecs.push(spec)
    for (const d of localDirs) rootLocalDirs.add(d)
  }
  const nested = [] // { rel, workspace, hasDeps }
  for (const [rel, name, p] of nestedPkgs) {
    const workspace = isWorkspace(rel)
    const { deps, urlSpecs, localDirs } = await manifestFindings(root, rel, name, p, findings, workspace ? 'workspace' : 'in', binCtx)
    for (const d of deps) if (!directDeps.has(d)) directDeps.set(d, `${rel}/${name}`)
    projectSpecs.push({ rel, urlSpecs, localDirs })
    nested.push({ rel, workspace, hasDeps: DEP_FIELDS.some(f => p[f] && typeof p[f] === 'object' && Object.keys(p[f]).length > 0) })
  }
  // Everything the root install covers: workspaces, the root's file: dependencies, and their file:
  // dependencies in turn (followed to the end). Their URL dependencies are fetched by that install too.
  const coveredDirs = new Set([...rootLocalDirs, ...nested.filter(n => n.workspace).map(n => n.rel)])
  for (let grew = true; grew;) {
    grew = false
    for (const p of projectSpecs) if (coveredDirs.has(p.rel)) for (const d of p.localDirs) if (!coveredDirs.has(d)) { coveredDirs.add(d); grew = true }
  }
  for (const p of projectSpecs) if (coveredDirs.has(p.rel)) for (const spec of p.urlSpecs) installedUrlSpecs.push(spec)
  if (found.capped) {
    findings.add({ id: 'DEP-NESTED-PROJECT', severity: 'medium', evidence: `first ${MAX_NESTED_PACKAGES} checked`,
      title: `More than ${MAX_NESTED_PACKAGES} package.json files, ${MAX_NESTED_DIRS} folders or ${MAX_WORKSPACE_GLOBS} workspace patterns (or a folder that couldn't be read): not every project was checked`,
      detail: `Install scripts are checked in up to ${MAX_NESTED_PACKAGES} package.json files, ${MAX_NESTED_DIRS} folders and ${MAX_WORKSPACE_GLOBS} workspace patterns (${MAX_WORKSPACE_DIRS} workspace folders). This repo has more, or a folder couldn't be read, so some projects were not looked at. Treat the result as incomplete.` })
  }

  // 3. Static lockfile review: the root's, then every nested npm lockfile (their install scripts run when
  //    you install that project).
  const rootLock = await lockfileChecks(root, findings)
  const { names, npmEntries } = rootLock
  for (const n of directDeps.keys()) names.add(n)
  const nestedEntries = [] // [folder, key, entry]
  for (const rel of [...new Set([...found.lockDirs, ...nested.map(n => n.rel)])]) {
    const lock = await lockfileChecks(root, findings, rel)
    for (const n of lock.names) names.add(n)
    for (const [key, e] of lock.npmEntries) nestedEntries.push([rel, key, e])
  }
  for (const f of ['yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb']) {
    if (spellings(f).length) { pm.kind = f.startsWith('yarn') ? 'yarn' : f.startsWith('pnpm') ? 'pnpm' : 'bun'; pm.lockfile = f; break }
  }
  // npmLock is what the sandbox's own npm will see (exact names only, it runs on Linux).
  const npmLock = spellings('npm-shrinkwrap.json').includes('npm-shrinkwrap.json') ? 'npm-shrinkwrap.json' : spellings('package-lock.json').includes('package-lock.json') ? 'package-lock.json' : null
  const anyNpmLock = spellings('npm-shrinkwrap.json').length ? 'npm-shrinkwrap.json' : spellings('package-lock.json').length ? 'package-lock.json' : null
  if (anyNpmLock) { pm.kind = 'npm'; pm.lockfile = anyNpmLock }
  // A file npm reads that exists only under another spelling: npm on your Mac or PC would read it, the
  // sandbox's npm on Linux would not, so an install here would verify a different tree than yours.
  const oddSpelling = ['package.json', 'package-lock.json', 'npm-shrinkwrap.json'].flatMap(n => (spellings(n).length && !spellings(n).includes(n) ? spellings(n) : []))

  // 4. Known-bad package names (IOC snapshot) and typosquats.
  for (const n of names) {
    const c = ioc.npm.get(n)
    if (c) findings.add({ id: 'IOC-MATCH', severity: 'critical', evidence: `npm package: ${n}`, title: `Depends on a package named in ${c.campaign} reporting`,
      detail: `Reported in public research (snapshot ${IOC_SNAPSHOT_DATE}): ${c.source}` })
  }
  for (const [n, file] of directDeps) {
    const like = typosquatOf(n)
    if (like) findings.add({ id: 'DEP-TYPOSQUAT', severity: 'medium', file, evidence: `${n} ≈ ${like}`,
      title: `"${n}" looks like a misspelling of "${like}"`,
      detail: 'Typosquatting packages copy a popular name with one letter changed and add malware. Check that this is really the package the author meant.' })
  }

  // 5. Install with scripts disabled, so npm verifies checksums without running anything. Every
  //    project with a package.json gets an npm-resolved tree to analyze; for npm projects without a
  //    lockfile it's also the exact tree the host will install.
  let lockEntries = npmEntries
  // Don't let the repo choose which servers the sandbox talks to: if anything the repo itself declares
  // would be downloaded from outside the registry (or GitHub, for git dependencies), npm isn't run at all.
  // The lockfile findings above already say why. This covers the repo's own manifest and lockfile only: in
  // a project without a lockfile, a registry package's own dependencies can still point elsewhere. Those
  // are reported after the install, from the lockfile npm generated (egress is allowed; see #21).
  // Git dependencies count too, GitHub's included: to "prepare" one, npm starts another npm inside the
  // clone, which reads the clone's own .npmrc (settings there choose the program npm runs as git), and
  // --ignore-scripts does not stop that.
  const offRegistryUrl = u => classifyResolved(u) !== null
  // Decided from the root's own manifest and lockfiles (not from the findings list, which caps how many
  // of each finding it keeps, and which also holds nested projects' findings).
  // "overrides" replace a package anywhere in the tree, so a URL or git spec there is fetched as well.
  let overridesUnchecked = false
  for (const [, p] of rootPkgs) {
    const stack = [p.overrides]
    let seen = 0
    while (stack.length) {
      const o = stack.pop()
      if (!o || typeof o !== 'object') continue
      const entries = Object.entries(o)
      if ((seen += entries.length) > 200_000) { overridesUnchecked = true; break }
      for (const [name, v] of entries) {
        if (v && typeof v === 'object') { stack.push(v); continue }
        if (typeof v === 'string' && isUrlSpec(v)) {
          installedUrlSpecs.push(v)
          findings.add({ id: 'DEP-SPEC-URL', severity: /^http:/i.test(v) ? 'high' : 'low', file: 'package.json', evidence: `overrides ${name}: ${v.slice(0, 150)}`,
            title: `"overrides" installs "${name.slice(0, 60)}" from a URL or git, not the registry`, detail: 'URL and git dependencies skip registry signatures and malware takedowns.' })
        }
      }
    }
  }
  const offRegistry = npmEntries.some(([, e]) => e && !e.link && (offRegistryUrl(e.resolved) || (specVersion(e) !== null && offRegistryUrl(specVersion(e))))) || rootLock.offRegistry ||
    rootUrlSpecs.length > 0 || installedUrlSpecs.length > 0 || overridesUnchecked
  if (overridesUnchecked && pkg && !skipInstall) {
    findings.add({ id: 'DEP-INSTALL-SKIPPED', severity: 'medium', file: 'package.json', title: 'Dependencies were not installed in the sandbox: "overrides" is too large to check',
      detail: 'package.json\'s "overrides" has more than 200,000 entries, so the scanner couldn\'t confirm none of them points at another server, and npm was not run. Treat the result as incomplete.' })
  }
  if (configLeft.length && pkg && !skipInstall) {
    findings.add({ id: 'DEP-INSTALL-SKIPPED', severity: 'medium', file: configLeft[0], evidence: configLeft.slice(0, 4).join(', '),
      title: 'Dependencies were not installed in the sandbox: the project\'s npm config could not be moved aside',
      detail: 'npm reads .npmrc from the project folder, and some settings in it (node-options, script-shell, git, scoped registries) work even with --ignore-scripts. The sandbox could not take it out of the way, so it did not run npm at all. Checksum and signature checks were skipped; install scripts were read from the lockfile where possible.' })
  } else if (offRegistry && pkg && !skipInstall) {
    findings.add({ id: 'DEP-INSTALL-SKIPPED', severity: 'medium', title: 'Dependencies were not installed in the sandbox',
      detail: 'Some packages would be downloaded from git repositories or from servers outside the npm registry (or a package brings its own lockfile, or the lockfile can be read two ways), so the sandbox did not run npm. Installing a git dependency makes npm run a second npm inside the clone, under that repository\'s own settings. Checksum and signature checks were skipped; install scripts were read from the lockfile where possible.' })
  } else if (oddSpelling.length && pkg && !skipInstall) {
    findings.add({ id: 'DEP-INSTALL-SKIPPED', severity: 'medium', evidence: oddSpelling.slice(0, 4).join(', '),
      title: `Dependencies were not installed in the sandbox: ${oddSpelling[0]} is spelled unusually`,
      detail: 'npm on macOS and Windows reads this file as if it had the usual name; the sandbox\'s npm runs on Linux, where it doesn\'t. Installing here would have verified a different dependency tree than the one your machine would install, so checksum and signature checks were skipped. Its scripts and lockfile entries were still read.' })
  }
  if (pkg && typeof pkg === 'object' && !skipInstall && !offRegistry && !oddSpelling.length && !configLeft.length && !manifestUnread) {
    // The environment outranks any project .npmrc, and every npm that npm itself starts inherits it. So the
    // settings that matter are pinned there as well as on the command line: no install scripts, the npm
    // registry, the real git, and no git dependencies at all (a registry package can depend on one).
    const npmEnv = cleanEnv({ npm_config_ignore_scripts: 'true', npm_config_registry: REGISTRY, npm_config_audit: 'false', npm_config_fund: 'false',
      npm_config_allow_git: 'none', npm_config_git: 'git', npm_config_strict_ssl: 'true' })
    const common = ['--ignore-scripts', '--allow-git=none', '--no-audit', '--no-fund', `--registry=${REGISTRY}`, '--loglevel=error']
    const args = npmLock ? ['ci', ...common] : ['install', ...common, '--package-lock=true']
    let r = await run(npmBin, args, { cwd: root, env: npmEnv, timeoutMs: 15 * 60 * 1000 })
    if (r.code !== 0 && /EBADPLATFORM|EBADDEVENGINES|EBADENGINE|notsup/i.test(r.stderr)) {
      // The repo says it only installs on another OS or toolchain; check the tree anyway.
      findings.add({ id: 'DEP-PLATFORM-RESTRICTED', severity: 'low', title: 'The project refuses to install on Linux',
        detail: 'Its package.json restricts the operating system or toolchain. The sandbox installed it anyway (with --force) to check the dependencies.' })
      r = await run(npmBin, [...args, '--force'], { cwd: root, env: npmEnv, timeoutMs: 15 * 60 * 1000 })
    }
    const err = r.stderr
    if (r.code === 0) {
      pm.installed = true
      if (!npmLock) {
        if (pm.kind === 'npm') { pm.lockfile = 'package-lock.json'; pm.generatedLockfile = true } else pm.analysisLockfile = true
        const gen = await readJson(path.join(root, 'package-lock.json'), MAX_LOCKFILE_BYTES)
        if (gen && gen.packages && typeof gen.packages === 'object') {
          lockEntries = Object.entries(gen.packages)
          // The repo's own manifest only names direct dependencies, and those were checked before npm ran.
          // Their dependencies can still come from anywhere a package's author chose; npm has downloaded
          // them by now, but they are reported here, from the lockfile npm wrote.
          const t = newTally()
          for (const [key, p] of lockEntries) if (key && p && typeof p === 'object') tallyNpmEntry(t, p.name || key.split('node_modules/').pop(), p)
          reportTally(findings, 'package-lock.json (generated in the sandbox)', t)
        }
      }
    } else if (/EINTEGRITY|integrity checksum failed|sha512-.* integrity/i.test(err)) {
      findings.add({ id: 'DEP-INTEGRITY-MISMATCH', severity: 'critical', file: pm.lockfile, evidence: (err.match(/[^\n]*(EINTEGRITY|integrity)[^\n]*/i) || [''])[0].slice(0, 240),
        title: 'A downloaded package does not match its checksum in the lockfile',
        detail: 'The lockfile says a package should have one hash and the registry served a different one. Either the lockfile was tampered with or the package was swapped. Do not install this.' })
    } else if (/can only install packages when your package\.json and package-lock\.json|are in sync/i.test(err)) {
      findings.add({ id: 'LOCK-OUT-OF-SYNC', severity: 'medium', file: pm.lockfile, title: 'package.json and package-lock.json disagree',
        detail: 'npm ci refuses to install when the lockfile doesn\'t match package.json, so the exact tree couldn\'t be verified. A lockfile edited by hand can hide a swapped dependency.' })
    } else {
      findings.add({ id: 'DEP-INSTALL-FAILED', severity: 'medium', evidence: err.trim().split('\n').slice(-2).join(' ').slice(0, 240),
        title: r.timedOut ? 'Dependency install timed out in the sandbox' : 'Dependencies could not be installed in the sandbox',
        detail: 'Checksum and signature checks need the dependency tree, so those checks are incomplete. Install scripts were still read from the lockfile where possible.' })
    }
  }

  // 5b. Nested projects that the root install doesn't cover (not a workspace, not a file: dependency in
  //     the root lockfile) were not installed here, so nothing verified what their install would download.
  // "Covered by the root install" comes from package.json (workspaces, file: dependencies) and from the
  // lockfile npm generated here, never from the repo's own lockfile: a key naming the folder is just text.
  const installedWithRoot = new Set(pm.generatedLockfile || pm.analysisLockfile ? lockEntries.map(([k]) => k).filter(k => k && !k.split('/').includes('node_modules')) : [])
  for (const d of coveredDirs) installedWithRoot.add(d)
  const unverified = [...new Set(nested.filter(n => !n.workspace && !installedWithRoot.has(n.rel) && (n.hasDeps || found.lockDirs.includes(n.rel))).map(n => n.rel))]
  if (unverified.length) {
    findings.add({ id: 'DEP-NESTED-PROJECT', severity: 'medium', file: `${unverified[0]}/package.json`, evidence: unverified.slice(0, 12).join(', ').slice(0, 240),
      title: `${unverified.length} nested npm project(s) were not installed or verified in the sandbox: ${unverified.slice(0, 3).join(', ')}${unverified.length > 3 ? ', ...' : ''}`,
      detail: `Projects in sub-folders (${unverified.slice(0, 20).join(', ')}${unverified.length > 20 ? ', ...' : ''}) are installed separately, with \`cd <folder> && npm install\`. Their package.json scripts and lockfiles were checked, and install scripts listed in their lockfiles are reported, but their dependencies were not downloaded here, so checksums and registry signatures were not verified. Review them, or run npm install there with --ignore-scripts.` })
  }

  if (pm.installed) {
    // 6a. Registry signatures and provenance attestations.
    const sig = await run(npmBin, ['audit', 'signatures', '--json', `--registry=${REGISTRY}`], { cwd: root, env: cleanEnv({ npm_config_registry: REGISTRY }), timeoutMs: 5 * 60 * 1000 })
    let sigData = null
    if (!sig.truncated && !sig.timedOut) { try { sigData = JSON.parse(sig.stdout) } catch { /* handled below */ } }
    // Only a complete answer in the expected shape counts. Cut-off output, an error object or anything
    // else means the signatures were not checked, whatever npm's exit code was.
    const answered = sigData && typeof sigData === 'object' && !Array.isArray(sigData) && !sigData.error && Array.isArray(sigData.invalid)
    if (answered && sigData.invalid.length) {
      findings.add({ id: 'DEP-SIGNATURE-INVALID', severity: 'critical', evidence: sigData.invalid.slice(0, 5).map(p => `${p?.name}@${p?.version}`).join(', '),
        title: `${sigData.invalid.length} package(s) have an invalid registry signature`,
        detail: 'The npm registry signs every package. An invalid signature means what you downloaded is not what the registry published.' })
    } else if (!answered && !/no (installed )?dependencies to audit/i.test(`${sig.stderr}\n${typeof sigData?.error?.summary === 'string' ? sigData.error.summary : ''}`)) {
      const why = sig.timedOut ? 'timed out' : sig.truncated ? 'its output was too large' : sigData?.error ? String(sigData.error.summary ?? sigData.error.code ?? 'npm reported an error') : (sig.stderr.trim().split('\n').pop() || 'unexpected output')
      findings.add({ id: 'DEP-SIGNATURES-UNCHECKED', severity: 'low', title: 'Registry signatures could not be checked', evidence: why.slice(0, 200),
        detail: '`npm audit signatures` did not give a complete answer, so nothing confirmed the installed packages are the ones the registry published. Treat the result as incomplete.' })
    } else if (answered && Array.isArray(sigData.missing) && sigData.missing.length) {
      findings.add({ id: 'DEP-SIGNATURES-UNCHECKED', severity: 'low', title: `${sigData.missing.length} package(s) have no registry signature`, evidence: sigData.missing.slice(0, 5).map(p => `${p?.name}@${p?.version}`).join(', ').slice(0, 200),
        detail: 'The npm registry signs every package it serves. For these, `npm audit signatures` found no signature to check, so nothing confirmed they are what the registry published. Treat the result as incomplete.' })
    }
  }

  // 6b. Every dependency install script npm would run. The script text comes from each package's own
  //     package.json, and every package folder on disk under node_modules is read (installed in the
  //     sandbox, or committed), found by listing folders. A lockfile is just a file in the repo: an entry
  //     that leaves out hasInstallScript, an old lockfile npm converts while installing, a package name a
  //     key check would reject, or a package bundled inside another must not hide a real install script.
  //     Lockfile entries that aren't on disk (other platforms, nested projects) fall back to the
  //     lockfile's hasInstallScript flag. Nested projects' lockfiles count too: their install scripts run
  //     when you install that project.
  const known = []
  const lockByKey = new Map(lockEntries.filter(([k, e]) => k && e && typeof e === 'object').map(([k, e]) => [k, e]))
  const scriptFinding = ({ base, name, version, cmd, gyp, entry, note, installedName }) => {
    const gypText = gyp !== null && gyp !== undefined ? 'node-gyp rebuild (implicit, from binding.gyp)' : ''
    const shown = [cmd, gypText].filter(Boolean).join(' ; ')
    const dangerous = DOWNLOAD_EXEC.test(cmd) || (typeof gyp === 'string' && /<!@?\(/.test(gyp))
    // The well-known list only applies to that exact package from the registry: its own tarball URL, and
    // (when installed) a package.json that names it. A lock key called "esbuild" is not enough.
    const tarball = registryTarball(entry?.resolved)
    const fromRegistry = tarball !== null && tarball.host === 'registry.npmjs.org' && tarball.name === name
    const sameName = installedName === undefined || installedName === name
    if (KNOWN_INSTALL_SCRIPTS.has(name) && fromRegistry && sameName && entry?.hasInstallScript === true && !dangerous && !note) { known.push(`${name}@${version}`); return }
    findings.add({
      id: dangerous ? 'DEP-INSTALL-SCRIPT-DANGEROUS' : 'DEP-INSTALL-SCRIPT',
      severity: dangerous ? 'high' : 'medium',
      evidence: `${name}@${version ?? '?'} ${shown || '(script not readable: package not installed in the sandbox)'}${note ? ` (${note})` : ''}`.slice(0, 240),
      title: `Dependency "${name}" runs a script on install${base ? ` (in ${base})` : ''}`,
      detail: dangerous
        ? 'This dependency downloads or decodes something and runs it during install. Malicious packages almost always work this way.'
        : 'Install scripts run with your user\'s full permissions. This one isn\'t on the list of well-known native packages from the npm registry; read it before installing with scripts enabled.',
    })
  }
  const implicitGyp = dpkg => {
    const s = dpkg && typeof dpkg.scripts === 'object' && dpkg.scripts ? dpkg.scripts : {}
    return !s.install && !s.preinstall // npm's own test: an empty install script still means node-gyp
  }
  const scriptsOf = dpkg => {
    const s = dpkg && typeof dpkg.scripts === 'object' && dpkg.scripts ? dpkg.scripts : null
    return s ? DEP_LIFECYCLE.filter(k => typeof s[k] === 'string').map(k => `${k}: ${s[k]}`).join(' ; ') : ''
  }

  const disk = await installedPackages(root, ['node_modules', ...nested.filter(n => n.workspace).map(n => `${n.rel}/node_modules`),
    ...[...coveredDirs].filter(d => d && d !== '.' && !d.startsWith('../')).map(d => `${d}/node_modules`)])
  if (disk.incomplete) {
    findings.add({ id: 'SCAN-UNREADABLE', severity: 'medium', evidence: disk.incomplete.slice(0, 200),
      title: 'Not every installed package could be checked for install scripts',
      detail: 'The scanner reads the package.json of every package under node_modules to find what npm would run. Some could not be listed. Treat the result as incomplete.' })
  }
  const onDisk = new Set()
  const unreadableManifests = []
  for (const rel of disk.dirs) {
    onDisk.add(rel)
    const label = `${rel}/package.json`
    const dpkg = await readJson(path.join(root, label), MAX_CONFIG_BYTES, { findings, label }) // too large: reported as a gap
    if (dpkg === null) { // no package.json (not a package), or one that couldn't be read
      if (await stat(path.join(root, label)).then(() => true, () => false)) unreadableManifests.push(label)
      continue
    }
    const entry = lockByKey.get(rel) ?? null
    const name = String(entry?.name || rel.split('node_modules/').pop())
    if (!dpkg || typeof dpkg !== 'object') {
      findings.add({ id: 'DEP-INSTALL-SCRIPT', severity: 'medium', file: label, evidence: name.slice(0, 120),
        title: `Dependency "${name.slice(0, 80)}" has a package.json that is not valid JSON`,
        detail: 'npm reads this file to decide what to run on install; the scanner couldn\'t, so its install scripts were not checked. Read it before installing with scripts enabled.' })
      continue
    }
    const cmd = scriptsOf(dpkg)
    // npm runs `node-gyp rebuild` for a binding.gyp whenever there is no install or preinstall script, even
    // next to a postinstall one.
    const gyp = implicitGyp(dpkg) ? await readText(path.join(root, rel, 'binding.gyp'), MAX_CONFIG_BYTES, { findings, label: `${rel}/binding.gyp` }) : null
    if (!cmd && gyp === null) continue // really has no install script
    const note = !entry ? (lockByKey.size ? 'not in the lockfile' : null) : entry.hasInstallScript === true ? null : 'not marked in the lockfile'
    scriptFinding({ base: '', name, version: dpkg.version ?? entry?.version, cmd, gyp, entry, note, installedName: dpkg.name })
  }
  if (unreadableManifests.length) {
    findings.add({ id: 'SCAN-UNREADABLE', severity: 'medium', file: unreadableManifests[0], evidence: unreadableManifests.slice(0, 5).join(', ').slice(0, 240),
      title: `${unreadableManifests.length} installed package.json file(s) could not be read`,
      detail: 'npm reads these to decide which install scripts to run; the scanner couldn\'t, so they were not checked. Treat the result as incomplete.' })
  }
  // Packages npm left out of the sandbox's install (other operating systems or CPUs: @esbuild/darwin-arm64
  // and the like) have no package.json here. Your machine would install them, so their install scripts
  // are asked of the npm registry (which records hasInstallScript for every version it publishes) rather
  // than taken from the lockfile's own flag. Anything the registry can't answer is a coverage gap.
  // Every entry npm would install that isn't on disk is asked about, by the name and version in its tarball
  // URL when it has one (that is what npm downloads, whatever the entry's own "name" and "version" say).
  const askRegistry = pm.installed
    ? lockEntries.filter(([k, e]) => k && e && typeof e === 'object' && !e.link && !onDisk.has(k) && k.split('/').includes('node_modules') && e.hasInstallScript !== true)
    : []
  // Nested projects' lockfiles as well (their packages are never installed here): the lockfile's own
  // hasInstallScript flag is the repo's word, the registry's is not.
  const askNested = skipInstall ? [] : nestedEntries.filter(([, k, e]) => k && e && typeof e === 'object' && !e.link && k.split('/').includes('node_modules') && e.hasInstallScript !== true)
  const nestedByKey = new Map(askNested.map(([base, k, e]) => [`${base}\u0000${k}`, [base, k, e]]))
  const registryScripts = await registryInstallScripts([...askRegistry.map(([k, e]) => ({ key: k, ...registryCoordinates(k, e) })),
    ...askNested.map(([base, k, e]) => ({ key: `${base}\u0000${k}`, ...registryCoordinates(k, e) }))], registryFetch)
  if (registryScripts.unchecked.length) {
    findings.add({ id: 'DEP-SCRIPTS-UNCHECKED', severity: 'medium', evidence: registryScripts.unchecked.slice(0, 6).join(', ').slice(0, 240),
      title: `Install scripts of ${registryScripts.unchecked.length} package(s) the sandbox didn't install could not be checked`,
      detail: 'npm skipped these here (usually because they are for another operating system or CPU), but your machine may install them. The npm registry could not be asked whether they have install scripts. Treat the result as incomplete.' })
  }
  for (const key of registryScripts.withScripts) {
    if (nestedByKey.has(key)) {
      const [base, k, e] = nestedByKey.get(key)
      scriptFinding({ base, name: e.name || k.split('node_modules/').pop(), version: e.version, cmd: '', gyp: null, entry: e, note: 'not marked in the lockfile; the npm registry says it has an install script' })
      continue
    }
    const e = lockByKey.get(key)
    scriptFinding({ base: '', name: e.name || key.split('node_modules/').pop(), version: e.version, cmd: '', gyp: null, entry: e, note: 'not marked in the lockfile; the npm registry says it has an install script' })
  }
  for (const [base, key, entry] of [...lockEntries.map(([k, e]) => ['', k, e]), ...nestedEntries]) {
    if (!key || !entry || typeof entry !== 'object' || entry.link) continue
    if (!base && onDisk.has(key)) continue // read from disk above
    const name = String(entry.name || key.split('node_modules/').pop())
    // Nested projects aren't installed here, but their node_modules may be committed.
    const dpkg = base && /^[\w@./-]+$/.test(key) && !key.includes('..') && key.split('/').includes('node_modules') ? await readJson(path.join(root, base, key, 'package.json')) : null
    const cmd = scriptsOf(dpkg)
    const gyp = dpkg && implicitGyp(dpkg) ? await readText(path.join(root, base, key, 'binding.gyp')) : null
    if (entry.hasInstallScript !== true && !cmd && gyp === null) continue
    scriptFinding({ base, name, version: entry.version, cmd, gyp, entry, note: entry.hasInstallScript === true ? null : 'not marked in the lockfile' })
  }
  if (known.length) findings.add({ id: 'DEP-INSTALL-SCRIPT-KNOWN', severity: 'info', evidence: known.slice(0, 8).join(', '),
    title: `${known.length} well-known package(s) with install scripts`, detail: 'Packages like esbuild and sharp download prebuilt binaries on install. Expected.' })

  // 7. OSV: known-malicious packages and known vulnerabilities, for every ecosystem's lockfile.
  const search = await findLockfiles(root)
  let lockfiles = search.files
  if (search.incomplete) {
    findings.add({ id: 'DEP-OSV-PARTIAL', severity: 'medium', evidence: search.incomplete.slice(0, 200),
      title: 'Not every folder was searched for lockfiles',
      detail: `The search for lockfiles and manifests stopped early (${search.incomplete}), so some may not have been checked against OSV for known malware. Treat the result as incomplete.` })
  }
  // The npm-resolved analysis tree is only useful to OSV when the project's own lockfile can't be read.
  if (pm.analysisLockfile && pm.kind !== 'bun') lockfiles = lockfiles.filter(l => l !== 'package-lock.json')
  // .NET (1.1.0): the NuGet packages dotnet.js resolved, as a lockfile outside the repo. First, so the
  // lockfile cap never drops it.
  lockfiles = [...extraLockfiles, ...lockfiles]
  // Python requirements files, read the way pip reads them; files they include are checked (and sent to
  // OSV) as well. Then the index settings of the other Python tools, and the few config files of other
  // ecosystems that choose programs or servers.
  const included = await requirementsChecks(root, search.other.requirements, findings)
  lockfiles = [...lockfiles, ...included.filter(f => !lockfiles.includes(f))]
  await pythonConfigChecks(root, search.other.python, findings)
  await otherEcosystemChecks(root, search.other, findings)
  if (search.other.unsupported.length || search.other.truncated) {
    findings.add({ id: 'DEP-OSV-PARTIAL', severity: 'medium', file: search.other.unsupported[0], evidence: search.other.unsupported.slice(0, 6).join(', ').slice(0, 240),
      title: search.other.unsupported.length ? `${search.other.unsupported.length} lockfile(s) of a kind git-bouncer can't check` : 'More dependency files than were checked',
      detail: 'These lockfiles pin packages, but neither git-bouncer nor the known-malware lookup has a reader for their format (or there were more files than are read), so what they pin was not checked. Treat the result as incomplete.' })
  }
  pm.osv = await osvChecks(root, lockfiles, findings, { osvBin, osvConfig, required: new Set(extraLockfiles) })
  if (!pm.osv.ran && pkg && !skipInstall && lockfiles.length === 0) {
    findings.add({ id: 'DEP-OSV-UNAVAILABLE', severity: 'medium', title: 'Known-malware check had nothing to check',
      detail: 'No lockfile could be read or generated, so dependencies were not checked against the known-malware database.' })
  }
  return pm
}
