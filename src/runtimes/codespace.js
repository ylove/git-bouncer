// GitHub Codespaces sandbox runtime: a throwaway cloud VM, for people without Docker or Podman.
//
// Where the Codespace is created FROM matters as much as the Codespace itself. Creating it from the
// suspect repo would run that repo's devcontainer.json (postCreateCommand and friends) at creation
// time, with a GitHub token in the environment. So it is created from git-bouncer's own repo, using
// .devcontainer/sandbox/devcontainer.json (a pinned image with no lifecycle commands), and only when that
// file on GitHub is byte for byte the one this version was released with (DEVCONTAINER_SHA256). That config
// adds Docker to the Codespace (the docker-in-docker feature), and the Codespace is deleted afterwards.
// Codespaces left behind by a crashed or interrupted run are swept on the next run.
//
// The scanner runs in the same hardened sandbox container as with a local Docker or Podman, built inside the
// Codespace from git-bouncer's own sandbox folder (copied in over ssh as base64) and driven by the same code
// (container.js), whose engine commands are sent over this module's hardened ssh session (dockerOverSsh).
// The Codespace's own GitHub token stays outside that container: no mounts, no environment. As defence in
// depth, setup also locks the token away from the Codespace's user and takes sudo away (lockdownScript), and
// that is checked again after the scan and before anything is read back. THREAT_MODEL.md (T9) has the details.
//
// Cost: it uses your account's Codespaces allowance (personal accounts get a free monthly quota).

import { createHash, randomBytes } from 'node:crypto'
import { readdir, readFile } from 'node:fs/promises'
import path from 'node:path'
import { run, which } from '../proc.js'
import { SANDBOX_DIR, createContainerRuntime } from './container.js'

const clip = s => String(s || '').trim().split('\n').pop().slice(0, 120)

export const SANDBOX_REPO = 'ylove/git-bouncer'
export const DEVCONTAINER = '.devcontainer/sandbox/devcontainer.json'
// SHA-256 of DEVCONTAINER as released with this version (a unit test keeps it equal to the file). The file
// on GitHub is checked against it before every Codespace is created, so a change to the repo's branch can't
// change the sandbox of versions already installed.
export const DEVCONTAINER_SHA256 = 'd5d2b5b81e5e428d115cbea7d8607490dd805fb8e5326361dcdc628808047ec3'

/**
 * A branch of git-bouncer's own repo that BOUNCER_CODESPACE_BRANCH may name (for maintainers testing a PR's
 * sandbox config): a plain branch name, not a ref path, a commit ID or anything with .. in it.
 */
export function validBranch(b) {
  return typeof b === 'string' && /^[A-Za-z0-9._/-]{1,100}$/.test(b) && !/^[-/]|\/$|\.\.|\/\/|\.lock$|^refs\/|^[0-9a-f]{40}$/i.test(b)
}

/** Quote one argument for a POSIX shell. Every value passed over ssh goes through this. */
export function shQuote(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`
}

/**
 * A shell script that writes git-bouncer's sandbox folder (Dockerfile, scanner, osv-scanner config) into
 * $HOME/bouncer/sandbox, each file as base64, to be fed to `sh -s` over ssh. (`gh codespace cp` needs scp in
 * the Codespace, which a small image doesn't have.) The files are git-bouncer's own, from the installed
 * package, the same ones a local sandbox image is built from; names are quoted, contents are base64 only.
 */
export async function sandboxCopyScript(dir = SANDBOX_DIR) {
  const dest = '"$HOME/bouncer/sandbox/"'
  const lines = ['set -eu', 'rm -rf "$HOME/bouncer/sandbox"', 'mkdir -p "$HOME/bouncer/sandbox"']
  const entries = await readdir(dir, { recursive: true, withFileTypes: true })
  const files = entries.filter(e => e.isFile()).map(e => path.relative(dir, path.join(e.parentPath ?? e.path, e.name)).split(path.sep).join('/')).sort()
  for (const rel of files) {
    if (!/^[A-Za-z0-9._/-]+$/.test(rel) || rel.split('/').includes('..')) throw new Error(`unexpected sandbox file name: ${rel}`)
    const data = (await readFile(path.join(dir, rel))).toString('base64')
    lines.push(`mkdir -p ${dest}${shQuote(path.posix.dirname(rel))}`)
    lines.push(`base64 -d > ${dest}${shQuote(rel)} <<'BOUNCER_EOF'`)
    for (let i = 0; i < data.length; i += 76) lines.push(data.slice(i, i + 76))
    lines.push('BOUNCER_EOF')
  }
  return `${lines.join('\n')}\n`
}

/**
 * Runs a container engine command in the Codespace: `docker` plus each argument quoted for the remote shell,
 * over the same hardened ssh session as everything else (createContainerRuntime's `exec`). The local
 * environment container.js hands over is dropped: nothing from this machine goes to the Codespace.
 */
export const dockerOverSsh = ssh => async (bin, args, { env, ...o } = {}) => ssh(['docker', ...args].map(shQuote).join(' '), o)

// The Codespace's own credentials (THREAT_MODEL T9). Codespaces gives every Codespace a GitHub token for the
// repo it was created from, and writes it, with any Codespaces secrets the user granted that repo, into files
// under CODESPACES_DIR that the Codespace's default user can read (and has passwordless sudo to read anyway).
// For someone who can't push to that repo, the token can also have GitHub create (or link) a fork of it under
// their account, with write access to that fork. The scanner runs in the sandbox container, which sees none of
// this. As defence in depth, the Codespace's user loses it too before the scan (lockStepScript): those files
// are emptied, /workspaces (the Codespace's config and the dev container files a rebuild reads) goes to root
// read-only, CODESPACES_DIR (the agent's socket included) is closed, sudo is taken away, and all of it is
// checked. The user keeps Docker (its group is root-equivalent in this VM), which drives the sandbox container.
export const CODESPACES_DIR = '/workspaces/.codespaces'
export const TOKEN_FILES = Object.freeze(['shared/.env', 'shared/.env-secrets', 'shared/.user-secrets.json', 'shared/user-secrets-envs.json', '.persistedshare/.docker/config.json'])
/** Exit code of a setup or check whose lockdown is not in place. */
export const LOCKDOWN_FAILED = 97
export const LOCKDOWN_OK = 'BOUNCER-LOCKDOWN-OK'
export const LOCKDOWN_LOST = 'the Codespace\'s own GitHub token or sudo was no longer locked away from the scanner'

/**
 * Finds the files under `root` that this process can read and that hold a GitHub token, as written or
 * base64-encoded (a Docker config stores it that way). mode 'empty' also empties them. In mode 'check' a
 * readable file that is too large to read counts as holding one. It runs inside the Codespace as `node -e`
 * (sweepJs), so it is self-contained: no imports, nothing from this module.
 * @param {'check'|'empty'} mode
 * @param {string} root
 * @returns {string[]} the files found
 */
export function tokenSweep(mode, root) {
  const fs = process.getBuiltinModule('node:fs')
  const path = process.getBuiltinModule('node:path')
  const TOKEN = /gh[oprsu]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}/
  const holdsToken = text => TOKEN.test(text) || [...text.matchAll(/[A-Za-z0-9+/]{28,}={0,2}/g)].some(m => TOKEN.test(Buffer.from(m[0], 'base64').toString('latin1')))
  const found = []
  const walk = dir => {
    let entries
    try { entries = fs.readdirSync(dir, { withFileTypes: true }) } catch { return }
    for (const e of entries) {
      const f = path.join(dir, e.name)
      if (e.isDirectory()) { walk(f); continue }
      if (!e.isFile()) continue // symlinks are not followed
      let fd
      try { fd = fs.openSync(f, 'r') } catch { continue } // not readable here: nothing to find
      try {
        if (fs.fstatSync(fd).size > 64 * 1024 * 1024) { if (mode === 'check') found.push(f); continue }
        if (holdsToken(fs.readFileSync(fd).toString('latin1'))) found.push(f)
      } catch { if (mode === 'check') found.push(f) } finally { fs.closeSync(fd) }
    }
  }
  walk(root)
  if (mode === 'empty') for (const f of found) fs.truncateSync(f)
  return found
}

/** tokenSweep as a `node -e` program: `empty` prints how many files it emptied; `check` exits 3 if it found any. */
export const sweepJs = () => `const found = (${tokenSweep})(process.argv[1], process.argv[2]); if (process.argv[1] === 'empty') console.log('emptied ' + found.length); else if (found.length) { console.error('readable files holding a GitHub token: ' + found.length); process.exit(3) }`

/**
 * Checks, as the scanner's user, that the lockdown is in place: sudo doesn't work, no file under `root` it can
 * read holds a GitHub token, and the credential files are unreadable or empty. Exits LOCKDOWN_FAILED otherwise,
 * and prints LOCKDOWN_OK when all is well. Run at the end of setup, after the scan and before every readFile.
 */
export function lockCheckScript({ root = CODESPACES_DIR } = {}) {
  const fail = why => `{ echo ${shQuote(`git-bouncer: ${why}`)} >&2; exit ${LOCKDOWN_FAILED}; }`
  return [
    `if sudo -n true 2>/dev/null; then ${fail('sudo still works in the Codespace')}; fi`,
    `if ! env -i PATH="$PATH" HOME="$HOME" LANG=C.UTF-8 node -e ${shQuote(sweepJs())} check ${shQuote(root)}; then ${fail('a GitHub token in the Codespace is readable by the scanner')}; fi`,
    `for f in ${TOKEN_FILES.map(f => shQuote(`${root}/${f}`)).join(' ')}; do`,
    `  if [ -r "$f" ] && [ -s "$f" ]; then ${fail('a Codespace credential file is readable by the scanner')}; fi`,
    'done',
    `echo ${LOCKDOWN_OK}`,
  ].join('\n')
}

/**
 * The lockdown, run by the Codespace's default user while it still has sudo (nothing from the scanned repo has
 * run yet): everything that needs root first, taking sudo away last, then the check.
 */
export function lockdownScript({ root = CODESPACES_DIR } = {}) {
  return [
    `for f in ${TOKEN_FILES.map(f => shQuote(`${root}/${f}`)).join(' ')}; do`,
    '  if sudo -n test -e "$f"; then sudo -n truncate -s 0 -- "$f"; fi',
    'done',
    `sudo -n "$(command -v node)" -e ${shQuote(sweepJs())} empty ${shQuote(root)} >/dev/null`,
    'sudo -n chown -R root:root /workspaces',
    'sudo -n chmod -R go-w /workspaces',
    `sudo -n chmod 0700 ${shQuote(root)}`,
    // sudo loses its setuid bit, so no sudoers rule (a file, a group) can still give anyone root.
    'sudo -n chmod 0755 "$(command -v sudo)"',
    lockCheckScript({ root }),
  ].join('\n')
}

/** How long setup waits for the Codespace's Docker (started with it by the docker-in-docker feature). */
export const DOCKER_WAIT_SECONDS = 180
/** How long the lockdown waits for Codespaces to finish configuring the Codespace. */
export const CONFIGURED_WAIT_SECONDS = 300
const HOME_LINE = /^BOUNCER-HOME=(\/[A-Za-z0-9._/-]{1,200})$/m

/**
 * The first commands run inside the Codespace, all constants: a clean folder for git-bouncer, a wait for
 * Docker, and the home folder printed for the build context (BOUNCER-HOME=...).
 */
export function setupScript() {
  return [
    'set -eu',
    'rm -rf "$HOME/bouncer" && mkdir -p "$HOME/bouncer"',
    'i=0',
    `until docker version --format '{{.Server.Version}}' >/dev/null 2>&1; do i=$((i + 2)); if [ "$i" -gt ${DOCKER_WAIT_SECONDS} ]; then echo 'Docker did not start in the Codespace' >&2; exit 1; fi; sleep 2; done`,
    'printf "BOUNCER-HOME=%s\\n" "$HOME"',
  ].join('\n')
}

/**
 * The lockdown step, after the image is built and before the sandbox container starts. Codespaces goes on
 * configuring a Codespace for a while after it reports it Available, and in that time it rewrites the
 * credential files and the ownership of /workspaces; so this first waits until Codespaces says it is done
 * (the line it logs, and the file it leaves), then locks down. Docker keeps working afterwards: it is driven
 * through its socket's group, not sudo.
 */
export function lockStepScript({ root = CODESPACES_DIR } = {}) {
  const done = `grep -qs 'Finished configuring codespace' ${shQuote(`${root}/.persistedshare/creation.log`)} && [ -e ${shQuote(`${root}/shared/.environmentConfigurationCompleted`)} ]`
  return [
    'set -eu',
    'i=0',
    `until ${done}; do i=$((i + 2)); if [ "$i" -gt ${CONFIGURED_WAIT_SECONDS} ]; then echo 'Codespaces did not finish setting up the Codespace' >&2; exit 1; fi; sleep 2; done`,
    lockdownScript({ root }),
  ].join('\n')
}

// Every run's Codespace is named DISPLAY_NAME plus a random run ID, so an interrupted run can find (and
// delete) its own Codespace even before `gh codespace create` has said its name.
export const DISPLAY_NAME = 'git-bouncer sandbox'
export const runDisplayName = () => `${DISPLAY_NAME} ${randomBytes(4).toString('hex')}`

export function createArgs({ branch = 'main', machine = 'basicLinux32gb', displayName = DISPLAY_NAME } = {}) {
  return ['codespace', 'create', '--repo', SANDBOX_REPO, '--branch', branch, '--devcontainer-path', DEVCONTAINER,
    ...(machine ? ['--machine', machine] : []), '--idle-timeout', '10m', '--retention-period', '1h',
    '--display-name', displayName, '--default-permissions']
}

// ssh options for every session: no agent, X11 or port forwarding and no local commands, whatever the
// user's ~/.ssh/config says (gh runs the system ssh, which reads it). A forwarded agent would put the
// user's SSH keys within reach of anything in the VM.
// SetEnv: ssh uses the first SetEnv it reads, and the command line is read first, so naming one harmless
// variable here means a SetEnv in ~/.ssh/config sends nothing into the VM.
// SendEnv can't be cleared the same way (a "-NAME" pattern only removes names already read, and the
// config files are read after the command line). What it sends comes from the user's own environment and
// config; the scanner starts with `env -i`, so nothing sent this way reaches it.
export const SSH_OPTIONS = ['-a', '-x', '-T', '-o', 'ClearAllForwardings=yes', '-o', 'PermitLocalCommand=no', '-o', 'SetEnv=GIT_BOUNCER=1']

/**
 * Every gh call talks to github.com, whatever GH_HOST or a GitHub Enterprise login says (as the ID
 * check's gh calls do): `gh api` and `gh auth status` get --hostname, and the rest read GH_HOST.
 */
export function pinnedToGitHub(args, env = process.env) {
  const hostFlag = args[0] === 'api' || (args[0] === 'auth' && args[1] === 'status')
  return { args: hostFlag ? [...args, '--hostname', 'github.com'] : args, env: { ...env, GH_HOST: 'github.com' } }
}

/**
 * @param {{exec?: typeof run, onLog?: (s: string) => void, branch?: string}} [opts]
 *   exec: replaces running `gh` (tests); with the real one, gh is found on trusted PATH folders only
 */
export function createCodespaceRuntime({ exec = run, onLog = () => {}, branch = process.env.BOUNCER_CODESPACE_BRANCH || 'main', startTimeoutMs = 10 * 60_000, pollMs = 10_000, sleep = ms => new Promise(r => setTimeout(r, ms)), now = Date.now } = {}) {
  // BOUNCER_CODESPACE_BRANCH lets maintainers test a PR's sandbox config; it can only pick a branch of
  // git-bouncer's own repo, and the config there must still match DEVCONTAINER_SHA256. A bad value makes
  // this runtime unavailable (with the reason), never a crash of the whole command.
  const branchProblem = validBranch(branch) ? null : `BOUNCER_CODESPACE_BRANCH is not a plain branch name (${String(branch).slice(0, 40)})`
  // The real gh is looked up the way git and npm are (never from the current folder, which may be the
  // repo being checked: on Windows that folder is searched before PATH).
  let ghBin = exec === run ? undefined : 'gh'
  const gh = async (args, o = {}) => {
    ghBin ??= (await which('gh', process.env, { exts: ['.EXE', '.COM'] })) ?? null // never a .cmd/.bat shim
    if (!ghBin) return { code: -1, stdout: '', stderr: 'gh not found', error: Object.assign(new Error('gh not found'), { code: 'ENOENT' }) }
    const pinned = pinnedToGitHub(args)
    return exec(ghBin, pinned.args, { timeoutMs: 10 * 60_000, env: pinned.env, ...o })
  }
  const ssh = (name, command, o) => gh(['codespace', 'ssh', '--codespace', name, '--', ...SSH_OPTIONS, command], o)
  /**
   * The hardened sandbox container runtime (container.js, Docker), driving the Docker inside that Codespace.
   * `home` is only needed to build: the image is built from the copy of the sandbox folder there.
   */
  const inside = (name, home = null) => createContainerRuntime('docker', {
    exec: dockerOverSsh((command, o) => ssh(name, command, o)),
    // Codespaces keeps the Docker client's config in the folder the lockdown closes: from then on the client
    // says it can't read it (and needs nothing from it). Not worth showing.
    onLog: s => {
      const kept = String(s).split('\n').filter(l => !/^WARNING: Error loading config file: .*permission denied\s*$/.test(l)).join('\n')
      if (kept.trim()) onLog(kept)
    },
    buildContext: home ? `${home}/bouncer/sandbox` : undefined,
    buildNote: 'Building git-bouncer\'s sandbox image inside the Codespace (a few minutes)...',
  })
  let imageVersion = 'codespace' // the image tag's version part; ensureImage() is told git-bouncer's version
  /** Whether the lockdown (lockCheckScript) still holds in that Codespace. */
  const lockdownHolds = async name => {
    const r = await ssh(name, lockCheckScript(), { timeoutMs: 2 * 60_000 })
    return r.code === 0 && r.stdout.split('\n').some(l => l.trim() === LOCKDOWN_OK)
  }
  /** The commit the branch points at now (a Codespace is created from the branch head). */
  const headSha = async () => {
    const r = await gh(['api', `repos/${SANDBOX_REPO}/commits/${encodeURIComponent(branch)}`, '--jq', '.sha'], { timeoutMs: 30_000 })
    const sha = r.code === 0 ? r.stdout.trim() : ''
    if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error(`could not look up branch ${branch} of ${SANDBOX_REPO} on GitHub, so no Codespace was created`)
    return sha
  }
  /** The sandbox config at that commit must be exactly the one this version was released with. */
  const verifyConfig = async sha => {
    const r = await gh(['api', `repos/${SANDBOX_REPO}/contents/${DEVCONTAINER}?ref=${sha}`, '--jq', '.content'], { timeoutMs: 30_000 })
    const got = r.code === 0 ? createHash('sha256').update(Buffer.from(r.stdout.replace(/\s+/g, ''), 'base64')).digest('hex') : null
    if (got !== DEVCONTAINER_SHA256) {
      throw new Error(`the sandbox config on GitHub (${SANDBOX_REPO}, branch ${branch}) is not the one this version of git-bouncer was released with, so no Codespace was created. Update git-bouncer, or use Docker or Podman.`)
    }
  }
  /** Our run's Codespace, found by its display name (when create was interrupted before naming it). */
  const findByDisplayName = async displayName => {
    const ls = await gh(['codespace', 'list', '--json', 'name,displayName,repository', '--limit', '100'], { timeoutMs: 60_000 })
    if (ls.code !== 0) return null
    try {
      const hit = JSON.parse(ls.stdout).find(c => c?.displayName === displayName && c?.repository === SANDBOX_REPO && /^[A-Za-z0-9-]{1,90}$/.test(c?.name || ''))
      return hit ? hit.name : null
    } catch { return null }
  }
  /**
   * `gh codespace create` can return while the Codespace is still being provisioned, and ssh gives up
   * waiting long before a large image is ready. Poll its state (GitHub's API) until it is Available.
   */
  const waitUntilAvailable = async name => {
    const deadline = now() + startTimeoutMs
    for (let tries = 0; ; tries++) {
      const r = await gh(['api', `user/codespaces/${name}`, '--jq', '.state'], { timeoutMs: 30_000 })
      const state = r.code === 0 ? r.stdout.trim() : ''
      if (state === 'Available') return
      if (/^(Failed|Shutdown|ShuttingDown|Deleted|Unavailable)$/.test(state)) throw new Error(`the Codespace did not start (state: ${state})`)
      if (now() >= deadline) throw new Error(`the Codespace did not start within ${Math.round(startTimeoutMs / 60_000)} minutes (last state: ${state || 'unknown'})`)
      if (tries % 3 === 0) onLog(`Waiting for the Codespace to start (${state || 'checking'})...`)
      await sleep(pollMs)
    }
  }

  return {
    name: 'codespace',

    async available() {
      if (branchProblem) return { ok: false, reason: branchProblem }
      const status = await gh(['auth', 'status'], { timeoutMs: 20_000 })
      if (status.error && status.error.code === 'ENOENT') return { ok: false, reason: 'the GitHub CLI (gh) is not installed' }
      if (status.code !== 0) return { ok: false, reason: 'gh is not signed in (run: gh auth login)' }
      const probe = await gh(['api', 'user/codespaces?per_page=1'], { timeoutMs: 20_000 })
      if (probe.code === 0) {
        // A Codespace created from git-bouncer's repo holds a token with the creator's access to it. For
        // someone who can push there, an exploited scanner could change the sandbox everyone else uses.
        const push = await gh(['api', `repos/${SANDBOX_REPO}`, '--jq', '.permissions.push'], { timeoutMs: 20_000 })
        const canPush = push.code === 0 ? push.stdout.trim() : ''
        if (canPush !== 'true' && canPush !== 'false' && process.env.BOUNCER_CODESPACE_ALLOW_MAINTAINER !== '1') {
          // Fail closed: without an answer, this could be a maintainer's account.
          return { ok: false, reason: `could not check your access to ${SANDBOX_REPO} on GitHub (${clip(push.stderr) || 'no answer'})` }
        }
        if (canPush === 'true' && process.env.BOUNCER_CODESPACE_ALLOW_MAINTAINER !== '1') {
          return { ok: false, reason: `you can push to ${SANDBOX_REPO}, so a Codespace created from it would hold a token that can change git-bouncer itself (use Docker or Podman, or set BOUNCER_CODESPACE_ALLOW_MAINTAINER=1 to test it anyway)` }
        }
        return { ok: true }
      }
      if (/codespace/.test(probe.stderr) && /scope/.test(probe.stderr)) {
        return { ok: false, reason: 'gh needs the "codespace" permission (run: gh auth refresh -h github.com -s codespace)' }
      }
      return { ok: false, reason: 'GitHub Codespaces is not available for this account' }
    },

    /** The image is built inside each Codespace (in scan()); nothing is built on this machine. */
    async ensureImage(version) {
      if (typeof version === 'string' && /^[A-Za-z0-9._-]{1,40}$/.test(version)) imageVersion = version
      return null
    },

    /**
     * Delete git-bouncer sandbox Codespaces a crashed or interrupted run left behind: ours only (created
     * from ylove/git-bouncer, named DISPLAY_NAME or DISPLAY_NAME plus a run ID), no longer running (one in
     * use, by a scan in another terminal or one kept for inspection, is Available and never touched), and
     * created over fifteen minutes ago. (Each also has a ten-minute idle timeout and a one-hour retention.)
     */
    async sweepStale(now = Date.now()) {
      const ls = await gh(['codespace', 'list', '--json', 'name,displayName,repository,createdAt,state', '--limit', '100'], { timeoutMs: 60_000 })
      if (ls.code !== 0) return 0
      let list
      try { list = JSON.parse(ls.stdout) } catch { return 0 }
      let n = 0
      for (const c of Array.isArray(list) ? list : []) {
        const t = Date.parse(c?.createdAt)
        const ours = typeof c?.displayName === 'string' && (c.displayName === DISPLAY_NAME || /^git-bouncer sandbox [0-9a-f]{8}$/.test(c.displayName))
        const idle = typeof c?.state === 'string' && !/^(Available|Starting|Provisioning|Rebuilding|Queued|Created|Awaiting)$/.test(c.state)
        if (ours && idle && c?.repository === SANDBOX_REPO && /^[A-Za-z0-9-]{1,90}$/.test(c?.name || '') && Number.isFinite(t) && now - t > 15 * 60_000) {
          await gh(['codespace', 'delete', '--codespace', c.name, '--force'], { timeoutMs: 2 * 60_000 }); n++
        }
      }
      return n
    },

    async scan({ url, ref, nonce, onSession = () => {} }) {
      if (branchProblem) throw new Error(branchProblem)
      if (branch !== 'main') onLog(`Using the sandbox config from branch ${branch} of ${SANDBOX_REPO} (BOUNCER_CODESPACE_BRANCH)`)
      // The config is checked at the branch's current commit, and the branch must still be at that commit once
      // the Codespace exists (create builds from the branch head): a push in between means it was not checked.
      const checked = await headSha()
      await verifyConfig(checked)
      onLog('Creating a throwaway Codespace from git-bouncer\'s own sandbox config (about a minute)...')
      // Registered before create, by display name: an interrupt during the minute create takes still finds
      // and deletes this run's Codespace.
      const session = { engine: 'codespace', name: null, displayName: runDisplayName() }
      onSession(session)
      let created = await gh(createArgs({ branch, displayName: session.displayName }))
      if (created.code !== 0 && /machine/i.test(created.stderr)) created = await gh(createArgs({ branch, machine: null, displayName: session.displayName }))
      const name = created.stdout.trim().split('\n').find(l => /^[A-Za-z0-9-]{1,90}$/.test(l.trim()))?.trim() ?? await findByDisplayName(session.displayName)
      // Every way this fails deletes the Codespace, even with --keep: a Codespace whose setup or scan did not
      // finish may not be locked down, and nobody should look around in it.
      if (created.code !== 0 || !name) {
        throw Object.assign(new Error(`could not create a Codespace: ${created.stderr.trim().split('\n').pop() || 'unknown error'}`), { session, discardSandbox: true })
      }
      session.name = name
      try {
        if (await headSha().catch(() => null) !== checked) {
          throw new Error(`git-bouncer's sandbox config (${SANDBOX_REPO}, branch ${branch}) changed while the Codespace was being created, so it was not used. Run the check again.`)
        }
        await waitUntilAvailable(name)
        const setup = await ssh(name, setupScript(), { timeoutMs: (DOCKER_WAIT_SECONDS + 120) * 1000 })
        if (setup.code !== 0) throw new Error(`could not prepare the Codespace: ${clip(setup.stderr) || `exit code ${setup.code}`}`)
        const home = HOME_LINE.exec(setup.stdout)?.[1]
        if (!home || home.split('/').includes('..')) throw new Error('could not prepare the Codespace: its home folder is not a plain path')
        const cp = await ssh(name, 'sh -s', { timeoutMs: 5 * 60_000, input: await sandboxCopyScript() })
        if (cp.code !== 0) throw new Error(`could not copy git-bouncer's sandbox into the Codespace: ${clip(cp.stderr)}`)
        // The same hardened container as with a local Docker: built here from the same files, started by image
        // ID with the same flags, the scanner run in it with the nonce on stdin (container.js does all of it).
        const docker = inside(name, home)
        const image = await docker.ensureImage(imageVersion)
        // Defence in depth, before anything from the scanned repo is fetched: the Codespace's own credentials
        // and sudo are locked away from the Codespace's user too.
        const lock = await ssh(name, lockStepScript(), { timeoutMs: (CONFIGURED_WAIT_SECONDS + 120) * 1000 })
        if (lock.code !== 0) {
          const why = clip(lock.stderr).replace(/^git-bouncer: /, '') || `exit code ${lock.code}`
          throw new Error(`could not lock the Codespace's own GitHub token and sudo away (${why}), so nothing was scanned in it`)
        }
        const r = await docker.scan({ url, ref, nonce, image, onSession: s => { session.container = s } })
        // The lockdown must still be in place once the scanner has run; if not, the run can't be trusted.
        const problems = []
        if (!await lockdownHolds(name)) { session.problem = LOCKDOWN_LOST; problems.push(LOCKDOWN_LOST) }
        // `egress`: what the sandbox's network allowlist saw, whenever container.js runs one (it runs here too).
        return { reportText: r.reportText, exitCode: r.exitCode, timedOut: r.timedOut, truncated: r.truncated === true, session, problems, egress: r.egress ?? null }
      } catch (e) {
        throw Object.assign(e, { session, discardSandbox: true })
      }
    },

    /**
     * A file the scanner left in its container's /work/repo. Only while the Codespace's lockdown still holds
     * (re-checked first, every time): once it doesn't, nothing more is read and the session is marked, which
     * makes the result incomplete.
     */
    async readFile(session, relPath, maxBytes = 50 * 1024 * 1024) {
      if (!/^[A-Za-z0-9._-]+$/.test(relPath)) throw new Error('readFile only reads plain file names in the repo root')
      if (!session?.name || !session.container?.name || session.problem) return null
      if (!await lockdownHolds(session.name)) { session.problem = LOCKDOWN_LOST; return null }
      return inside(session.name).readFile(session.container, relPath, maxBytes)
    },

    /**
     * A Codespace is deleted as soon as its scan did not end normally (before any question is asked), and is
     * kept with --keep only after a clean run with the lockdown still in place.
     * @returns {string|null} why it must not be kept, or null
     */
    keepRefusal(session, { complete }) {
      if (session?.problem) return session.problem
      if (!complete) return 'the scan in it did not end normally'
      return null
    },

    async destroy(session) {
      if (!session) return
      // Interrupted before create said the name: look it up by this run's display name.
      if (!session.name && session.displayName) session.name = await findByDisplayName(session.displayName)
      if (!session.name) return
      const r = await gh(['codespace', 'delete', '--codespace', session.name, '--force'], { timeoutMs: 2 * 60_000 })
      if (r.code !== 0) {
        // A Codespace left running uses the account's allowance: say so, with the command to remove it.
        onLog(`Could not delete the Codespace ${session.name}. Delete it yourself with: gh codespace delete --codespace ${session.name}`)
        throw new Error(`could not delete the Codespace ${session.name}`)
      }
    },

    describe() { return 'a throwaway GitHub Codespace, with git-bouncer\'s locked-down container inside it (uses your Codespaces allowance)' },
  }
}
