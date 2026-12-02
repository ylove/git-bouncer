// `bouncer doctor`: what can git-bouncer use on this machine?

import { createContainerRuntime, IMAGE_MAX_AGE_DAYS, EGRESS_HOSTS } from '../runtimes/container.js'
import { createCodespaceRuntime } from '../runtimes/codespace.js'
import { has } from '../proc.js'
import { snykReady } from '../snyk.js'
import { EXIT } from '../verdict.js'

/** One line about the sandbox image an engine holds for this version: its tag, ID, and when it was built. */
export function describeImage(info) {
  if (!info?.id) return `sandbox image ${info?.tag ?? ''}: not built yet (built on the first check, about a minute)`.replace(' :', ':')
  const id = info.id.replace(/^sha256:/, '').slice(0, 12)
  const built = info.created === null ? 'build date unknown'
    : `built ${new Date(info.created).toISOString().slice(0, 10)}, ${info.ageDays === 0 ? 'today' : `${info.ageDays} day${info.ageDays === 1 ? '' : 's'} ago`}`
  return `sandbox image ${info.tag}: ID ${id}, ${built}${info.stale ? `; older than ${IMAGE_MAX_AGE_DAYS} days, so the next check builds it again` : ''}`
}

/** One line about the sandbox's network: whether this engine can make the isolated network the egress allowlist needs. */
export function describeEgress(check) {
  if (!check?.ok) return `sandbox network: NOT available, so scans with this engine stop with an error: ${check?.reason ?? 'unknown'}`
  const hosts = EGRESS_HOSTS.filter(h => !h.startsWith('*.')).join(', ')
  return `sandbox network: egress allowlist active (an isolated network; HTTPS only, through git-bouncer's proxy, to the repo's git host, ${hosts})` +
    (check.rootful ? '. Podman runs as root here: services on this machine that listen on all interfaces stay reachable from the sandbox at its network\'s gateway address; rootless Podman or Docker closes that' : '')
}

export async function doctor({ out, codespace = () => createCodespaceRuntime(), version, container = engine => createContainerRuntime(engine), has: hasTool = has, snykReady: snykSignedIn = snykReady }) {
  out.line(out.c.bold('Sandbox runtimes'))
  let any = false
  for (const engine of ['docker', 'podman']) {
    const rt = container(engine)
    const a = await rt.available()
    // The sandbox only runs on an isolated network (src/runtimes/container.js): an engine that can't make one can't scan.
    const egress = a.ok && rt.egressCheck ? await rt.egressCheck().catch(e => ({ ok: false, reason: String(e?.message ?? e) })) : null
    const ready = a.ok && egress?.ok !== false
    any ||= ready
    out.line(`  ${ready ? out.c.green('✔') : out.c.dim('·')} ${engine.padEnd(9)} ${a.ok ? `${ready ? 'ready' : 'running, but cannot isolate the sandbox'} (engine ${a.version})` : a.reason}`)
    if (a.ok && version && rt.imageInfo) {
      const info = await rt.imageInfo(version).catch(() => null)
      if (info) out.line(`    ${out.c.dim(describeImage(info))}`)
    }
    if (egress) out.line(`    ${out.c.dim(describeEgress(egress))}`)
  }
  // A GitHub Codespace is the fallback when there's no local engine: offered only with a yes, because it
  // uses your account's Codespaces allowance.
  let cs
  try { cs = await codespace().available() } catch (err) { cs = { ok: false, reason: String(err?.message ?? err) } }
  out.line(`  ${cs.ok ? out.c.green('✔') : out.c.dim('·')} ${'codespace'.padEnd(9)} ${cs.ok ? 'ready (a fallback: asked for first, uses your Codespaces allowance)' : cs.reason}`)
  out.line()
  out.line(out.c.bold('Optional extras'))
  out.line(`  ${await hasTool('gh') ? out.c.green('✔') : out.c.dim('·')} gh        ${await hasTool('gh') ? 'installed (GitHub API look-ups use your login)' : 'not installed (ID check uses the anonymous GitHub API)'}`)
  const snyk = await hasTool('snyk')
  out.line(`  ${snyk && await snykSignedIn() ? out.c.green('✔') : out.c.dim('·')} snyk      ${snyk ? (await snykSignedIn() ? 'signed in (offered after the pat-down)' : 'installed but not signed in') : 'not installed (optional)'}`)
  out.line()
  out.line(any ? 'Ready. Try: bouncer scan https://github.com/octocat/Hello-World'
    : cs.ok ? 'No local engine: git-bouncer will offer a throwaway Codespace (try: bouncer scan https://github.com/octocat/Hello-World). Podman or Docker keeps it all on this machine.'
      : 'No sandbox runtime yet. Install Podman (free, open source, no account) or Docker.')
  return any ? EXIT.PASS : EXIT.ERROR
}
