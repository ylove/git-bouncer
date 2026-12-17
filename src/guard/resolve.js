import { spec, normalize } from './parse-cmd.js'
import { select } from './versions.js'
import { cache } from './cache.js'
import { iocIndex } from '../../sandbox/scanner/checks/iocs.js'

const cap = 2 * 1024 * 1024
const registries = new Set(['pypi.org', 'registry.npmjs.org', 'api.osv.dev'])

async function json(url, options, body, compact) {
  const target = new URL(url)
  if (options.deadline.aborted || options.offline || target.protocol !== 'https:' || !registries.has(target.host)) throw Error('Unavailable')
  const response = await (options.fetchImpl ?? fetch)(url, {
    method: body ? 'POST' : 'GET', body: body && JSON.stringify(body),
    headers: { Accept: compact ? 'application/vnd.npm.install-v1+json' : 'application/json', 'Content-Type': 'application/json' },
    redirect: 'error', signal: AbortSignal.any([options.deadline, AbortSignal.timeout(5000)]),
  })
  if (!response.ok || Number(response.headers.get('content-length')) > cap) {
    await response.body?.cancel()
    throw Error(String(response.status))
  }
  let size = 0
  const chunks = []
  for await (const chunk of response.body) {
    if ((size += chunk.length) > cap) throw Error('Oversized metadata')
    chunks.push(chunk)
  }
  return JSON.parse(Buffer.concat(chunks).toString())
}

async function parallel(items, fn) {
  let next = 0
  await Promise.all(Array.from({ length: Math.min(8, items.length) }, async () => {
    while (next < items.length) await fn(items[next++])
  }))
}

async function metadata(node, options) {
  const { ecosystem, name, range } = node
  const py = ecosystem === 'PyPI'
  const url = (py ? 'https://pypi.org/pypi/' : 'https://registry.npmjs.org/') + encodeURIComponent(name)
  let data = await json(url + (py ? '/json' : ''), options, undefined, !py)
  const versions = Object.keys((py ? data.releases : data.versions) ?? {})
  const latest = py ? data.info.version : data['dist-tags']?.latest
  if (latest && !versions.includes(latest)) versions.push(latest)
  const version = select(versions, range, latest, py)
  if (typeof version !== 'string' || !/^[\w.+-]{1,128}$/.test(version)) throw Error('Unknown version')
  if (py) {
    let created = Infinity
    for (const files of Object.values(data.releases ?? {})) {
      for (const f of files) {
        const date = Date.parse(f.upload_time_iso_8601 ?? f.upload_time)
        if (date < created) created = date
      }
    }
    if (version !== latest) data = await json(url + '/' + encodeURIComponent(version) + '/json', options)
    if (data.info.version !== version || !Array.isArray(data.urls) || !data.urls.length) throw Error('Incomplete release')
    const deps = data.info.requires_dist ?? []
    if (!Array.isArray(deps)) throw Error('Invalid requirements')
    return { version, created: Number.isFinite(created) ? created : null, deps,
      sdist: !data.urls.some(f => f.packagetype === 'bdist_wheel' || f.filename?.endsWith('.whl')) }
  }
  const release = data.versions[version]
  if (!release || (release.version && release.version !== version)) throw Error('Invalid release')
  for (const map of [release.dependencies, release.optionalDependencies]) {
    if (map !== undefined && (!map || typeof map !== 'object' || Array.isArray(map))) throw Error('Invalid dependencies')
  }
  const deps = { ...release.dependencies, ...release.optionalDependencies }
  return { version, created: Date.parse(data.time?.created) || null,
    deps: Object.entries(deps).map(([key, value]) => key + '@' + value),
    script: !!release.hasInstallScript || ['preinstall', 'install', 'postinstall'].some(k => !!release.scripts?.[k]) }
}

function child(node, raw) {
  if (typeof raw !== 'string' || raw.length > 2048) throw Error('Unknown dependency')
  if (node.ecosystem === 'npm' && raw.includes(';')) throw Error('Unknown dependency')
  const [value, marker] = raw.split(';')
  if (marker) {
    const extra = /^\s*extra\s*==\s*['"]([^'"]+)['"]\s*$/.exec(marker)
    if (extra && !node.extras.includes(normalize(extra[1]))) return null
    // Include conditional dependencies conservatively when the target environment is unknown.
  }
  return { ...spec(node.ecosystem, value.trim()), ignoreScripts: node.ignoreScripts }
}

async function advisories(nodes, options, store, flags) {
  const unique = new Map()
  for (const node of nodes) {
    if (!node.version) continue
    const key = ['osv', node.ecosystem, node.name, node.version].join(':')
    if (!unique.has(key)) unique.set(key, node)
  }
  const pending = []
  for (const [key, node] of unique) {
    node.advisories = store.get(key)
    if (!Array.isArray(node.advisories)) pending.push([key, node])
  }
  const details = []
  for (let i = 0; i < pending.length; i += 100) {
    const batch = pending.slice(i, i + 100)
    try {
      const queries = batch.map(([, { ecosystem, name, version }]) => ({ package: { ecosystem, name }, version }))
      const { results } = await json('https://api.osv.dev/v1/querybatch', options, { queries })
      if (!Array.isArray(results) || results.length !== batch.length) throw Error('Incomplete batch')
      for (const [index, result] of results.entries()) {
        const [key, node] = batch[index]
        if (!result || typeof result !== 'object' || Array.isArray(result) || result.error || result.vulns === null) {
          flags.partial = true
          continue
        }
        const hits = result.vulns ?? []
        if (result.next_page_token || !Array.isArray(hits)) flags.partial = true
        if (!Array.isArray(hits)) continue
        node.advisories = hits
        for (const hit of hits) {
          if (!/^[\w.-]{1,128}$/.test(hit.id ?? '')) { flags.partial = true; continue }
          if (hit.id.startsWith('MAL-') && !hit.withdrawn) { flags.malware = node.name; return }
          if (!hit.severity && !hit.withdrawn) details.push(hit)
        }
        if (!result.next_page_token && !hits.length) store.set(key, [])
      }
    } catch { flags.partial = true }
  }
  if (details.length > 250) flags.partial = true
  await parallel(details.slice(0, 250), async hit => {
    try {
      const data = await json('https://api.osv.dev/v1/vulns/' + encodeURIComponent(hit.id), options)
      if (data.id !== hit.id) throw Error('Mismatched advisory')
      hit.severity = data.severity
      hit.withdrawn = data.withdrawn
      hit.rating = data.database_specific?.severity
    } catch { flags.partial = true }
  })
  if (!flags.partial) for (const [key, node] of pending) store.set(key, node.advisories)
}

export async function resolveGraph({ roots, flags, constraints }, options = {}) {
  if (!roots.length) return { nodes: [], flags }
  options = { ...options, deadline: AbortSignal.timeout(15000) }
  const store = await cache(options.noCache)
  const ioc = iocIndex()
  const nodes = [], seen = new Set()
  let level = roots
  let edgeBudget = 10000
  for (let depth = 0; level.length; depth++) {
    const current = []
    for (const item of level) {
      const node = { ...item, direct: depth === 0 }
      if (node.ecosystem === 'PyPI' && constraints.has(node.name)) {
        node.range = [node.range, constraints.get(node.name)].filter(Boolean).join(',')
      }
      const key = JSON.stringify([node.ecosystem, node.name, node.range, node.extras, node.noDeps, node.ignoreScripts])
      if (seen.has(key)) continue
      seen.add(key)
      if (depth > 6 || nodes.length >= 250) { flags.partial = true; break }
      if ((node.ecosystem === 'PyPI' ? ioc.pypi : ioc.npm).has(node.name)) flags.malware = node.name
      nodes.push(node)
      current.push(node)
    }
    if (flags.malware) break
    await parallel(current, async node => {
      const key = JSON.stringify([node.ecosystem, node.name, node.range])
      try {
        const data = store.get(key) ?? await metadata(node, options)
        if (!data.version || !Array.isArray(data.deps)) throw Error('Bad metadata')
        Object.assign(node, data)
        if (!store.get(key)) store.set(key, data)
      } catch (e) {
        if (e.message === '404' && node.direct) node.missing = true
        else flags.partial = true
      }
    })
    level = []
    for (const node of current) {
      if (node.noDeps) continue
      for (const raw of node.deps ?? []) {
        if (--edgeBudget < 0 || level.length >= 1000) { flags.partial = true; break }
        try {
          const dep = child(node, raw)
          if (dep) level.push(dep)
        } catch (e) {
          if (e.message === 'GUARD-UNTRUSTED-SOURCE') flags.untrusted = true
          else flags.partial = true
        }
      }
    }
  }
  if (!flags.malware) await advisories(nodes, options, store, flags)
  await store.save()
  return { nodes, flags }
}
