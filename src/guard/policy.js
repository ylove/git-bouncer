import { createMatcher, DISGUISE_KINDS } from '../idcheck/lookalike.js'
import { POPULAR_NPM, POPULAR_PYPI } from '../../sandbox/scanner/checks/popular.js'
import { KNOWN_INSTALL_SCRIPTS } from '../../sandbox/scanner/checks/registry-data.js'

const matchers = new Map()
function lookalike(node) {
  const names = node.ecosystem === 'PyPI' ? POPULAR_PYPI : POPULAR_NPM
  if (!matchers.has(names)) matchers.set(names, createMatcher(names))
  return matchers.get(names)(node.name)
}

// FIRST CVSS v3 base score, https://www.first.org/cvss/v3.1/specification-document
function score(value) {
  if (Number.isFinite(Number(value))) return Number(value)
  if (typeof value !== 'string' || !/^CVSS:3\.[01]\//.test(value)) return NaN
  const v = Object.fromEntries(value.split('/').slice(1).map(part => part.split(':')))
  const changed = v.S === 'C'
  const loss = { N: 0, L: 0.22, H: 0.56 }
  const iss = 1 - (1 - loss[v.C]) * (1 - loss[v.I]) * (1 - loss[v.A])
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss
  if (impact <= 0) return 0
  const attack = 8.22 * ({ N: 0.85, A: 0.62, L: 0.55, P: 0.2 })[v.AV] *
    ({ L: 0.77, H: 0.44 })[v.AC] * ({ N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 })[v.PR] *
    ({ N: 0.85, R: 0.62 })[v.UI]
  return Math.ceil(Math.min(10, (impact + attack) * (changed ? 1.08 : 1)) * 10) / 10
}

export function evaluate({ nodes, flags }, policy = 'balanced') {
  const strict = policy === 'strict'
  const findings = []
  let decision = 'allow'
  function add(id, name, block = false, severity = block ? 'high' : 'medium', detail) {
    if (block) decision = 'block'
    else if (decision === 'allow') decision = 'warn'
    findings.push({ id: 'GUARD-' + id, name, severity, detail })
  }
  if (flags.malware) add('OSV-MALWARE', flags.malware, true, 'critical')
  if (flags.untrusted) add('UNTRUSTED-SOURCE', null, true)
  if (flags.script) add('NPM-INSTALL-SCRIPT', 'project')
  for (const node of nodes) {
    const { name } = node
    const age = node.created ? (Date.now() - node.created) / 86400000 : Infinity
    if (node.missing) add('PKG-NOT-FOUND', name, true)
    if (node.direct) {
      const hit = lookalike(node)
      if (hit && hit.kind !== 'near') add('TYPOSQUAT', name, age < 90 || DISGUISE_KINDS.includes(hit.kind), undefined, hit.match)
      if (age < 14) add('NEW-PACKAGE', name)
    }
    if (node.sdist) add('SDIST-ONLY', name, age < 30)
    if (node.script && !node.ignoreScripts && !KNOWN_INSTALL_SCRIPTS.has(name)) add('NPM-INSTALL-SCRIPT', name)
    for (const advisory of node.advisories ?? []) {
      if (advisory.withdrawn) continue
      if (advisory.id?.startsWith('MAL-')) {
        if (!flags.malware) add('OSV-MALWARE', name, true, 'critical', advisory.id)
        continue
      }
      const values = Array.isArray(advisory.severity) ? advisory.severity : [advisory.severity]
      const scores = values.map(v => score(v?.score ?? v)).filter(Number.isFinite)
      const worst = scores.length ? Math.max(...scores) : ({ CRITICAL: 9, HIGH: 7, MODERATE: 5, LOW: 2 })[advisory.rating]
      if (worst === undefined || worst >= 7) add('OSV-VULN', name, worst >= 9 || strict, undefined, advisory.id)
    }
  }
  if (flags.partial) add('OFFLINE-OR-UNAVAILABLE', null, strict, 'medium')
  return { decision, findings }
}
