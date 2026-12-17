// Conservative subset of stable PEP 440 and npm ranges. Unknown syntax is incomplete.
function compare(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const delta = (a[i] || 0) - (b[i] || 0)
    if (delta) return delta
  }
  return 0
}

function predicate(term, py) {
  const m = /^(==|!=|>=|<=|~=|>|<|=|~|\^)?v?(\d+(?:\.\d+){0,3})(\.[*xX])?$/.exec(term)
  if (!m) throw Error('Unsupported range')
  const [, op, literal, wildcard] = m
  const v = literal.split('.').map(Number)
  if (!v.every(Number.isSafeInteger)) throw Error('Invalid version')
  return candidate => {
    const diff = compare(candidate, v)
    if (op === '<') return diff < 0
    if (op === '>') return diff > 0
    if (op === '>=') return diff >= 0
    if (op === '<=') return diff <= 0
    if (op === '^' || op === '~' || op === '~=') {
      const first = v.findIndex(n => n !== 0)
      const prefix = op === '^' ? (first < 0 ? v.length - 1 : first) : op === '~=' ? v.length - 1 : Math.min(1, v.length - 1)
      return diff >= 0 && compare(candidate.slice(0, prefix), v.slice(0, prefix)) === 0
    }
    const equal = wildcard || (!py && !op && v.length < 3) ? compare(candidate.slice(0, v.length), v) === 0 : diff === 0
    return op === '!=' ? !equal : equal
  }
}

export function select(versions, range, latest, py) {
  if (!range || range === '*' || (!py && range === 'latest')) return latest
  const exact = range.replace(/^==/, '')
  if (versions.includes(exact) && (py || /^\d+\.\d+\.\d+/.test(exact))) return exact
  const groups = range.split('||').map(group => group.trim().replace(/([<>=~^!])\s+/g, '$1')
    .split(/[,\s]+/).map(term => predicate(term, py)))
  let best, digits
  for (const key of versions) {
    if (!/^\d+(?:\.\d+){0,3}$/.test(key)) continue
    const v = key.split('.').map(Number)
    if (groups.some(g => g.every(test => test(v))) && (!best || compare(v, digits) > 0)) {
      best = key
      digits = v
    }
  }
  return best
}
