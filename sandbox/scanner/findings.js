// Findings collector shared by every check.
//
// Severity policy (the host turns this into a verdict):
//   critical / high -> FAIL   (strong signal that the repo may attack you on install or open)
//   medium          -> WARN   (needs a human look before you trust it)
//   low / info      -> shown, does not block
//
// Every string that came from the scanned repo is truncated here. The host also strips
// terminal control characters before printing, because file names and file contents are
// attacker-controlled.

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']

// Written to .git/info/attributes before any checkout, in the sandbox and on your machine. It outranks every
// .gitattributes file in the repo and switches off everything that makes git write different bytes than
// it stores: line-ending and text conversion, working-tree-encoding, $Id$ expansion, filters. So the
// files the sandbox checks, and the files you get, are exactly the stored ones, on every system.
// (1.1.0 audit: `package.json working-tree-encoding=IBM1047` made the Linux sandbox see gibberish where
// macOS git, which doesn't know that encoding, wrote the real file.)
export const RAW_CHECKOUT_ATTRIBUTES = '* -text -eol -working-tree-encoding -ident -filter -export-subst\n'

// git-bouncer never calls a .NET build safe (checks/dotnet-floor.js): this gap is on every .NET repo.
export const DOTNET_FLOOR_ID = 'DOTNET-BUILD-UNVERIFIED'

// git-bouncer never calls a build system it doesn't model safe (checks/build-floor.js): one finding per
// ecosystem, BUILD-UNVERIFIED-CARGO, BUILD-UNVERIFIED-GRADLE and so on.
export const BUILD_FLOOR_PREFIX = 'BUILD-UNVERIFIED-'

/** Is this finding ID a floor: "nothing wrong found, but git-bouncer never calls this kind of build safe"? */
export const isFloor = id => id === DOTNET_FLOOR_ID || (typeof id === 'string' && id.startsWith(BUILD_FLOOR_PREFIX))

/** Does this finding ID make the result INCOMPLETE (a coverage gap or a floor)? */
export const isGap = id => COVERAGE_GAPS.has(id) || isFloor(id)

// Findings that mean "a check didn't run to the end". The host makes the result INCOMPLETE when any of
// these is present (src/commands/check.js imports this list), so the report caps below never drop one.
export const COVERAGE_GAPS = new Set(['MODEL-GGUF-MALFORMED', 'MODEL-GGUF-LFS-UNINSPECTED', 'MODEL-TEMPLATE-UNPARSABLE',
  'SCAN-TRUNCATED', 'SCAN-INCOMPLETE', 'SCAN-LARGE-FILES', 'DEP-OSV-UNAVAILABLE', 'DEP-OSV-PARTIAL',
  'DEP-INSTALL-FAILED', 'DEP-INSTALL-SKIPPED', 'LOCK-OUT-OF-SYNC', 'LOCK-UNPARSABLE', 'DEP-SIGNATURES-UNCHECKED', 'ID-API-UNAVAILABLE',
  'ID-IOC-UNAVAILABLE', 'GIT-SYMLINK-UNRESOLVED', 'SCAN-LARGE-CODE-FILE', 'GIT-LISTING-INCOMPLETE', 'DEP-NESTED-PROJECT',
  'SNYK-UNAVAILABLE', 'AUTORUN-SCAN-INCOMPLETE', 'AUTORUN-CONFIG-UNPARSABLE', 'AUTORUN-UNMODELED-TOOL', 'SCAN-UNREADABLE', 'DEP-SCRIPTS-UNCHECKED',
  'DEP-NUGET-UNRESOLVED', 'DEP-NUGET-MISSING', 'DEP-NUGET-INCOMPLETE',
  // A package.json npm can't read (but bun can), or a manifest only pnpm reads (package.yaml, package.json5).
  'DEP-MANIFEST-UNREADABLE',
  // Not a check that stopped early: git-bouncer never calls a .NET build safe (checks/dotnet-floor.js).
  'DOTNET-BUILD-UNVERIFIED'])

const LIMITS = { title: 200, detail: 1500, evidence: 240, file: 400 }
const MAX_FINDINGS = 400
const MAX_PER_RULE = 25

const rank = sev => SEVERITIES.indexOf(sev) // 0 = critical (worst)

const clip = (s, n) => {
  if (s === undefined || s === null) return null
  const str = String(s)
  return str.length > n ? `${str.slice(0, n - 1)}…` : str
}

export class Findings {
  constructor() {
    this.items = []
    this.perRule = new Map()
    this.dropped = 0
    this.droppedWorst = null
  }

  /**
   * @param {{id: string, severity: string, title: string, detail?: string, file?: string,
   *          line?: number, evidence?: string}} f
   */
  /** Has a finding with this ID been kept? */
  has(id) { return (this.perRule.get(id) || []).length > 0 }

  add(f) {
    if (!SEVERITIES.includes(f.severity)) throw new Error(`bad severity ${f.severity} for ${f.id}`)
    const item = {
      id: f.id,
      severity: f.severity,
      title: clip(f.title, LIMITS.title),
      detail: clip(f.detail, LIMITS.detail),
      file: clip(f.file, LIMITS.file),
      line: Number.isInteger(f.line) ? f.line : null,
      evidence: clip(f.evidence, LIMITS.evidence),
    }
    const kept = this.perRule.get(f.id) || []
    // The first finding of each coverage-gap rule is always kept, even past the total cap: a flood of
    // other findings must not turn an incomplete scan into a mere warning. (At most one per gap rule.)
    const firstGap = isGap(f.id) && kept.length === 0
    if (kept.length < MAX_PER_RULE && (this.items.length < MAX_FINDINGS || firstGap)) {
      kept.push(item)
      this.perRule.set(f.id, kept)
      this.items.push(item)
      return
    }
    // Over a cap: a more severe finding replaces the least severe one we kept, so a flood of
    // harmless findings can never push a serious one out of the report.
    const pool = kept.length >= MAX_PER_RULE ? kept : this.items
    let weakest = -1
    for (let i = 0; i < pool.length; i++) {
      if (pool !== kept && isGap(pool[i].id)) continue // never evict another rule's gap finding
      if (weakest === -1 || rank(pool[i].severity) > rank(pool[weakest].severity)) weakest = i
    }
    let droppedItem = item
    if (weakest !== -1 && rank(item.severity) < rank(pool[weakest].severity)) {
      droppedItem = pool[weakest]
      const idx = this.items.indexOf(droppedItem)
      this.items[idx] = item
      const list = this.perRule.get(droppedItem.id)
      list.splice(list.indexOf(droppedItem), 1)
      kept.push(item)
      this.perRule.set(f.id, kept)
    }
    this.dropped++
    if (this.droppedWorst === null || rank(droppedItem.severity) < rank(this.droppedWorst)) this.droppedWorst = droppedItem.severity
  }

  toJSON() {
    const out = [...this.items]
    if (this.dropped) {
      // The truncation notice carries the worst severity it hid, so the verdict still counts it.
      out.push({
        id: 'SCAN-FINDINGS-TRUNCATED', severity: this.droppedWorst,
        title: `${this.dropped} more findings were not listed`,
        detail: `Each rule reports at most ${MAX_PER_RULE} findings and the report holds at most ${MAX_FINDINGS}. The most severe unlisted one was ${this.droppedWorst}, and this entry carries that severity.`,
        file: null, line: null, evidence: null,
      })
    }
    return out
  }
}

/** Show a short, single-line excerpt around a match. */
export function excerpt(text, index, length = 80) {
  const start = Math.max(0, index - 20)
  return text.slice(start, start + length).replace(/[\r\n\t]+/g, ' ')
}
