// The machine-readable result `--json` prints on every way out. See docs/json-output.md.
//
// This only describes a verdict; it never makes or changes one. `outcome` is worked out from `verdict` and
// can never say more than it does.
//
// `schema`, `outcome`, `sandbox_only`, `reason_codes` and `scanner_version` hold program values only: a
// number, fixed strings, a boolean, and git-bouncer's own version. Nothing from the scanned repo, or from
// the sandbox report (which is just as untrusted), is copied into them. A reason code is printed only if it
// is on the allowlist below, which is built from the same gap and floor definitions the verdict uses.
// `commit` and `tree` are printed only when they are plain 40-hex ids. The line is written with safeJson,
// so the repo's text in the other fields is escaped like on every other --json path.

import { COVERAGE_GAPS, DOTNET_FLOOR_ID } from '../sandbox/scanner/findings.js'
import { BUILD_FLOOR_KEYS, buildFloorId } from '../sandbox/scanner/checks/build-floor.js'
import { safeJson } from './ui/sanitize.js'

export const JSON_SCHEMA = 1
export const OUTCOMES = Object.freeze(['pass', 'warn', 'fail', 'incomplete', 'error'])
const VERDICTS = ['pass', 'warn', 'fail', 'incomplete']

// Codes the host adds itself. A finding can never produce one of these.
export const ID_CHECK_FAILED = 'ID-CHECK-FAILED'
export const SANDBOX_ERROR = 'SANDBOX-ERROR'
export const HOST_CODES = Object.freeze([ID_CHECK_FAILED, SANDBOX_ERROR])

// Every gap and floor ID git-bouncer reports (the IDs isGap() is true for): the coverage gaps, the .NET
// floor, and one build floor per ecosystem. Built from the shared definitions, not copied, so it can't drift.
export const GAP_CODES = Object.freeze([...new Set([...COVERAGE_GAPS, DOTNET_FLOOR_ID, ...BUILD_FLOOR_KEYS.map(buildFloorId)])].sort())

/** Every reason code that can ever be printed. */
export const REASON_CODES = Object.freeze([...HOST_CODES, ...GAP_CODES].sort())
const ALLOWED = new Set(REASON_CODES)
const GAPS = new Set(GAP_CODES)

const SHA = /^[0-9a-f]{40}$/
const VERSION = /^[0-9A-Za-z][0-9A-Za-z.+-]{0,39}$/
const hex = v => (typeof v === 'string' && SHA.test(v) ? v : null)

/** Keep only allowlisted codes, once each, in a stable order. */
export function reasonCodes(candidates) {
  return [...new Set((Array.isArray(candidates) ? candidates : []).filter(c => typeof c === 'string' && ALLOWED.has(c)))].sort()
}

/**
 * The reason codes for a result: the gap and floor IDs among `findings`, plus the host's own codes.
 * A finding only ever contributes a gap or floor code, never a host code.
 * @param {Array<{id?: unknown}>} findings
 * @param {string[]} [hostCodes]
 */
export function reasonsFor(findings, hostCodes = []) {
  const ids = (Array.isArray(findings) ? findings : []).map(f => f?.id).filter(id => GAPS.has(id))
  return reasonCodes([...ids, ...hostCodes.filter(c => HOST_CODES.includes(c))])
}

/**
 * One --json line (without its line feed).
 * @param {{verdict: string, outcome?: string, sandboxOnly?: boolean, target?: string|null, commit?: string|null,
 *          tree?: string|null, scannerVersion?: string|null, reasons?: string[], extra?: object}} r
 *   outcome: only matters for an incomplete verdict, where it is "incomplete" (the scan ran, something did not
 *   finish) or "error" (nothing usable was checked; the default). Any other verdict is its own outcome.
 *   sandboxOnly: incomplete only because of floors ("BUILD IT IN A SANDBOX"); printed true only with outcome
 *   "incomplete". extra: the older fields (stage, error, counts, problems, findings, plan); they can't
 *   replace an envelope field.
 */
export function jsonResult({ verdict, outcome, sandboxOnly = false, target = null, commit = null, tree = null, scannerVersion = null, reasons = [], extra = {} }) {
  const v = VERDICTS.includes(verdict) ? verdict : 'incomplete'
  const o = v !== 'incomplete' ? v : outcome === 'incomplete' ? 'incomplete' : 'error'
  const envelope = {
    schema: JSON_SCHEMA,
    outcome: o,
    verdict: v,
    sandbox_only: sandboxOnly === true && o === 'incomplete',
    reason_codes: reasonCodes(reasons),
    target: typeof target === 'string' ? target : null,
    commit: hex(commit),
    tree: hex(tree),
    scanner_version: typeof scannerVersion === 'string' && VERSION.test(scannerVersion) ? scannerVersion : null,
  }
  // The envelope's fields come first, and a field of the same name in `extra` never replaces one.
  return safeJson({ ...envelope, ...extra, ...envelope })
}
