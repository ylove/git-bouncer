# `--json` output

`bouncer scan <repo> --json` and `bouncer clone <repo> --json` print exactly one JSON object, on one line, to stdout. Progress and notes go to stderr. Every way out prints the same envelope: a normal verdict, a repo turned away by the ID check, `--dry-run`, no sandbox runtime, a sandbox image that failed to build, a sandbox that could not run, a usage error (including an empty command line), and an internal error. Control, bidirectional and line-separator characters in the repo's text are escaped as `\uXXXX`, so the line parses back to exactly what was found. The contract is pinned by `test/json-contract.test.js` and `test/cli-output.test.js`.

## Fields

| Field | Type | Meaning |
|---|---|---|
| `schema` | number | Version of this output. Currently `1`. Changes only when a field is removed or changes meaning. |
| `outcome` | string | `pass`, `warn`, `fail`, `incomplete` or `error` (below). |
| `verdict` | string | `pass`, `warn`, `fail` or `incomplete`. The older field, kept as it was. |
| `sandbox_only` | boolean | `true` when the result is incomplete only because of floors: nothing known-bad was found, but git-bouncer never calls this kind of build safe (a .NET project, or a build system it doesn't model). This is the `? BUILD IT IN A SANDBOX` verdict. `false` otherwise. |
| `reason_codes` | string[] | Stable codes for what made the result incomplete or an error (below). May be empty. |
| `target` | string or null | The repo as displayed. `null` on a usage error or an internal error. |
| `commit` | string or null | The scanned commit (40 hex characters). |
| `tree` | string or null | That commit's tree id (40 hex characters). |
| `scanner_version` | string or null | git-bouncer's own version, when the sandbox sent a report. The scanner that runs is always the one in this package. |
| `stage` | string | Only on early exits: `id-check`, `dry-run`, `sandbox`, `usage` or `internal`. |
| `error` | string | On `dry-run`, `sandbox`, `usage` and `internal`: what happened. |
| `plan` | object | Only with `--dry-run --runtime gcp\|aws`: what the cloud run would do. |
| `counts` | object | Findings per severity (normal verdict only). |
| `problems` | string[] | What was wrong with the sandbox's report or run (normal verdict only). |
| `findings` | object[] | The findings (every path; empty when nothing ran). |

`commit`, `tree` and `scanner_version` are `null` when the scan never produced a report. A `commit` or `tree` that is not a plain 40-hex id is printed as `null`. The report's own scanner version is never printed, because the report comes from the sandbox that holds the repo.

## Outcome and exit codes

Exit codes are unchanged.

| Exit | `outcome` | Meaning |
|---|---|---|
| 0 | `pass` | Let in. |
| 1 | `fail` | Turned away. |
| 2 | `incomplete` | The scan ran, but some checks did not finish, or (`sandbox_only: true`) only floors stand between the repo and a pass. Not a clean result. |
| 2 | `error` | Nothing usable was checked: a usage error, `--dry-run`, no sandbox runtime, a sandbox that could not build, start or run, no usable report, or an internal error. |
| 3 | `warn` | Warnings a person should read. |

Exit 2 covers both `incomplete` and `error`; use `outcome` to tell them apart, and `sandbox_only` to tell "a check did not finish" from "build it in a sandbox". `outcome` follows `verdict`: it is `error` or `incomplete` only when the verdict is `incomplete`, so a repo that fails on real findings stays `fail`. `sandbox_only` is never `true` unless `outcome` is `incomplete`.

## `reason_codes`

Fixed strings written by git-bouncer, sorted and unique. A code is printed only if it is on the allowlist (`REASON_CODES` in `src/json-result.js`), which is built from the same gap and floor definitions the verdict uses. Nothing from the scanned repo or the sandbox report is copied into them.

- `ID-CHECK-FAILED`: the ID check turned the repo away, or could not run to the end.
- `SANDBOX-ERROR`: no sandbox runtime was available, the sandbox could not build, start or run, or it sent no usable report.
- Every gap and floor ID present in the findings, whatever the verdict: the coverage gaps in `COVERAGE_GAPS` (`sandbox/scanner/findings.js`; for example `SCAN-INCOMPLETE`, `SCAN-UNREADABLE`, `DEP-OSV-UNAVAILABLE`, `SNYK-UNAVAILABLE`), the .NET floor `DOTNET-BUILD-UNVERIFIED`, and the build floors `BUILD-UNVERIFIED-<ECOSYSTEM>` (`CARGO`, `GRADLE`, `PYTHON` and the others in [checks.md](checks.md)).

Usage errors, `--dry-run` and internal errors have no reason code; `stage` says which it was. Findings that make a repo `fail` or `warn` are in `findings`, not in `reason_codes`.

## Example

A Rust project with nothing known-bad in it:

```json
{"schema":1,"outcome":"incomplete","verdict":"incomplete","sandbox_only":true,"reason_codes":["BUILD-UNVERIFIED-CARGO"],"target":"github.com/owner/repo","commit":"<40 hex>","tree":"<40 hex>","scanner_version":"1.1.1","counts":{"critical":0,"high":0,"medium":1,"low":0,"info":0,"unknown":0},"problems":[],"findings":[{"id":"BUILD-UNVERIFIED-CARGO","severity":"medium","title":"Open and build this Rust (Cargo) project only in a throwaway environment","detail":"...","file":"Cargo.toml","line":null,"evidence":"Cargo.toml"}]}
```

## Model scans and guard output

Scan reports now require a numeric `timings.model` alongside the existing scanner phases. Missing timing data prevents a complete verdict. The coverage codes `MODEL-GGUF-MALFORMED`, `MODEL-GGUF-LFS-UNINSPECTED` and `MODEL-TEMPLATE-UNPARSABLE` appear in `reason_codes` when applicable.

Standalone `guard --json` returns a separate object with `decision` (allow, warn or block) and `findings` (each has an ID in `id`, a severity and optional package name and detail). Exit codes are 0 for allow, 3 for warn, 1 for block and 2 for usage or internal errors. Hook mode emits agent-native JSON and exits 0 for structured decisions, including denials. Malformed or oversized hook requests receive a denial.
