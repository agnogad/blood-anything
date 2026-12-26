# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.5.0 — 2026-12-26

This release also carries all 0.4.0 changes listed below.

### Added

- `languages` command and 57-language registry with extensions, aliases, comment
  syntax, package registries, runtime detection, and native/wrapper harness
  status. `analyze` now uses the registry (including import/effect heuristics
  for Java/Kotlin/Scala/Groovy, C#/F#, Swift, Dart, Lua, R, Elixir,
  Objective-C, and Shell) and `doctor` reports native harness availability.
- `json-function` exact function-port protocol (`--language`, `--file`,
  `--function`, `--protocol`, `--arity` on `bridge`/`record`): stdin
  `{"fn":"name","args":[...]}`, stdout canonical
  `{ok,value|error,stdout,stderr}` with type-preserving markers for
  NaN/Infinity/-0, float vs int, big ints, undefined, symbols, bytes/buffers,
  tuples, sets, maps/hashes, regexps, dates, complex numbers, ranges, errors,
  and captured streams.
- Built-in native oracle drivers for Python, JavaScript/TypeScript, Ruby, PHP,
  and Perl, plus wrapper-command support for every other language.
- Exact response comparator that checks types, values, object key sets (ignoring
  key order), array order, error class/message, stdout/stderr, envelope shape,
  marker distinctions, and exit codes. Function mode is wired through `bridge`,
  `record` (canonicalized inputs/expected responses plus deterministic typed edge
  cases and function fuzz/differential generators), `diff`, `canary`, `mutate`,
  `challenge`, `shrink`, `drift`, `shadow`, `fuzz`, `gate`, `report`,
  `confidence`, and `obligations`.
- Blood function port scaffold with a working `std.json` request handler,
  `response_ok`/`response_err` helpers, and a compile-checked envelope test;
  manifest schema 1 remains backward compatible and only writes new fields
  (`language`, `original_file`, `function`, `protocol`, `arity`) when set.
- MCP: added `blood_languages` and extended `blood_bridge`/`blood_record` with
  language/file/function/protocol/arity arguments.
- Stability-checked `record`: the original oracle is run per case `--runs <n>`
  times (default 2, max 32) and unstable stdout/responses or exit codes are
  rejected before writing cases; `--runs 1` opts out explicitly. JSON output
  reports `oracle_runs` and `stability_checked`; MCP `blood_record` accepts
  `runs`.
- `bench` now requires recorded-case parity before timing, alternates port and
  original execution order to reduce bias, and reports per-run median and p95
  in human and JSON output (`parity_checked`, `interleaved`,
  `port_median_ms`/`port_p95_ms`, `original_median_ms`/`original_p95_ms`).
- Bundled coding-agent skill under `skills/blood-anything/` (`SKILL.md` plus
  `references/verification.md`, `json-function.md`, and `languages.md`),
  included in the npm package.

### Changed

- Legacy stdin/stdout units keep byte-exact comparison and behavior unchanged.
- `gate` differential checks and `shrink`/`shadow`/`fuzz` can resolve a function
  unit's oracle automatically from the manifest instead of requiring `--cmd`.

## 0.4.0 — 2026-12-23

### Added

- `canary <unit>` calibrates replay: real recorded stdout/exit answers must be
  accepted and deterministic alterations of every expectation must be rejected
  (catches tautological or broken comparators).
- `mutate <unit> [--limit <n>] [--strict] [--json]` mutation-tests ports: plans
  single operator/boolean mutations outside comments and literals, compiles each
  mutant with the real Blood compiler in a temporary unit copy, replays recorded
  cases, and reports killed/survived/inconclusive mutants with the killing case.
  Writes `.blood-anything/last-mutate.json`; mutant runs are timeout-bounded so
  nonterminating mutants count as killed.
- `challenge <unit> --cases <file> [--keep] [--shrink] [--budget <n>]` validates
  external cases against the original command and port without rebasing the
  recording. `--keep` appends port mismatches as `source=challenge` regressions
  with valid provenance update (ignoring the external cases file itself when
  validating the pre-existing recording), and `--shrink` minimizes failures.
- `shrink <unit> --input <text> [--cmd <cmd>] [--budget <n>]` minimizes a known
  failing stdin input via bounded delta debugging (lines then chars) and reports
  the smaller counterexample, original/port outputs, and mismatch group.
- `fuzz --shrink [--budget <n>]` minimizes each failing fuzz input and records
  `original_input`, `shrink_trials`, and `shrink_budget_exhausted` in failures
  and kept regression cases.
- `report <unit> --junit <file>` writes JUnit XML from gate checks (failures as
  `<failure>`, skips as `<skipped>`, XML-escaped).
- `verifier` prints tool version, executable SHA-256, Blood compiler path/hash,
  and local runtime versions/hashes. Gate receipts now include
  `verifier_sha256`; a different verifier binary makes old receipts stale.
- MCP server: added `blood_canary`, `blood_mutate`, `blood_challenge`,
  `blood_shrink`, and `blood_verifier`, plus `junit` on `blood_report` and
  `shrink`/`budget` on `blood_fuzz` — 25 tools total.
- `selftest` now runs 15 planted checks, adding altered-answer rejection,
  mutation planning, shrinking, and verifier fingerprint checks.
- README documents published install methods: `cargo install blood-anything`
  (crates.io), `cargo binstall blood-anything`, `npm install -g blood-anything`
  (npm), and GitHub release artifacts.

### Changed

- Process helper supports wall-clock timeouts (`run_program_with_timeout`) and
  reports `timed_out` on captured results; mutation replay uses a 3 second limit
  per case.
- Automation and JSON output for new commands are schema-versioned and append
  audit events (`canary`, `mutate`, `challenge`, `shrink`).

## 0.3.0 — 2026-12-23

### Added

- Recording provenance: `record` writes `recorded-from.json` (case digest,
  original command, source-tree fingerprint, tool version). `gate`, `drift`,
  `confidence`, and `obligations` reject tampered, invalid, or stale recordings
  with actionable re-record messages.
- `record <unit> --cmd <cmd>` now works without a cases file and automatically
  merges a deterministic edge-case suite (`--no-edge-cases` opts out). Cases
  carry `source` tags (`edge`, `input`, `fuzz`, `manual`) persisted in
  `cases.jsonl`, while recording metadata binds the recording to its original
  command and source tree.
- New `gate` checks: `recording` integrity and `literals` anti-hardcoding scan
  (catches ports that embed recorded expected outputs as literal answer tables;
  `// recorded-literal: <reason>` documents intentional literals).
- Held-out differential gate inputs use fresh single-edit perturbations plus
  semantic mutations instead of replaying recorded seeds, with mismatch group
  IDs and first-diff locations in failure details.
- `gate` writes a machine-readable receipt to `.blood-anything/last-gate.json`
  with schema, source/case digests, differential seed, and verdict.
- `diff` groups mismatches by cause using stable FNV-1a group IDs, reports the
  first differing line/column/context, supports `--all`, writes
  `.blood-anything/last-diff.json`, and emits richer JSON.
- `cases <unit> [--stats] [--minimize] [--minimize --write]` now reports
  input/output shapes plus source distribution, dedupes exact duplicate
  `(input, args)` cases atomically, keeps cases with conflicting expected
  outputs visible, and preserves valid provenance after `--write`.
- `fuzz` gained semantic generators (numeric, unicode, JSON, shell edge cases,
  and mutations) plus `--keep`, which appends failing inputs to
  `cases/cases.jsonl` as `source=fuzz` regression cases with groups and
  first-diff details; valid recording provenance is updated for appended cases.
- New `profile [path] --cmd <cmd>` command and measured profiling in `worth-it`:
  Node.js workloads run under V8's `--cpu-prof`, Python workloads under
  `cProfile`; results report hottest functions, locations, share, and an
  explicit Amdahl ceiling (`ceiling_basis: measured-profile`), falling back to
  the conservative heuristic when unsupported.
- `analyze` now resolves local imports per language, orders candidates
  dependency-first, includes `imported_by` counts and risk flags with
  `file:line` locations, and reports the expanded JSON schema.
- Expanded `selftest` to 11 planted checks, adding hardcoded-output detection,
  diff grouping/first-diff location, recording provenance ok/tamper/stale, and
  case minimization coverage.
- MCP server: added `blood_profile` and `blood_selftest`, plus new parameters
  for `blood_record` (`no_edge_cases`), `blood_diff` (`all`), `blood_fuzz`
  (`keep`), and `blood_cases` (`write`) — 20 tools total.

### Changed

- `bridge` and command hints now suggest `record <unit> --cmd '<command>'`.
- `diff`, `gate`, and replay human/JSON output include mismatch groups and
  first-difference context; gate JSON bumped to schema 2.
- `drift` and `confidence` surface recording status and gate receipt status.

### Fixed

- `cases --minimize` no longer silently drops cases where the same
  `(input, args)` produced different expected outputs; those conflicts are
  retained and reported.
- `cases --minimize --write` only rewrites provenance when the existing
  recording was valid, so it cannot launder an already-tampered recording.

## 0.2.0 — 2026-12-23

### Added

- `worth-it [path] --cmd <workload>` to time a real workload and report a
  conservative speedup ceiling with an honest *Keep the original* verdict when
  below target (`--target`, `--iterations`).
- `cases <unit> [--stats] [--minimize]` to inspect recorded cases, input shape
  distributions, and duplicate `(input, args)` entries.
- `drift <unit> [--cmd <cmd>]` to re-run the original command on recorded cases
  and fail when any answer changed since recording.
- `confidence <unit>` (alias: `coverage`) to score verification evidence and
  explicitly list edge cases not yet covered.
- `obligations [--check]` to list scaffolded units and cutover blockers.
- `log` backed by append-only `blood/audit.jsonl` tracking `bridge` and `drift`
  events.
- `selftest` to plant broken ports (`unsafe`, unbalanced delimiters, drifted
  outputs, incomplete units) in a scratch directory and prove checks catch them.
- Six new MCP tools (`blood_worth_it`, `blood_cases`, `blood_drift`,
  `blood_confidence`, `blood_obligations`, `blood_log`), bringing the server to
  18 tools.

### Changed

- Enhanced `bridge` scaffolding in `src/port.blood` with real Blood service
  mappings (`std.sys.Fs`, `std.sys.MemFs`, `std.sys.Net`, `std.sys.Clock`,
  `std.sys.Stdio`, `Tasks.Deterministic`), `@derive(std.Json, Eq, Show)` tips,
  and a `std.Tape` property-test template.
- Replaced `assets/logo.png` with tightly cropped `assets/banner.png`
  (`1802×927`, `1.94:1`) and refreshed `README.md`.

## 0.1.0 — 2026-12-23

### Added

- Real Blood compiler integration (`BLOOD_BIN`, `blood`, `bloodc`) for
  `build`, `diff`, `shadow`, `fuzz`, `bench`, `gate`, `package`, `report`, and
  `demo`. Missing compilers fail with installation instructions; there is no
  simulated pass mode.
- Valid Blood package scaffolding under `blood/<unit>/` with `package.blood`,
  `src/port.blood`, `blood-anything.json`, and `cases/cases.jsonl`.
- `record --cases <file>` with optional `--cmd` oracle execution to capture
  expected stdout and exit code from the original program.
- Exact stdout + exit-code replay in `diff`, live oracle comparison in `shadow`,
  deterministic fresh-input differential testing in `fuzz` and `gate`, and
  timing in `bench`.
- Definition-of-done `gate` checks covering manifest, safe source scan,
  compiler presence, `blood check`, `blood build`, recorded cases, replay,
  `blood test`, and differential inputs.
- `report` writes `REPORT.md`; `package` builds a distributor folder with
  SHA-256 metadata; `setup --write` merges `.mcp.json`.
- Full MCP JSON-RPC 2.0 stdio server with a dependency-free JSON parser and
  tools for doctor, analyze, bridge, record, build, diff, gate, report, map,
  shadow, fuzz, and bench.
- Platform npm packages (`blood-anything-<platform>-<arch>`) with a bundled
  release option, plus a release workflow, CI with real Blood and Clang, and
  project documentation (`README`, `CONTRIBUTING`, `SECURITY`).

### Changed

- `analyze` now skips build/cache directories (including `.blood` and
  `blood-demo`), supports single files, and produces a ranked plan with effect
  inference (`Pure`, `Fs`, `Net`, `Console`, `Error`).
- CLI argument validation rejects flags that do not apply to a command and
  supports `--flag=value` syntax.
- Removed all demo-mode labels, simulated build artifacts, and fallback
  launcher behavior. The npm launcher now always delegates to a real native
  binary and prints an actionable install message when none is available.
- `demo` is now a real end-to-end run against a Node.js original and the real
  Blood compiler; it fails if the compiler or Node.js is missing.

### Security

- Source safety checks ignore comments and string literals, detect raw-string
  literals, and validate delimiter balance before compilation.
- Recorded case files validate types, duplicate IDs, and manifest paths so unit
  metadata cannot escape the unit directory.
- Atomic file writes prevent partially written manifests, reports, and cases.
