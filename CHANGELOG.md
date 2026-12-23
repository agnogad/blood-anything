# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
