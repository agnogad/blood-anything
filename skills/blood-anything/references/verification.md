# Verification and measurement

Use identical inputs, seeds, clocks, locale, dependencies, and reset conditions
on both sides. Compare exit status and both output streams; inspect filesystem,
network, and persisted-state side effects separately. For nondeterministic IDs
or timestamps, inject a deterministic source, or document the exact normalization
in the wrapper. Do not silently normalize away a difference you have not
declared.

## Exact comparison

- **`stdio` units** compare stdout and exit code. The expected value is the
  raw stdout captured from the original; stderr is captured for diagnostics but
  is not part of the recorded expected output. Record a wrapper if stderr is
  part of the contract.
- **`json-function` units** compare the whole canonical response envelope
  (`{ok, value|error, stdout, stderr}`), including error class/message, captured
  function stdout/stderr, types, values, object key sets (key order ignored),
  array order, and type-preserving markers. See
  [json-function.md](json-function.md).
- **Exit codes** are always compared. A timed-out or signal-terminated process
  is never treated as a pass.

No approximate tolerance is applied in exact mode. If the true contract is
approximate, normalize or quantize inside an explicit adapter and document the
tolerance and normalization in the recording/report rather than loosening the
comparator.

## Baseline stability

`record` executes the oracle `--runs <n>` times per case (default 2, max 32) and
rejects any case whose stdout/response or exit code changes between runs. It
fails before writing cases, listing the first output and the differing run.
Use `--runs 1` only when a nondeterministic oracle is intentional, and say so in
your report.

Keep the original runnable and re-check it with `drift <unit>` when suspicion
arises. A recording whose `recorded-from.json` provenance or case digest is
tampered with, invalid, or stale fails `gate`, `drift`, `confidence`, and
`obligations`.

## Evidence hierarchy

1. **`gate`** must pass and write `.blood-anything/last-gate.json`. It checks
   manifest validity, zero `unsafe`, balanced delimiters, valid recording
   provenance, anti-hardcoding literals, real `blood check` / `blood build` /
   `blood test`, recorded replay, and held-out differential checks when an
   oracle is configured.
2. **`canary`** calibrates the replay path: every real recorded answer must be
   accepted and deterministic alterations must be rejected. If canary fails,
   fix the verifier path before trusting any diff.
3. **`mutate`** compiles operator mutants with the real compiler and checks
   that recorded cases kill them (`--strict` fails on survivors/inconclusive).
4. **`fuzz` / `challenge` / `shadow`** probe inputs beyond the recorded set.
   `fuzz --keep` appends failing inputs as `source=fuzz` regressions and updates
   provenance; `challenge` never rebases the recording unless `--keep` is given.
   `shrink` minimizes a failing input with a bounded trial budget.
5. **`confidence` and `obligations --check`** expose what is still missing or
   uncovered. They do not replace running the checks.

A checksum or green test alone does not establish equivalence; report missing
surfaces, retained fallbacks, warnings, and stderr differences.

## Benchmarking

`bench <unit>` first replays the recorded cases and refuses to time a port that
does not match the baseline (`bench` fails with the first mismatch and suggests
`diff`). Then it runs the port, and the original command when recorded or passed
with `--cmd`, over the recorded cases:

- execution order alternates every iteration/case to reduce cache and drift bias;
- JSON includes `parity_checked`, `interleaved`, totals, mean, **median**, and
  **p95** per case run, plus speedup when the original is timed;
- use release builds (`blood build` uses the Blood project's build; keep flags
  and toolchain versions fixed) and compare on the same host;
- separate cold startup, steady-state work, and boundary/FFI costs. For hot
  loops, prefer an in-process harness rather than per-process spawning.

Record sample size, warmups, compiler/tool versions, target, and flags. A
single-run speedup number is not evidence; report variance and what remains
outside the ported unit.

## Coverage limits to report

A `gate` pass covers the sampled cases and generated inputs only. Before
claiming completion, state:

- number of recorded cases and their sources (`input`, `edge`, `fuzz`,
  `manual`, `challenge`, ...);
- checks that were skipped (e.g. `blood_tests` with no tests, `differential`
  with no oracle) and why;
- known nondeterminism and how it was handled;
- untested platforms, locales, encodings, error paths, concurrency, and large
  inputs;
- rollback path: keep the original reference available; do not delete it as
  part of the port.
