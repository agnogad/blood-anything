---
name: blood-anything
description: Port functions, libraries, CLIs or services to the Blood programming language with exact-parity verification. Use when asked to rewrite/port code to Blood, plan a Blood migration, record and replay behavior against the original, inspect verification coverage, or diagnose mismatches between an original program and a compiled Blood port.
---

# Blood Anything

`blood-anything` is a zero-dependency Rust CLI that records an original program's
observable behavior, compiles a real Blood port with the `blood` compiler, replays
the recorded inputs, and reports exact mismatches. It supports 57 source
languages, two verification protocols (`stdio` and `json-function`), and an MCP
server (`blood-anything mcp`).

Use the bundled CLI instead of writing ad-hoc harnesses. It runs entirely
locally and never fakes a compiler pass.

## Fast path

Check the toolchain and the repository first:

```sh
blood-anything doctor
blood-anything languages
blood-anything analyze .
```

Then port one narrow unit at a time:

```sh
# 1. Scaffold blood/<unit>/ (package.blood, manifest, src/port.blood, cases/)
blood-anything bridge <unit> --cmd '<original command>'

# 2. Record baseline cases from the original. The oracle is run twice by
#    default and unstable outputs/exit codes are rejected.
blood-anything record <unit> --cmd '<original command>'

# 3. Implement blood/<unit>/src/port.blood.

# 4. Compile and verify with the real Blood compiler.
blood-anything build <unit>
blood-anything diff <unit>
blood-anything canary <unit>
blood-anything fuzz <unit> --iterations 50 --seed 42 --shrink
blood-anything gate <unit>
blood-anything report <unit>
```

For a single exported function, use the exact `json-function` protocol instead
of wrapping stdin/stdout:

```sh
blood-anything bridge math-ops --language python --file src/math_ops.py --function add
blood-anything record math-ops          # built-in native driver or --cmd wrapper
# implement port_add / handle in blood/math-ops/src/port.blood
blood-anything diff math-ops
blood-anything gate math-ops
```

Read [references/json-function.md](references/json-function.md) for the envelope,
type markers, manifest fields, and supported native drivers.

## Migration loop

1. **Feasibility first.** Run `analyze <path>` and, when performance is the
   motivation, `worth-it . --cmd '<workload>'` or `profile`. Do not promise a
   rewrite when the workload is dominated by startup or system calls.
2. **Keep a working reference.** Preserve existing edits and keep the original
   runnable until the port passes `gate`.
3. **Choose a narrow boundary.** One function (`--function`), one stdin/stdout
   unit (`--cmd`), or one CLI subcommand. Do not mix independent units.
4. **Record a stable baseline.** Use deterministic inputs and synthetic data.
   `record` re-runs the oracle per case (`--runs <n>`, default 2, max 32) and
   fails on nondeterministic outputs; use `--runs 1` only when a flaky oracle is
   intentional. `--cmd` alone merges the deterministic edge-case suite
   (`--no-edge-cases` disables it).
5. **Port the behavior yourself.** Return `response_ok(value)` or
   `response_err(type, message)` in function mode; keep effects declared with
   `needs { ... }` and failures with `fails { ... }`. Zero `unsafe` is enforced.
6. **Verify, don't assume.** `diff` replays recorded cases; `canary` proves the
   comparator accepts real answers and rejects altered ones; `mutate` checks
   cases kill small mutants; `fuzz` and `challenge` probe fresh inputs;
   `drift` checks the original still behaves as recorded; `shadow` compares both
   side by side; `gate` is the definition-of-done receipt.
7. **Report honestly.** State the exact test commands, case counts, sampled
   coverage limits (`confidence <unit>`), and any remaining blockers
   (`obligations --check`). A pass covers sampled behavior, not all inputs.

## Rules that matter

- **Never edit recorded expectations to hide a mismatch.** Fix the port or
  record an intentional behavior change separately with the oracle.
- **No hardcoded answer tables.** `gate` scans port source for embedded
  recorded outputs (`// recorded-literal: <reason>` documents an intentional
  exception).
- **No fake passes.** `build`, `diff`, and `gate` require a real `blood`
  compiler; a missing compiler is a hard failure.
- **Run commands before claiming them.** Never report a check as passing until
  it actually ran and exited successfully.
- **Validate quality before timing.** `bench` refuses to time a port that fails
  parity on recorded cases, interleaves original and port runs, and reports
  median/p95 alongside totals. Include the original's startup cost and state
  what remains native or wrapped.

## Command map

| Need | Command |
| --- | --- |
| Toolchain, runtimes, native harnesses | `doctor`, `verifier` |
| Plan / rank candidates | `analyze <path>`, `worth-it --cmd ...`, `profile --cmd ...` |
| Scaffold | `bridge <unit> [--language --file --function --protocol --arity]` |
| Record + inspect cases | `record <unit>`, `cases <unit> --stats --minimize [--write]` |
| Build / replay | `build <unit>`, `diff <unit> [--all]` |
| Calibrate / harden | `canary`, `mutate [--strict]`, `challenge --cases <file> [--keep] [--shrink]`, `shrink --input <text>` |
| Fresh-input checks | `fuzz [--iterations --seed --shrink --keep]`, `shadow`, `drift` |
| Gate / evidence | `gate <unit>`, `next [unit]`, `confidence <unit>`, `obligations [--check]`, `report <unit> [--junit <file>]` |
| Cutover / rules | `enable <unit>`, `disable <unit>`, `rules [add "<rule>"]` |
| Measure | `bench <unit> [--iterations --cmd]` |
| Audit / package | `log`, `map`, `package <unit>` |
| Agents | `mcp`, `setup [--write] [--skill]` |

## References

- [references/verification.md](references/verification.md) — comparator
  semantics, evidence hierarchy, nondeterminism, benchmarking methodology, and
  coverage limits.
- [references/json-function.md](references/json-function.md) — request/response
  protocol, type markers, native drivers and wrappers.
- [references/languages.md](references/languages.md) — source-language edge
  cases and harness support; run `blood-anything languages --json` for the live
  57-language registry.
