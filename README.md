<p align="center">
  <img src="./assets/banner.png" alt="blood-anything" width="440">
</p>

<h1 align="center">Blood Anything</h1>

<p align="center"><b>Check a Blood port against the program it replaces.</b></p>

<p align="center">
  <a href="https://crates.io/crates/blood-anything"><img src="https://img.shields.io/crates/v/blood-anything?style=flat&colorA=111111&colorB=c41224&label=crates.io" alt="crates.io version"></a>
  <a href="https://www.npmjs.com/package/blood-anything"><img src="https://img.shields.io/npm/v/blood-anything?style=flat&colorA=111111&colorB=c41224&label=npm" alt="npm version"></a>
  <a href="https://github.com/agnogad/blood-anything/stargazers"><img src="https://img.shields.io/github/stars/agnogad/blood-anything?style=flat&colorA=111111&colorB=c41224&label=stars" alt="GitHub stars"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT-111111?style=flat&colorA=111111&colorB=c41224" alt="MIT license"></a>
  <a href="src"><img src="https://img.shields.io/badge/zero_deps-Rust-c41224?style=flat&colorA=111111&colorB=c41224" alt="Zero-dependency Rust"></a>
  <a href="https://github.com/anomalyco/blood"><img src="https://img.shields.io/badge/target-Blood_0.0.19+-c41224?style=flat&colorA=111111&colorB=c41224" alt="Blood 0.0.19+"></a>
</p>

**Blood Anything** records what a program does, compiles your [Blood](https://github.com/anomalyco/blood) port with the real `blood` compiler, replays the exact same inputs, and shows you where the two differ. Run it locally with or without a coding agent. Zero external Cargo or npm dependencies, no account, and no telemetry.

<table>
<tr>
<td width="33%" valign="top">
<b>Zero-dep CLI</b><br>
One native Rust binary (plus matching npm launcher). Analyze, record, build, replay, diff, fuzz, shadow, and gate every slice.<br>
<a href="#install">Install</a>
</td>
<td width="33%" valign="top">
<b>Blood-native ports</b><br>
Scaffolds real <code>package.blood</code> units with <code>needs</code>/<code>fails</code> effect signatures, <code>provide</code> mock-service hints, and <code>std.Tape</code> property tests.<br>
<a href="#why-blood">Why Blood</a>
</td>
<td width="33%" valign="top">
<b>30-tool MCP server</b><br>
Connect Claude Code, Codex, or any MCP client over stdio JSON-RPC 2.0 with <code>blood-anything setup --write --skill</code>.<br>
<a href="#mcp-server">MCP setup</a>
</td>
</tr>
</table>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#is-blood-worth-it">Is Blood worth it?</a> ·
  <a href="#try-it">Try it</a> ·
  <a href="#why-blood">Why Blood</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#what-gate-verifies">Gate</a> ·
  <a href="#mcp-server">MCP</a> ·
  <a href="#security-and-privacy">Privacy</a>
</p>

---

## Install

### Requirements

- [Blood compiler](https://github.com/anomalyco/blood) `0.0.19` or newer (required for `build`, `diff`, `gate`, and the other verification commands)
- [Clang](https://clang.llvm.org/) `16` or newer (required by `blood build`)
- Node.js `18+` for the npm launcher and the built-in end-to-end demo
- Rust `1.88+` only when installing from crates.io or source

### Published packages (crates.io, npm, prebuilt binaries)

```sh
# Rust binary from crates.io
cargo install blood-anything

# or prebuilt binary from GitHub Releases without a Rust toolchain
cargo binstall blood-anything

# or npm launcher (bundles/selects the matching platform binary)
npm install -g blood-anything

# or directly from git
cargo install --git https://github.com/agnogad/blood-anything
```

- **crates.io**: [`blood-anything`](https://crates.io/crates/blood-anything) (`cargo install blood-anything`)
- **npm**: [`blood-anything`](https://www.npmjs.com/package/blood-anything) (`npm install -g blood-anything`)
- **GitHub Releases**: tarballs `blood-anything-v<version>-<target>.tar.gz`, standalone `blood-anything-<target>` binaries, and `SHA256SUMS`

```sh
# 1. Install the Blood toolchain
curl -fsSLO https://github.com/anomalyco/blood/raw/HEAD/tools/install/install.sh && sh install.sh
export PATH="$HOME/.blood/bin:$PATH"

# 2. Install blood-anything (see methods above)
cargo install blood-anything

# 3. Verify your setup and scan a repo
blood-anything doctor
blood-anything analyze .
```

If Blood is installed elsewhere, set `BLOOD_BIN` to the compiler executable. `analyze` scans source files (skipping build/cache directories), infers likely effects (`Pure`, `Fs`, `Net`, `Console`, `Error`), resolves local imports per language so dependencies are ordered before their callers, flags risk patterns with `file:line`, and ranks migration candidates without running your code or calling a model.

## Is Blood worth it?

Before porting anything, measure a real workload. `worth-it` runs it multiple times, reports median/min/max latency, and uses a real runtime profile when possible: `node <script>` is sampled with V8's `--cpu-prof`, `python <script>` runs under `cProfile`, and `go test ...` runs with `-cpuprofile` + `go tool pprof`. The hottest named function's runtime share becomes an explicit Amdahl ceiling (`measured-profile` basis). For other commands it falls back to a conservative heuristic and says so.

```sh
blood-anything worth-it . --cmd "node bench.mjs" --target 1.3
# Just the profile, with hot functions and source locations:
blood-anything profile . --cmd "node bench.mjs"
```

```text
# Is Blood worth it? Worth a closer look

Workload `node bench.mjs` ran 5x (median 142.30 ms, min 138.10 ms, max 149.40 ms, exit 0).
Ceiling estimate: 8.13x (basis: measured-profile; target: 1.30x).
Measured hot function: hot at bench.mjs:1 (87.7% inclusive, 131.20 ms).

- Best first candidate: src/parser.ts (TypeScript, 184 lines, effects: Pure)
```

When a workload is already fast or dominated by OS spawn overhead, it tells you to **keep the original** unless you specifically want Blood's zero-`unsafe` guarantees, typed effects, or smaller WebAssembly builds.

## Try it

### Check the verifier itself

Run `selftest` in any directory. It plants intentionally broken ports and recordings (hardcoded answer tables, `unsafe` blocks, unbalanced delimiters, drifted oracle outputs, tampered/stale recording provenance, duplicate cases, incomplete units) and exercises the verifier's calibration helpers (altered-answer rejection, mutation planning, input shrinking, verifier fingerprinting) in a scratch folder, verifying that `blood-anything` catches every one of them:

```sh
blood-anything selftest
```

### Run the full end-to-end loop

```sh
# Full analyze -> bridge -> record -> build -> diff -> shadow -> gate -> report demo
blood-anything demo
```

Or migrate one unit of your own repository step by step:

```text
analyze -> worth-it -> bridge -> record -> port src/port.blood -> build -> diff -> canary -> mutate -> drift -> shadow -> fuzz -> challenge -> gate -> enable -> bench -> report
```

```sh
# 1. Scaffold a real Blood package under blood/greet/
blood-anything bridge greet --cmd "node original.mjs" --effects Console

# 2. Record baseline inputs and capture expected stdout + exit codes.
#    --cmd alone also works: it merges a deterministic edge-case suite.
cat > inputs.jsonl <<'JSONL'
{"id":"empty","input":""}
{"id":"world","input":"world"}
JSONL
blood-anything record greet --cases inputs.jsonl --cmd "node original.mjs"
# or: blood-anything record greet --cmd "node original.mjs"

# 3. Inspect case distribution, dedupe, and see what the recording missed
blood-anything cases greet --stats --minimize
blood-anything cases greet --minimize --write   # atomic dedupe, keeps valid provenance
blood-anything confidence greet

# 4. Implement blood/greet/src/port.blood, then compile and verify
blood-anything build greet
blood-anything diff greet
blood-anything canary greet                 # replay accepts real answers, rejects altered ones
blood-anything mutate greet --limit 8 --strict
blood-anything drift greet
blood-anything shadow greet
blood-anything fuzz greet --iterations 50 --seed 42 --shrink
blood-anything challenge greet --cases extra-cases.jsonl --shrink
blood-anything shrink greet --input "known failing input"   # minimize one mismatch
blood-anything gate greet --json
blood-anything report greet --junit junit.xml
blood-anything verifier
```

**What a pass means.** `diff` compares exact stdout and exit codes against `cases/cases.jsonl`, groups mismatches by cause with stable IDs, and reports the first differing line/column. `canary` calibrates the replay comparator, `mutate` compiles one small operator mutant at a time and checks that recorded cases kill it, and `challenge` tests extra cases against both original and port without rebasing the recording (`--keep` appends regressions). `fuzz --shrink` and `shrink` minimize failing stdin with bounded delta debugging. `gate` enforces manifest validity, zero `unsafe`, balanced delimiters, recording provenance (`recorded-from.json`), anti-hardcoding literal checks, real `blood check` / `blood build` / `blood test`, recorded replay, and held-out fresh differential inputs when `original_cmd` is set. Run `confidence <unit>` to see what edge cases (unicode, multiline, empty, whitespace, large payloads, error paths) and checks were **not** covered yet.

## Porting a single function (exact `json-function` protocol)

For library functions, you do not need a stdin/stdout wrapper at all. Point `blood-anything` at the original source file and exported function name. It speaks a small JSON protocol (`{"fn":"name","args":[...]}` on stdin, `{ok,value|error,stdout,stderr}` on stdout) that mirrors rust-anything's function harness and preserves types that plain JSON loses (`NaN`, `Infinity`, `-0`, `1.0` vs `1`, big ints, `undefined`, symbols, bytes, tuples, sets, non-string-keyed maps, errors, and captured stdout/stderr).

```sh
# List all 57 supported languages, runtimes, extensions and harness status
blood-anything languages

# 1. Scaffold a function unit (language can be inferred from --file)
blood-anything bridge math-ops --language python --file src/math_ops.py --function add

# 2. Record from the original with a built-in native harness driver.
#    Edge cases cover zero/one/negative/null/true/false/empty/unicode/multiline,
#    big ints, floats, NaN/Infinity/-0, bytes, tuples, sets, maps, arrays,
#    objects, and wrong arity. --cmd '<wrapper>' overrides the oracle.
blood-anything record math-ops

# 3. Implement port_add in blood/math-ops/src/port.blood, returning
#    response_ok(value) or response_err("ErrorType", "message").
blood-anything diff math-ops
blood-anything gate math-ops
```

Built-in native drivers exist for **Python, JavaScript, TypeScript, Ruby, PHP, Perl, Lua, and Shell** (the runtime is probed automatically; `blood-anything doctor` shows availability). Every other supported language can use the same protocol by supplying a JSON-function wrapper command with `--cmd`, or by recording expected responses in a cases file. The comparator checks the full response envelope: value types and values, object key sets (ignoring key order), array order, error class and message, captured stdout/stderr, `NaN`/`-0`/`undefined`, marker distinctions, and exit codes. `diff`, `canary`, `mutate`, `challenge`, `shrink`, `drift`, `shadow`, `fuzz`, held-out differential checks in `gate`, and `confidence` all use the same comparator in function mode.

Once `gate` passes, `blood-anything enable <unit>` generates a drop-in host bridge under `blood/<unit>/bridge/` (with `BLOOD_MODE=port|shadow|original` and `BLOOD_FALLBACK=1` runtime controls) and—for Python and JS/TS function ports—reversibly rebinds the original function to the compiled Blood binary. `blood-anything disable <unit>` restores the original file verbatim.

```text
# Manifest fields added for function ports (optional, schema 1 stays compatible)
{
  "unit": "math-ops",
  "protocol": "json-function",
  "language": "python",
  "original_file": "src/math_ops.py",
  "function": "add",
  "arity": 2
}
```

Legacy byte-exact stdin/stdout units (`--cmd "node original.mjs"` without `--function`) are unchanged.

## Where should I start?

| Your question | First step |
| --- | --- |
| Is Blood worth it for my workload? | `blood-anything worth-it . --cmd "<workload>"` (or `profile` for hot functions) |
| Which file should I port first? | `blood-anything analyze .` (ranked by size and purity) |
| Did my recording miss edge cases? | `blood-anything cases <unit> --stats --minimize` and `blood-anything confidence <unit>` |
| Can I trust the recording and case file? | `blood-anything drift <unit>` and `blood-anything gate <unit>` (recording integrity) |
| Did the original program change since recording? | `blood-anything drift <unit>` |
| What still blocks cutover? | `blood-anything obligations --check` |
| Can I trust the verifier itself? | `blood-anything selftest` and `blood-anything verifier` |
| Would my recorded cases catch a wrong port? | `blood-anything canary <unit>` and `blood-anything mutate <unit> --strict` |
| Is a fuzz mismatch hiding behind noisy input? | `blood-anything fuzz <unit> --shrink` or `blood-anything shrink <unit> --input "<text>"` |
| What should I run next? | `blood-anything next [unit]` (exact next command toward cutover) |
| How do I switch callers to the Blood port safely? | `blood-anything enable <unit>` (reversible with `disable <unit>`) |
| How do I save learned migration invariants? | `blood-anything rules add "<rule>"` (persisted in `blood/RULES.md`) |
| How do I publish gate results & scorecard in CI/PRs? | `blood-anything report <unit> --junit junit.xml` (writes `REPORT.md` + `card.svg`) |
| What happened in previous runs? | `blood-anything log` (reads `blood/audit.jsonl`) |

## Why Blood

[Blood](https://github.com/anomalyco/blood) brings several advantages that fit incremental, verified migrations unusually well:

- **Explicit capabilities (`needs` / `fails`)** — Functions declare every side effect and error type directly in their signature. `blood-anything bridge` maps inferred effects straight into real Blood service hints (`std.sys.Fs`, `std.sys.Net`, `std.sys.Clock`, `std.sys.Stdio`, `std.tasks.Tasks`).
- **Trivial mocking with `provide`** — Swap live I/O for in-memory fakes in tests with zero frameworks:

```rust
fn page_size() -> u64 needs { std.sys.Fs } {
    let text = std.sys.Fs.read_text("page_size.txt") ?? ""
    std.num.parse_u64(text.trim()) ?? 25
}

test "read the page size from a file" {
    provide { std.sys.MemFs } {
        std.sys.write_text("page_size.txt", "50\n")?
        assert page_size() == 50
    }
}
```

- **Built-in property-based testing with shrinking** — Combine `blood-anything fuzz` with Blood's native `std.Tape` property tests:

```rust
test "pagination never loses rows" (seed: u64, mut random: std.Tape) {
    let rows = random.pick(1000)
    assert page_count(rows) * 25 >= rows
}
```

- **Zero `unsafe`, no GC, no lifetime annotations** — Lexical ownership checked at compile time; `blood-anything gate` also rejects any `unsafe` token in ported source.
- **Fast incremental checks** — `blood check` and `blood test` reuse definition-addressed results.
- **Small WebAssembly & batteries included** — Built-in `@derive(std.Json, Eq, Show)`, `@derive(sql.Row)`, `@derive(http.Api)`, native `ui`, `bsqlite`, `pg`, `http`, `grpc`, `regex`, and compression libraries.

## Languages

`analyze` scans and ranks source files across:

TypeScript / JavaScript · Python · Java · C · C++ · C# · Go · Rust · Kotlin · Ruby · PHP · Perl · Swift · PowerShell · Lua · R · Julia · Dart · Scala · Elixir · Erlang · Haskell · Clojure · OCaml · F#, Zig, Nim, Groovy, Objective-C, Shell, SQL, Fortran, COBOL, Crystal, D, Pascal, MATLAB, Scheme, Common Lisp, Prolog, Ada, Assembly, Tcl, AWK, Solidity, Gleam, Elm, Visual Basic, Verilog, VHDL, Haxe, Vala, Cython, GDScript, Clarion and Blood itself — run `blood-anything languages` for the full registry with extensions, runtimes and harness support.

## Commands

<details>
<summary>Show full command reference</summary>

| Command | What it does |
| --- | --- |
| `analyze <path>` | Scan files, count lines by language, infer `Pure`/`Fs`/`Net`/`Console`/`Error` effects, order by internal dependencies, flag risks with `file:line`, and rank candidates. |
| `worth-it [path] --cmd <cmd>` | Time a workload, profile Node.js/Python when possible, and estimate whether porting to Blood is worth it (`--target <x>`, `--iterations <n>`). |
| `profile [path] --cmd <cmd>` | Run V8 CPU profiler (`node`) or `cProfile` (`python`), list hottest functions with locations, and compute the Amdahl ceiling. |
| `languages` | List supported source languages, extensions, aliases, package registries, runtimes and native/wrapper harness support (`--json` for the full registry). |
| `bridge <unit>` | Scaffold `blood/<unit>/` with `package.blood`, `blood-anything.json`, `src/port.blood`, and `cases/`. Add `--language <lang> --file <path> --function <name>` for a `json-function` port (`--protocol`, `--arity` optional). |
| `record <unit> [--cases <file>] [--cmd <cmd>]` | Write `cases/cases.jsonl`, capture stdout + exit code from the original, and merge a deterministic edge-case suite (`--no-edge-cases` disables; `--cmd` alone works). The oracle is re-run per case (`--runs`, default 2) and unstable outputs/exit codes are rejected. Function units can omit `--cmd` to use the built-in language harness, and function responses are canonicalized by the protocol comparator. Writes `recorded-from.json` provenance. |
| `cases <unit>` | Summarize recorded cases; `--stats` shows input/output shapes and sources, `--minimize [--write]` detects/dedupes exact duplicate `(input, args)` while keeping conflicting outputs visible. |
| `build <unit>` | Run real `blood build <entry> -o <binary>` and record compiler version + source SHA-256 in `target/build.json`. |
| `diff <unit>` | Replay recorded cases against the compiled Blood binary; exact stdout and exit code match, mismatches grouped by cause with first-diff location (`--all` lists every failure). Writes `.blood-anything/last-diff.json`. |
| `canary <unit>` | Calibrate replay: every real recorded answer must be accepted, while deterministically altered stdout and exit expectations must be rejected. |
| `mutate <unit>` | Mutation-test the port: apply one operator/boolean mutation at a time to a temp copy, compile with the real Blood compiler, replay cases, and report killed/survived/inconclusive mutants (`--limit`, `--strict`, `--json`). Writes `.blood-anything/last-mutate.json`. |
| `challenge <unit> --cases <file>` | Validate extra cases against the original (when available) and port without modifying the recording; `--keep` appends port mismatches as `source=challenge` regressions with valid provenance update, `--shrink` minimizes failing inputs. |
| `shrink <unit> --input <text>` | Minimize a known mismatching stdin input with bounded delta debugging (`--budget`, default 64 trials), reporting original/port outputs and mismatch group. |
| `drift <unit>` | Re-run `original_cmd` on every recorded case and fail if any original answer changed or recording provenance is tampered/invalid. |
| `shadow <unit>` | Run the original command and compiled port side by side; writes `shadow-report.{json,md}` with mismatch groups. |
| `fuzz <unit>` | Differential-fuzz with semantic generators (unicode, JSON, shell, numeric edge cases, mutations; `--iterations`, `--seed`); `--shrink` minimizes failures (`--budget`), `--keep` appends failing inputs as `source=fuzz` regression cases and preserves valid provenance. |
| `bench <unit>` | Replay recorded cases first and refuse to time a port that fails parity; then time the compiled port and original (when available) with alternating execution order, reporting total, mean, median, and p95 per run. |
| `confidence <unit>` *(alias: `coverage`)* | Score verification evidence, recording integrity, literal cleanliness, gate receipt, and list what is not covered. |
| `obligations` | List every unit under `blood/` and remaining blockers including provenance, literals, and gate receipt (`--check` exits non-zero if blocked). |
| `gate <unit>` | Run all definition-of-done checks (PASS/FAIL, exit non-zero on failure) and write `.blood-anything/last-gate.json`. |
| `selftest` | Plant broken ports/recordings in a scratch directory and prove static, provenance, diff, literal, minimization, drift, obligation, calibration, mutation-planning, shrinking, and verifier-fingerprint checks work. |
| `log` | Print the append-only audit trail from `blood/audit.jsonl`. |
| `report <unit>` | Run `gate`, write `blood/<unit>/REPORT.md` and `blood/<unit>/card.svg` scorecard, and optionally emit JUnit XML with `--junit <file>`. |
| `package <unit>` | Create `blood/<unit>/dist/<unit>/` with binary, README, and SHA-256 checksums. Never publishes. |
| `enable <unit>` | Generate a drop-in bridge (`BLOOD_MODE=port\|shadow\|original`, `BLOOD_FALLBACK=1`) and reversibly rewire Python/JS/TS callers after `gate` passes (`--force` overrides). |
| `disable <unit>` | Revert `enable` and restore the original source file verbatim. |
| `next [unit]` | Inspect provenance, build, diff, gate, bench, and cutover state and return the single exact next command to run. |
| `map` | List scaffolded units under `blood/` with case counts, recording status, gate verdict, speedup, and cutover state. |
| `doctor` | Report Blood compiler, Clang, local runtimes, and native `json-function` harness availability. |
| `verifier` | Show tool version, executable SHA-256, Blood compiler fingerprint, and local runtime paths/hashes used for gate receipt staleness. |
| `rules [add "<rule>"]` | Show built-in Blood port rules plus persistent project rules from `blood/RULES.md`, or add a new learned invariant. |
| `setup [--write] [--skill]` | Print or merge the MCP client config into `.mcp.json` and optionally install the embedded coding-agent skill into `.agents/skills/blood-anything/SKILL.md`. |
| `clean` | Remove `target/` and `.blood/` caches under `blood/*`. |
| `demo` | Run the complete end-to-end loop in `./blood-demo` (or `--cwd <dir>`). |
| `mcp` | Serve workflow tools over stdio using MCP JSON-RPC 2.0. |

Common flags: `--json`, `--cwd <dir>`, `-h`/`--help`, `-V`/`--version`.
Command flags: `--language`/`--file`/`--function`/`--protocol`/`--arity` (bridge, record, demo), `--all` (diff), `--no-edge-cases`/`--runs` (record), `--keep`/`--shrink`/`--budget` (fuzz, challenge), `--limit`/`--strict` (mutate), `--input`/`--budget`/`--cmd` (shrink), `--junit` (report), `--write` (cases --minimize or setup), `--stats`/`--minimize` (cases), `--iterations`/`--seed`/`--target`/`--cmd`/`--check`.

</details>

## Unit layout

```text
blood/<unit>/
├── package.blood              # real Blood package manifest (entry <pkg>.main)
├── blood-anything.json        # workflow manifest (schema 1)
├── src/port.blood             # Blood source; stdio adapter or json-function handler
├── cases/cases.jsonl          # recorded inputs, expected stdout, exit code, source tag
├── recorded-from.json         # recording provenance: case digest + source tree fingerprint
├── .blood-anything/           # local receipts: last-gate.json, last-diff.json
├── target/                    # Blood build output (gitignored)
├── dist/                      # package output (gitignored)
├── REPORT.md                  # written by `report`
└── shadow-report.{json,md}    # written by `shadow`
```

Workspace audit trail: `blood/audit.jsonl` (append-only JSONL written by workflow commands). Local receipts live under `blood/<unit>/.blood-anything/` and are not part of the source fingerprint.

## What `gate` verifies

| Check | Requirement |
| --- | --- |
| `manifest` | `blood-anything.json` is readable and valid. |
| `no_unsafe` | Non-empty source, zero `unsafe` keywords in code (comments/strings ignored), balanced delimiters. |
| `cases` | At least one recorded case exists with an expected output. |
| `recording` | `recorded-from.json` verifies the case digest, original command, and original source fingerprint (tampered/stale/missing/invalid fails). |
| `literals` | Port source does not embed recorded expected outputs as answer-table literals (excuse with `// recorded-literal: <reason>`). |
| `compiler` | Blood compiler found (`BLOOD_BIN`, `blood`, or `bloodc`). |
| `blood_check` | `blood check` succeeds in the unit directory. |
| `blood_build` | `blood build <entry> -o <binary>` succeeds and produces the binary. |
| `replay` | Every recorded case matches compiled stdout and exit code. |
| `blood_tests` | If tests exist, `blood test` passes (skipped when none exist). |
| `differential` | When an oracle is available (`original_cmd` or resolved language harness), held-out fresh inputs match the original using the active protocol comparator (skipped otherwise). |

A missing compiler is a hard failure for build checks — there is no simulated or fake pass mode. `gate` writes a JSON receipt to `.blood-anything/last-gate.json` including source/case digests and the verifier executable SHA-256 (`verifier_sha256`); changing the verifier binary, compiler inputs, source, or cases makes the receipt stale, and `confidence`/`obligations` treat a missing, stale, or failed receipt as a blocker.

## MCP server

`blood-anything mcp` speaks MCP over stdio and exposes:

`blood_languages` · `blood_doctor` · `blood_analyze` · `blood_worth_it` · `blood_profile` · `blood_verifier` · `blood_bridge` · `blood_record` · `blood_cases` · `blood_build` · `blood_diff` · `blood_canary` · `blood_mutate` · `blood_challenge` · `blood_shrink` · `blood_drift` · `blood_shadow` · `blood_fuzz` · `blood_bench` · `blood_confidence` · `blood_obligations` · `blood_gate` · `blood_next` · `blood_enable` · `blood_disable` · `blood_rules` · `blood_report` · `blood_map` · `blood_log` · `blood_selftest`

Run `blood-anything setup --write --skill` to merge `.mcp.json` and install the agent skill.

## Agent skill

For coding agents without MCP, the repository bundles a skill at [`skills/blood-anything/SKILL.md`](./skills/blood-anything/SKILL.md) (shipped with the npm package). It documents the exact-parity loop, verification/measurement rules, the `json-function` protocol, and per-language edge cases in `references/`. Point your agent at that folder or copy it into your agent's skills directory.

## Security and privacy

Recording runs the original program's real code. Work on a copy and use synthetic test data. `blood-anything` runs strictly locally: it sends none of your code, recordings, or results anywhere, collects no telemetry, and requires no account. See [SECURITY.md](./SECURITY.md) for the full threat model.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -- selftest
cargo run -- demo --cwd /tmp/blood-demo
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) for setup details and [CHANGELOG.md](./CHANGELOG.md) for release notes.

## License

MIT © [agnogad](https://github.com/agnogad). Ports and generated code in your repository are yours.
