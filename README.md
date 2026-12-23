<p align="center">
  <img src="./assets/logo.png" alt="blood-anything logo" width="320" />
</p>

# blood-anything

Rewrite TypeScript/JavaScript, Python, C, Go, Ruby, Java, Kotlin, PHP, C#, Swift,
Rust or PowerShell apps in [Blood](https://github.com/anomalyco/blood), one
verified piece at a time.

`blood-anything` is a single-binary Rust CLI (and matching npm package) with
**zero external Cargo or npm runtime dependencies**. It drives the real Blood
compiler, records the original program's behavior, and checks the compiled
Blood port against those recordings and against fresh differential inputs.

```text
analyze -> bridge -> record -> port src/port.blood -> build -> diff -> shadow -> gate -> report
```

## Requirements

- [Blood compiler](https://github.com/anomalyco/blood) `0.0.19` or newer
- [Clang](https://clang.llvm.org/) 16 or newer for `blood build`
- Node.js 18+ for the npm launcher and the built-in end-to-end demo

Install the Blood toolchain:

```sh
curl -fsSLO https://github.com/anomalyco/blood/raw/HEAD/tools/install/install.sh
sh install.sh
export PATH="$HOME/.blood/bin:$PATH"
```

If Blood is installed elsewhere, set `BLOOD_BIN` to the compiler executable and
verify the setup with `blood-anything doctor`.

## Install

### Cargo

```sh
cargo install --git https://github.com/agnogad/blood-anything
# or, once published on crates.io
cargo install blood-anything
```

### npm

```sh
npm install -g blood-anything
```

The npm package installs the prebuilt binary for your platform as an optional
dependency (`darwin-arm64`, `darwin-x64`, `linux-arm64`, `linux-x64`,
`win32-x64`) or uses the bundled binaries in the all-in-one release tarball.
Linux binaries require glibc.

## Quick start

Try the full loop with the real compiler and a Node.js original program:

```sh
blood-anything demo
```

Then run the same workflow on your own repository:

```sh
# 1. Rank migration candidates and infer likely effects
blood-anything analyze ./your-repo

# 2. Scaffold a real Blood package under blood/<unit>/
blood-anything bridge greet --cmd "node original.mjs" --effects Console

# 3. Record inputs and capture expected outputs from the original command
cat > inputs.jsonl <<'JSONL'
{"id":"empty","input":""}
{"id":"world","input":"world"}
JSONL
blood-anything record greet --cases inputs.jsonl --cmd "node original.mjs"

# 4. Replace the body of blood/greet/src/port.blood with your Blood port

# 5. Compile and verify
blood-anything build greet
blood-anything diff greet
blood-anything shadow greet
blood-anything gate greet --json
blood-anything report greet
```

## Commands

| Command | What it does |
| --- | --- |
| `analyze <path>` | Scans files (skipping build/cache directories), counts lines by language, infers `Pure`, `Fs`, `Net`, `Console`, `Error` effects, and prints a ranked Blood migration plan. Accepts a directory or a single file. |
| `bridge <unit>` | Creates `blood/<unit>/package.blood`, `blood-anything.json`, `src/port.blood`, `cases/.gitkeep`, and `.gitignore`. `--cmd` stores the original command; `--effects a,b` sets suggested effects; `--force` overwrites an existing unit. |
| `record <unit> --cases <file>` | Reads a JSONL input file and writes `cases/cases.jsonl`. With `--cmd`, runs the original program through the shell and records stdout and exit code for every case; without `--cmd`, each case must carry its own `expected` (and optional `exit_code`). |
| `build <unit>` | Runs the real `blood build <entry> -o <binary>` in the unit directory and writes `target/build.json` with compiler version, source hash, and binary path. |
| `diff <unit>` | Replays every recorded case against the compiled Blood binary, comparing exact stdout and exit code. Exits non-zero on any mismatch. |
| `shadow <unit>` | Runs the original command and the compiled port side by side on recorded cases and writes `shadow-report.json` and `shadow-report.md`. |
| `fuzz <unit>` | Generates deterministic fresh UTF-8 inputs (`--iterations`, `--seed`) and compares the original command with the port. Exits non-zero on a mismatch. |
| `bench <unit>` | Times recorded cases against the port (and the original command when available). |
| `gate <unit>` | Definition-of-done checks: manifest, safe source scan, compiler presence, `blood check`, `blood build`, recorded cases, replay, `blood test` (when tests exist), and differential fuzzing when `original_cmd` is recorded. Prints PASS/FAIL and exits non-zero on failure. Supports `--json`, `--cmd`, `--iterations`, `--seed`. |
| `report <unit>` | Runs the gate and writes `blood/<unit>/REPORT.md` with the verdict and check table. |
| `package <unit>` | Builds the unit and creates `blood/<unit>/dist/<unit>/` with `bin/<binary>`, `README.md`, and `blood-anything-package.json` including SHA-256 checksums. Never publishes. |
| `map` | Lists scaffolded units under `blood/` with their case counts, build state, and recorded original command. |
| `doctor` | Reports whether Blood, Clang, and local runtimes are available. |
| `rules` | Prints the port rules: zero `unsafe`, explicit effects, pure leaves first, honest verification. |
| `setup` | Prints an MCP client configuration; `--write` merges it into `.mcp.json` in the target directory. |
| `clean` | Removes `target/` and `.blood/` caches under `blood/*`. |
| `demo` | Runs the complete analyze → bridge → record → build → diff → shadow → gate → report loop in `./blood-demo` (or `--cwd <dir>`) against a real original program and the real Blood compiler. |
| `mcp` | Serves the core workflow as MCP tools over stdio using JSON-RPC 2.0. |

Common flags: `--json`, `--cwd <dir>`, `-h`/`--help`, `-V`/`--version`.
Run `blood-anything help` for the full option list.

## Unit layout

```text
blood/<unit>/
├── package.blood              # real Blood package manifest (entry <pkg>.main)
├── blood-anything.json        # workflow manifest (schema 1)
├── src/port.blood             # Blood source; <pkg>.port reads stdin -> stdout
├── cases/cases.jsonl          # recorded inputs, expected stdout, exit code
├── target/                    # Blood build output (gitignored)
├── dist/                      # package output (gitignored)
├── REPORT.md                  # written by `report`
└── shadow-report.{json,md}    # written by `shadow`
```

Unit names use ASCII letters, digits, `-`, and `_`, start with a letter, and are
at most 64 characters. Blood package and namespace names replace `-` with `_`.

### Case format

Each line of `cases/cases.jsonl` is a JSON object:

```json
{"id":"world","input":"world","args":[],"expected":"hello, world","exit_code":0}
```

`id` defaults to `case-<line>`, `input` defaults to `""`, `args` defaults to
`[]`, `exit_code` defaults to `0`. `stdout` is accepted as an alias for
`expected`. Blank lines and lines starting with `#` are ignored. Duplicate IDs
are rejected.

The generated port contract is simple and explicit: the Blood `main` reads
UTF-8 input from stdin, calls `port_<package>(input)`, and writes the returned
string to stdout. Keep that adapter and replace the body of `port_<package>`
with the ported logic; add real Blood `needs`/`fails` declarations as needed.

## What `gate` verifies

| Check | Requirement |
| --- | --- |
| `manifest` | `blood-anything.json` is readable and valid. |
| `no_unsafe` | The source is non-empty, contains no `unsafe` keyword in code (comments and string literals are ignored), and has balanced delimiters. |
| `compiler` | A Blood compiler was found (`BLOOD_BIN`, `blood`, or `bloodc`). |
| `blood_check` | `blood check` succeeds in the unit directory. |
| `blood_build` | `blood build <entry> -o <binary>` succeeds and produces the binary. |
| `cases` | At least one recorded case exists and every case has an expected output. |
| `replay` | Every recorded case matches the compiled binary's stdout and exit code. |
| `blood_tests` | If tests are declared, `blood test` passes (skipped when no tests exist). |
| `differential` | When `original_cmd` is recorded, fresh generated inputs match the original command's stdout and exit code (skipped otherwise). |

A missing compiler is a hard failure for build-related checks; there is no
simulated or fallback pass mode.

## MCP server

`blood-anything mcp` speaks MCP over stdio and exposes:
`blood_doctor`, `blood_analyze`, `blood_bridge`, `blood_record`, `blood_build`,
`blood_diff`, `blood_gate`, `blood_report`, `blood_map`, `blood_shadow`,
`blood_fuzz`, and `blood_bench`. Use `blood-anything setup` to print a config,
or `blood-anything setup --write` to merge the server entry into `.mcp.json`.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -- demo --cwd /tmp/blood-demo
```

The integration tests invoke the real Blood compiler and Node.js, and skip only
when those tools are absent. See [CONTRIBUTING.md](./CONTRIBUTING.md) for the
full setup and [SECURITY.md](./SECURITY.md) for the threat model.

## License

MIT © agnogad
