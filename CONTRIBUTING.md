# Contributing to blood-anything

Thanks for helping improve `blood-anything`. Bug reports, fixes, documentation
improvements, and real port write-ups are welcome. You do not need to ask
before opening a pull request for a focused bug fix.

## Before you start

- **Bug report:** open an issue with the command you ran, its output,
  `blood-anything --version`, your platform, and the Blood compiler version
  (`blood --version`). A minimal repro helps most.
- **Larger changes:** open an issue first for new commands, changes to the unit
  layout, case format, manifest schema, or gate semantics so the design can be
  agreed before implementation.
- **Security issue:** do not open a public issue; follow
  [SECURITY.md](./SECURITY.md).

## Requirements

| Tool | Version | Used for |
| --- | --- | --- |
| Rust | 1.88 or newer | building the CLI |
| Blood compiler | 0.0.19 or newer | `build`, `diff`, `gate`, `demo`, integration tests |
| Clang | 16 or newer | `blood build` |
| Node.js | 18 or newer | npm launcher, JS demo original, launcher tests |

Install Blood:

```sh
curl -fsSLO https://github.com/anomalyco/blood/raw/HEAD/tools/install/install.sh
sh install.sh --version 0.0.19
export PATH="$HOME/.blood/bin:$PATH"
```

The compiler can also be selected with `BLOOD_BIN`. Install Clang through your
system package manager; `blood-anything doctor` shows what is detected.

## Setup

```sh
git clone https://github.com/agnogad/blood-anything
cd blood-anything
cargo build
cargo test
```

Integration tests invoke the real Blood compiler and Node.js and skip only when
those tools are absent. Run `blood-anything doctor` if tests skip unexpectedly.

## Checks before opening a pull request

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -- demo --cwd "$(mktemp -d)"
cargo package --list --allow-dirty
npm pack --dry-run
node --test scripts/npm-launcher.test.mjs
node bin/blood-anything.js --version
```

The crate follows strict lints in `Cargo.toml`: no `unsafe`, no `unwrap`,
`expect`, or `panic` in production code, and clippy warnings are errors. Tests
may use `unwrap`/`expect`/`panic` through `clippy.toml`. Keep the crate free of
external Cargo dependencies unless there is a strong, discussed reason.

The npm launcher must never fabricate a version or fall back to a limited demo
mode. It must delegate to a real native binary or fail with install
instructions.

## Code layout

- `src/cli.rs` — argument parsing, options, help text.
- `src/blood.rs` — Blood compiler discovery, unit manifest, scaffolding, source
  safety scan, build/test wrappers.
- `src/cases.rs` — JSONL cases and deterministic input generation.
- `src/workflow.rs` — analyze/bridge/record/build/diff/shadow/fuzz/bench/gate/
  report/package/map/setup/clean/demo command implementations.
- `src/analyze.rs` — repository scan, effect inference, migration ranking.
- `src/mcp.rs` — MCP JSON-RPC stdio server and tool dispatch.
- `src/json.rs`, `src/process.rs`, `src/sha256.rs`, `src/fs_util.rs` —
  dependency-free support modules.

Keep the workflow honest: a check must fail or skip with a clear reason rather
than claim a pass without running the real compiler or binary.

## Adding or changing checks

When changing gate behavior:

1. Keep PASS/FAIL/SKIP semantics explicit in human and JSON output.
2. Add or update unit tests in `src/workflow.rs` using a temporary directory.
3. Integration tests must run against the real Blood compiler when it is
   installed; do not add simulated compiler outputs.
4. Update `README.md` (gate table and command docs) and `CHANGELOG.md`.

## Adding effect detection

Effect inference lives in `src/analyze.rs`. Add patterns conservatively and
cover them with a test using a temporary source file. Remember that inferred
effects are suggestions for `bridge --effects`; actual Blood `needs`/`fails`
declarations are checked by the compiler.

## Release process

Releases are tag-driven. `v<version>` must match `Cargo.toml` and the npm
package version. The release workflow runs the tests, builds platform binaries,
creates GitHub release archives with `SHA256SUMS`, publishes the bundled npm
package (or split platform packages via `scripts/npm-packages.mjs`), and
publishes the crate.

Before tagging:

1. Update `CHANGELOG.md`, `Cargo.toml`, root `package.json`, and
   `npm/blood-anything/package.json` versions/compatibility notes.
2. Run the full check list above.
3. Test `scripts/npm-packages.mjs` locally with stub binaries in
   `npm-bin/npm-<platform>/`.
