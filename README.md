# blood-anything (DEMO)

> **Status: DEMO / Preview.** Blood lang is not generally released yet. Until a stable `blood`/`bloodc` compiler ships, `blood-anything` mirrors `rust-anything`'s exact migration loop with real repository analysis, algebraic-effect Blood scaffolding, and honest simulated build/replay/gate checks.

`blood-anything` is a single-binary Rust CLI (and matching npm launcher package) with **zero external dependencies** in both Cargo and npm.

## Same Workflow as `rust-anything`

```text
analyze -> bridge -> record -> port src/port.blood -> build -> diff -> shadow -> gate -> report
```

- **`analyze <path> [--json]`** — Scans your repo, counts lines by language, detects candidate side effects (`Pure`, `Fs`, `Net`, `Console`, `Error`), and prints a ranked Blood migration plan.
- **`bridge <unit>`** — Scaffolds `blood/<unit>/` with `blood.toml`, `blood-anything.json`, `cases/`, and an idiomatic `src/port.blood` stub using algebraic effects (`needs`/`fails`).
- **`record <unit> [--cases <file>]`** — Writes baseline cases into `cases/cases.jsonl` (uses deterministic demo cases if no file is given).
- **`build <unit>`** — Runs static demo syntax checks (no `unsafe`, balanced delimiters, non-empty `fn`) and emits a simulated artifact marker.
- **`diff <unit>`** — Replays recorded cases in **simulated** demo mode.
- **`gate <unit> [--json]`** — Emits `PASS-DEMO` / `FAIL` with explicit check breakdown. Never claims native Blood compilation when `bloodc` is absent.
- **`demo [--cwd <dir>]`** — Runs the full end-to-end demo loop in `./blood-demo` (or `--cwd`).
- **`doctor`**, **`map`**, **`rules`**, **`shadow`**, **`report`**, **`package`**, **`setup`**, **`clean`**, **`mcp`**, **`bench`**, **`fuzz`**.

## Packages

Both packages use the same name: **`blood-anything`**.

### Cargo (Rust)

```bash
# Local build
cargo build --release

# Install from crates.io (once published)
cargo install blood-anything
```

### npm (Node.js)

```bash
# Global install (once published)
npm install -g blood-anything

# Or try from repo root
npm test
```

The npm launcher automatically delegates to the native `blood-anything` binary (`target/release`, `target/debug`, or `PATH`). When the native binary is absent, it falls back cleanly to `doctor`, `--version`, and `help` with clear install instructions.

## Quick Demo

```bash
cargo run -- demo
```

## License

MIT © agnogad
