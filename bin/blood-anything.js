#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, "..");
const exeName = process.platform === "win32" ? "blood-anything.exe" : "blood-anything";

function findNativeBinary() {
  const candidates = [
    path.join(pkgRoot, "target", "release", exeName),
    path.join(pkgRoot, "target", "debug", exeName),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  const pathEnv = process.env.PATH || "";
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, exeName);
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

const nativeBin = findNativeBinary();
const args = process.argv.slice(2);

if (nativeBin) {
  const result = spawnSync(nativeBin, args, { stdio: "inherit" });
  if (result.error) {
    console.error(`error: failed to launch ${nativeBin}: ${result.error.message}`);
    process.exit(1);
  }
  process.exit(result.status ?? 1);
}

// Lightweight fallback when installed via npm without the Rust binary on PATH.
const cmd = args[0] || "help";
const wantsJson = args.includes("--json");

if (cmd === "-V" || cmd === "--version" || cmd === "version") {
  console.log("blood-anything 0.1.0 (demo, npm-fallback)");
  process.exit(0);
}

if (cmd === "doctor") {
  if (wantsJson) {
    console.log(
      JSON.stringify({
        mode: "demo",
        launcher: "npm-fallback",
        native_binary: null,
        blood_compiler: null,
        compiler_status: "blood-lang-unreleased",
        node: process.version,
      }),
    );
  } else {
    console.log("[DEMO] blood-anything doctor (npm fallback)");
    console.log("  native binary  : NOT FOUND (install via `cargo install blood-anything` for full CLI)");
    console.log("  blood compiler : NOT FOUND (Blood lang not released yet -> DEMO mode)");
    console.log(`  node           : ${process.version}`);
  }
  process.exit(0);
}

if (cmd === "help" || cmd === "-h" || cmd === "--help") {
  console.log(`blood-anything [DEMO] — npm launcher (0.1.0)

Blood lang is not released yet. For the full native CLI (analyze, bridge,
record, build, diff, gate, mcp, demo), install the Cargo package:

  cargo install blood-anything

Available in fallback mode:
  blood-anything --version
  blood-anything doctor [--json]
  blood-anything help
`);
  process.exit(0);
}

console.error(
  `error: '${cmd}' requires the native blood-anything binary. Install it with: cargo install blood-anything`,
);
process.exit(1);
