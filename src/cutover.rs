//! Live cutover support: drop-in host-language bridges, `enable`, and `disable`.
//!
//! Once a unit passes `gate`, `enable` generates a self-contained bridge wrapper
//! under `blood/<unit>/bridge/` (with `BLOOD_MODE=port|shadow|original` and
//! `BLOOD_FALLBACK=1` support) and, for Python and JS/TS function ports, inserts
//! a reversible marked block into the original source file. `disable` removes
//! the exact marked lines and restores the original file verbatim.

use crate::blood::{UnitManifest, UnitPaths, ensure_built, load_unit, package_name_for};
use crate::cases::load_cases;
use crate::cli::{Options, VERSION};
use crate::fs_util::{ensure_within_dir, is_symlink, write_file_atomic};
use crate::harness::resolve_original_file;
use crate::json::{self, Json};
use crate::provenance::{gate_receipt_status, now_epoch_secs, receipt_dir};
use crate::sha256::sha256_hex;
use std::fs;
use std::path::{Component, Path, PathBuf};

const CUTOVER_FILE: &str = "cutover.json";

#[derive(Debug, Clone)]
pub struct CutoverState {
    pub enabled: bool,
    pub unit: String,
    pub language: Option<String>,
    pub function: Option<String>,
    pub original_file: Option<String>,
    pub bridge_file: String,
    pub wired_original: bool,
    pub original_sha256: Option<String>,
    pub updated_at: u64,
}

impl CutoverState {
    pub fn to_json(&self) -> Json {
        Json::object(vec![
            ("schema", Json::Int(1)),
            ("enabled", Json::Bool(self.enabled)),
            ("unit", Json::string(&self.unit)),
            ("language", Json::opt_string(self.language.as_deref())),
            ("function", Json::opt_string(self.function.as_deref())),
            (
                "original_file",
                Json::opt_string(self.original_file.as_deref()),
            ),
            ("bridge_file", Json::string(&self.bridge_file)),
            ("wired_original", Json::Bool(self.wired_original)),
            (
                "original_sha256",
                Json::opt_string(self.original_sha256.as_deref()),
            ),
            (
                "updated_at",
                Json::Int(i64::try_from(self.updated_at).unwrap_or(i64::MAX)),
            ),
        ])
    }

    pub fn from_json(value: &Json) -> Option<Self> {
        Some(Self {
            enabled: value.get_bool("enabled").unwrap_or(false),
            unit: value.get_str("unit")?.to_string(),
            language: value.get_str("language").map(str::to_string),
            function: value.get_str("function").map(str::to_string),
            original_file: value.get_str("original_file").map(str::to_string),
            bridge_file: value.get_str("bridge_file").unwrap_or("").to_string(),
            wired_original: value.get_bool("wired_original").unwrap_or(false),
            original_sha256: value.get_str("original_sha256").map(str::to_string),
            updated_at: value
                .get("updated_at")
                .and_then(Json::as_i64)
                .and_then(|v| u64::try_from(v).ok())
                .unwrap_or(0),
        })
    }
}

pub fn load_cutover_state(paths: &UnitPaths) -> Option<CutoverState> {
    let path = receipt_dir(paths).join(CUTOVER_FILE);
    let text = fs::read_to_string(path).ok()?;
    let value = json::parse(&text).ok()?;
    CutoverState::from_json(&value)
}

fn save_cutover_state(paths: &UnitPaths, state: &CutoverState) -> Result<(), String> {
    let path = receipt_dir(paths).join(CUTOVER_FILE);
    write_file_atomic(&path, &format!("{}\n", state.to_json().to_pretty_string()))
}

fn relative_path(from_dir: &Path, to_file: &Path) -> String {
    let from = fs::canonicalize(from_dir)
        .or_else(|_| std::path::absolute(from_dir))
        .unwrap_or_else(|_| from_dir.to_path_buf());
    let to = fs::canonicalize(to_file)
        .or_else(|_| std::path::absolute(to_file))
        .unwrap_or_else(|_| to_file.to_path_buf());
    let from_parts: Vec<Component<'_>> = from.components().collect();
    let to_parts: Vec<Component<'_>> = to.components().collect();
    let mut common = 0usize;
    while common < from_parts.len()
        && common < to_parts.len()
        && from_parts[common] == to_parts[common]
    {
        common += 1;
    }
    let mut rel = PathBuf::new();
    for _ in common..from_parts.len() {
        rel.push("..");
    }
    for part in &to_parts[common..] {
        rel.push(part.as_os_str());
    }
    let rendered = rel.to_string_lossy().replace('\\', "/");
    if rendered.starts_with('.') || rendered.starts_with('/') {
        rendered
    } else {
        format!("./{rendered}")
    }
}

fn bridge_filename(language: Option<&str>) -> &'static str {
    match language.unwrap_or("generic") {
        "python" => "port.py",
        "javascript" | "typescript" => "port.mjs",
        "ruby" => "port.rb",
        "php" => "port.php",
        "perl" => "port.pl",
        "lua" => "port.lua",
        "shell" => "port.sh",
        _ => "port.sh",
    }
}

fn render_python_bridge(unit: &str, function: &str, rel_binary: &str) -> String {
    let fn_json = Json::string(function).to_compact_string();
    let bin_json = Json::string(rel_binary).to_compact_string();
    let unit_json = Json::string(unit).to_compact_string();
    let template = r####"# Drop-in Blood port bridge generated by blood-anything (unit: __UNIT__).
# Runtime controls:
#   BLOOD_MODE=port     (default) call the compiled Blood binary
#   BLOOD_MODE=shadow   run both original & Blood port, log mismatches, return original
#   BLOOD_MODE=original bypass the Blood port and call the original function
#   BLOOD_FALLBACK=1    fall back to the original function if the Blood port errors
import base64, json, math, os, subprocess, sys
from pathlib import Path

UNIT = __UNIT_JSON__
FUNCTION = __FN_JSON__
BINARY = str((Path(__file__).resolve().parent / __BIN_JSON__).resolve())

_MARKERS = frozenset((
    "$bytes", "$complex", "$cycle", "$date", "$float", "$hash", "$int", "$map",
    "$num", "$object", "$range", "$regexp", "$set", "$sym", "$symbol", "$tuple",
    "$undefined",
))

def _enc(v):
    if v is None or isinstance(v, bool):
        return v
    if isinstance(v, int):
        return v if -(2**53 - 1) <= v <= 2**53 - 1 else {"$int": str(v)}
    if isinstance(v, float):
        if math.isnan(v): return {"$num": "NaN"}
        if math.isinf(v): return {"$num": "Infinity" if v > 0 else "-Infinity"}
        if v == 0.0 and math.copysign(1.0, v) < 0: return {"$num": "-0"}
        return {"$float": repr(v)} if v.is_integer() else v
    if isinstance(v, str):
        return v
    if isinstance(v, (bytes, bytearray)):
        return {"$bytes": base64.b64encode(bytes(v)).decode("ascii")}
    if isinstance(v, tuple):
        return {"$tuple": [_enc(x) for x in v]}
    if isinstance(v, (set, frozenset)):
        items = [_enc(x) for x in v]
        items.sort(key=lambda x: json.dumps(x, sort_keys=True, ensure_ascii=False))
        return {"$set": items}
    if isinstance(v, list):
        return [_enc(x) for x in v]
    if isinstance(v, dict):
        if all(isinstance(k, str) for k in v):
            out = {k: _enc(x) for k, x in v.items()}
            if len(out) == 1 and next(iter(out)) in _MARKERS:
                return {"$object": out}
            return out
        return {"$hash": [[_enc(k), _enc(x)] for k, x in v.items()]}
    return v

def _dec(v):
    if isinstance(v, list):
        return [_dec(x) for x in v]
    if not isinstance(v, dict):
        return v
    if len(v) == 1:
        k = next(iter(v))
        inner = v[k]
        if k == "$object": return {kk: _dec(vv) for kk, vv in inner.items()}
        if k == "$undefined": return None
        if k == "$num": return {"NaN": float("nan"), "Infinity": float("inf"), "-Infinity": float("-inf"), "-0": -0.0}[inner]
        if k == "$float": return float(inner)
        if k in ("$int", "$bigint"): return int(inner)
        if k in ("$bytes", "$buffer"): return base64.b64decode(inner)
        if k == "$tuple": return tuple(_dec(x) for x in inner)
        if k == "$set": return set(_dec(x) for x in inner)
        if k in ("$hash", "$map", "$dict"): return {_dec(p[0]): _dec(p[1]) for p in inner}
    return {k: _dec(x) for k, x in v.items()}

_BUILTINS = {
    "ValueError": ValueError, "TypeError": TypeError, "KeyError": KeyError,
    "IndexError": IndexError, "ZeroDivisionError": ZeroDivisionError,
    "RuntimeError": RuntimeError, "OverflowError": OverflowError,
}

def call_blood(*args):
    payload = json.dumps({"fn": FUNCTION, "args": [_enc(a) for a in args]}, ensure_ascii=False)
    proc = subprocess.run([BINARY], input=payload.encode("utf-8"), capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"blood port '{UNIT}' exited with {proc.returncode}: {proc.stderr.decode('utf-8', 'replace')}")
    resp = json.loads(proc.stdout.decode("utf-8"))
    if resp.get("stdout"):
        sys.stdout.write(resp["stdout"])
    if resp.get("stderr"):
        sys.stderr.write(resp["stderr"])
    if resp.get("ok"):
        return _dec(resp.get("value"))
    err = resp.get("error") or {}
    cls = _BUILTINS.get(err.get("type"), RuntimeError)
    raise cls(err.get("message", "blood port error"))

def wrap(original_fn):
    def _wrapped(*args, **kwargs):
        mode = os.environ.get("BLOOD_MODE", "port").strip().lower()
        if kwargs or mode == "original":
            return original_fn(*args, **kwargs)
        if mode == "shadow":
            orig_res = original_fn(*args)
            try:
                port_res = call_blood(*args)
                if port_res != orig_res:
                    sys.stderr.write(f"[blood-anything shadow:{UNIT}] mismatch: original={orig_res!r} port={port_res!r}\n")
            except Exception as exc:
                sys.stderr.write(f"[blood-anything shadow:{UNIT}] port error: {exc}\n")
            return orig_res
        try:
            return call_blood(*args)
        except Exception:
            if os.environ.get("BLOOD_FALLBACK") == "1":
                return original_fn(*args)
            raise
    _wrapped.__name__ = getattr(original_fn, "__name__", FUNCTION)
    _wrapped.__blood_unit__ = UNIT
    return _wrapped
"####;
    template
        .replace("__UNIT__", unit)
        .replace("__UNIT_JSON__", &unit_json)
        .replace("__FN_JSON__", &fn_json)
        .replace("__BIN_JSON__", &bin_json)
}

fn render_js_bridge(unit: &str, function: &str, rel_binary: &str) -> String {
    let fn_json = Json::string(function).to_compact_string();
    let bin_json = Json::string(rel_binary).to_compact_string();
    let unit_json = Json::string(unit).to_compact_string();
    let template = r####"// Drop-in Blood port bridge generated by blood-anything (unit: __UNIT__).
// Runtime controls:
//   BLOOD_MODE=port     (default) call the compiled Blood binary
//   BLOOD_MODE=shadow   run both original & Blood port, log mismatches, return original
//   BLOOD_MODE=original bypass the Blood port and call the original function
//   BLOOD_FALLBACK=1    fall back to the original function if the Blood port errors
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export const UNIT = __UNIT_JSON__
export const FUNCTION = __FN_JSON__
export const BINARY = path.resolve(path.dirname(fileURLToPath(import.meta.url)), __BIN_JSON__)

const MARKERS = new Set(['$undefined', '$num', '$bigint', '$map', '$set', '$date', '$bytes', '$buffer', '$object'])
const enc = (v) => {
  if (v === undefined) return { $undefined: true }
  if (typeof v === 'number') {
    if (Number.isNaN(v)) return { $num: 'NaN' }
    if (!Number.isFinite(v)) return { $num: v > 0 ? 'Infinity' : '-Infinity' }
    if (Object.is(v, -0)) return { $num: '-0' }
    return v
  }
  if (typeof v === 'bigint') return { $bigint: String(v) }
  if (v === null || typeof v !== 'object') return v
  if (Array.isArray(v)) return v.map(enc)
  if (v instanceof Map) return { $map: [...v].map(([k, x]) => [enc(k), enc(x)]) }
  if (v instanceof Set) return { $set: [...v].map(enc) }
  if (v instanceof Uint8Array) return { $bytes: [...v] }
  const plain = Object.fromEntries(Object.keys(v).map((k) => [k, enc(v[k])]))
  const keys = Object.keys(plain)
  return keys.length === 1 && MARKERS.has(keys[0]) ? { $object: plain } : plain
}
const dec = (v) => {
  if (Array.isArray(v)) return v.map(dec)
  if (v === null || typeof v !== 'object') return v
  const keys = Object.keys(v)
  if (keys.length === 1 && MARKERS.has(keys[0])) {
    const k = keys[0]
    if (k === '$object') return Object.fromEntries(Object.entries(v.$object).map(([kk, x]) => [kk, dec(x)]))
    if (k === '$undefined') return undefined
    if (k === '$num') return Number(v.$num)
    if (k === '$bigint') return BigInt(v.$bigint)
    if (k === '$map') return new Map(v.$map.map(([kk, x]) => [dec(kk), dec(x)]))
    if (k === '$set') return new Set(v.$set.map(dec))
    if (k === '$bytes') return Uint8Array.from(v.$bytes)
    if (k === '$buffer') return Buffer.from(v.$buffer)
  }
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, dec(x)]))
}

const ERRORS = { TypeError, RangeError, SyntaxError, ReferenceError, URIError, Error }

export function callBlood(...args) {
  const input = JSON.stringify({ fn: FUNCTION, args: args.map(enc) })
  const res = spawnSync(BINARY, [], { input, encoding: 'utf8' })
  if (res.error) throw res.error
  if (res.status !== 0) throw new Error(`blood port '${UNIT}' exited with ${res.status}: ${res.stderr}`)
  const resp = JSON.parse(res.stdout)
  if (resp.stdout) process.stdout.write(resp.stdout)
  if (resp.stderr) process.stderr.write(resp.stderr)
  if (resp.ok) return dec(resp.value)
  const Ctor = ERRORS[resp.error?.type] ?? Error
  throw new Ctor(resp.error?.message ?? 'blood port error')
}

export function wrap(originalFn) {
  return function bloodPort(...args) {
    const mode = (process.env.BLOOD_MODE ?? 'port').trim().toLowerCase()
    if (mode === 'original') return originalFn(...args)
    if (mode === 'shadow') {
      const orig = originalFn(...args)
      try {
        const port = callBlood(...args)
        if (!Object.is(port, orig) && JSON.stringify(port) !== JSON.stringify(orig)) {
          process.stderr.write(`[blood-anything shadow:${UNIT}] mismatch\n`)
        }
      } catch (err) {
        process.stderr.write(`[blood-anything shadow:${UNIT}] port error: ${err?.message ?? err}\n`)
      }
      return orig
    }
    try {
      return callBlood(...args)
    } catch (err) {
      if (process.env.BLOOD_FALLBACK === '1') return originalFn(...args)
      throw err
    }
  }
}
"####;
    template
        .replace("__UNIT__", unit)
        .replace("__UNIT_JSON__", &unit_json)
        .replace("__FN_JSON__", &fn_json)
        .replace("__BIN_JSON__", &bin_json)
}

fn render_generic_bridge(unit: &str, rel_binary: &str) -> String {
    format!(
        "#!/usr/bin/env sh\n# Drop-in Blood port launcher generated by blood-anything (unit: {unit}).\nset -eu\nDIR=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\nexec \"$DIR/{rel_binary}\" \"$@\"\n"
    )
}

fn generate_bridge(paths: &UnitPaths, manifest: &UnitManifest) -> Result<PathBuf, String> {
    let bridge_dir = paths.dir.join("bridge");
    if is_symlink(&bridge_dir) {
        return Err(format!(
            "refusing to write bridge through symlinked directory {}",
            bridge_dir.display()
        ));
    }
    let file_name = bridge_filename(manifest.language.as_deref());
    let bridge_path = bridge_dir.join(file_name);
    ensure_within_dir(&paths.dir, &bridge_path, "bridge wrapper")?;
    let rel_bin = relative_path(&bridge_dir, &paths.binary);
    let function = manifest.function.as_deref().unwrap_or("main");
    let content = match manifest.language.as_deref() {
        Some("python") if manifest.is_function_mode() => {
            render_python_bridge(&manifest.unit, function, &rel_bin)
        }
        Some("javascript" | "typescript") if manifest.is_function_mode() => {
            render_js_bridge(&manifest.unit, function, &rel_bin)
        }
        _ => render_generic_bridge(&manifest.unit, &rel_bin),
    };
    write_file_atomic(&bridge_path, &content)?;
    #[cfg(unix)]
    if file_name.ends_with(".sh") {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(&bridge_path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            if let Err(err) = fs::set_permissions(&bridge_path, perms) {
                return Err(format!(
                    "failed to set executable mode on {}: {err}",
                    bridge_path.display()
                ));
            }
        }
    }
    Ok(bridge_path)
}

fn has_marked_block(text: &str, unit: &str) -> bool {
    let py_marker = format!("# blood-anything:begin {unit}");
    let js_marker = format!("// blood-anything:begin {unit}");
    text.lines()
        .any(|line| line.trim() == py_marker || line.trim() == js_marker)
}

/// Strip all reversible `blood-anything:begin <unit>` .. `blood-anything:end <unit>`
/// cutover blocks so source-tree provenance hashing ignores our own wiring while
/// still catching any edit to the original code.
pub fn strip_all_cutover_blocks(text: &str) -> String {
    if !text.contains("blood-anything:begin ") {
        return text.to_string();
    }
    let restore_prefix = "// blood-anything:restore-next ";
    let trailing_newline = text.ends_with('\n');
    let mut out_lines: Vec<String> = Vec::new();
    let mut active_end: Option<String> = None;
    let mut changed = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if active_end.is_none() {
            if let Some(unit) = trimmed.strip_prefix("# blood-anything:begin ") {
                active_end = Some(format!("# blood-anything:end {}", unit.trim()));
                changed = true;
                continue;
            }
            if let Some(unit) = trimmed.strip_prefix("// blood-anything:begin ") {
                active_end = Some(format!("// blood-anything:end {}", unit.trim()));
                changed = true;
                continue;
            }
            out_lines.push(line.to_string());
        } else if active_end.as_deref() == Some(trimmed) {
            active_end = None;
        } else if let Some(restored) = line.strip_prefix(restore_prefix) {
            out_lines.push(restored.to_string());
        }
    }
    while out_lines.last().is_some_and(String::is_empty) && changed && !text.ends_with("\n\n") {
        out_lines.pop();
    }
    let mut out = out_lines.join("\n");
    if trailing_newline && !out.is_empty() {
        out.push('\n');
    }
    out
}

fn strip_marked_blocks(text: &str, unit: &str) -> (String, bool) {
    let py_begin = format!("# blood-anything:begin {unit}");
    let py_end = format!("# blood-anything:end {unit}");
    let js_begin = format!("// blood-anything:begin {unit}");
    let js_end = format!("// blood-anything:end {unit}");
    let restore_prefix = "// blood-anything:restore-next ";

    let trailing_newline = text.ends_with('\n');
    let mut out_lines: Vec<String> = Vec::new();
    let mut in_block = false;
    let mut changed = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if !in_block && (trimmed == py_begin || trimmed == js_begin) {
            in_block = true;
            changed = true;
            continue;
        }
        if in_block {
            if trimmed == py_end || trimmed == js_end {
                in_block = false;
                continue;
            }
            if let Some(restored) = line.strip_prefix(restore_prefix) {
                out_lines.push(restored.to_string());
            }
            continue;
        }
        out_lines.push(line.to_string());
    }
    // Remove an extra blank separator line we appended right before the EOF block.
    while out_lines.last().is_some_and(|l| l.is_empty()) && changed && !text.ends_with("\n\n") {
        out_lines.pop();
    }
    let mut out = out_lines.join("\n");
    if trailing_newline && !out.is_empty() {
        out.push('\n');
    }
    (out, changed)
}

fn wire_python_file(
    original_path: &Path,
    unit: &str,
    function: &str,
    bridge_path: &Path,
) -> Result<bool, String> {
    if function.contains('.')
        || !function
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Ok(false);
    }
    let text = fs::read_to_string(original_path)
        .map_err(|err| format!("failed to read {}: {err}", original_path.display()))?;
    let (clean, _) = strip_marked_blocks(&text, unit);
    let parent = original_path.parent().unwrap_or_else(|| Path::new("."));
    let rel_bridge = relative_path(parent, bridge_path);
    let rel_json = Json::string(&rel_bridge).to_compact_string();
    let mod_name = format!("_blood_bridge_{}", package_name_for(unit));
    let mut updated = clean;
    if !updated.ends_with('\n') && !updated.is_empty() {
        updated.push('\n');
    }
    updated.push_str(&format!(
        "\n# blood-anything:begin {unit}\n\
from pathlib import Path as _ba_Path\n\
import importlib.util as _ba_iu\n\
_ba_spec = _ba_iu.spec_from_file_location(\"{mod_name}\", str((_ba_Path(__file__).resolve().parent / {rel_json}).resolve()))\n\
_ba_mod = _ba_iu.module_from_spec(_ba_spec)\n\
_ba_spec.loader.exec_module(_ba_mod)\n\
{function} = _ba_mod.wrap({function})\n\
# blood-anything:end {unit}\n"
    ));
    write_file_atomic(original_path, &updated)?;
    Ok(true)
}

fn wire_js_file(
    original_path: &Path,
    unit: &str,
    function: &str,
    bridge_path: &Path,
) -> Result<bool, String> {
    if function.contains('.')
        || !function
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Ok(false);
    }
    let text = fs::read_to_string(original_path)
        .map_err(|err| format!("failed to read {}: {err}", original_path.display()))?;
    let (clean, _) = strip_marked_blocks(&text, unit);
    let parent = original_path.parent().unwrap_or_else(|| Path::new("."));
    let rel_bridge = relative_path(parent, bridge_path);
    let rel_json = Json::string(&rel_bridge).to_compact_string();
    let pkg = package_name_for(unit);
    let orig_ident = format!("__blood_orig_{pkg}");
    let wrap_ident = format!("__blood_wrap_{pkg}");

    let sync_prefix = format!("export function {function}(");
    let async_prefix = format!("export async function {function}(");
    let mut replaced = false;
    let mut lines: Vec<String> = Vec::new();
    for line in clean.lines() {
        if !replaced && let Some(rest) = line.strip_prefix(&sync_prefix) {
            lines.push(format!("// blood-anything:begin {unit}"));
            lines.push(format!("// blood-anything:restore-next {line}"));
            lines.push(format!("function {orig_ident}({rest}"));
            lines.push(format!("// blood-anything:end {unit}"));
            replaced = true;
            continue;
        }
        if !replaced && let Some(rest) = line.strip_prefix(&async_prefix) {
            lines.push(format!("// blood-anything:begin {unit}"));
            lines.push(format!("// blood-anything:restore-next {line}"));
            lines.push(format!("async function {orig_ident}({rest}"));
            lines.push(format!("// blood-anything:end {unit}"));
            replaced = true;
            continue;
        }
        lines.push(line.to_string());
    }
    if !replaced {
        return Ok(false);
    }
    let mut updated = lines.join("\n");
    updated.push_str(&format!(
        "\n\n// blood-anything:begin {unit}\n\
import {{ wrap as {wrap_ident} }} from {rel_json}\n\
export const {function} = {wrap_ident}({orig_ident})\n\
// blood-anything:end {unit}\n"
    ));
    write_file_atomic(original_path, &updated)?;
    Ok(true)
}

pub fn cmd_enable(opts: &Options, raw_unit: &str) -> Result<String, String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let cases = load_cases(&paths.cases).unwrap_or_default();
    let (receipt_status, receipt) = gate_receipt_status(&paths, &cases, VERSION);
    let gate_passed = receipt_status == "current" && receipt.as_ref().is_some_and(|r| r.passed);
    if !gate_passed && !opts.force {
        return Err(format!(
            "refusing to enable '{}': gate receipt is {} (run `blood-anything gate {}` first, or pass --force to override)",
            manifest.unit,
            if receipt_status == "current" {
                "FAIL"
            } else {
                receipt_status
            },
            manifest.unit
        ));
    }

    let _binary = ensure_built(&paths, &manifest)?;
    let bridge_path = generate_bridge(&paths, &manifest)?;

    let mut wired_original = false;
    let mut original_sha = None;
    let mut resolved_original: Option<PathBuf> = None;

    if manifest.is_function_mode()
        && let Some(function) = manifest.function.as_deref()
        && let Ok(orig) = resolve_original_file(&manifest, &opts.cwd, None)
        && !is_symlink(&orig)
        && ensure_within_dir(&opts.cwd, &orig, "original source file").is_ok()
    {
        if let Ok(bytes) = fs::read(&orig) {
            let text = String::from_utf8_lossy(&bytes);
            if !has_marked_block(&text, &manifest.unit) {
                original_sha = Some(sha256_hex(&bytes));
            } else {
                original_sha = load_cutover_state(&paths).and_then(|s| s.original_sha256);
            }
        }
        wired_original = match manifest.language.as_deref() {
            Some("python") => wire_python_file(&orig, &manifest.unit, function, &bridge_path)?,
            Some("javascript" | "typescript") => {
                wire_js_file(&orig, &manifest.unit, function, &bridge_path)?
            }
            _ => false,
        };
        resolved_original = Some(orig);
    }

    let state = CutoverState {
        enabled: true,
        unit: manifest.unit.clone(),
        language: manifest.language.clone(),
        function: manifest.function.clone(),
        original_file: manifest.original_file.clone(),
        bridge_file: bridge_path.display().to_string(),
        wired_original,
        original_sha256: original_sha,
        updated_at: now_epoch_secs(),
    };
    save_cutover_state(&paths, &state)?;
    let _ = crate::audit::append_event(
        &opts.cwd,
        "enable",
        Some(&manifest.unit),
        "ok",
        &format!(
            "bridge={} wired_original={wired_original}",
            bridge_path.display()
        ),
    );

    if opts.json {
        return Ok(state.to_json().to_compact_string());
    }
    let mut out = format!(
        "Enabled Blood port '{}' -> bridge {}\n",
        manifest.unit,
        bridge_path.display()
    );
    if wired_original && let Some(orig) = resolved_original {
        out.push_str(&format!(
            "  wired original file: {} (reversible with `blood-anything disable {}`)\n",
            orig.display(),
            manifest.unit
        ));
    } else {
        out.push_str(
            "  import/invoke the generated bridge directly (set BLOOD_MODE=shadow or BLOOD_FALLBACK=1 for safe rollout)\n",
        );
    }
    Ok(out)
}

pub fn cmd_disable(opts: &Options, raw_unit: &str) -> Result<String, String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let prev = load_cutover_state(&paths);
    let mut restored_original = false;

    if let Ok(orig) = resolve_original_file(&manifest, &opts.cwd, None)
        && !is_symlink(&orig)
        && ensure_within_dir(&opts.cwd, &orig, "original source file").is_ok()
        && let Ok(text) = fs::read_to_string(&orig)
    {
        let (restored, changed) = strip_marked_blocks(&text, &manifest.unit);
        if changed {
            write_file_atomic(&orig, &restored)?;
            restored_original = true;
        }
    }

    let state = CutoverState {
        enabled: false,
        unit: manifest.unit.clone(),
        language: manifest.language.clone(),
        function: manifest.function.clone(),
        original_file: manifest.original_file.clone(),
        bridge_file: prev.as_ref().map_or_else(
            || {
                paths
                    .dir
                    .join("bridge")
                    .join(bridge_filename(manifest.language.as_deref()))
                    .display()
                    .to_string()
            },
            |s| s.bridge_file.clone(),
        ),
        wired_original: false,
        original_sha256: prev.and_then(|s| s.original_sha256),
        updated_at: now_epoch_secs(),
    };
    save_cutover_state(&paths, &state)?;
    let _ = crate::audit::append_event(
        &opts.cwd,
        "disable",
        Some(&manifest.unit),
        "ok",
        &format!("restored_original={restored_original}"),
    );

    if opts.json {
        return Ok(Json::object(vec![
            ("schema", Json::Int(1)),
            ("unit", Json::string(&manifest.unit)),
            ("enabled", Json::Bool(false)),
            ("restored_original", Json::Bool(restored_original)),
        ])
        .to_compact_string());
    }
    if restored_original {
        Ok(format!(
            "Disabled Blood port '{}' and restored original source file.",
            manifest.unit
        ))
    } else {
        Ok(format!("Disabled Blood port '{}'.", manifest.unit))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_util::unique_temp_suffix;

    #[test]
    fn strip_and_wire_python_and_js_round_trip_verbatim() {
        let dir = std::env::temp_dir().join(format!("blood-cutover-{}", unique_temp_suffix()));
        fs::create_dir_all(dir.join("blood/math/bridge")).unwrap();
        let py = dir.join("math_ops.py");
        let py_orig = "def add(a, b):\n    return a + b\n";
        fs::write(&py, py_orig).unwrap();
        let py_bridge = dir.join("blood/math/bridge/port.py");
        fs::write(&py_bridge, "# bridge\n").unwrap();

        assert!(wire_python_file(&py, "math", "add", &py_bridge).unwrap());
        let wired_py = fs::read_to_string(&py).unwrap();
        assert!(wired_py.contains("# blood-anything:begin math"));
        assert!(wired_py.contains("add = _ba_mod.wrap(add)"));
        let (restored_py, changed) = strip_marked_blocks(&wired_py, "math");
        assert!(changed);
        assert_eq!(restored_py, py_orig);

        let js = dir.join("math_ops.mjs");
        let js_orig = "export function add(a, b) {\n  return a + b\n}\n";
        fs::write(&js, js_orig).unwrap();
        let js_bridge = dir.join("blood/math/bridge/port.mjs");
        fs::write(&js_bridge, "// bridge\n").unwrap();

        assert!(wire_js_file(&js, "math", "add", &js_bridge).unwrap());
        let wired_js = fs::read_to_string(&js).unwrap();
        assert!(wired_js.contains("export const add = __blood_wrap_math(__blood_orig_math)"));
        let (restored_js, changed_js) = strip_marked_blocks(&wired_js, "math");
        assert!(changed_js);
        assert_eq!(restored_js, js_orig);

        let _ = fs::remove_dir_all(&dir);
    }
}
