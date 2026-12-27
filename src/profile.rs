//! Real hot-function profiling for Node.js and Python workloads.
//!
//! `worth-it` and `profile` run supported workloads under the runtime's own
//! profiler (V8 CPU profile or Python cProfile) and compute an Amdahl ceiling
//! from the hottest function's measured inclusive share.

use crate::fs_util::{create_private_temp_dir, find_in_path};
use crate::json::{self, Json};
use crate::process::run_program;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct HotFunction {
    pub name: String,
    pub file: String,
    pub line: u64,
    pub self_ms: f64,
    pub inclusive_ms: f64,
    pub share: f64,
    pub entry: bool,
}

#[derive(Debug, Clone)]
pub struct ProfileReport {
    pub runtime: &'static str,
    pub profiler: &'static str,
    pub total_ms: f64,
    pub functions: Vec<HotFunction>,
}

impl ProfileReport {
    /// Hottest named function (not module top-level) at or above a 1% share.
    pub fn best_named(&self) -> Option<&HotFunction> {
        self.functions
            .iter()
            .filter(|function| !function.entry && function.share >= 0.01)
            .max_by(|a, b| {
                a.inclusive_ms
                    .total_cmp(&b.inclusive_ms)
                    .then_with(|| a.self_ms.total_cmp(&b.self_ms))
                    .then_with(|| b.name.cmp(&a.name))
            })
    }

    pub fn ceiling(&self) -> Option<(f64, &HotFunction)> {
        let best = self.best_named()?;
        let share = best.share.clamp(0.0, 0.999);
        let ceiling = if share <= 0.0 {
            1.0
        } else {
            1.0 / (1.0 - share)
        };
        Some((ceiling.min(1000.0), best))
    }
}

/// Split a simple shell command into words, honoring single/double quotes and
/// backslash escapes. Doesn't perform expansion; enough to detect `node ...`
/// and `python3 ...` invocations.
pub fn shell_words(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut chars = command.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;
    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                }
                _ => current.push(ch),
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    current.push(next);
                    has_token = true;
                }
            }
            c if c.is_whitespace() => {
                if has_token || !current.is_empty() {
                    words.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            other => {
                current.push(other);
                has_token = true;
            }
        }
    }
    if has_token || !current.is_empty() {
        words.push(current);
    }
    words
}

fn base_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_else(|| path.to_ascii_lowercase())
}

fn resolve_binary(token: &str) -> Option<PathBuf> {
    if token.contains('/') || token.contains('\\') {
        let path = PathBuf::from(token);
        if path.is_file() {
            return Some(path);
        }
        return None;
    }
    find_in_path(token)
}

fn count_to_f64(value: i64) -> f64 {
    value.to_string().parse::<f64>().unwrap_or(0.0)
}

fn temp_profile_dir() -> Result<PathBuf, String> {
    create_private_temp_dir("blood-anything-profile")
}

const PYTHON_WRAPPER: &str = r#"
import cProfile, json, os, runpy, sys, traceback
out, script = sys.argv[1], sys.argv[2]
sys.argv = sys.argv[2:]
prof = cProfile.Profile()
status = 0
try:
    prof.enable()
    try:
        runpy.run_path(script, run_name="__main__")
    finally:
        prof.disable()
except SystemExit as exc:
    code = exc.code
    status = code if isinstance(code, int) else (0 if code is None else 1)
except BaseException:
    traceback.print_exc()
    status = 1
rows = []
for (file, line, fn), (cc, nc, tt, ct, callers) in prof.getstats():
    if not file.startswith("<"):
        try:
            file = os.path.abspath(file)
        except Exception:
            pass
    rows.append({"function": fn, "file": file, "line": line, "tt": tt, "ct": ct})
with open(out, "w", encoding="utf-8") as fh:
    json.dump({"rows": rows, "total": sum(row["tt"] for row in rows)}, fh)
sys.exit(status)
"#;

/// Profile the workload if its command is a plain `node <script>` or
/// `python[3] <script>` invocation. Returns `Ok(None)` for unsupported shells.
pub fn try_profile(command: &str, cwd: &Path) -> Result<Option<ProfileReport>, String> {
    let words = shell_words(command);
    if words.len() < 2 {
        return Ok(None);
    }
    let binary = base_name(&words[0]);
    if words[1].starts_with('-') {
        return Ok(None);
    }
    if binary == "node" || binary == "nodejs" {
        return profile_node(&words, cwd).map(Some);
    }
    if binary == "python" || binary == "python3" || binary.starts_with("python3.") {
        return profile_python(&words, cwd).map(Some);
    }
    if binary == "go" && words.get(1).map(String::as_str) == Some("test") {
        return profile_go_test(&words, cwd).map(Some);
    }
    Ok(None)
}

fn profile_go_test(words: &[String], cwd: &Path) -> Result<ProfileReport, String> {
    let go = resolve_binary(&words[0]).ok_or_else(|| "go executable not found".to_string())?;
    let dir = temp_profile_dir()?;
    let prof_path = dir.join("cpu.prof");
    let mut args: Vec<String> = words[1..].to_vec();
    args.push(format!("-cpuprofile={}", prof_path.display()));
    let output = run_program(&go, &args, cwd, b"")?;
    if !prof_path.is_file() {
        let _ = fs::remove_dir_all(&dir);
        return Err(format!(
            "go test did not produce a CPU profile (exit {}):\n{}",
            output.exit_code(),
            output.diagnostic()
        ));
    }
    let pprof = run_program(
        &go,
        &[
            "tool".to_string(),
            "pprof".to_string(),
            "-top".to_string(),
            "-unit=ms".to_string(),
            prof_path.display().to_string(),
        ],
        cwd,
        b"",
    )?;
    if fs::remove_dir_all(&dir).is_err() {
        // Best-effort cleanup of our private temp dir.
    }
    if !pprof.success {
        return Err(format!("go tool pprof failed:\n{}", pprof.diagnostic()));
    }
    parse_go_pprof_top(&pprof.stdout_str())
}

fn parse_ms_token(token: &str) -> Option<f64> {
    if let Some(rest) = token.strip_suffix("ms") {
        rest.parse::<f64>().ok()
    } else if let Some(rest) = token.strip_suffix('s') {
        rest.parse::<f64>().ok().map(|v| v * 1000.0)
    } else {
        token.parse::<f64>().ok()
    }
}

pub fn parse_go_pprof_top(text: &str) -> Result<ProfileReport, String> {
    let mut total_ms = 0.0f64;
    let mut functions = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(pos) = trimmed.find("Total samples =") {
            let after = &trimmed[pos + "Total samples =".len()..];
            if let Some(tok) = after.split_whitespace().next()
                && let Some(ms) = parse_ms_token(tok)
            {
                total_ms = ms;
            }
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 6 || !cols[1].ends_with('%') || !cols[4].ends_with('%') {
            continue;
        }
        let Some(self_ms) = parse_ms_token(cols[0]) else {
            continue;
        };
        let Some(cum_ms) = parse_ms_token(cols[3]) else {
            continue;
        };
        let cum_pct = cols[4].trim_end_matches('%').parse::<f64>().unwrap_or(0.0) / 100.0;
        let name = cols[5..].join(" ");
        let entry = name.starts_with("runtime.") || name.starts_with("testing.");
        functions.push(HotFunction {
            name,
            file: "go".to_string(),
            line: 0,
            self_ms,
            inclusive_ms: cum_ms,
            share: cum_pct.clamp(0.0, 1.0),
            entry,
        });
    }
    if total_ms <= 0.0 {
        total_ms = functions
            .iter()
            .map(|f| f.inclusive_ms)
            .fold(0.0f64, f64::max);
    }
    functions.sort_by(|a, b| b.inclusive_ms.total_cmp(&a.inclusive_ms));
    functions.truncate(25);
    Ok(ProfileReport {
        runtime: "go",
        profiler: "go pprof",
        total_ms,
        functions,
    })
}

fn profile_node(words: &[String], cwd: &Path) -> Result<ProfileReport, String> {
    let node = resolve_binary(&words[0]).ok_or_else(|| "node executable not found".to_string())?;
    let dir = temp_profile_dir()?;
    let mut args = vec![
        "--cpu-prof".to_string(),
        "--cpu-prof-dir".to_string(),
        dir.display().to_string(),
        "--cpu-prof-name".to_string(),
        "profile.cpuprofile".to_string(),
    ];
    args.extend(words[1..].iter().cloned());
    let result = run_program(&node, &args, cwd, b"");
    let profile_path = dir.join("profile.cpuprofile");
    let output = result?;
    let text = match fs::read_to_string(&profile_path) {
        Ok(text) => text,
        Err(err) => {
            if fs::remove_dir_all(&dir).is_err() {
                return Err(format!(
                    "node did not produce a CPU profile (exit {}): {err}\n{}",
                    output.exit_code(),
                    output.stderr_str()
                ));
            }
            return Err(format!(
                "node did not produce a CPU profile (exit {}): {err}\n{}",
                output.exit_code(),
                output.stderr_str()
            ));
        }
    };
    if fs::remove_dir_all(&dir).is_err() {
        // Best-effort cleanup of our private temp dir.
    }
    parse_cpuprofile(&text)
}

fn profile_python(words: &[String], cwd: &Path) -> Result<ProfileReport, String> {
    let python =
        resolve_binary(&words[0]).ok_or_else(|| "python executable not found".to_string())?;
    let dir = temp_profile_dir()?;
    let out = dir.join("profile.json");
    let mut args = vec![
        "-c".to_string(),
        PYTHON_WRAPPER.to_string(),
        out.display().to_string(),
    ];
    args.extend(words[1..].iter().cloned());
    let result = run_program(&python, &args, cwd, b"");
    let output = result?;
    let text = match fs::read_to_string(&out) {
        Ok(text) => text,
        Err(err) => {
            if fs::remove_dir_all(&dir).is_err() {
                return Err(format!(
                    "python did not produce a profile (exit {}): {err}\n{}",
                    output.exit_code(),
                    output.stderr_str()
                ));
            }
            return Err(format!(
                "python did not produce a profile (exit {}): {err}\n{}",
                output.exit_code(),
                output.stderr_str()
            ));
        }
    };
    if fs::remove_dir_all(&dir).is_err() {
        // Best-effort cleanup of our private temp dir.
    }
    parse_python_profile(&text, cwd)
}

fn path_under_cwd(file: &str, cwd: &Path) -> bool {
    if file.starts_with('<') {
        return false;
    }
    let cwd_canon = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    Path::new(file).starts_with(&cwd_canon)
}

pub fn parse_python_profile(text: &str, cwd: &Path) -> Result<ProfileReport, String> {
    let value = json::parse(text).map_err(|err| format!("invalid python profile JSON: {err}"))?;
    let rows = value
        .get("rows")
        .and_then(Json::as_array)
        .ok_or_else(|| "python profile is missing \"rows\"".to_string())?;
    let total_seconds = value
        .get("total")
        .and_then(Json::as_f64)
        .unwrap_or(0.0)
        .max(0.0);
    let total_ms = total_seconds * 1000.0;
    let mut functions = Vec::new();
    for row in rows {
        let name = row.get_str("function").unwrap_or("").to_string();
        let file = row.get_str("file").unwrap_or("").to_string();
        let line = row
            .get("line")
            .and_then(Json::as_i64)
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(0);
        let self_ms = row.get("tt").and_then(Json::as_f64).unwrap_or(0.0) * 1000.0;
        let inclusive_ms = row.get("ct").and_then(Json::as_f64).unwrap_or(0.0) * 1000.0;
        if total_ms <= 0.0 {
            continue;
        }
        let entry = name.starts_with('<') || file.starts_with('<');
        let share = (inclusive_ms / total_ms).clamp(0.0, 1.0);
        // Prefer functions from the user's project for "best" selection by
        // marking outside-project functions as entry-like for ranking, while
        // still showing them in the profile list.
        let outside = !path_under_cwd(&file, cwd);
        functions.push(HotFunction {
            name: if name.is_empty() {
                "<anonymous>".to_string()
            } else {
                name
            },
            file,
            line,
            self_ms,
            inclusive_ms,
            share,
            entry: entry || outside,
        });
    }
    functions.sort_by(|a, b| b.inclusive_ms.total_cmp(&a.inclusive_ms));
    functions.truncate(25);
    Ok(ProfileReport {
        runtime: "python",
        profiler: "cProfile",
        total_ms,
        functions,
    })
}

pub fn parse_cpuprofile(text: &str) -> Result<ProfileReport, String> {
    let value = json::parse(text).map_err(|err| format!("invalid CPU profile JSON: {err}"))?;
    let nodes = value
        .get("nodes")
        .and_then(Json::as_array)
        .ok_or_else(|| "CPU profile is missing \"nodes\"".to_string())?;
    let samples = value.get("samples").and_then(Json::as_array).unwrap_or(&[]);
    let deltas = value
        .get("timeDeltas")
        .and_then(Json::as_array)
        .unwrap_or(&[]);

    struct NodeInfo {
        name: String,
        file: String,
        line: u64,
        parent: Option<i64>,
    }
    let mut infos: BTreeMap<i64, NodeInfo> = BTreeMap::new();
    for node in nodes {
        let Some(id) = node.get("id").and_then(Json::as_i64) else {
            continue;
        };
        let frame = node.get("callFrame");
        let name = frame
            .and_then(|f| f.get_str("functionName"))
            .unwrap_or("")
            .to_string();
        let file = frame
            .and_then(|f| f.get_str("url"))
            .unwrap_or("")
            .trim_start_matches("file://")
            .to_string();
        let line = frame
            .and_then(|f| f.get("lineNumber"))
            .and_then(Json::as_i64)
            .and_then(|v| u64::try_from(v).ok())
            .map_or(0, |v| v + 1);
        infos.insert(
            id,
            NodeInfo {
                name,
                file,
                line,
                parent: None,
            },
        );
    }
    // Link children to parents.
    for node in nodes {
        let Some(id) = node.get("id").and_then(Json::as_i64) else {
            continue;
        };
        let Some(children) = node.get("children").and_then(Json::as_array) else {
            continue;
        };
        for child in children {
            if let Some(child_id) = child.as_i64()
                && let Some(info) = infos.get_mut(&child_id)
            {
                info.parent = Some(id);
            }
        }
    }

    let mut self_us: BTreeMap<i64, f64> = BTreeMap::new();
    let mut total_us = 0.0f64;
    for (idx, sample) in samples.iter().enumerate() {
        let Some(id) = sample.as_i64() else {
            continue;
        };
        let delta = deltas
            .get(idx)
            .and_then(Json::as_f64)
            .unwrap_or(0.0)
            .max(0.0);
        if delta == 0.0 {
            continue;
        }
        if infos.contains_key(&id) {
            *self_us.entry(id).or_insert(0.0) += delta;
            total_us += delta;
        }
    }
    if total_us <= 0.0 {
        // Fall back to hitCount when samples are missing.
        for node in nodes {
            let Some(id) = node.get("id").and_then(Json::as_i64) else {
                continue;
            };
            let hits = count_to_f64(
                node.get("hitCount")
                    .and_then(Json::as_i64)
                    .unwrap_or(0)
                    .max(0),
            );
            if hits > 0.0 && infos.contains_key(&id) {
                *self_us.entry(id).or_insert(0.0) += hits;
                total_us += hits;
            }
        }
    }
    let mut inclusive_us: BTreeMap<i64, f64> = self_us.clone();
    for (&id, &self_time) in &self_us {
        let mut current = infos.get(&id).and_then(|info| info.parent);
        let mut guard = 0usize;
        while let Some(parent) = current {
            if guard > 512 {
                break;
            }
            guard += 1;
            *inclusive_us.entry(parent).or_insert(0.0) += self_time;
            current = infos.get(&parent).and_then(|info| info.parent);
        }
    }
    let total_ms = total_us / 1000.0;
    let mut functions = Vec::new();
    for (id, info) in &infos {
        if info.file.is_empty()
            || info.file.starts_with("node:")
            || info.file.starts_with("internal/")
            || info.name.starts_with('(')
        {
            continue;
        }
        let self_time = self_us.get(id).copied().unwrap_or(0.0);
        let inclusive = inclusive_us.get(id).copied().unwrap_or(0.0);
        if inclusive <= 0.0 {
            continue;
        }
        let entry = info.name.is_empty() || info.name == "main" || info.name == "ModuleJob.run";
        let display_name = if info.name.is_empty() {
            let base = Path::new(&info.file)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| info.file.clone());
            format!("<top-level {base}>")
        } else {
            info.name.clone()
        };
        functions.push(HotFunction {
            name: display_name,
            file: info.file.clone(),
            line: info.line,
            self_ms: self_time / 1000.0,
            inclusive_ms: inclusive / 1000.0,
            share: (inclusive / total_us).clamp(0.0, 1.0),
            entry,
        });
    }
    functions.sort_by(|a, b| b.inclusive_ms.total_cmp(&a.inclusive_ms));
    functions.truncate(25);
    Ok(ProfileReport {
        runtime: "node",
        profiler: "V8 CPU profiler",
        total_ms,
        functions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_shell_commands() {
        assert_eq!(
            shell_words("node bench.mjs --flag 'two words'"),
            vec!["node", "bench.mjs", "--flag", "two words"]
        );
        assert_eq!(
            shell_words("python3 \"my script.py\""),
            vec!["python3", "my script.py"]
        );
    }

    #[test]
    fn parses_cpu_profile_and_computes_ceiling() {
        let text = r#"{
          "nodes": [
            {"id": 1, "callFrame": {"functionName": "", "url": "file:///repo/bench.mjs", "lineNumber": 0}, "children": [2, 3]},
            {"id": 2, "callFrame": {"functionName": "hot", "url": "file:///repo/bench.mjs", "lineNumber": 3}, "children": [4]},
            {"id": 3, "callFrame": {"functionName": "cold", "url": "file:///repo/bench.mjs", "lineNumber": 9}, "children": []},
            {"id": 4, "callFrame": {"functionName": "leaf", "url": "file:///repo/bench.mjs", "lineNumber": 6}, "children": []}
          ],
          "samples": [4, 4, 4, 4, 4, 4, 4, 4, 3, 3],
          "timeDeltas": [1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 500, 500]
        }"#;
        let report = parse_cpuprofile(text).unwrap();
        assert_eq!(report.runtime, "node");
        assert!((report.total_ms - 9.0).abs() < 1e-9);
        let hot = report.functions.iter().find(|f| f.name == "hot").unwrap();
        assert!((hot.inclusive_ms - 8.0).abs() < 1e-9);
        assert!((hot.self_ms - 0.0).abs() < 1e-9);
        let leaf = report.functions.iter().find(|f| f.name == "leaf").unwrap();
        assert!((leaf.self_ms - 8.0).abs() < 1e-9);
        let (ceiling, best) = report.ceiling().unwrap();
        assert_eq!(best.name, "leaf");
        assert!((ceiling - 9.0).abs() < 1e-6);
    }

    #[test]
    fn parses_python_profile_json() {
        let text = r#"{
          "rows": [
            {"function": "work", "file": "/repo/bench.py", "line": 3, "tt": 0.2, "ct": 0.8},
            {"function": "<module>", "file": "/repo/bench.py", "line": 1, "tt": 0.1, "ct": 1.0}
          ],
          "total": 1.0
        }"#;
        let report = parse_python_profile(text, Path::new("/repo")).unwrap();
        assert_eq!(report.runtime, "python");
        let work = report.functions.iter().find(|f| f.name == "work").unwrap();
        assert!((work.inclusive_ms - 800.0).abs() < 1e-6);
        let (ceiling, best) = report.ceiling().unwrap();
        assert_eq!(best.name, "work");
        assert!((ceiling - 5.0).abs() < 1e-6);
    }

    #[test]
    fn parses_go_pprof_top_output() {
        let sample = "\
Showing nodes accounting for 900ms, 90% of 1000ms total
Dropped 2 nodes
      flat  flat%   sum%        cum   cum%
     800ms 80.00% 80.00%      800ms 80.00%  example.com/pkg.HotLoop
     100ms 10.00% 90.00%      900ms 90.00%  testing.(*B).launch
";
        let report = parse_go_pprof_top(sample).unwrap();
        assert_eq!(report.runtime, "go");
        let (ceiling, best) = report.ceiling().unwrap();
        assert_eq!(best.name, "example.com/pkg.HotLoop");
        assert!((ceiling - 5.0).abs() < 1e-6);
    }
}
