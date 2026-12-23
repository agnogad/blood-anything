//! Extended migration commands inspired by rust-anything:
//! `worth-it`, `cases`, `drift`, `confidence` (`coverage`), `obligations`, `log`, `selftest`.

use crate::analyze::analyze_repo;
use crate::audit::load_events;
use crate::blood::{
    UnitManifest, balanced_delimiters, find_compiler, load_unit, source_has_unsafe, unit_dir,
};
use crate::cases::load_cases;
use crate::cli::Options;
use crate::json::Json;
use crate::process::run_shell;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_WORTH_IT_TARGET: f64 = 1.3;
const DEFAULT_WORTH_IT_RUNS: usize = 5;

fn median_ms(samples: &mut [f64]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let mid = samples.len() / 2;
    if samples.len().is_multiple_of(2) {
        (samples[mid - 1] + samples[mid]) / 2.0
    } else {
        samples[mid]
    }
}

/// Measure a real workload and report whether porting to Blood looks worth investigating.
pub fn cmd_worth_it(opts: &Options, raw_path: &str) -> Result<String, String> {
    let target_path = if Path::new(raw_path).is_absolute() {
        PathBuf::from(raw_path)
    } else {
        opts.cwd.join(raw_path)
    };
    let analysis = analyze_repo(&target_path)?;
    let target_speedup = opts.target_speedup.unwrap_or(DEFAULT_WORTH_IT_TARGET);
    let runs = opts.iterations.unwrap_or(DEFAULT_WORTH_IT_RUNS).max(1);
    let cmd = opts
        .cmd
        .as_deref()
        .ok_or_else(|| "usage: blood-anything worth-it [path] --cmd '<workload>'".to_string())?;

    // Warmup run (verify command succeeds or record its exit code).
    let warmup = run_shell(cmd, &[], &opts.cwd, b"")
        .map_err(|err| format!("failed to execute workload '{cmd}': {err}"))?;
    let exit_code = warmup.exit_code();

    let mut samples_ms = Vec::with_capacity(runs);
    for _ in 0..runs {
        let start = Instant::now();
        let _ = run_shell(cmd, &[], &opts.cwd, b"")
            .map_err(|err| format!("failed during timed workload run: {err}"))?;
        samples_ms.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    let median = median_ms(&mut samples_ms);
    let min = samples_ms.first().copied().unwrap_or(0.0);
    let max = samples_ms.last().copied().unwrap_or(0.0);

    // Conservative startup/runtime ceiling model: Blood compiles to native code with
    // no VM warmup. Small sub-10ms runs are usually dominated by OS spawn overhead.
    let estimated_ceiling = if median < 5.0 {
        1.05
    } else if analysis.plan.iter().any(|c| c.effects.contains(&"Pure")) {
        (median / (median * 0.15).max(5.0)).clamp(1.0, 20.0)
    } else {
        (median / (median * 0.40).max(8.0)).clamp(1.0, 8.0)
    };
    let worth = estimated_ceiling >= target_speedup && exit_code == 0;
    let verdict = if exit_code != 0 {
        "INCONCLUSIVE (workload exited non-zero)"
    } else if worth {
        "Worth a closer look"
    } else {
        "Keep the original"
    };

    let best = analysis.plan.first();
    if opts.json {
        return Ok(Json::object(vec![
            ("schema", Json::Int(1)),
            ("verdict", Json::string(verdict)),
            ("worth_it", Json::Bool(worth)),
            ("workload_cmd", Json::string(cmd)),
            ("exit_code", Json::Int(i64::from(exit_code))),
            ("runs", Json::Int(i64::try_from(runs).unwrap_or(0))),
            ("median_ms", Json::string(format!("{median:.2}"))),
            ("min_ms", Json::string(format!("{min:.2}"))),
            ("max_ms", Json::string(format!("{max:.2}"))),
            (
                "target_speedup",
                Json::string(format!("{target_speedup:.2}")),
            ),
            (
                "estimated_ceiling",
                Json::string(format!("{estimated_ceiling:.2}")),
            ),
            (
                "best_candidate",
                best.map_or(Json::Null, |c| {
                    Json::object(vec![
                        ("path", Json::string(&c.path)),
                        ("language", Json::string(&c.language)),
                        ("lines", Json::Int(i64::try_from(c.lines).unwrap_or(0))),
                        (
                            "effects",
                            Json::Array(c.effects.iter().copied().map(Json::string).collect()),
                        ),
                    ])
                }),
            ),
        ])
        .to_compact_string());
    }

    let mut out = format!("# Is Blood worth it? {verdict}\n\n");
    out.push_str(&format!(
        "Workload `{cmd}` ran {runs}x (median {median:.2} ms, min {min:.2} ms, max {max:.2} ms, exit {exit_code}).\n"
    ));
    out.push_str(&format!(
        "Conservative ceiling estimate: {estimated_ceiling:.2}x (target: {target_speedup:.2}x).\n"
    ));
    out.push_str("Note: this is a heuristic ceiling, not a benchmark guarantee. Porting a pure hot path lands below the ceiling.\n");
    if let Some(c) = best {
        out.push_str(&format!(
            "\n- Best first candidate: {} ({}, {} lines, effects: {})\n",
            c.path,
            c.language,
            c.lines,
            c.effects.join(", ")
        ));
    }
    if !worth && exit_code == 0 {
        out.push_str(
            "- Recommendation: keep the original unless you want Blood's zero-unsafe / typed-effects guarantees or WASM size.\n",
        );
    }
    Ok(out)
}

/// Inspect recorded cases for a unit (`--stats`, `--minimize`, `--json`).
pub fn cmd_cases(opts: &Options, raw_unit: &str) -> Result<String, String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let cases = if paths.cases.exists() {
        load_cases(&paths.cases)?
    } else {
        Vec::new()
    };

    let total = cases.len();
    let nonzero = cases
        .iter()
        .filter(|c| c.exit_code.is_some_and(|code| code != 0))
        .count();
    let missing_expected = cases.iter().filter(|c| c.expected.is_none()).count();
    let empty_inputs = cases.iter().filter(|c| c.input.is_empty()).count();
    let unicode_inputs = cases.iter().filter(|c| !c.input.is_ascii()).count();
    let multiline_inputs = cases.iter().filter(|c| c.input.contains('\n')).count();
    let whitespace_only = cases
        .iter()
        .filter(|c| !c.input.is_empty() && c.input.trim().is_empty())
        .count();
    let with_args = cases.iter().filter(|c| !c.args.is_empty()).count();
    let max_input_len = cases.iter().map(|c| c.input.len()).max().unwrap_or(0);
    let max_output_len = cases
        .iter()
        .filter_map(|c| c.expected.as_ref().map(String::len))
        .max()
        .unwrap_or(0);

    let mut seen_inputs: BTreeSet<(String, Vec<String>)> = BTreeSet::new();
    let mut redundant_ids = Vec::new();
    for case in &cases {
        let key = (case.input.clone(), case.args.clone());
        if !seen_inputs.insert(key) {
            redundant_ids.push(case.id.clone());
        }
    }

    if opts.json {
        return Ok(Json::object(vec![
            ("schema", Json::Int(1)),
            ("unit", Json::string(&manifest.unit)),
            ("total", Json::Int(i64::try_from(total).unwrap_or(0))),
            (
                "nonzero_exit",
                Json::Int(i64::try_from(nonzero).unwrap_or(0)),
            ),
            (
                "missing_expected",
                Json::Int(i64::try_from(missing_expected).unwrap_or(0)),
            ),
            (
                "empty_inputs",
                Json::Int(i64::try_from(empty_inputs).unwrap_or(0)),
            ),
            (
                "unicode_inputs",
                Json::Int(i64::try_from(unicode_inputs).unwrap_or(0)),
            ),
            (
                "multiline_inputs",
                Json::Int(i64::try_from(multiline_inputs).unwrap_or(0)),
            ),
            (
                "whitespace_only",
                Json::Int(i64::try_from(whitespace_only).unwrap_or(0)),
            ),
            (
                "with_args",
                Json::Int(i64::try_from(with_args).unwrap_or(0)),
            ),
            (
                "max_input_bytes",
                Json::Int(i64::try_from(max_input_len).unwrap_or(0)),
            ),
            (
                "max_output_bytes",
                Json::Int(i64::try_from(max_output_len).unwrap_or(0)),
            ),
            (
                "duplicate_input_ids",
                Json::Array(redundant_ids.iter().map(Json::string).collect()),
            ),
        ])
        .to_compact_string());
    }

    let mut out = format!("cases for '{}': {total} total\n", manifest.unit);
    out.push_str(&format!("  non-zero exit   : {nonzero}\n"));
    out.push_str(&format!("  missing expected: {missing_expected}\n"));
    if opts.stats {
        out.push_str("stats:\n");
        out.push_str(&format!("  empty inputs    : {empty_inputs}\n"));
        out.push_str(&format!("  whitespace-only : {whitespace_only}\n"));
        out.push_str(&format!("  unicode inputs  : {unicode_inputs}\n"));
        out.push_str(&format!("  multiline       : {multiline_inputs}\n"));
        out.push_str(&format!("  with CLI args   : {with_args}\n"));
        out.push_str(&format!("  max input bytes : {max_input_len}\n"));
        out.push_str(&format!("  max output bytes: {max_output_len}\n"));
    }
    if opts.minimize {
        if redundant_ids.is_empty() {
            out.push_str("minimize: no duplicate (input, args) cases found\n");
        } else {
            out.push_str(&format!(
                "minimize: {} duplicate (input, args) case(s): {}\n",
                redundant_ids.len(),
                redundant_ids.join(", ")
            ));
        }
    }
    Ok(out)
}

/// Re-run the original command on every recorded case and report any drift.
pub fn cmd_drift(opts: &Options, raw_unit: &str) -> Result<(bool, String), String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let cmd = opts
        .cmd
        .as_deref()
        .or(manifest.original_cmd.as_deref())
        .ok_or_else(|| {
            format!(
                "unit '{}' has no recorded original_cmd; pass --cmd '<original command>'",
                manifest.unit
            )
        })?;
    let cases = load_cases(&paths.cases)?;
    if cases.is_empty() {
        return Err(format!("unit '{}' has no recorded cases", manifest.unit));
    }

    let mut drifted = Vec::new();
    for case in &cases {
        let recorded = case.expected_output()?;
        let recorded_code = case.exit_code.unwrap_or(0);
        let actual = run_shell(cmd, &case.args, &opts.cwd, case.input.as_bytes())
            .map_err(|err| format!("failed to run original command for '{}': {err}", case.id))?;
        let actual_out = actual.stdout_str();
        let actual_code = actual.exit_code();
        if actual_out != recorded || actual_code != recorded_code {
            drifted.push((
                case.id.clone(),
                recorded.to_string(),
                actual_out,
                recorded_code,
                actual_code,
            ));
        }
    }

    let ok = drifted.is_empty();
    let _ = crate::audit::append_event(
        &opts.cwd,
        "drift",
        Some(&manifest.unit),
        if ok { "pass" } else { "fail" },
        &format!("{}/{} stable", cases.len() - drifted.len(), cases.len()),
    );

    if opts.json {
        let items = drifted
            .iter()
            .map(|(id, old, new, old_c, new_c)| {
                Json::object(vec![
                    ("id", Json::string(id)),
                    ("recorded_stdout", Json::string(old)),
                    ("current_stdout", Json::string(new)),
                    ("recorded_exit", Json::Int(i64::from(*old_c))),
                    ("current_exit", Json::Int(i64::from(*new_c))),
                ])
            })
            .collect();
        return Ok((
            ok,
            Json::object(vec![
                ("schema", Json::Int(1)),
                ("unit", Json::string(&manifest.unit)),
                (
                    "checked",
                    Json::Int(i64::try_from(cases.len()).unwrap_or(0)),
                ),
                (
                    "drifted_count",
                    Json::Int(i64::try_from(drifted.len()).unwrap_or(0)),
                ),
                ("passed", Json::Bool(ok)),
                ("drifted", Json::Array(items)),
            ])
            .to_compact_string(),
        ));
    }

    if ok {
        return Ok((
            true,
            format!(
                "drift '{}': OK ({}/{} recorded cases unchanged)",
                manifest.unit,
                cases.len(),
                cases.len()
            ),
        ));
    }

    let mut out = format!(
        "drift '{}': DRIFT DETECTED ({} of {} cases changed)\n",
        manifest.unit,
        drifted.len(),
        cases.len()
    );
    for (id, old, new, old_c, new_c) in drifted {
        out.push_str(&format!(
            "  - {id}: exit {old_c}->{new_c}, stdout {old:?} -> {new:?}\n"
        ));
    }
    Ok((false, out))
}

/// Report verification evidence and explicitly call out what the recording missed.
pub fn cmd_confidence(opts: &Options, raw_unit: &str) -> Result<String, String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let cases = if paths.cases.exists() {
        load_cases(&paths.cases)?
    } else {
        Vec::new()
    };

    let has_empty = cases.iter().any(|c| c.input.is_empty());
    let has_unicode = cases.iter().any(|c| !c.input.is_ascii());
    let has_multiline = cases.iter().any(|c| c.input.contains('\n'));
    let has_whitespace = cases
        .iter()
        .any(|c| !c.input.is_empty() && c.input.trim().is_empty());
    let has_error = cases
        .iter()
        .any(|c| c.exit_code.is_some_and(|code| code != 0));
    let has_large = cases.iter().any(|c| c.input.len() >= 1024);
    let has_original_cmd = manifest.original_cmd.is_some();
    let has_binary = paths.binary.exists();
    let has_report = paths.dir.join("REPORT.md").exists();
    let compiler_found = find_compiler().is_some();

    let mut missing = Vec::new();
    if cases.is_empty() {
        missing.push("no recorded cases yet");
    }
    if !has_empty {
        missing.push("empty input edge case");
    }
    if !has_unicode {
        missing.push("non-ASCII / unicode input");
    }
    if !has_multiline {
        missing.push("multiline input");
    }
    if !has_whitespace {
        missing.push("whitespace-only input");
    }
    if !has_error {
        missing.push("error / non-zero exit path");
    }
    if !has_large {
        missing.push("large input (>= 1 KiB)");
    }
    if !has_original_cmd {
        missing.push("recorded original_cmd (disables shadow/fuzz/drift)");
    }
    if !compiler_found {
        missing.push("Blood compiler not installed in PATH");
    }

    let signals = [
        !cases.is_empty(),
        has_empty,
        has_unicode,
        has_multiline,
        has_whitespace,
        has_error,
        has_large,
        has_original_cmd,
        has_binary,
        has_report,
    ];
    let score = signals.iter().filter(|s| **s).count() * 10;

    if opts.json {
        return Ok(Json::object(vec![
            ("schema", Json::Int(1)),
            ("unit", Json::string(&manifest.unit)),
            ("score", Json::Int(i64::try_from(score).unwrap_or(0))),
            ("cases", Json::Int(i64::try_from(cases.len()).unwrap_or(0))),
            ("has_empty", Json::Bool(has_empty)),
            ("has_unicode", Json::Bool(has_unicode)),
            ("has_multiline", Json::Bool(has_multiline)),
            ("has_whitespace", Json::Bool(has_whitespace)),
            ("has_error_path", Json::Bool(has_error)),
            ("has_large", Json::Bool(has_large)),
            ("has_original_cmd", Json::Bool(has_original_cmd)),
            ("has_binary", Json::Bool(has_binary)),
            ("has_report", Json::Bool(has_report)),
            (
                "not_covered",
                Json::Array(missing.iter().copied().map(Json::string).collect()),
            ),
        ])
        .to_compact_string());
    }

    let mut out = format!(
        "confidence '{}': {score}/100 ({} cases)\n",
        manifest.unit,
        cases.len()
    );
    out.push_str(&format!("  empty input   : {}\n", yn(has_empty)));
    out.push_str(&format!("  unicode       : {}\n", yn(has_unicode)));
    out.push_str(&format!("  multiline     : {}\n", yn(has_multiline)));
    out.push_str(&format!("  whitespace    : {}\n", yn(has_whitespace)));
    out.push_str(&format!("  error path    : {}\n", yn(has_error)));
    out.push_str(&format!("  large (>=1KB) : {}\n", yn(has_large)));
    out.push_str(&format!("  original_cmd  : {}\n", yn(has_original_cmd)));
    out.push_str(&format!("  built binary  : {}\n", yn(has_binary)));
    if !missing.is_empty() {
        out.push_str("\nWhat these checks did NOT cover:\n");
        for item in missing {
            out.push_str(&format!("  - {item}\n"));
        }
    }
    Ok(out)
}

fn yn(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// Inspect all units under `blood/` and list cutover blockers.
pub fn cmd_obligations(opts: &Options) -> Result<(bool, String), String> {
    let blood_root = opts.cwd.join("blood");
    if !blood_root.exists() {
        let msg = "obligations: no blood/ directory found yet (run `blood-anything bridge <unit>`)";
        if opts.json {
            return Ok((
                !opts.check,
                Json::object(vec![
                    ("schema", Json::Int(1)),
                    ("units", Json::Array(Vec::new())),
                    ("blockers", Json::Int(0)),
                    ("ready", Json::Bool(!opts.check)),
                ])
                .to_compact_string(),
            ));
        }
        return Ok((!opts.check, msg.to_string()));
    }

    let mut units = Vec::new();
    let entries = fs::read_dir(&blood_root)
        .map_err(|err| format!("failed to read {}: {err}", blood_root.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir()
            && path.join("blood-anything.json").exists()
            && let Ok(manifest) = UnitManifest::load(&path)
        {
            units.push((path, manifest));
        }
    }
    units.sort_by(|a, b| a.1.unit.cmp(&b.1.unit));

    let mut total_blockers = 0usize;
    let mut unit_rows = Vec::new();
    for (dir, manifest) in &units {
        let mut blockers = Vec::new();
        let src_path = dir.join(&manifest.source);
        match fs::read_to_string(&src_path) {
            Ok(src) => {
                if source_has_unsafe(&src).is_some() {
                    blockers.push("source contains `unsafe`".to_string());
                }
                if !balanced_delimiters(&src) {
                    blockers.push("source has unbalanced delimiters".to_string());
                }
            }
            Err(_) => blockers.push("source file missing".to_string()),
        }
        let cases_path = dir.join(&manifest.cases);
        match load_cases(&cases_path) {
            Ok(cases) if !cases.is_empty() => {}
            _ => blockers.push("no recorded cases".to_string()),
        }
        if manifest.original_cmd.is_none() {
            blockers.push("no original_cmd recorded".to_string());
        }
        if !dir.join(&manifest.binary).exists() {
            blockers.push("binary not built".to_string());
        }
        if !dir.join("REPORT.md").exists() {
            blockers.push("REPORT.md not generated".to_string());
        }
        total_blockers += blockers.len();
        unit_rows.push((manifest.unit.clone(), blockers));
    }

    let ok = !opts.check || (total_blockers == 0 && !units.is_empty());
    if opts.json {
        let json_units = unit_rows
            .iter()
            .map(|(name, blockers)| {
                Json::object(vec![
                    ("unit", Json::string(name)),
                    ("ready", Json::Bool(blockers.is_empty())),
                    (
                        "blockers",
                        Json::Array(blockers.iter().map(Json::string).collect()),
                    ),
                ])
            })
            .collect();
        return Ok((
            ok,
            Json::object(vec![
                ("schema", Json::Int(1)),
                ("units", Json::Array(json_units)),
                (
                    "blockers",
                    Json::Int(i64::try_from(total_blockers).unwrap_or(0)),
                ),
                (
                    "ready",
                    Json::Bool(total_blockers == 0 && !units.is_empty()),
                ),
            ])
            .to_compact_string(),
        ));
    }

    let mut out = format!(
        "obligations: {} unit(s), {total_blockers} blocker(s)\n",
        unit_rows.len()
    );
    for (name, blockers) in unit_rows {
        if blockers.is_empty() {
            out.push_str(&format!("  [ready]   {name}\n"));
        } else {
            out.push_str(&format!("  [blocked] {name}: {}\n", blockers.join("; ")));
        }
    }
    Ok((ok, out))
}

/// Show the append-only audit trail from `blood/audit.jsonl`.
pub fn cmd_log(opts: &Options) -> Result<String, String> {
    let events = load_events(&opts.cwd)?;
    if opts.json {
        return Ok(Json::object(vec![
            ("schema", Json::Int(1)),
            ("count", Json::Int(i64::try_from(events.len()).unwrap_or(0))),
            (
                "events",
                Json::Array(
                    events
                        .iter()
                        .map(crate::audit::AuditEntry::to_json)
                        .collect(),
                ),
            ),
        ])
        .to_compact_string());
    }
    if events.is_empty() {
        return Ok("audit log is empty (blood/audit.jsonl not created yet)".to_string());
    }
    let mut out = format!("blood/audit.jsonl ({} event(s)):\n", events.len());
    for ev in events {
        let unit = ev.unit.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "  {}  {:<8}  {:<16}  {:<5}  {}\n",
            ev.ts, ev.action, unit, ev.status, ev.detail
        ));
    }
    Ok(out)
}

/// Plant intentionally broken ports in a scratch directory and prove the checks catch them.
pub fn cmd_selftest(opts: &Options) -> Result<(bool, String), String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let scratch = std::env::temp_dir().join(format!("blood-anything-selftest-{nanos}"));
    fs::create_dir_all(&scratch).map_err(|err| format!("failed to create scratch dir: {err}"))?;

    let mut results: Vec<(&str, bool, &str)> = Vec::new();

    // 1. Unsafe block must be rejected.
    let unsafe_src = "namespace demo\npub fn port_demo(x: str) -> str { unsafe { x } }\n";
    let caught_unsafe = source_has_unsafe(unsafe_src).is_some();
    results.push((
        "unsafe-block",
        caught_unsafe,
        "static guard catches `unsafe`",
    ));

    // 2. Unbalanced delimiters must be rejected.
    let unbalanced_src = "namespace demo\npub fn port_demo(x: str) -> str { x\n";
    let caught_unbalanced = !balanced_delimiters(unbalanced_src);
    results.push((
        "unbalanced-delimiters",
        caught_unbalanced,
        "delimiter check catches missing `}`",
    ));

    // 3. Clean safe Blood port must be accepted by static checks.
    let clean_src = "namespace demo\npub fn port_demo(x: str) -> str { x.clone() }\n";
    let clean_ok = source_has_unsafe(clean_src).is_none() && balanced_delimiters(clean_src);
    results.push((
        "clean-safe-port",
        clean_ok,
        "safe port passes static checks",
    ));

    // 4. `cases` duplicate detection & `drift` detection against a changing oracle.
    let scratch_opts = Options {
        cwd: scratch.clone(),
        ..Options::default()
    };
    let bridge_ok = crate::workflow::cmd_bridge(&scratch_opts, "probe").is_ok();
    let unit_path = unit_dir(&scratch, "probe");
    let cases_path = unit_path.join("cases/cases.jsonl");
    let drift_caught = if bridge_ok {
        let write_ok = fs::write(
            &cases_path,
            "{\"id\":\"c1\",\"input\":\"hello\",\"expected\":\"WRONG\"}\n",
        )
        .is_ok();
        if write_ok {
            let drift_opts = Options {
                cwd: scratch.clone(),
                cmd: Some("cat".to_string()),
                ..Options::default()
            };
            matches!(cmd_drift(&drift_opts, "probe"), Ok((false, _)))
        } else {
            false
        }
    } else {
        false
    };
    results.push((
        "drift-catches-change",
        drift_caught,
        "drift fails when original output differs from recording",
    ));

    // 5. `obligations --check` must refuse incomplete unit.
    let ob_opts = Options {
        cwd: scratch.clone(),
        check: true,
        ..Options::default()
    };
    let ob_caught = matches!(cmd_obligations(&ob_opts), Ok((false, _)));
    results.push((
        "obligations-blocks-incomplete",
        ob_caught,
        "obligations --check blocks unit without binary/report",
    ));

    let _ = fs::remove_dir_all(&scratch);
    let passed = results.iter().all(|(_, ok, _)| *ok);
    let pass_count = results.iter().filter(|(_, ok, _)| *ok).count();

    if opts.json {
        let items = results
            .iter()
            .map(|(name, ok, desc)| {
                Json::object(vec![
                    ("name", Json::string(*name)),
                    ("passed", Json::Bool(*ok)),
                    ("detail", Json::string(*desc)),
                ])
            })
            .collect();
        return Ok((
            passed,
            Json::object(vec![
                ("schema", Json::Int(1)),
                ("passed", Json::Bool(passed)),
                (
                    "passed_count",
                    Json::Int(i64::try_from(pass_count).unwrap_or(0)),
                ),
                (
                    "total",
                    Json::Int(i64::try_from(results.len()).unwrap_or(0)),
                ),
                ("checks", Json::Array(items)),
            ])
            .to_compact_string(),
        ));
    }

    let mut out = format!(
        "blood-anything selftest: {pass_count}/{} passed\n",
        results.len()
    );
    for (name, ok, desc) in results {
        let mark = if ok { "PASS" } else { "FAIL" };
        out.push_str(&format!("  [{mark}] {name:<28} {desc}\n"));
    }
    Ok((passed, out))
}
