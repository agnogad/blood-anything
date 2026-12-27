//! Extended migration commands inspired by rust-anything:
//! `worth-it`, `profile`, `cases`, `drift`, `confidence` (`coverage`),
//! `obligations`, `log`, `selftest`.

use crate::analyze::analyze_repo;
use crate::audit::load_events;
use crate::blood::{
    UnitManifest, UnitPaths, balanced_delimiters, find_compiler, load_unit, source_has_unsafe,
    unit_dir,
};
use crate::cases::{Case, load_cases, write_cases};
use crate::cli::{Options, VERSION};
use crate::diagnostics::{classify_mismatch, find_hardcoded_outputs};
use crate::fs_util::{find_in_path, tool_version};
use crate::harness;
use crate::json::Json;
use crate::mutate::plan_mutations;
use crate::process::run_shell;
use crate::profile::try_profile;
use crate::protocol;
use crate::provenance::{
    IntegrityStatus, cases_digest, check_integrity, current_verifier_sha256, file_sha256,
    gate_receipt_status, write_recording_meta,
};
use crate::shrink::shrink_with;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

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

/// Profile a Node.js or Python workload and display the hottest functions plus
/// the Amdahl ceiling implied by measured runtime share.
pub fn cmd_profile(opts: &Options, raw_path: &str) -> Result<String, String> {
    let target_path = if Path::new(raw_path).is_absolute() {
        PathBuf::from(raw_path)
    } else {
        opts.cwd.join(raw_path)
    };
    if !target_path.exists() {
        return Err(format!("path does not exist: {}", target_path.display()));
    }
    let cmd = opts
        .cmd
        .as_deref()
        .ok_or_else(|| "usage: blood-anything profile [path] --cmd '<workload>'".to_string())?;
    let report = try_profile(cmd, &opts.cwd)?.ok_or_else(|| {
        "profile supports direct `node <script>` and `python[3] <script>` workloads".to_string()
    })?;
    let ceiling = report.ceiling();
    if opts.json {
        let mut entries = vec![
            ("schema", Json::Int(1)),
            ("runtime", Json::string(report.runtime)),
            ("profiler", Json::string(report.profiler)),
            ("workload_cmd", Json::string(cmd)),
            ("total_ms", Json::Float(report.total_ms)),
        ];
        if let Some((factor, best)) = ceiling {
            entries.push(("ceiling", Json::Float(factor)));
            entries.push((
                "hottest",
                Json::object(vec![
                    ("name", Json::string(&best.name)),
                    ("file", Json::string(&best.file)),
                    ("line", Json::Int(i64::try_from(best.line).unwrap_or(0))),
                    ("inclusive_ms", Json::Float(best.inclusive_ms)),
                    ("self_ms", Json::Float(best.self_ms)),
                    ("share", Json::Float(best.share)),
                ]),
            ));
        } else {
            entries.push(("ceiling", Json::Float(1.0)));
            entries.push(("hottest", Json::Null));
        }
        let functions = Json::Array(
            report
                .functions
                .iter()
                .map(|function| {
                    Json::object(vec![
                        ("name", Json::string(&function.name)),
                        ("file", Json::string(&function.file)),
                        ("line", Json::Int(i64::try_from(function.line).unwrap_or(0))),
                        ("self_ms", Json::Float(function.self_ms)),
                        ("inclusive_ms", Json::Float(function.inclusive_ms)),
                        ("share", Json::Float(function.share)),
                    ])
                })
                .collect(),
        );
        entries.push(("functions", functions));
        return Ok(Json::object(entries).to_compact_string());
    }
    let mut out = format!(
        "profile `{cmd}`: {} via {} (total {:.2} ms)\n",
        report.runtime, report.profiler, report.total_ms
    );
    if let Some((factor, best)) = ceiling {
        out.push_str(&format!(
            "Amdahl ceiling from hottest named function: {factor:.2}x ({} at {}:{}, {:.1}% inclusive)\n",
            best.name,
            best.file,
            best.line,
            best.share * 100.0
        ));
    } else {
        out.push_str("Amdahl ceiling: no named hot function measured\n");
    }
    out.push_str("Hottest functions:\n");
    for function in report.functions.iter().take(10) {
        out.push_str(&format!(
            "  {:>6.1}% inclusive  {:>7.2} ms  {}  ({}:{})\n",
            function.share * 100.0,
            function.inclusive_ms,
            function.name,
            function.file,
            function.line
        ));
    }
    Ok(out)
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

    // Prefer a measured runtime profile (V8 CPU profile / Python cProfile) when
    // the workload is a plain Node.js or Python invocation; otherwise fall back
    // to a conservative startup/runtime heuristic.
    let (profile_report, profile_error) = match try_profile(cmd, &opts.cwd) {
        Ok(Some(report)) => (Some(report), None),
        Ok(None) => (None, None),
        Err(err) => (None, Some(err)),
    };
    let measured = profile_report
        .as_ref()
        .and_then(crate::profile::ProfileReport::ceiling);
    let heuristic_ceiling = if median < 5.0 {
        1.05
    } else if analysis.plan.iter().any(|c| c.effects.contains(&"Pure")) {
        (median / (median * 0.15).max(5.0)).clamp(1.0, 20.0)
    } else {
        (median / (median * 0.40).max(8.0)).clamp(1.0, 8.0)
    };
    let (estimated_ceiling, ceiling_basis, hottest) = if let Some((factor, hot)) = measured {
        (factor, "measured-profile", Some(hot.clone()))
    } else {
        (heuristic_ceiling, "heuristic", None)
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
        let mut entries = vec![
            ("schema", Json::Int(2)),
            ("verdict", Json::string(verdict)),
            ("worth_it", Json::Bool(worth)),
            ("workload_cmd", Json::string(cmd)),
            ("exit_code", Json::Int(i64::from(exit_code))),
            ("runs", Json::Int(i64::try_from(runs).unwrap_or(0))),
            ("median_ms", Json::Float(median)),
            ("min_ms", Json::Float(min)),
            ("max_ms", Json::Float(max)),
            ("target_speedup", Json::Float(target_speedup)),
            ("estimated_ceiling", Json::Float(estimated_ceiling)),
            ("ceiling_basis", Json::string(ceiling_basis)),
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
        ];
        if let Some(hot) = &hottest {
            entries.push((
                "hottest_function",
                Json::object(vec![
                    ("name", Json::string(&hot.name)),
                    ("file", Json::string(&hot.file)),
                    ("line", Json::Int(i64::try_from(hot.line).unwrap_or(0))),
                    ("share", Json::Float(hot.share)),
                    ("inclusive_ms", Json::Float(hot.inclusive_ms)),
                ]),
            ));
        }
        if let Some(profile) = &profile_report {
            entries.push(("profiler", Json::string(profile.profiler)));
            entries.push(("profile_total_ms", Json::Float(profile.total_ms)));
        }
        if let Some(err) = &profile_error {
            entries.push(("profile_error", Json::string(err)));
        }
        return Ok(Json::object(entries).to_compact_string());
    }

    let mut out = format!("# Is Blood worth it? {verdict}\n\n");
    out.push_str(&format!(
        "Workload `{cmd}` ran {runs}x (median {median:.2} ms, min {min:.2} ms, max {max:.2} ms, exit {exit_code}).\n"
    ));
    out.push_str(&format!(
        "Ceiling estimate: {estimated_ceiling:.2}x (basis: {ceiling_basis}; target: {target_speedup:.2}x).\n"
    ));
    if let Some(hot) = &hottest {
        out.push_str(&format!(
            "Measured hot function: {} at {}:{} ({:.1}% inclusive, {:.2} ms).\n",
            hot.name,
            hot.file,
            hot.line,
            hot.share * 100.0,
            hot.inclusive_ms
        ));
    } else {
        out.push_str("Note: this is a heuristic ceiling, not a benchmark guarantee. Porting a pure hot path lands below the ceiling.\n");
        if let Some(err) = &profile_error {
            out.push_str(&format!("Profiler error (fell back to heuristic): {err}\n"));
        }
    }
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

/// Inspect recorded cases for a unit (`--stats`, `--minimize [--write]`, `--json`).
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
    let distinct_inputs: BTreeSet<(String, Vec<String>)> = cases
        .iter()
        .map(|case| (case.input.clone(), case.args.clone()))
        .collect();
    let max_input_len = cases.iter().map(|c| c.input.len()).max().unwrap_or(0);
    let max_output_len = cases
        .iter()
        .filter_map(|c| c.expected.as_ref().map(String::len))
        .max()
        .unwrap_or(0);
    let total_input_bytes: usize = cases.iter().map(|c| c.input.len()).sum();
    let mut sources: BTreeMap<String, usize> = BTreeMap::new();
    for case in &cases {
        let label = case.source.clone().unwrap_or_else(|| "manual".to_string());
        *sources.entry(label).or_insert(0) += 1;
    }

    // Collapse only true duplicates: identical (input, args) AND identical
    // expected output/exit code. Conflicting outputs for the same input are a
    // nondeterminism signal and are kept visible instead of silently dropped.
    type InputKey = (String, Vec<String>);
    type Expectation = (Option<String>, Option<i32>);
    let mut seen_inputs: BTreeMap<InputKey, Expectation> = BTreeMap::new();
    let mut redundant_ids = Vec::new();
    let mut conflicting_ids = Vec::new();
    let mut deduped: Vec<Case> = Vec::with_capacity(cases.len());
    for case in &cases {
        let key = (case.input.clone(), case.args.clone());
        match seen_inputs.get(&key) {
            None => {
                seen_inputs.insert(key, (case.expected.clone(), case.exit_code));
                deduped.push(case.clone());
            }
            Some((expected, exit)) if *expected == case.expected && *exit == case.exit_code => {
                redundant_ids.push(case.id.clone());
            }
            Some(_) => {
                conflicting_ids.push(case.id.clone());
                deduped.push(case.clone());
            }
        }
    }

    let mut wrote = false;
    let mut provenance_updated = false;
    if opts.write && !redundant_ids.is_empty() {
        let integrity_was_ok = check_integrity(&opts.cwd, &paths, &manifest, &cases).ok();
        write_cases(&paths.cases, &deduped)?;
        wrote = true;
        if integrity_was_ok {
            write_recording_meta(&opts.cwd, &paths, &manifest, &deduped, VERSION)?;
            provenance_updated = true;
        }
        let _ = crate::audit::append_event(
            &opts.cwd,
            "cases",
            Some(&manifest.unit),
            "ok",
            &format!(
                "minimized {} -> {} cases ({} removed, provenance_updated={provenance_updated})",
                total,
                deduped.len(),
                redundant_ids.len()
            ),
        );
    }

    if opts.json {
        let source_map = Json::Object(
            sources
                .iter()
                .map(|(name, count)| {
                    (
                        name.clone(),
                        Json::Int(i64::try_from(*count).unwrap_or(i64::MAX)),
                    )
                })
                .collect(),
        );
        return Ok(Json::object(vec![
            ("schema", Json::Int(2)),
            ("unit", Json::string(&manifest.unit)),
            ("total", Json::Int(i64::try_from(total).unwrap_or(0))),
            (
                "distinct_inputs",
                Json::Int(i64::try_from(distinct_inputs.len()).unwrap_or(0)),
            ),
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
                "total_input_bytes",
                Json::Int(i64::try_from(total_input_bytes).unwrap_or(0)),
            ),
            (
                "max_input_bytes",
                Json::Int(i64::try_from(max_input_len).unwrap_or(0)),
            ),
            (
                "max_output_bytes",
                Json::Int(i64::try_from(max_output_len).unwrap_or(0)),
            ),
            ("sources", source_map),
            (
                "duplicate_input_ids",
                Json::Array(redundant_ids.iter().map(Json::string).collect()),
            ),
            (
                "duplicates_removed",
                Json::Int(i64::try_from(redundant_ids.len()).unwrap_or(0)),
            ),
            (
                "conflicting_input_ids",
                Json::Array(conflicting_ids.iter().map(Json::string).collect()),
            ),
            (
                "remaining",
                Json::Int(i64::try_from(deduped.len()).unwrap_or(0)),
            ),
            ("written", Json::Bool(wrote)),
            ("provenance_updated", Json::Bool(provenance_updated)),
            ("cases_sha256", Json::string(cases_digest(&deduped))),
        ])
        .to_compact_string());
    }

    let mut out = format!("cases for '{}': {total} total\n", manifest.unit);
    out.push_str(&format!("  distinct inputs : {}\n", distinct_inputs.len()));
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
        out.push_str(&format!(
            "  total input bytes: {total_input_bytes} (avg {:.1})\n",
            if total == 0 {
                0.0
            } else {
                f64_from_usize(total_input_bytes) / f64_from_usize(total)
            }
        ));
        let source_summary = sources
            .iter()
            .map(|(name, count)| format!("{name}={count}"))
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("  sources         : {source_summary}\n"));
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
        if !conflicting_ids.is_empty() {
            out.push_str(&format!(
                "minimize: {} case(s) reuse an input with a different expected result and were kept: {}\n",
                conflicting_ids.len(),
                conflicting_ids.join(", ")
            ));
        }
        if wrote {
            out.push_str(&format!(
                "minimize: wrote {} cases to {} ({total} -> {})\n",
                deduped.len(),
                paths.cases.display(),
                deduped.len()
            ));
            if provenance_updated {
                out.push_str(
                    "minimize: updated recorded-from.json for the deduplicated case set\n",
                );
            }
        }
    }
    Ok(out)
}

fn f64_from_usize(value: usize) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}

/// Re-run the original command on every recorded case and report any drift.
pub fn cmd_drift(opts: &Options, raw_unit: &str) -> Result<(bool, String), String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let function_mode = manifest.is_function_mode();
    let cmd = if let Some(cmd) = opts
        .cmd
        .as_deref()
        .map(str::trim)
        .filter(|cmd| !cmd.is_empty())
    {
        cmd.to_string()
    } else if function_mode {
        harness::resolve_oracle(&manifest, &opts.cwd, None)?
    } else {
        manifest.original_cmd.clone().ok_or_else(|| {
            format!(
                "unit '{}' has no recorded original_cmd; pass --cmd '<original command>'",
                manifest.unit
            )
        })?
    };
    let cases = load_cases(&paths.cases)?;
    if cases.is_empty() {
        return Err(format!("unit '{}' has no recorded cases", manifest.unit));
    }
    let integrity = check_integrity(&opts.cwd, &paths, &manifest, &cases);
    let recording_status = integrity.status.as_str().to_string();
    let tampered = !integrity.ok()
        && matches!(
            integrity.status,
            crate::provenance::IntegrityStatus::Tampered
                | crate::provenance::IntegrityStatus::Invalid
        );

    let mut drifted = Vec::new();
    for case in &cases {
        let recorded = case.expected_output()?;
        let recorded_code = case.exit_code.unwrap_or(0);
        let actual = run_shell(&cmd, &case.args, &opts.cwd, case.input.as_bytes())
            .map_err(|err| format!("failed to run original command for '{}': {err}", case.id))?;
        let actual_out = actual.stdout_str();
        let actual_code = actual.exit_code();
        let same = actual_code == recorded_code
            && if function_mode {
                protocol::responses_match(recorded, &actual_out)
            } else {
                actual_out == recorded
            };
        if !same {
            let current = if function_mode {
                protocol::canonical_response(&actual_out).unwrap_or(actual_out)
            } else {
                actual_out
            };
            drifted.push((
                case.id.clone(),
                recorded.to_string(),
                current,
                recorded_code,
                actual_code,
            ));
        }
    }

    let ok = drifted.is_empty() && !tampered;
    let _ = crate::audit::append_event(
        &opts.cwd,
        "drift",
        Some(&manifest.unit),
        if ok { "pass" } else { "fail" },
        &format!(
            "{}/{} stable (recording {recording_status})",
            cases.len() - drifted.len(),
            cases.len()
        ),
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
                ("schema", Json::Int(2)),
                ("unit", Json::string(&manifest.unit)),
                (
                    "checked",
                    Json::Int(i64::try_from(cases.len()).unwrap_or(0)),
                ),
                (
                    "drifted_count",
                    Json::Int(i64::try_from(drifted.len()).unwrap_or(0)),
                ),
                ("recording_status", Json::string(&recording_status)),
                ("recording_detail", Json::string(&integrity.detail)),
                ("passed", Json::Bool(ok)),
                ("drifted", Json::Array(items)),
            ])
            .to_compact_string(),
        ));
    }

    if ok {
        let mut out = format!(
            "drift '{}': OK ({}/{} recorded cases unchanged, recording {recording_status})",
            manifest.unit,
            cases.len(),
            cases.len()
        );
        if !integrity.ok() {
            out.push_str(&format!(
                "\n  warning: {recording_status}: {}",
                integrity.detail
            ));
        }
        return Ok((true, out));
    }

    let mut out = format!(
        "drift '{}': DRIFT DETECTED ({} of {} cases changed)\n",
        manifest.unit,
        drifted.len(),
        cases.len()
    );
    if tampered {
        out.push_str(&format!(
            "  recording {recording_status}: {}\n",
            integrity.detail
        ));
    }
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

    let function_mode = manifest.is_function_mode();
    let mut has_empty = false;
    let mut has_unicode = false;
    let mut has_multiline = false;
    let mut has_whitespace = false;
    let mut has_error = false;
    let mut has_large = false;
    for case in &cases {
        if function_mode {
            let parsed = protocol::parse_request(&case.input, None).ok();
            let args = parsed
                .as_ref()
                .map(|(_, args)| args.as_slice())
                .unwrap_or(&[]);
            let args_text = Json::Array(args.to_vec()).to_compact_string();
            if parsed.as_ref().is_none_or(|(_, args)| args.is_empty())
                || args.iter().any(json_has_empty)
            {
                has_empty = true;
            }
            if args.iter().any(json_has_unicode) {
                has_unicode = true;
            }
            if args.iter().any(json_has_multiline) {
                has_multiline = true;
            }
            if args.iter().any(json_has_whitespace) {
                has_whitespace = true;
            }
            if case.expected.as_deref().is_some_and(|expected| {
                crate::json::parse(expected)
                    .ok()
                    .and_then(|value| value.get("ok").and_then(Json::as_bool))
                    == Some(false)
            }) {
                has_error = true;
            }
            if args_text.len() >= 1024 || args.iter().any(json_is_large) {
                has_large = true;
            }
            continue;
        }
        if case.input.is_empty() {
            has_empty = true;
        }
        if !case.input.is_ascii() {
            has_unicode = true;
        }
        if case.input.contains('\n') {
            has_multiline = true;
        }
        if !case.input.is_empty() && case.input.trim().is_empty() {
            has_whitespace = true;
        }
        if case.exit_code.is_some_and(|code| code != 0) {
            has_error = true;
        }
        if case.input.len() >= 1024 {
            has_large = true;
        }
    }
    let has_original_cmd = manifest.original_cmd.is_some();
    let has_binary = paths.binary.exists();
    let has_report = paths.dir.join("REPORT.md").exists();
    let compiler_found = find_compiler().is_some();
    let integrity = check_integrity(&opts.cwd, &paths, &manifest, &cases);
    let recording_ok = integrity.ok();
    let source = fs::read_to_string(&paths.source).unwrap_or_default();
    let expected_outputs: Vec<String> = cases
        .iter()
        .filter_map(|case| case.expected.clone())
        .collect();
    let hardcoded = find_hardcoded_outputs(&source, &expected_outputs);
    let literals_clean = !hardcoded.offending();
    let (receipt_status, receipt) = gate_receipt_status(&paths, &cases, VERSION);
    let gate_current = receipt_status == "current" && receipt.as_ref().is_some_and(|r| r.passed);

    let mut missing = Vec::new();
    if cases.is_empty() {
        missing.push("no recorded cases yet".to_string());
    }
    if !has_empty {
        missing.push("empty input edge case".to_string());
    }
    if !has_unicode {
        missing.push("non-ASCII / unicode input".to_string());
    }
    if !has_multiline {
        missing.push("multiline input".to_string());
    }
    if !has_whitespace {
        missing.push("whitespace-only input".to_string());
    }
    if !has_error {
        missing.push("error / non-zero exit path".to_string());
    }
    if !has_large {
        missing.push("large input (>= 1 KiB)".to_string());
    }
    if !has_original_cmd {
        missing.push("recorded original_cmd (disables shadow/fuzz/drift)".to_string());
    }
    if !compiler_found {
        missing.push("Blood compiler not installed in PATH".to_string());
    }
    if !recording_ok {
        missing.push(format!(
            "recording {} ({})",
            integrity.status.as_str(),
            integrity.detail
        ));
    }
    if !literals_clean {
        missing.push(format!("port source: {}", hardcoded.detail()));
    }
    if !gate_current {
        if receipt_status == "current" {
            missing.push("last gate run failed".to_string());
        } else {
            missing.push(format!(
                "current passing gate receipt ({receipt_status}; run `blood-anything gate {}`)",
                manifest.unit
            ));
        }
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
        recording_ok,
        literals_clean,
        gate_current,
    ];
    let passed_signals = signals.iter().filter(|signal| **signal).count();
    let score = (passed_signals * 100) / signals.len();
    let level = if score >= 85 {
        "high"
    } else if score >= 60 {
        "medium"
    } else if score >= 30 {
        "low"
    } else {
        "none"
    };

    if opts.json {
        return Ok(Json::object(vec![
            ("schema", Json::Int(2)),
            ("unit", Json::string(&manifest.unit)),
            ("level", Json::string(level)),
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
            ("recording_status", Json::string(integrity.status.as_str())),
            ("literals_clean", Json::Bool(literals_clean)),
            ("gate_receipt_status", Json::string(receipt_status)),
            ("gate_passed", Json::Bool(gate_current)),
            (
                "not_covered",
                Json::Array(missing.iter().map(Json::string).collect()),
            ),
        ])
        .to_compact_string());
    }

    let mut out = format!(
        "confidence '{}': {score}/100 [{level}] ({} cases)\n",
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
    out.push_str(&format!(
        "  recording     : {} ({})\n",
        integrity.status.as_str(),
        integrity.detail
    ));
    out.push_str(&format!("  literals clean: {}\n", yn(literals_clean)));
    out.push_str(&format!(
        "  gate receipt  : {} (passed: {})\n",
        receipt_status,
        yn(gate_current)
    ));
    if !missing.is_empty() {
        out.push_str("\nWhat these checks did NOT cover:\n");
        for item in missing {
            out.push_str(&format!("  - {item}\n"));
        }
    }
    Ok(out)
}

fn json_has_empty(value: &Json) -> bool {
    match value {
        Json::Null => true,
        Json::Str(text) => text.is_empty(),
        Json::Array(items) => items.is_empty() || items.iter().any(json_has_empty),
        Json::Object(entries) => entries.iter().any(|(_, item)| json_has_empty(item)),
        _ => false,
    }
}

fn json_has_unicode(value: &Json) -> bool {
    match value {
        Json::Str(text) => !text.is_ascii(),
        Json::Array(items) => items.iter().any(json_has_unicode),
        Json::Object(entries) => entries
            .iter()
            .any(|(key, item)| !key.is_ascii() || json_has_unicode(item)),
        _ => false,
    }
}

fn json_has_multiline(value: &Json) -> bool {
    match value {
        Json::Str(text) => text.contains('\n'),
        Json::Array(items) => items.iter().any(json_has_multiline),
        Json::Object(entries) => entries.iter().any(|(_, item)| json_has_multiline(item)),
        _ => false,
    }
}

fn json_has_whitespace(value: &Json) -> bool {
    match value {
        Json::Str(text) => !text.is_empty() && text.trim().is_empty(),
        Json::Array(items) => items.iter().any(json_has_whitespace),
        Json::Object(entries) => entries.iter().any(|(_, item)| json_has_whitespace(item)),
        _ => false,
    }
}

fn json_is_large(value: &Json) -> bool {
    value.to_compact_string().len() >= 1024
}

fn yn(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// Inspect all units under `blood/` and list cutover blockers.
pub fn cmd_obligations(opts: &Options) -> Result<(bool, String), String> {
    let blood_root = opts.cwd.join("blood");
    if crate::fs_util::is_symlink(&blood_root) {
        return Err(format!(
            "refusing to scan symlinked blood directory {}",
            blood_root.display()
        ));
    }
    if !blood_root.exists() {
        let msg = "obligations: no blood/ directory found yet (run `blood-anything bridge <unit>`)";
        if opts.json {
            return Ok((
                !opts.check,
                Json::object(vec![
                    ("schema", Json::Int(2)),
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
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() || !file_type.is_dir() {
            continue;
        }
        let path = entry.path();
        if path.join("blood-anything.json").exists()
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
        let paths = UnitPaths::new(&opts.cwd, &manifest.unit, manifest);
        if let Err(err) = crate::blood::validate_unit_paths(&paths) {
            blockers.push(format!("unsafe unit path: {err}"));
            total_blockers += blockers.len();
            unit_rows.push((manifest.unit.clone(), blockers));
            continue;
        }
        let source = match fs::read_to_string(dir.join(&manifest.source)) {
            Ok(src) => {
                if source_has_unsafe(&src).is_some() {
                    blockers.push("source contains `unsafe`".to_string());
                }
                if !balanced_delimiters(&src) {
                    blockers.push("source has unbalanced delimiters".to_string());
                }
                Some(src)
            }
            Err(_) => {
                blockers.push("source file missing".to_string());
                None
            }
        };
        let cases = match load_cases(&dir.join(&manifest.cases)) {
            Ok(cases) if !cases.is_empty() => Some(cases),
            _ => {
                blockers.push("no recorded cases".to_string());
                None
            }
        };
        if let Some(cases) = &cases {
            let integrity = check_integrity(&opts.cwd, &paths, manifest, cases);
            if !integrity.ok() {
                blockers.push(format!(
                    "recording {} ({})",
                    integrity.status.as_str(),
                    integrity.detail
                ));
            }
            if let Some(src) = &source {
                let expected_outputs: Vec<String> = cases
                    .iter()
                    .filter_map(|case| case.expected.clone())
                    .collect();
                let hardcoded = find_hardcoded_outputs(src, &expected_outputs);
                if hardcoded.offending() {
                    blockers.push(format!(
                        "source embeds recorded outputs: {}",
                        hardcoded.detail()
                    ));
                }
            }
            let (receipt_status, receipt) = gate_receipt_status(&paths, cases, VERSION);
            if receipt_status != "current" {
                blockers.push(format!(
                    "gate receipt {receipt_status} (run `blood-anything gate {}`)",
                    manifest.unit
                ));
            } else if receipt.as_ref().is_some_and(|r| !r.passed) {
                blockers.push("last gate run failed".to_string());
            }
        }
        if manifest.original_cmd.is_none() {
            if manifest.is_function_mode() {
                if harness::resolve_oracle(manifest, &opts.cwd, None).is_err() {
                    blockers.push(
                        "no original oracle configured (record with --cmd or --language/--file/--function)"
                            .to_string(),
                    );
                }
            } else {
                blockers.push("no original_cmd recorded".to_string());
            }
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
                ("schema", Json::Int(2)),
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

/// Fingerprint the verifier build, Blood compiler, and local runtimes. Gate
/// receipts embed the verifier hash, so upgrading the verifier invalidates old
/// receipts and makes `confidence`/`obligations` report them as stale.
pub fn cmd_verifier(opts: &Options) -> String {
    let executable = std::env::current_exe()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let verifier_sha = current_verifier_sha256();
    let compiler = find_compiler();
    let compiler_json = match &compiler {
        Some(compiler) => Json::object(vec![
            ("name", Json::string(&compiler.name)),
            ("path", Json::string(compiler.path.display().to_string())),
            ("version", Json::string(compiler.describe())),
            ("sha256", Json::string(file_sha256(&compiler.path))),
            ("supported", Json::Bool(compiler.is_supported())),
        ]),
        None => Json::Null,
    };
    let runtimes = [
        ("node", "--version"),
        ("python3", "--version"),
        ("git", "--version"),
        ("cargo", "--version"),
        ("go", "version"),
        ("clang", "--version"),
    ];
    let mut runtime_entries: Vec<(String, Json)> = Vec::new();
    let mut human_lines: Vec<String> = Vec::new();
    for (bin, flag) in runtimes {
        let Some(path) = find_in_path(bin) else {
            runtime_entries.push((bin.to_string(), Json::Null));
            human_lines.push(format!("  {bin:<8} : missing"));
            continue;
        };
        let version = tool_version(bin, flag).unwrap_or_else(|| "present".to_string());
        let sha = file_sha256(&path);
        runtime_entries.push((
            bin.to_string(),
            Json::object(vec![
                ("path", Json::string(path.display().to_string())),
                ("version", Json::string(&version)),
                ("sha256", Json::string(&sha)),
            ]),
        ));
        human_lines.push(format!(
            "  {bin:<8} : {version} ({} sha256 {})",
            path.display(),
            &sha[..sha.len().min(12)]
        ));
    }
    if opts.json {
        return Json::object(vec![
            ("schema", Json::Int(1)),
            ("tool_version", Json::string(VERSION)),
            ("executable", Json::string(&executable)),
            ("verifier_sha256", Json::string(&verifier_sha)),
            ("compiler", compiler_json),
            ("runtimes", Json::Object(runtime_entries)),
        ])
        .to_compact_string();
    }
    let mut out = format!(
        "blood-anything verifier\n  tool version : {VERSION}\n  executable   : {executable}\n  verifier hash: {verifier_sha}\n"
    );
    match &compiler {
        Some(compiler) => {
            let sha = file_sha256(&compiler.path);
            out.push_str(&format!(
                "  blood compiler: {} ({}, sha256 {})\n",
                compiler.describe(),
                compiler.path.display(),
                &sha[..sha.len().min(12)]
            ));
        }
        None => out.push_str("  blood compiler: MISSING\n"),
    }
    out.push_str("  runtimes:\n");
    for line in human_lines {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// Plant intentionally broken ports in a scratch directory and prove the checks catch them.
pub fn cmd_selftest(opts: &Options) -> Result<(bool, String), String> {
    let scratch = crate::fs_util::create_private_temp_dir("blood-anything-selftest")?;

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
    // 4. Hardcoded recorded outputs must be rejected unless excused.
    let hardcoded_src = "namespace demo\npub fn port_demo(x: str) -> str {\n  if x == \"alice\" { \"hello, alice\" } else if x == \"bob\" { \"hello, bob\" } else { \"hello, carol\" }\n}\n";
    let expected_outputs: Vec<String> = vec![
        "hello, alice".to_string(),
        "hello, bob".to_string(),
        "hello, carol".to_string(),
    ];
    let hardcoded_caught = find_hardcoded_outputs(hardcoded_src, &expected_outputs).offending();
    results.push((
        "hardcoded-output-table",
        hardcoded_caught,
        "literal scan catches copied recorded answers",
    ));

    // 5. Diff classification groups equivalent mismatches and locates the first diff.
    let mismatch_a = classify_mismatch("hello", "hallo", 0, 0);
    let mismatch_b = classify_mismatch("world", "warld", 0, 0);
    let diff_caught = mismatch_a.id == mismatch_b.id
        && mismatch_a
            .first_diff
            .as_ref()
            .is_some_and(|diff| diff.line == 1 && diff.column == 2);
    results.push((
        "diff-groups-and-locates",
        diff_caught,
        "mismatches share a stable group id and report line/column",
    ));

    // 6. Canary calibration must notice altered expectations.
    let altered_caught = crate::workflow::altered_answer("hello") != "hello"
        && !crate::workflow::altered_answer("").is_empty()
        && crate::workflow::altered_answer("apple") != "apple";
    results.push((
        "altered-answer-rejected",
        altered_caught,
        "canary perturbation changes every expectation",
    ));

    // 7. Mutation planner must skip comments/literals and produce applicable edits.
    let mutation_src =
        "// x >= 1\nlet t = \"a && true\"\nif n >= 2 && t == \"a\" { n + 1 } else { n - 1 }\n";
    let (mutations, _) = plan_mutations(mutation_src, 20);
    let mutation_ok = mutations.iter().any(|m| m.label == "boundary: >= to >")
        && mutations
            .iter()
            .all(|m| m.start > mutation_src.find("let t").unwrap_or(0))
        && mutations
            .iter()
            .any(|m| m.apply(mutation_src).build().is_some());
    results.push((
        "mutation-planner",
        mutation_ok,
        "operator mutations skip comments and string literals",
    ));

    // 8. Shrinker must reduce a failing input to a minimal counterexample.
    let shrunk = shrink_with("xxbadxx", 100, |candidate| candidate.contains("bad"));
    let shrink_ok = shrunk.input == "bad" && shrunk.improved();
    results.push((
        "shrink-minimizes",
        shrink_ok,
        "delta debugging minimizes a failing input",
    ));

    // 9. Verifier fingerprint must be a stable SHA-256 of the current executable.
    let verifier_hash = current_verifier_sha256();
    let verifier_ok =
        verifier_hash.len() == 64 && verifier_hash.chars().all(|ch| ch.is_ascii_hexdigit());
    results.push((
        "verifier-fingerprint",
        verifier_ok,
        "current verifier executable hashes to 64 hex chars",
    ));

    // Existing: `cases` duplicate detection & `drift` detection against a changing oracle.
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

    // 6. Recording provenance must catch tampered cases and stale source.
    let (prov_ok, tamper_caught, stale_caught) = (|| -> (bool, bool, bool) {
        let source_file = scratch.join("prov-original.txt");
        if crate::workflow::cmd_bridge(&scratch_opts, "prov").is_err()
            || fs::write(&source_file, "one").is_err()
        {
            return (false, false, false);
        }
        let dir = unit_dir(&scratch, "prov");
        let Ok(manifest) = UnitManifest::load(&dir) else {
            return (false, false, false);
        };
        let paths = UnitPaths::new(&scratch, "prov", &manifest);
        let cases = vec![Case {
            id: "p1".to_string(),
            input: "hello".to_string(),
            args: Vec::new(),
            expected: Some("hello".to_string()),
            exit_code: Some(0),
            source: None,
        }];
        if write_cases(&paths.cases, &cases).is_err()
            || write_recording_meta(&scratch, &paths, &manifest, &cases, VERSION).is_err()
        {
            return (false, false, false);
        }
        let ok = check_integrity(&scratch, &paths, &manifest, &cases).ok();
        let mut edited = cases.clone();
        edited[0].expected = Some("changed".to_string());
        let tampered = check_integrity(&scratch, &paths, &manifest, &edited).status
            == IntegrityStatus::Tampered;
        let stale = fs::write(&source_file, "two").is_ok()
            && check_integrity(&scratch, &paths, &manifest, &cases).status
                == IntegrityStatus::Stale;
        (ok, tampered, stale)
    })();
    results.push((
        "recording-integrity-ok",
        prov_ok,
        "valid recording metadata verifies cleanly",
    ));
    results.push((
        "recording-tamper-caught",
        tamper_caught,
        "edited cases are rejected as tampered",
    ));
    results.push((
        "recording-stale-caught",
        stale_caught,
        "changed source tree flags the recording as stale",
    ));

    // 7. `cases --minimize --write` must remove duplicate (input, args) cases.
    let minimize_caught = (|| -> bool {
        if crate::workflow::cmd_bridge(&scratch_opts, "dupes").is_err() {
            return false;
        }
        let dir = unit_dir(&scratch, "dupes");
        let cases = vec![
            Case {
                id: "a".to_string(),
                input: "x".to_string(),
                args: Vec::new(),
                expected: Some("y".to_string()),
                exit_code: Some(0),
                source: None,
            },
            Case {
                id: "b".to_string(),
                input: "x".to_string(),
                args: Vec::new(),
                expected: Some("y".to_string()),
                exit_code: Some(0),
                source: None,
            },
        ];
        if write_cases(&dir.join("cases/cases.jsonl"), &cases).is_err() {
            return false;
        }
        let minimize_opts = Options {
            cwd: scratch.clone(),
            minimize: true,
            write: true,
            ..Options::default()
        };
        if cmd_cases(&minimize_opts, "dupes").is_err() {
            return false;
        }
        load_cases(&dir.join("cases/cases.jsonl"))
            .is_ok_and(|loaded| loaded.len() == 1 && loaded[0].id == "a")
    })();
    results.push((
        "cases-minimize-dedupes",
        minimize_caught,
        "cases --minimize --write removes duplicate cases",
    ));

    // 8. `obligations --check` must refuse incomplete unit.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("blood-anything-extras-{prefix}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_case(id: &str, input: &str, expected: &str) -> Case {
        Case {
            id: id.to_string(),
            input: input.to_string(),
            args: Vec::new(),
            expected: Some(expected.to_string()),
            exit_code: Some(0),
            source: Some("manual".to_string()),
        }
    }

    #[test]
    fn selftest_catches_all_planted_failures() {
        let (passed, text) = cmd_selftest(&Options::default()).unwrap();
        assert!(passed, "{text}");
        assert!(text.contains("recording-tamper-caught"));
        assert!(text.contains("recording-stale-caught"));
        assert!(text.contains("altered-answer-rejected"));
        assert!(text.contains("mutation-planner"));
        assert!(text.contains("shrink-minimizes"));
        assert!(text.contains("verifier-fingerprint"));
        assert!(text.contains("hardcoded-output-table"));
        assert!(text.contains("cases-minimize-dedupes"));
        assert!(text.contains("diff-groups-and-locates"));
    }

    #[test]
    fn cases_minimize_write_dedupes_and_reports_sources() {
        let dir = temp_dir("cases");
        let base = Options::for_cwd(dir.to_str().unwrap());
        crate::workflow::cmd_bridge(&base, "dup").unwrap();
        let cases_path = dir.join("blood/dup/cases/cases.jsonl");
        let cases = vec![
            sample_case("a", "x", "y"),
            Case {
                source: Some("edge".to_string()),
                ..sample_case("b", "x", "y")
            },
        ];
        write_cases(&cases_path, &cases).unwrap();

        let opts = Options {
            cwd: dir.clone(),
            stats: true,
            minimize: true,
            write: true,
            json: true,
            ..Options::default()
        };
        let out = cmd_cases(&opts, "dup").unwrap();
        let parsed = json::parse(&out).unwrap();
        assert_eq!(parsed.get_bool("written"), Some(true));
        assert_eq!(parsed.get_i64("duplicates_removed"), Some(1));
        assert_eq!(parsed.get_i64("remaining"), Some(1));
        assert_eq!(parsed.get_i64("distinct_inputs"), Some(1));
        assert_eq!(parsed.get_str("cases_sha256").map(str::len), Some(64));
        let loaded = load_cases(&cases_path).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, "a");

        let human_opts = Options {
            cwd: dir.clone(),
            stats: true,
            minimize: true,
            ..Options::default()
        };
        let human = cmd_cases(&human_opts, "dup").unwrap();
        assert!(human.contains("distinct inputs : 1"));
        assert!(human.contains("sources"));
        assert!(human.contains("minimize: no duplicate"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cases_minimize_keeps_conflicting_outputs_and_preserves_valid_provenance() {
        let dir = temp_dir("conflict");
        let base = Options::for_cwd(dir.to_str().unwrap());
        crate::workflow::cmd_bridge(&base, "conf").unwrap();
        let cases_path = dir.join("blood/conf/cases/cases.jsonl");
        let cases = vec![
            sample_case("a", "x", "first"),
            sample_case("b", "x", "second"),
            sample_case("c", "y", "same"),
            sample_case("d", "y", "same"),
        ];
        write_cases(&cases_path, &cases).unwrap();
        let (paths, manifest) = load_unit(&dir, "conf").unwrap();
        write_recording_meta(&dir, &paths, &manifest, &cases, VERSION).unwrap();

        let opts = Options {
            cwd: dir.clone(),
            minimize: true,
            write: true,
            json: true,
            ..Options::default()
        };
        let out = cmd_cases(&opts, "conf").unwrap();
        let parsed = json::parse(&out).unwrap();
        assert_eq!(parsed.get_bool("written"), Some(true));
        assert_eq!(parsed.get_bool("provenance_updated"), Some(true));
        assert_eq!(parsed.get_i64("duplicates_removed"), Some(1));
        assert_eq!(parsed.get_i64("remaining"), Some(3));
        let conflicts = parsed
            .get("conflicting_input_ids")
            .and_then(Json::as_array)
            .map(<[Json]>::to_vec)
            .unwrap_or_default();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].as_str(), Some("b"));
        let loaded = load_cases(&cases_path).unwrap();
        assert_eq!(loaded.len(), 3);
        let integrity = check_integrity(&dir, &paths, &manifest, &loaded);
        assert_eq!(integrity.status, IntegrityStatus::Ok);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn confidence_and_obligations_flag_literals_and_stale_gate_receipt() {
        let dir = temp_dir("conf");
        let base = Options::for_cwd(dir.to_str().unwrap());
        crate::workflow::cmd_bridge(&base, "conf").unwrap();
        let (paths, manifest) = load_unit(&dir, "conf").unwrap();
        fs::write(dir.join("original-source.txt"), "oracle\n").unwrap();
        let cases = vec![
            sample_case("a", "alice", "hello, alice"),
            sample_case("b", "bob", "hello, bob"),
            sample_case("c", "carol", "hello, carol"),
        ];
        write_cases(&paths.cases, &cases).unwrap();
        write_recording_meta(&dir, &paths, &manifest, &cases, VERSION).unwrap();
        fs::write(
            &paths.source,
            "namespace conf\npub fn port_conf(input: str) -> str {\n    if input == \"alice\" { \"hello, alice\" } else if input == \"bob\" { \"hello, bob\" } else { \"hello, carol\" }\n}\n",
        )
        .unwrap();

        let opts = Options {
            cwd: dir.clone(),
            json: true,
            ..Options::default()
        };
        let out = cmd_confidence(&opts, "conf").unwrap();
        let parsed = json::parse(&out).unwrap();
        assert_eq!(parsed.get_str("recording_status"), Some("ok"));
        assert_eq!(parsed.get_bool("literals_clean"), Some(false));
        assert_eq!(parsed.get_str("gate_receipt_status"), Some("absent"));
        let not_covered: Vec<&str> = parsed
            .get("not_covered")
            .and_then(Json::as_array)
            .map(|items| items.iter().filter_map(Json::as_str).collect())
            .unwrap_or_default();
        assert!(not_covered.iter().any(|item| item.contains("port source")));

        let ob = Options {
            cwd: dir.clone(),
            check: true,
            ..Options::default()
        };
        let (ok, text) = cmd_obligations(&ob).unwrap();
        assert!(!ok);
        assert!(text.contains("source embeds recorded outputs"));
        assert!(text.contains("gate receipt absent"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn profile_rejects_missing_or_unsupported_workload() {
        let dir = temp_dir("profile");
        let missing = cmd_profile(&Options::default(), dir.to_str().unwrap());
        assert!(missing.is_err());
        let opts = Options {
            cwd: dir.clone(),
            cmd: Some("cat file.txt".to_string()),
            ..Options::default()
        };
        let unsupported = cmd_profile(&opts, ".").unwrap_err();
        assert!(unsupported.contains("node"));
        assert!(unsupported.contains("python"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn profiles_node_workload_with_real_profiler() {
        if crate::fs_util::find_in_path("node").is_none() {
            eprintln!("skipping: node not installed");
            return;
        }
        let dir = temp_dir("profile-node");
        fs::write(
            dir.join("bench.mjs"),
            "function hot(n) { let s = 0; for (let i = 0; i < n; i++) s += i % 7; return s; }\nconsole.log(hot(2000000));\n",
        )
        .unwrap();
        let opts = Options {
            cwd: dir.clone(),
            cmd: Some("node bench.mjs".to_string()),
            json: true,
            ..Options::default()
        };
        let out = cmd_profile(&opts, ".").unwrap();
        let parsed = json::parse(&out).unwrap();
        assert_eq!(parsed.get_str("runtime"), Some("node"));
        assert_eq!(parsed.get_str("profiler"), Some("V8 CPU profiler"));
        let total = parsed.get("total_ms").and_then(Json::as_f64).unwrap_or(0.0);
        assert!(total > 0.0);
        let functions = parsed
            .get("functions")
            .and_then(Json::as_array)
            .map(<[Json]>::len)
            .unwrap_or(0);
        assert!(functions > 0);
        let ceiling = parsed.get("ceiling").and_then(Json::as_f64).unwrap_or(0.0);
        assert!((1.0..=1000.0).contains(&ceiling));
        let _ = fs::remove_dir_all(&dir);
    }
}
