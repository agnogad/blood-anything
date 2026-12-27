use crate::analyze::{analyze_repo, format_analysis_human};
use crate::blood::{
    BuildResult, UnitManifest, UnitPaths, balanced_delimiters, build_unit, compiler_missing_error,
    detect_tests, ensure_built, find_compiler, load_unit, run_check, run_tests, source_has_unsafe,
};
use crate::cases::{
    Case, edge_cases, function_edge_cases, generate_function_inputs, generate_held_out,
    generate_inputs, load_cases, merge_cases, validate_recorded, write_cases,
};
use crate::cli::{Options, VERSION};
use crate::diagnostics::{
    FirstDiff, MismatchSignature, classify_mismatch, find_hardcoded_outputs, fnv64_hex,
};
use crate::fs_util::find_in_path;
use crate::fs_util::tool_version;
use crate::fs_util::write_file_atomic;
use crate::harness;
use crate::json::Json;
use crate::mutate::plan_mutations;
use crate::process::{run_program, run_program_with_timeout, run_shell};
use crate::protocol::{self, ResponseDiff};
use crate::provenance::{
    GateReceipt, cases_digest, check_integrity, check_integrity_ignoring_file,
    current_verifier_sha256, now_epoch_secs, receipt_dir, write_gate_receipt, write_recording_meta,
};
use crate::sha256::sha256_hex;
use crate::shrink::shrink_with;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const RULES_TEXT: &str = "\
# Blood Port Rules

1. Zero `unsafe`: all ports use safe Blood with generated ownership checks.
2. Explicit algebraic effects: declare every side effect with `needs { ... }` and
   every failure type with `fails { ... }`; push handlers to the boundary.
3. Pure leaf first: keep business logic pure and wire IO at the root.
4. Linear/affine resources: model handles and buffers so they cannot leak or double-free.
5. Honest verification: `build` runs the real `blood` compiler, `diff` replays
   recorded cases against the compiled binary, `gate` verifies recording
   provenance and rejects hardcoded answer tables, and never passes without a
   real build and real replay.
";

pub fn cmd_doctor(opts: &Options) -> String {
    let compiler = find_compiler();
    let clang = crate::blood::clang_status();
    let runtimes = [
        ("git", "--version"),
        ("cargo", "--version"),
        ("node", "--version"),
        ("python3", "--version"),
        ("go", "version"),
    ];
    let mut detected = Vec::new();
    for (bin, flag) in runtimes {
        detected.push((bin, tool_version(bin, flag)));
    }

    let compiler_supported = compiler.as_ref().is_some_and(|c| c.is_supported());
    if opts.json {
        let compiler_json = match &compiler {
            Some(compiler) => Json::object(vec![
                ("name", Json::string(&compiler.name)),
                ("path", Json::string(compiler.path.display().to_string())),
                ("version", Json::string(compiler.describe())),
                ("supported", Json::Bool(compiler.is_supported())),
            ]),
            None => Json::Null,
        };
        let runtime_json = Json::Object(
            detected
                .iter()
                .map(|(name, version)| {
                    (
                        (*name).to_string(),
                        match version {
                            Some(version) => Json::string(version),
                            None => Json::Null,
                        },
                    )
                })
                .collect(),
        );
        return Json::object(vec![
            ("schema", Json::Int(1)),
            (
                "compiler_status",
                Json::string(match &compiler {
                    Some(compiler) if compiler.is_supported() => "installed",
                    Some(_) => "outdated",
                    None => "missing",
                }),
            ),
            ("blood_compiler", compiler_json),
            ("clang", Json::opt_string(clang.as_deref())),
            ("runtimes", runtime_json),
            ("native_harnesses", harness::language_support_json()),
        ])
        .to_compact_string();
    }

    let mut out = String::from("blood-anything doctor\n");
    match &compiler {
        Some(compiler) if compiler.is_supported() => out.push_str(&format!(
            "  blood compiler : FOUND ({})\n",
            compiler.describe()
        )),
        Some(compiler) => out.push_str(&format!(
            "  blood compiler : OUTDATED ({}, requires {})\n",
            compiler.describe(),
            crate::blood::MIN_BLOOD_VERSION
        )),
        None => out.push_str(&format!(
            "  blood compiler : MISSING (install Blood {}+ from https://github.com/anomalyco/blood)\n",
            crate::blood::MIN_BLOOD_VERSION
        )),
    }
    match &clang {
        Some(path) => out.push_str(&format!("  clang          : FOUND ({path})\n")),
        None => out.push_str(
            "  clang          : missing (required by `blood build`; install Clang 16+ or set BLOOD_CC)\n",
        ),
    }
    for (name, version) in detected {
        match version {
            Some(version) => out.push_str(&format!("  {name:<14} : {version}\n")),
            None => out.push_str(&format!("  {name:<14} : missing\n")),
        }
    }
    out.push_str("  language harnesses (json-function):\n");
    for language in crate::lang::all()
        .iter()
        .filter(|language| language.harness == crate::lang::HarnessKind::Native)
    {
        match crate::lang::runtime_for_command(language) {
            Some((runtime, path)) => out.push_str(&format!(
                "    {:<12} : native ({} at {})\n",
                language.id,
                runtime,
                path.display()
            )),
            None => out.push_str(&format!(
                "    {:<12} : native (runtime missing: {})\n",
                language.id,
                language.runtimes.join(", ")
            )),
        }
    }
    if !compiler_supported {
        out.push_str("\nInstall or upgrade Blood:\n  curl -fsSLO https://github.com/anomalyco/blood/raw/HEAD/tools/install/install.sh\n  sh install.sh\n  export PATH=\"$HOME/.blood/bin:$PATH\"\n");
    }
    out
}

pub fn cmd_bridge(opts: &Options, raw_unit: &str) -> Result<String, String> {
    let effects = opts
        .effects
        .clone()
        .unwrap_or_else(|| vec!["Console".to_string()]);
    let mut manifest = UnitManifest::new(raw_unit, effects, opts.cmd.clone())?;
    configure_manifest_from_options(&mut manifest, opts)?;
    let (paths, manifest) =
        crate::blood::scaffold_unit_with_manifest(&opts.cwd, manifest, opts.force)?;
    let _ = crate::audit::append_event(
        &opts.cwd,
        "bridge",
        Some(&manifest.unit),
        "ok",
        &format!(
            "scaffolded package {} ({})",
            manifest.package,
            if manifest.is_function_mode() {
                "json-function"
            } else {
                "stdio"
            }
        ),
    );
    if opts.json {
        let mut entries = vec![
            ("schema", Json::Int(1)),
            ("unit", Json::string(&manifest.unit)),
            ("package", Json::string(&manifest.package)),
            ("entry", Json::string(&manifest.entry)),
            ("path", Json::string(paths.dir.display().to_string())),
            ("source", Json::string(paths.source.display().to_string())),
            ("cases", Json::string(paths.cases.display().to_string())),
            (
                "original_cmd",
                Json::opt_string(manifest.original_cmd.as_deref()),
            ),
            (
                "protocol",
                Json::string(if manifest.is_function_mode() {
                    "json-function"
                } else {
                    "stdio"
                }),
            ),
        ];
        if let Some(language) = &manifest.language {
            entries.push(("language", Json::string(language)));
        }
        if let Some(function) = &manifest.function {
            entries.push(("function", Json::string(function)));
        }
        if let Some(file) = &manifest.original_file {
            entries.push(("original_file", Json::string(file)));
        }
        Ok(Json::object(entries).to_compact_string())
    } else if manifest.is_function_mode() {
        Ok(format!(
            "Bridged Blood function unit '{}' at {}\n  - package.blood (entry: {})\n  - blood-anything.json (protocol: json-function, function: {})\n  - src/port.blood (request handler scaffold)\n  - cases/.gitkeep\nNext: blood-anything record {} (uses the built-in {} driver or --cmd wrapper)",
            manifest.unit,
            paths.dir.display(),
            manifest.entry,
            manifest.function.as_deref().unwrap_or("?"),
            manifest.unit,
            manifest.language.as_deref().unwrap_or("language")
        ))
    } else {
        Ok(format!(
            "Bridged Blood unit '{}' at {}\n  - package.blood (entry: {})\n  - blood-anything.json\n  - src/port.blood\n  - cases/.gitkeep\nNext: blood-anything record {} --cmd '<original command>'",
            manifest.unit,
            paths.dir.display(),
            manifest.entry,
            manifest.unit
        ))
    }
}

fn oracle_runs(opts: &Options) -> Result<usize, String> {
    match opts.runs {
        None => Ok(2),
        Some(0) => Err("--runs must be at least 1".to_string()),
        Some(runs) if runs > 32 => Err("--runs must be 32 or less".to_string()),
        Some(runs) => Ok(runs),
    }
}

pub fn cmd_record(opts: &Options, raw_unit: &str) -> Result<String, String> {
    let runs = oracle_runs(opts)?;
    let (paths, mut manifest) = load_unit(&opts.cwd, raw_unit)?;
    configure_manifest_from_options(&mut manifest, opts)?;
    let function_mode = manifest.is_function_mode();
    if opts.cases_file.is_none() && opts.cmd.is_none() && !function_mode {
        return Err(format!(
            "record requires --cases <file> or --cmd '<original command>' for '{}' (with --cmd alone it records a built-in edge-case suite)",
            manifest.unit
        ));
    }
    let mut cases = match &opts.cases_file {
        Some(cases_file) => load_cases(cases_file)?,
        None => Vec::new(),
    };

    let mut command = opts
        .cmd
        .as_deref()
        .map(str::trim)
        .filter(|cmd| !cmd.is_empty())
        .map(str::to_string);
    if command.is_none() && function_mode {
        let needs_oracle = cases.is_empty() || cases.iter().any(|case| case.expected.is_none());
        if needs_oracle {
            match harness::resolve_oracle(&manifest, &opts.cwd, None) {
                Ok(resolved) => command = Some(resolved),
                Err(err) => {
                    let manual_ok = opts.cases_file.is_some()
                        && !cases.is_empty()
                        && cases.iter().all(|case| case.expected.is_some());
                    if !manual_ok {
                        return Err(err);
                    }
                }
            }
        }
    }

    if function_mode {
        let function = manifest
            .function
            .clone()
            .unwrap_or_else(|| "main".to_string());
        for case in &mut cases {
            let (actual_fn, canonical) = protocol::normalize_request(&case.input, Some(&function))
                .map_err(|err| format!("case '{}': {err}", case.id))?;
            if actual_fn != function {
                return Err(format!(
                    "case '{}' targets function '{actual_fn}', but unit '{}' is configured for '{function}'",
                    case.id, manifest.unit
                ));
            }
            case.input = canonical;
        }
    }

    let used_oracle = command.is_some();
    let mut edge_added = 0usize;
    if used_oracle && !opts.no_edge_cases {
        for case in &mut cases {
            if case.source.is_none() {
                case.source = Some("input".to_string());
            }
        }
        let generated = if function_mode {
            function_edge_cases(
                manifest.function.as_deref().unwrap_or("main"),
                manifest.arity,
            )
        } else {
            edge_cases()
        };
        edge_added = merge_cases(&mut cases, generated);
    }
    if let Some(command) = &command {
        for case in &mut cases {
            if function_mode {
                let function = manifest
                    .function
                    .clone()
                    .unwrap_or_else(|| "main".to_string());
                if let Ok((_, canonical)) =
                    protocol::normalize_request(&case.input, Some(&function))
                {
                    case.input = canonical;
                }
            }
            let mut baseline: Option<(String, i32)> = None;
            for run in 0..runs {
                let captured = run_shell(command, &case.args, &opts.cwd, case.input.as_bytes())
                    .map_err(|err| {
                        format!(
                            "failed to run original command for case '{}': {err}",
                            case.id
                        )
                    })?;
                if captured.timed_out {
                    return Err(format!(
                        "original oracle timed out for case '{}' on run {}",
                        case.id,
                        run + 1
                    ));
                }
                let output = if function_mode {
                    protocol::canonical_response(&captured.stdout_str()).map_err(|err| {
                        format!(
                            "original oracle for case '{}' did not return a valid json-function response: {err}; stdout: \"{}\", stderr: \"{}\"",
                            case.id,
                            preview(&captured.stdout_str(), 160),
                            preview(&captured.stderr_str(), 160)
                        )
                    })?
                } else {
                    captured.stdout_str()
                };
                let exit = captured.exit_code();
                if let Some((first_output, first_exit)) = &baseline {
                    let same = *first_exit == exit
                        && if function_mode {
                            protocol::responses_match(first_output, &output)
                        } else {
                            *first_output == output
                        };
                    if !same {
                        return Err(format!(
                            "unstable oracle for case '{}': run 1 returned exit {} with stdout \"{}\", run {} returned exit {} with stdout \"{}\" (use --runs 1 to record a nondeterministic oracle intentionally)",
                            case.id,
                            first_exit,
                            preview(first_output, 120),
                            run + 1,
                            exit,
                            preview(&output, 120)
                        ));
                    }
                } else {
                    baseline = Some((output, exit));
                }
            }
            if let Some((output, exit)) = baseline {
                case.expected = Some(output);
                case.exit_code = Some(exit);
            }
        }
        manifest.with_original_cmd(Some(command.clone()));
    } else if function_mode {
        for case in &mut cases {
            let expected = case.expected_output()?.to_string();
            let canonical = protocol::canonical_response(&expected)
                .map_err(|err| format!("case '{}': {err}", case.id))?;
            case.expected = Some(canonical);
            if case.exit_code.is_none() {
                case.exit_code = Some(0);
            }
        }
    } else {
        for case in &cases {
            case.expected_output()?;
        }
    }
    if cases.is_empty() {
        return Err(format!(
            "cases file {} contains no cases",
            opts.cases_file
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "(generated)".to_string())
        ));
    }
    write_cases(&paths.cases, &cases)?;
    manifest.save(&paths.dir)?;
    let meta = write_recording_meta(&opts.cwd, &paths, &manifest, &cases, VERSION)?;
    let _ = crate::audit::append_event(
        &opts.cwd,
        "record",
        Some(&manifest.unit),
        "ok",
        &format!(
            "{} cases ({} edge) sha256 {}",
            cases.len(),
            edge_added,
            &meta.cases_sha256[..12.min(meta.cases_sha256.len())]
        ),
    );

    let count = cases.len();
    if opts.json {
        let mut entries = vec![
            ("schema", Json::Int(1)),
            ("unit", Json::string(&manifest.unit)),
            (
                "cases_recorded",
                Json::Int(i64::try_from(count).unwrap_or(i64::MAX)),
            ),
            (
                "edge_cases_added",
                Json::Int(i64::try_from(edge_added).unwrap_or(i64::MAX)),
            ),
            ("path", Json::string(paths.cases.display().to_string())),
            ("verified_with_oracle", Json::Bool(used_oracle)),
            (
                "oracle_runs",
                Json::Int(i64::try_from(if used_oracle { runs } else { 0 }).unwrap_or(i64::MAX)),
            ),
            ("stability_checked", Json::Bool(used_oracle && runs > 1)),
            ("cases_sha256", Json::string(&meta.cases_sha256)),
            ("source_sha256", Json::string(&meta.source_sha256)),
            (
                "original_cmd",
                Json::opt_string(manifest.original_cmd.as_deref()),
            ),
            (
                "protocol",
                Json::string(if function_mode {
                    "json-function"
                } else {
                    "stdio"
                }),
            ),
        ];
        if let Some(function) = &manifest.function {
            entries.push(("function", Json::string(function)));
        }
        Ok(Json::object(entries).to_compact_string())
    } else {
        let note = if used_oracle && runs > 1 {
            format!(
                " (expected outputs captured from the original oracle, stable across {runs} runs)"
            )
        } else if used_oracle {
            " (expected outputs captured from the original oracle; stability check skipped)"
                .to_string()
        } else {
            " (expected outputs taken from the cases file)".to_string()
        };
        let edge_note = if edge_added > 0 {
            format!(", {edge_added} generated edge cases added")
        } else {
            String::new()
        };
        Ok(format!(
            "Recorded {count} cases for '{}' at {}{note}{edge_note}",
            manifest.unit,
            paths.cases.display()
        ))
    }
}

fn build_json(manifest: &UnitManifest, result: &BuildResult) -> String {
    Json::object(vec![
        ("schema", Json::Int(1)),
        ("unit", Json::string(&manifest.unit)),
        ("package", Json::string(&manifest.package)),
        ("entry", Json::string(&manifest.entry)),
        ("compiler", Json::string(result.compiler.describe())),
        ("binary", Json::string(result.binary.display().to_string())),
        (
            "source_bytes",
            Json::Int(i64::try_from(result.source_bytes).unwrap_or(i64::MAX)),
        ),
        ("source_sha256", Json::string(&result.source_sha256)),
        ("status", Json::string("ok")),
    ])
    .to_compact_string()
}

pub fn cmd_build(opts: &Options, raw_unit: &str) -> Result<String, String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let result = build_unit(&paths, &manifest)?;
    if opts.json {
        Ok(build_json(&manifest, &result))
    } else {
        Ok(format!(
            "Built '{}' with {} -> {} ({} bytes)",
            manifest.unit,
            result.compiler.describe(),
            result.binary.display(),
            result.source_bytes
        ))
    }
}

#[derive(Debug, Clone)]
pub struct CaseOutcome {
    pub id: String,
    pub passed: bool,
    pub expected: String,
    pub got: String,
    pub expected_exit: i32,
    pub got_exit: i32,
    pub args: Vec<String>,
    pub signature: Option<MismatchSignature>,
}

#[derive(Debug, Clone)]
pub struct ReplayReport {
    pub outcomes: Vec<CaseOutcome>,
    pub matched: usize,
    pub total: usize,
}

impl ReplayReport {
    pub fn passed(&self) -> bool {
        self.total > 0 && self.matched == self.total
    }
}

/// Deterministically alter an expected stdout value so canary checks can prove
/// the comparator rejects a corrupted oracle answer.
pub(crate) fn altered_answer(text: &str) -> String {
    match text.chars().next() {
        None => "x".to_string(),
        Some(first) => {
            let replacement = if first == 'a' { 'b' } else { 'a' };
            let mut out = String::with_capacity(text.len() + 1);
            out.push(replacement);
            out.extend(text.chars().skip(1));
            out
        }
    }
}

fn signature_from_response_diff(
    diff: &ResponseDiff,
    expected_exit: i32,
    got_exit: i32,
) -> MismatchSignature {
    let mut key = diff.key();
    let mut context = diff.describe();
    if expected_exit != got_exit {
        key.push_str(&format!(";exit:{expected_exit}->{got_exit}"));
        context.push_str(&format!("; exit {expected_exit} -> {got_exit}"));
    }
    MismatchSignature {
        id: fnv64_hex(&key)[..8].to_string(),
        key,
        category: diff.category(),
        first_diff: Some(FirstDiff {
            line: diff.line.unwrap_or(1),
            column: diff.column.unwrap_or(1),
            kind: diff.kind,
            context,
        }),
    }
}

fn outputs_match(
    function_mode: bool,
    expected: &str,
    expected_exit: i32,
    got: &str,
    got_exit: i32,
) -> bool {
    if expected_exit != got_exit {
        return false;
    }
    if function_mode {
        protocol::responses_match(expected, got)
    } else {
        expected == got
    }
}

fn classify_output(
    function_mode: bool,
    expected: &str,
    expected_exit: i32,
    got: &str,
    got_exit: i32,
) -> MismatchSignature {
    if function_mode && let Some(diff) = protocol::compare_responses(expected, got) {
        return signature_from_response_diff(&diff, expected_exit, got_exit);
    }
    classify_mismatch(expected, got, expected_exit, got_exit)
}

fn alter_expected_output(function_mode: bool, expected: &str) -> String {
    if function_mode {
        protocol::altered_response(expected)
    } else {
        altered_answer(expected)
    }
}

fn configure_manifest_from_options(
    manifest: &mut UnitManifest,
    opts: &Options,
) -> Result<(), String> {
    let mut language = opts.language.clone();
    if language.is_none() {
        if let Some(path) = &opts.source_file {
            language = crate::lang::from_path(path).map(|lang| lang.id.to_string());
        } else if manifest.language.is_none()
            && let Some(file) = &manifest.original_file
        {
            language = crate::lang::from_path(Path::new(file)).map(|lang| lang.id.to_string());
        }
    }
    let original_file = opts
        .source_file
        .as_ref()
        .map(|path| path.to_string_lossy().into_owned());
    manifest.configure_function(
        language,
        original_file,
        opts.function.clone(),
        opts.protocol.clone(),
        opts.arity,
    )?;
    if opts.protocol.is_none()
        && opts.function.is_some()
        && manifest.protocol.as_deref() != Some("stdio")
    {
        manifest.protocol = Some("json-function".to_string());
    }
    if manifest.protocol.as_deref() == Some("json-function") && manifest.function.is_none() {
        return Err(format!(
            "unit '{}' uses json-function protocol but has no function name; pass --function <name>",
            manifest.unit
        ));
    }
    if manifest.is_function_mode() && manifest.arity.is_none() {
        if let Some(arity) = harness::probe_arity(manifest, &opts.cwd) {
            manifest.arity = Some(arity);
        } else {
            manifest.arity = Some(1);
        }
    }
    Ok(())
}

fn resolve_oracle_command(
    opts: &Options,
    manifest: &UnitManifest,
    purpose: &str,
) -> Result<String, String> {
    if let Some(command) = opts
        .cmd
        .as_deref()
        .map(str::trim)
        .filter(|cmd| !cmd.is_empty())
    {
        return Ok(command.to_string());
    }
    if manifest.is_function_mode() {
        return harness::resolve_oracle(manifest, &opts.cwd, None).map_err(|err| {
            format!(
                "{purpose} requires an original oracle for '{}': {err}",
                manifest.unit
            )
        });
    }
    manifest.original_cmd.clone().ok_or_else(|| {
        format!(
            "{purpose} requires an original command for '{}'; run `blood-anything record {} --cmd '<command>'` or pass --cmd",
            manifest.unit, manifest.unit
        )
    })
}

fn function_shape(manifest: &UnitManifest) -> (&str, Option<usize>) {
    (
        manifest.function.as_deref().unwrap_or("main"),
        manifest.arity,
    )
}

fn generated_inputs(
    manifest: &UnitManifest,
    cases: &[Case],
    count: usize,
    seed: u64,
    held_out: bool,
) -> Vec<String> {
    if manifest.is_function_mode() {
        let (function, arity) = function_shape(manifest);
        return generate_function_inputs(function, arity, count, seed);
    }
    let seeds: Vec<String> = cases.iter().map(|case| case.input.clone()).collect();
    if held_out {
        generate_held_out(&seeds, count, seed)
    } else {
        generate_inputs(&seeds, count, seed)
    }
}

fn replay_cases(
    binary: &Path,
    cwd: &Path,
    cases: &[Case],
    function_mode: bool,
) -> Result<ReplayReport, String> {
    let mut outcomes = Vec::with_capacity(cases.len());
    let mut matched = 0usize;
    for case in cases {
        let expected = case.expected_output()?.to_string();
        let expected_exit = case.expected_exit_code();
        let captured = run_program(binary, &case.args, cwd, case.input.as_bytes())
            .map_err(|err| format!("failed to run port binary for case '{}': {err}", case.id))?;
        let got_exit = captured.exit_code();
        let got = captured.stdout_str();
        let passed = outputs_match(function_mode, &expected, expected_exit, &got, got_exit);
        if passed {
            matched += 1;
        }
        let signature = if passed {
            None
        } else {
            Some(classify_output(
                function_mode,
                &expected,
                expected_exit,
                &got,
                got_exit,
            ))
        };
        outcomes.push(CaseOutcome {
            id: case.id.clone(),
            passed,
            expected,
            got,
            expected_exit,
            got_exit,
            args: case.args.clone(),
            signature,
        });
    }
    Ok(ReplayReport {
        total: cases.len(),
        matched,
        outcomes,
    })
}

fn preview(text: &str, limit: usize) -> String {
    let escaped: String = text
        .chars()
        .map(|ch| match ch {
            '\n' => "\\n".to_string(),
            '\r' => "\\r".to_string(),
            '\t' => "\\t".to_string(),
            other => other.to_string(),
        })
        .collect();
    if escaped.chars().count() <= limit {
        escaped
    } else {
        let mut truncated: String = escaped.chars().take(limit).collect();
        truncated.push('…');
        truncated
    }
}

#[derive(Debug, Clone)]
struct MismatchGroup {
    id: String,
    category: &'static str,
    count: usize,
    first_case: String,
}

fn mismatch_groups(outcomes: &[CaseOutcome]) -> Vec<MismatchGroup> {
    let mut order: Vec<MismatchGroup> = Vec::new();
    for outcome in outcomes.iter().filter(|outcome| !outcome.passed) {
        let Some(signature) = &outcome.signature else {
            continue;
        };
        if let Some(group) = order.iter_mut().find(|group| group.id == signature.id) {
            group.count += 1;
        } else {
            order.push(MismatchGroup {
                id: signature.id.clone(),
                category: signature.category,
                count: 1,
                first_case: outcome.id.clone(),
            });
        }
    }
    order.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.id.cmp(&b.id)));
    order
}

fn signature_json(signature: &MismatchSignature) -> Json {
    let mut entries = vec![
        ("id", Json::string(&signature.id)),
        ("key", Json::string(&signature.key)),
        ("category", Json::string(signature.category)),
    ];
    if let Some(diff) = &signature.first_diff {
        entries.push((
            "first_diff",
            Json::object(vec![
                (
                    "line",
                    Json::Int(i64::try_from(diff.line).unwrap_or(i64::MAX)),
                ),
                (
                    "column",
                    Json::Int(i64::try_from(diff.column).unwrap_or(i64::MAX)),
                ),
                ("kind", Json::string(diff.kind)),
                ("context", Json::string(&diff.context)),
            ]),
        ));
    }
    Json::object(entries)
}

fn replay_json(unit: &str, report: &ReplayReport) -> String {
    let cases = Json::Array(
        report
            .outcomes
            .iter()
            .map(|outcome| {
                let mut entries = vec![
                    ("id", Json::string(&outcome.id)),
                    ("passed", Json::Bool(outcome.passed)),
                    ("expected", Json::string(&outcome.expected)),
                    ("got", Json::string(&outcome.got)),
                    (
                        "expected_exit_code",
                        Json::Int(i64::from(outcome.expected_exit)),
                    ),
                    ("got_exit_code", Json::Int(i64::from(outcome.got_exit))),
                    (
                        "args",
                        Json::Array(outcome.args.iter().cloned().map(Json::Str).collect()),
                    ),
                ];
                if let Some(signature) = &outcome.signature {
                    entries.push(("mismatch", signature_json(signature)));
                }
                Json::object(entries)
            })
            .collect(),
    );
    let groups = Json::Array(
        mismatch_groups(&report.outcomes)
            .iter()
            .map(|group| {
                Json::object(vec![
                    ("id", Json::string(&group.id)),
                    ("category", Json::string(group.category)),
                    (
                        "count",
                        Json::Int(i64::try_from(group.count).unwrap_or(i64::MAX)),
                    ),
                    ("first_case", Json::string(&group.first_case)),
                ])
            })
            .collect(),
    );
    Json::object(vec![
        ("schema", Json::Int(1)),
        ("unit", Json::string(unit)),
        ("passed", Json::Bool(report.passed())),
        (
            "matched",
            Json::Int(i64::try_from(report.matched).unwrap_or(i64::MAX)),
        ),
        (
            "total",
            Json::Int(i64::try_from(report.total).unwrap_or(i64::MAX)),
        ),
        ("groups", groups),
        ("cases", cases),
    ])
    .to_compact_string()
}

fn replay_human(unit: &str, report: &ReplayReport, all: bool) -> String {
    if report.passed() {
        return format!(
            "diff '{}': {}/{} cases matched",
            unit, report.matched, report.total
        );
    }
    let mut out = format!(
        "diff '{}': {}/{} cases matched\n",
        unit, report.matched, report.total
    );
    let groups = mismatch_groups(&report.outcomes);
    let distinct: usize = groups.iter().map(|group| group.count).sum();
    out.push_str(&format!(
        "distinct mismatch groups: {} ({} failing case(s))\n",
        groups.len(),
        distinct
    ));
    for group in groups.iter().take(10) {
        out.push_str(&format!(
            "  group {} [{}]: {} case(s), e.g. {}\n",
            group.id, group.category, group.count, group.first_case
        ));
    }
    if groups.len() > 10 {
        out.push_str(&format!(
            "  ... {} more groups (use --json)\n",
            groups.len() - 10
        ));
    }
    let limit = if all { usize::MAX } else { 20 };
    let failing = report.total - report.matched;
    for outcome in report
        .outcomes
        .iter()
        .filter(|outcome| !outcome.passed)
        .take(limit)
    {
        out.push_str(&format!("  FAIL {}\n", outcome.id));
        if let Some(signature) = &outcome.signature {
            out.push_str(&format!(
                "    group {} [{}]\n",
                signature.id, signature.category
            ));
            if let Some(diff) = &signature.first_diff {
                out.push_str(&format!(
                    "    first diff at line {}, column {} ({})\n    {}\n",
                    diff.line, diff.column, diff.kind, diff.context
                ));
            }
        }
        if outcome.expected != outcome.got {
            out.push_str(&format!(
                "    expected: \"{}\"\n    got:      \"{}\"\n",
                preview(&outcome.expected, 160),
                preview(&outcome.got, 160)
            ));
        }
        if outcome.expected_exit != outcome.got_exit {
            out.push_str(&format!(
                "    exit: expected {}, got {}\n",
                outcome.expected_exit, outcome.got_exit
            ));
        }
    }
    if failing > limit {
        out.push_str(&format!(
            "  ... more mismatches omitted ({} total; use --all for every case or --json)\n",
            failing
        ));
    }
    out
}

pub fn cmd_diff(opts: &Options, raw_unit: &str) -> Result<(bool, String), String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let cases = load_cases(&paths.cases)?;
    validate_recorded(&cases)?;
    let binary = ensure_built(&paths, &manifest)?;
    let report = replay_cases(&binary, &opts.cwd, &cases, manifest.is_function_mode())?;
    let passed = report.passed();
    // Save a compact local receipt so `next` and `confidence` can see it.
    let source_sha = fs::read(&paths.source)
        .map(|bytes| sha256_hex(&bytes))
        .unwrap_or_default();
    let receipt = Json::object(vec![
        ("schema", Json::Int(1)),
        ("unit", Json::string(&manifest.unit)),
        ("passed", Json::Bool(passed)),
        (
            "matched",
            Json::Int(i64::try_from(report.matched).unwrap_or(i64::MAX)),
        ),
        (
            "total",
            Json::Int(i64::try_from(report.total).unwrap_or(i64::MAX)),
        ),
        ("source_sha256", Json::string(&source_sha)),
        ("cases_sha256", Json::string(cases_digest(&cases))),
        (
            "groups",
            Json::Array(
                mismatch_groups(&report.outcomes)
                    .iter()
                    .map(|group| {
                        Json::object(vec![
                            ("id", Json::string(&group.id)),
                            ("category", Json::string(group.category)),
                            (
                                "count",
                                Json::Int(i64::try_from(group.count).unwrap_or(i64::MAX)),
                            ),
                            ("first_case", Json::string(&group.first_case)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]);
    let _ = write_file_atomic(
        &receipt_dir(&paths).join("last-diff.json"),
        &format!("{}\n", receipt.to_pretty_string()),
    );
    let _ = crate::audit::append_event(
        &opts.cwd,
        "diff",
        Some(&manifest.unit),
        if passed { "pass" } else { "fail" },
        &format!("{}/{} cases matched", report.matched, report.total),
    );
    let text = if opts.json {
        replay_json(&manifest.unit, &report)
    } else {
        replay_human(&manifest.unit, &report, opts.all)
    };
    Ok((passed, text))
}

const MAX_SHRUNK_FAILURES: usize = 8;
const MUTANT_CASE_TIMEOUT: Duration = Duration::from_secs(3);

/// Calibrate the replay comparator: real recorded answers must be accepted and
/// deterministic alterations of every expected stdout/exit code must be
/// rejected. Fails when the port does not match the recording or a corrupted
/// expectation would still be accepted.
pub fn cmd_canary(opts: &Options, raw_unit: &str) -> Result<(bool, String), String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let cases = load_cases(&paths.cases)?;
    validate_recorded(&cases)?;
    let binary = ensure_built(&paths, &manifest)?;
    let function_mode = manifest.is_function_mode();
    let report = replay_cases(&binary, &opts.cwd, &cases, function_mode)?;
    let total = report.outcomes.len();
    let mut accepted = 0usize;
    let mut altered_rejected = 0usize;
    let mut altered_exit_rejected = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for outcome in &report.outcomes {
        if !outputs_match(
            function_mode,
            &outcome.expected,
            outcome.expected_exit,
            &outcome.got,
            outcome.got_exit,
        ) {
            failures.push(format!(
                "case '{}': recorded answer does not match the current port (run `blood-anything diff {}`)",
                outcome.id, manifest.unit
            ));
            continue;
        }
        accepted += 1;
        let altered = alter_expected_output(function_mode, &outcome.expected);
        if altered != outcome.got
            && !outputs_match(
                function_mode,
                &altered,
                outcome.expected_exit,
                &outcome.got,
                outcome.got_exit,
            )
        {
            altered_rejected += 1;
        } else {
            failures.push(format!(
                "case '{}': comparator accepted an altered expected answer",
                outcome.id
            ));
        }
        let altered_exit = if outcome.expected_exit == 0 { 1 } else { 0 };
        if altered_exit != outcome.got_exit
            && !outputs_match(
                function_mode,
                &outcome.expected,
                altered_exit,
                &outcome.got,
                outcome.got_exit,
            )
        {
            altered_exit_rejected += 1;
        } else {
            failures.push(format!(
                "case '{}': comparator accepted an altered exit expectation",
                outcome.id
            ));
        }
    }
    let passed = failures.is_empty()
        && total > 0
        && accepted == total
        && altered_rejected == total
        && altered_exit_rejected == total;
    let _ = crate::audit::append_event(
        &opts.cwd,
        "canary",
        Some(&manifest.unit),
        if passed { "pass" } else { "fail" },
        &format!(
            "{accepted}/{total} real accepted, {altered_rejected}/{total} altered output rejected, {altered_exit_rejected}/{total} altered exit rejected"
        ),
    );
    let failures_json = Json::Array(failures.iter().cloned().map(Json::Str).collect());
    let text = if opts.json {
        Json::object(vec![
            ("schema", Json::Int(1)),
            ("unit", Json::string(&manifest.unit)),
            ("passed", Json::Bool(passed)),
            ("cases", Json::Int(i64::try_from(total).unwrap_or(i64::MAX))),
            (
                "accepted",
                Json::Int(i64::try_from(accepted).unwrap_or(i64::MAX)),
            ),
            (
                "altered_rejected",
                Json::Int(i64::try_from(altered_rejected).unwrap_or(i64::MAX)),
            ),
            (
                "altered_exit_rejected",
                Json::Int(i64::try_from(altered_exit_rejected).unwrap_or(i64::MAX)),
            ),
            ("failures", failures_json),
        ])
        .to_compact_string()
    } else if passed {
        format!(
            "canary '{}': {total}/{total} real answers accepted; {total}/{total} altered outputs and {total}/{total} altered exit codes rejected",
            manifest.unit
        )
    } else {
        let mut out = format!(
            "canary '{}': FAIL ({accepted}/{total} real accepted, {altered_rejected}/{total} altered output rejected, {altered_exit_rejected}/{total} altered exit rejected)\n",
            manifest.unit
        );
        for failure in failures.iter().take(10) {
            out.push_str(&format!("  {failure}\n"));
        }
        out
    };
    Ok((passed, text))
}

fn shrink_mismatch_input(
    command: &str,
    binary: &Path,
    cwd: &Path,
    args: &[String],
    input: &str,
    budget: usize,
    manifest: &UnitManifest,
) -> crate::shrink::ShrinkResult {
    let function_mode = manifest.is_function_mode();
    let function = manifest.function.as_deref();
    shrink_with(input, budget, |candidate| {
        if function_mode && crate::protocol::parse_request(candidate, function).is_err() {
            return false;
        }
        let original = run_shell(command, args, cwd, candidate.as_bytes());
        let port = run_program(binary, args, cwd, candidate.as_bytes());
        match (original, port) {
            (Ok(original), Ok(port)) => !outputs_match(
                function_mode,
                &original.stdout_str(),
                original.exit_code(),
                &port.stdout_str(),
                port.exit_code(),
            ),
            _ => false,
        }
    })
}

/// Minimize one known-failing stdin input while preserving the mismatch.
pub fn cmd_shrink(opts: &Options, raw_unit: &str) -> Result<(bool, String), String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let input = opts
        .input
        .as_deref()
        .ok_or_else(|| "shrink requires --input <text>".to_string())?;
    let cases = load_cases(&paths.cases)?;
    if cases.is_empty() {
        return Err(format!(
            "shrink requires at least one recorded case in {} to take argument values from",
            paths.cases.display()
        ));
    }
    validate_recorded(&cases)?;
    let function_mode = manifest.is_function_mode();
    let command = resolve_oracle_command(opts, &manifest, "shrink")?;
    let binary = ensure_built(&paths, &manifest)?;
    let args = cases[0].args.clone();
    let original = run_shell(&command, &args, &opts.cwd, input.as_bytes())?;
    let port = run_program(&binary, &args, &opts.cwd, input.as_bytes())?;
    if outputs_match(
        function_mode,
        &original.stdout_str(),
        original.exit_code(),
        &port.stdout_str(),
        port.exit_code(),
    ) {
        let text = if opts.json {
            Json::object(vec![
                ("schema", Json::Int(1)),
                ("unit", Json::string(&manifest.unit)),
                ("passed", Json::Bool(false)),
                ("mismatch", Json::Bool(false)),
                ("input", Json::string(input)),
            ])
            .to_compact_string()
        } else {
            format!(
                "shrink '{}': input already matches between original and port; nothing to minimize",
                manifest.unit
            )
        };
        return Ok((false, text));
    }
    let budget = opts.budget.unwrap_or(64);
    let result = shrink_mismatch_input(
        &command, &binary, &opts.cwd, &args, input, budget, &manifest,
    );
    let improved = result.improved();
    let minimized_original = run_shell(&command, &args, &opts.cwd, result.input.as_bytes())?;
    let minimized_port = run_program(&binary, &args, &opts.cwd, result.input.as_bytes())?;
    if outputs_match(
        function_mode,
        &minimized_original.stdout_str(),
        minimized_original.exit_code(),
        &minimized_port.stdout_str(),
        minimized_port.exit_code(),
    ) {
        return Ok((
            false,
            format!(
                "shrink '{}': minimized input no longer reproduces a mismatch (is the program deterministic?)",
                manifest.unit
            ),
        ));
    }
    let signature = classify_output(
        function_mode,
        &minimized_original.stdout_str(),
        minimized_original.exit_code(),
        &minimized_port.stdout_str(),
        minimized_port.exit_code(),
    );
    let _ = crate::audit::append_event(
        &opts.cwd,
        "shrink",
        Some(&manifest.unit),
        "ok",
        &format!(
            "{} -> {} chars in {} trials",
            result.initial_chars, result.final_chars, result.trials
        ),
    );
    let text = if opts.json {
        let mut entries = vec![
            ("schema", Json::Int(1)),
            ("unit", Json::string(&manifest.unit)),
            ("passed", Json::Bool(true)),
            ("mismatch", Json::Bool(true)),
            ("improved", Json::Bool(improved)),
            ("original_input", Json::string(input)),
            ("minimized_input", Json::string(&result.input)),
            (
                "initial_chars",
                Json::Int(i64::try_from(result.initial_chars).unwrap_or(i64::MAX)),
            ),
            (
                "final_chars",
                Json::Int(i64::try_from(result.final_chars).unwrap_or(i64::MAX)),
            ),
            (
                "trials",
                Json::Int(i64::try_from(result.trials).unwrap_or(i64::MAX)),
            ),
            ("budget_exhausted", Json::Bool(result.budget_exhausted)),
            (
                "original_output",
                Json::string(minimized_original.stdout_str()),
            ),
            ("port_output", Json::string(minimized_port.stdout_str())),
            (
                "original_exit_code",
                Json::Int(i64::from(minimized_original.exit_code())),
            ),
            (
                "port_exit_code",
                Json::Int(i64::from(minimized_port.exit_code())),
            ),
            ("group", Json::string(&signature.id)),
            ("category", Json::string(signature.category)),
            ("mismatch_detail", signature_json(&signature)),
        ];
        if result.budget_exhausted {
            entries.push((
                "note",
                Json::string("shrink budget exhausted before reaching a minimum"),
            ));
        }
        Json::object(entries).to_compact_string()
    } else {
        let mut out = format!(
            "shrink '{}': reduced input from {} to {} chars in {} trial(s){}\n",
            manifest.unit,
            result.initial_chars,
            result.final_chars,
            result.trials,
            if result.budget_exhausted {
                " (budget exhausted)"
            } else {
                ""
            }
        );
        out.push_str(&format!(
            "  minimized input: \"{}\"{}\n  original exit {} output \"{}\"\n  port     exit {} output \"{}\"\n  mismatch group {} [{}]\n",
            preview(&result.input, 120),
            if improved { "" } else { " (no shorter counterexample found)" },
            minimized_original.exit_code(),
            preview(&minimized_original.stdout_str(), 120),
            minimized_port.exit_code(),
            preview(&minimized_port.stdout_str(), 120),
            signature.id,
            signature.category
        ));
        out
    };
    Ok((true, text))
}

/// Run an extra cases file against the original and port without rebasing the
/// recording. `--keep` appends port mismatches as `source=challenge` cases.
pub fn cmd_challenge(opts: &Options, raw_unit: &str) -> Result<(bool, String), String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let cases_file = opts.cases_file.as_ref().ok_or_else(|| {
        "challenge requires --cases <file> (or a cases file positional argument)".to_string()
    })?;
    let provided = load_cases(cases_file)?;
    if provided.is_empty() {
        return Err(format!(
            "challenge cases file {} contains no cases",
            cases_file.display()
        ));
    }
    let function_mode = manifest.is_function_mode();
    let command = if let Some(cmd) = opts
        .cmd
        .as_deref()
        .map(str::trim)
        .filter(|cmd| !cmd.is_empty())
    {
        Some(cmd.to_string())
    } else if let Some(cmd) = manifest.original_cmd.clone() {
        Some(cmd)
    } else if function_mode {
        harness::resolve_oracle(&manifest, &opts.cwd, None).ok()
    } else {
        None
    };
    if command.is_none() && provided.iter().any(|case| case.expected.is_none()) {
        return Err(format!(
            "challenge cases without \"expected\" require an original command for '{}'; record with --cmd or pass --cmd",
            manifest.unit
        ));
    }
    let binary = ensure_built(&paths, &manifest)?;
    let mut outcomes: Vec<CaseOutcome> = Vec::with_capacity(provided.len());
    let mut failures_json: Vec<Json> = Vec::new();
    let mut regression_cases: Vec<Case> = Vec::new();
    let mut matched = 0usize;

    for raw_case in &provided {
        if function_mode && let Some(expected_fn) = manifest.function.as_deref() {
            let (actual_fn, _) = protocol::normalize_request(&raw_case.input, Some(expected_fn))
                .map_err(|err| format!("challenge case '{}': {err}", raw_case.id))?;
            if actual_fn != expected_fn {
                return Err(format!(
                    "challenge case '{}' targets function '{actual_fn}', but unit '{}' is configured for '{expected_fn}'",
                    raw_case.id, manifest.unit
                ));
            }
        }
        let declared_expected = raw_case.expected.as_deref();
        let declared_exit = raw_case.expected_exit_code();
        let live_original = if let Some(cmd) = &command {
            Some(
                run_shell(cmd, &raw_case.args, &opts.cwd, raw_case.input.as_bytes()).map_err(
                    |err| {
                        format!(
                            "failed to run original command for challenge case '{}': {err}",
                            raw_case.id
                        )
                    },
                )?,
            )
        } else {
            None
        };

        let (mut reference_output, mut reference_exit) = match declared_expected {
            Some(expected) => {
                if let Some(live) = &live_original
                    && !outputs_match(
                        function_mode,
                        expected,
                        declared_exit,
                        &live.stdout_str(),
                        live.exit_code(),
                    )
                {
                    let signature = classify_output(
                        function_mode,
                        expected,
                        declared_exit,
                        &live.stdout_str(),
                        live.exit_code(),
                    );
                    failures_json.push(Json::object(vec![
                        ("id", Json::string(&raw_case.id)),
                        ("kind", Json::string("baseline")),
                        ("input", Json::string(&raw_case.input)),
                        ("expected", Json::string(expected)),
                        ("got", Json::string(live.stdout_str())),
                        ("expected_exit_code", Json::Int(i64::from(declared_exit))),
                        ("got_exit_code", Json::Int(i64::from(live.exit_code()))),
                        (
                            "args",
                            Json::Array(raw_case.args.iter().cloned().map(Json::Str).collect()),
                        ),
                        ("group", Json::string(&signature.id)),
                        ("category", Json::string(signature.category)),
                        ("mismatch", signature_json(&signature)),
                    ]));
                    outcomes.push(CaseOutcome {
                        id: raw_case.id.clone(),
                        passed: false,
                        expected: expected.to_string(),
                        got: live.stdout_str(),
                        expected_exit: declared_exit,
                        got_exit: live.exit_code(),
                        args: raw_case.args.clone(),
                        signature: Some(signature),
                    });
                    continue;
                }
                (expected.to_string(), declared_exit)
            }
            None => {
                let Some(live) = live_original.as_ref() else {
                    return Err(format!(
                        "challenge case '{}' has no expected output and no original command is set",
                        raw_case.id
                    ));
                };
                (live.stdout_str(), live.exit_code())
            }
        };

        let port_cap = run_program(
            &binary,
            &raw_case.args,
            &opts.cwd,
            raw_case.input.as_bytes(),
        )
        .map_err(|err| {
            format!(
                "failed to run port binary for challenge case '{}': {err}",
                raw_case.id
            )
        })?;
        let mut got = port_cap.stdout_str();
        let mut got_exit = port_cap.exit_code();
        if outputs_match(
            function_mode,
            &reference_output,
            reference_exit,
            &got,
            got_exit,
        ) {
            matched += 1;
            outcomes.push(CaseOutcome {
                id: raw_case.id.clone(),
                passed: true,
                expected: reference_output,
                got,
                expected_exit: reference_exit,
                got_exit,
                args: raw_case.args.clone(),
                signature: None,
            });
            continue;
        }

        let mut effective_input = raw_case.input.clone();
        let mut shrink_trials: Option<usize> = None;
        let mut shrink_budget_exhausted = false;
        if opts.shrink
            && failures_json.len() < MAX_SHRUNK_FAILURES
            && let Some(cmd) = &command
        {
            let budget = opts.budget.unwrap_or(32);
            let shrunk = shrink_mismatch_input(
                cmd,
                &binary,
                &opts.cwd,
                &raw_case.args,
                &raw_case.input,
                budget,
                &manifest,
            );
            if shrunk.trials > 0
                && let (Ok(src), Ok(dst)) = (
                    run_shell(cmd, &raw_case.args, &opts.cwd, shrunk.input.as_bytes()),
                    run_program(&binary, &raw_case.args, &opts.cwd, shrunk.input.as_bytes()),
                )
                && !outputs_match(
                    function_mode,
                    &src.stdout_str(),
                    src.exit_code(),
                    &dst.stdout_str(),
                    dst.exit_code(),
                )
            {
                effective_input = shrunk.input;
                reference_output = src.stdout_str();
                reference_exit = src.exit_code();
                got = dst.stdout_str();
                got_exit = dst.exit_code();
                shrink_trials = Some(shrunk.trials);
                shrink_budget_exhausted = shrunk.budget_exhausted;
            }
        }

        let signature = classify_output(
            function_mode,
            &reference_output,
            reference_exit,
            &got,
            got_exit,
        );
        let mut entries: Vec<(&str, Json)> = vec![
            ("id", Json::string(&raw_case.id)),
            ("kind", Json::string("port")),
            ("input", Json::string(&effective_input)),
            ("expected", Json::string(&reference_output)),
            ("got", Json::string(&got)),
            ("expected_exit_code", Json::Int(i64::from(reference_exit))),
            ("got_exit_code", Json::Int(i64::from(got_exit))),
            (
                "args",
                Json::Array(raw_case.args.iter().cloned().map(Json::Str).collect()),
            ),
            ("group", Json::string(&signature.id)),
            ("category", Json::string(signature.category)),
            ("mismatch", signature_json(&signature)),
        ];
        if let Some(trials) = shrink_trials {
            entries.push(("original_input", Json::string(&raw_case.input)));
            entries.push((
                "shrink_trials",
                Json::Int(i64::try_from(trials).unwrap_or(i64::MAX)),
            ));
            entries.push((
                "shrink_budget_exhausted",
                Json::Bool(shrink_budget_exhausted),
            ));
        }
        failures_json.push(Json::object(entries));
        outcomes.push(CaseOutcome {
            id: raw_case.id.clone(),
            passed: false,
            expected: reference_output.clone(),
            got,
            expected_exit: reference_exit,
            got_exit,
            args: raw_case.args.clone(),
            signature: Some(signature),
        });
        let stored_expected = if function_mode {
            protocol::canonical_response(&reference_output).unwrap_or(reference_output)
        } else {
            reference_output
        };
        regression_cases.push(Case {
            id: raw_case.id.clone(),
            input: effective_input,
            args: raw_case.args.clone(),
            expected: Some(stored_expected),
            exit_code: Some(reference_exit),
            source: Some("challenge".to_string()),
        });
    }

    let mut kept = 0usize;
    let mut provenance_updated = false;
    if opts.keep && !regression_cases.is_empty() {
        let mut recorded_cases = load_cases(&paths.cases).unwrap_or_default();
        let integrity_was_ok = check_integrity(&opts.cwd, &paths, &manifest, &recorded_cases).ok()
            || check_integrity_ignoring_file(
                &opts.cwd,
                &paths,
                &manifest,
                &recorded_cases,
                cases_file,
            )
            .ok();
        kept = merge_cases(&mut recorded_cases, regression_cases);
        if kept > 0 {
            write_cases(&paths.cases, &recorded_cases)?;
            if integrity_was_ok {
                write_recording_meta(&opts.cwd, &paths, &manifest, &recorded_cases, VERSION)?;
                provenance_updated = true;
            }
        }
    }

    let failed = failures_json.len();
    let total = provided.len();
    let passed = failed == 0 && matched == total;
    let groups = mismatch_groups(&outcomes);
    let groups_json = Json::Array(
        groups
            .iter()
            .map(|group| {
                Json::object(vec![
                    ("id", Json::string(&group.id)),
                    ("category", Json::string(group.category)),
                    (
                        "count",
                        Json::Int(i64::try_from(group.count).unwrap_or(i64::MAX)),
                    ),
                    ("first_case", Json::string(&group.first_case)),
                ])
            })
            .collect(),
    );
    let report = Json::object(vec![
        ("schema", Json::Int(1)),
        ("unit", Json::string(&manifest.unit)),
        ("passed", Json::Bool(passed)),
        ("cases_file", Json::string(cases_file.display().to_string())),
        (
            "checked",
            Json::Int(i64::try_from(total).unwrap_or(i64::MAX)),
        ),
        (
            "matched",
            Json::Int(i64::try_from(matched).unwrap_or(i64::MAX)),
        ),
        (
            "failed",
            Json::Int(i64::try_from(failed).unwrap_or(i64::MAX)),
        ),
        ("kept", Json::Int(i64::try_from(kept).unwrap_or(i64::MAX))),
        ("provenance_updated", Json::Bool(provenance_updated)),
        ("original_cmd", Json::opt_string(command.as_deref())),
        ("groups", groups_json),
        ("failures", Json::Array(failures_json.clone())),
    ]);
    let _ = write_file_atomic(
        &receipt_dir(&paths).join("last-challenge.json"),
        &format!("{}\n", report.to_pretty_string()),
    );
    let _ = crate::audit::append_event(
        &opts.cwd,
        "challenge",
        Some(&manifest.unit),
        if passed { "pass" } else { "fail" },
        &format!(
            "{matched}/{total} cases matched (kept {kept}, provenance_updated={provenance_updated})"
        ),
    );

    let text = if opts.json {
        report.to_compact_string()
    } else {
        let mut out = format!(
            "challenge '{}': {matched}/{total} cases matched\n",
            manifest.unit
        );
        for failure in failures_json.iter().take(10) {
            let id = failure.get_str("id").unwrap_or("?");
            let kind = failure.get_str("kind").unwrap_or("port");
            let input = failure.get_str("input").unwrap_or("");
            let expected = failure.get_str("expected").unwrap_or("");
            let got = failure.get_str("got").unwrap_or("");
            let eexit = failure.get_i64("expected_exit_code").unwrap_or(-1);
            let gexit = failure.get_i64("got_exit_code").unwrap_or(-1);
            let group = failure.get_str("group").unwrap_or("?");
            let category = failure.get_str("category").unwrap_or("content");
            if kind == "baseline" {
                out.push_str(&format!(
                    "  BASELINE [{group} {category}] case '{id}' input \"{}\": expected exit {eexit} \"{}\", original exit {gexit} \"{}\"\n",
                    preview(input, 80),
                    preview(expected, 80),
                    preview(got, 80)
                ));
            } else {
                out.push_str(&format!(
                    "  MISMATCH [{group} {category}] case '{id}' input \"{}\": expected exit {eexit} \"{}\", port exit {gexit} \"{}\"\n",
                    preview(input, 80),
                    preview(expected, 80),
                    preview(got, 80)
                ));
            }
            if let Some(orig) = failure.get_str("original_input") {
                out.push_str(&format!(
                    "    shrunk from \"{}\" in {} trial(s)\n",
                    preview(orig, 60),
                    failure.get_i64("shrink_trials").unwrap_or(0)
                ));
            }
            if let Some(diff) = failure.get("mismatch").and_then(|m| m.get("first_diff")) {
                out.push_str(&format!(
                    "    first diff at line {}, column {} ({}) {}\n",
                    diff.get_i64("line").unwrap_or(0),
                    diff.get_i64("column").unwrap_or(0),
                    diff.get_str("kind").unwrap_or("?"),
                    diff.get_str("context").unwrap_or("")
                ));
            }
        }
        if failed > 10 {
            out.push_str(&format!("  ... {} more mismatch(es)\n", failed - 10));
        }
        if kept > 0 {
            out.push_str(&format!(
                "  kept {kept} failing case(s) in {} (source=challenge)\n",
                paths.cases.display()
            ));
        }
        if provenance_updated {
            out.push_str("  updated recorded-from.json for the appended regression cases\n");
        }
        out
    };
    Ok((passed, text))
}

fn copy_unit_for_mutant(src: &Path, dst: &Path) -> Result<(), String> {
    if dst.exists() {
        fs::remove_dir_all(dst)
            .map_err(|err| format!("failed to clear {}: {err}", dst.display()))?;
    }
    fn copy_recursive(src: &Path, dst: &Path) -> Result<(), String> {
        fs::create_dir_all(dst)
            .map_err(|err| format!("failed to create {}: {err}", dst.display()))?;
        let entries =
            fs::read_dir(src).map_err(|err| format!("failed to read {}: {err}", src.display()))?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if matches!(
                name_str.as_ref(),
                "target" | "dist" | ".blood-anything" | "cases" | ".git"
            ) || matches!(
                name_str.as_ref(),
                "recorded-from.json" | "REPORT.md" | "shadow-report.json" | "shadow-report.md"
            ) {
                continue;
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            let src_path = entry.path();
            let dst_path = dst.join(&name);
            if file_type.is_dir() {
                copy_recursive(&src_path, &dst_path)?;
            } else if file_type.is_file() {
                fs::copy(&src_path, &dst_path)
                    .map_err(|err| format!("failed to copy {}: {err}", src_path.display()))?;
            }
        }
        Ok(())
    }
    copy_recursive(src, dst)
}

/// Mutation-test the port: compile one small operator edit at a time in a
/// temporary copy of the unit and replay the recorded cases against it.
pub fn cmd_mutate(opts: &Options, raw_unit: &str) -> Result<(bool, String), String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let function_mode = manifest.is_function_mode();
    let cases = load_cases(&paths.cases)?;
    validate_recorded(&cases)?;
    let compiler = crate::blood::require_compiler()?;
    let source = fs::read_to_string(&paths.source)
        .map_err(|err| format!("failed to read {}: {err}", paths.source.display()))?;
    let limit = opts.limit.unwrap_or(8).min(100);
    let (mutations, truncated) = plan_mutations(&source, limit);
    let planned = mutations.len();
    let mutants_dir = paths.target.join("mutants");
    if crate::fs_util::is_symlink(&mutants_dir) {
        return Err(format!(
            "refusing to clean symlinked mutants directory {}",
            mutants_dir.display()
        ));
    }
    let _ = fs::remove_dir_all(&mutants_dir);
    if mutations.is_empty() {
        let clean = false;
        let passed = !opts.strict;
        let report = Json::object(vec![
            ("schema", Json::Int(1)),
            ("unit", Json::string(&manifest.unit)),
            ("strict", Json::Bool(opts.strict)),
            ("limit", Json::Int(i64::try_from(limit).unwrap_or(i64::MAX))),
            ("planned", Json::Int(0)),
            ("truncated", Json::Bool(false)),
            ("killed", Json::Int(0)),
            ("survived", Json::Int(0)),
            ("inconclusive", Json::Int(0)),
            ("clean", Json::Bool(clean)),
            ("passed", Json::Bool(passed)),
            ("mutations", Json::Array(Vec::new())),
        ]);
        let text = if opts.json {
            report.to_compact_string()
        } else {
            format!(
                "mutate '{}': no mutable operators found in {}",
                manifest.unit, manifest.source
            )
        };
        return Ok((passed, text));
    }

    let mutants_root = std::path::absolute(paths.target.join("mutants"))
        .unwrap_or_else(|_| paths.target.join("mutants"));
    fs::create_dir_all(&mutants_root)
        .map_err(|err| format!("failed to create {}: {err}", mutants_root.display()))?;
    let mut results: Vec<Json> = Vec::with_capacity(mutations.len());
    let mut killed = 0usize;
    let mut survived = 0usize;
    let mut inconclusive = 0usize;

    for (idx, mutation) in mutations.iter().enumerate() {
        let mutant_dir = mutants_root.join(format!("m{idx}"));
        let mutated_source = mutation.apply(&source).build();
        let (status, detail, detected_by): (&str, String, Option<String>) = match mutated_source {
            None => (
                "inconclusive",
                "mutation offsets no longer align with source".to_string(),
                None,
            ),
            Some(mutated_source) => {
                let build_result: Result<PathBuf, String> = (|| {
                    copy_unit_for_mutant(&paths.dir, &mutant_dir)?;
                    write_file_atomic(&mutant_dir.join(&manifest.source), &mutated_source)?;
                    let mutant_binary = mutant_dir.join("target").join("mutant-bin");
                    if let Some(parent) = mutant_binary.parent() {
                        fs::create_dir_all(parent).map_err(|err| {
                            format!("failed to create {}: {err}", parent.display())
                        })?;
                    }
                    let args = vec![
                        "build".to_string(),
                        manifest.entry.clone(),
                        "-o".to_string(),
                        mutant_binary.to_string_lossy().into_owned(),
                    ];
                    let captured = run_program(&compiler.path, &args, &mutant_dir, &[])?;
                    if !captured.success {
                        return Err(format!(
                            "blood build failed: {}",
                            limit_detail(&captured.diagnostic(), 240)
                        ));
                    }
                    if !mutant_binary.is_file() {
                        return Err("blood build produced no binary".to_string());
                    }
                    Ok(mutant_binary)
                })();
                match build_result {
                    Err(err) => ("inconclusive", err, None),
                    Ok(binary) => {
                        let mut killed_by: Option<(String, Option<MismatchSignature>, bool)> = None;
                        let mut run_error: Option<String> = None;
                        for case in &cases {
                            let Ok(expected) = case.expected_output() else {
                                run_error =
                                    Some(format!("case '{}' has no expected output", case.id));
                                break;
                            };
                            let expected_exit = case.expected_exit_code();
                            match run_program_with_timeout(
                                &binary,
                                &case.args,
                                &opts.cwd,
                                case.input.as_bytes(),
                                MUTANT_CASE_TIMEOUT,
                            ) {
                                Ok(captured) => {
                                    if captured.timed_out {
                                        killed_by = Some((case.id.clone(), None, true));
                                        break;
                                    }
                                    let got = captured.stdout_str();
                                    let got_exit = captured.exit_code();
                                    if !outputs_match(
                                        function_mode,
                                        expected,
                                        expected_exit,
                                        &got,
                                        got_exit,
                                    ) {
                                        let signature = classify_output(
                                            function_mode,
                                            expected,
                                            expected_exit,
                                            &got,
                                            got_exit,
                                        );
                                        killed_by = Some((case.id.clone(), Some(signature), false));
                                        break;
                                    }
                                }
                                Err(err) => {
                                    run_error = Some(err);
                                    break;
                                }
                            }
                        }
                        if let Some((case_id, signature, timed_out)) = killed_by {
                            let detail = match (timed_out, signature) {
                                (true, _) => format!(
                                    "detected by case '{case_id}' (timed out after {}s)",
                                    MUTANT_CASE_TIMEOUT.as_secs()
                                ),
                                (false, Some(signature)) => format!(
                                    "detected by case '{case_id}' (group {} [{}])",
                                    signature.id, signature.category
                                ),
                                (false, None) => format!("detected by case '{case_id}'"),
                            };
                            ("killed", detail, Some(case_id))
                        } else if let Some(err) = run_error {
                            ("inconclusive", err, None)
                        } else {
                            (
                                "survived",
                                "all recorded cases matched the mutant".to_string(),
                                None,
                            )
                        }
                    }
                }
            }
        };
        match status {
            "killed" => killed += 1,
            "survived" => survived += 1,
            _ => inconclusive += 1,
        }
        let mut entry = vec![
            ("index", Json::Int(i64::try_from(idx).unwrap_or(i64::MAX))),
            (
                "line",
                Json::Int(i64::try_from(mutation.line).unwrap_or(i64::MAX)),
            ),
            (
                "column",
                Json::Int(i64::try_from(mutation.column).unwrap_or(i64::MAX)),
            ),
            ("from", Json::string(&mutation.from)),
            ("to", Json::string(&mutation.to)),
            ("operator", Json::string(mutation.label)),
            ("description", Json::string(mutation.description())),
            ("status", Json::string(status)),
            ("detail", Json::string(&detail)),
        ];
        if let Some(case_id) = detected_by {
            entry.push(("detected_by", Json::string(case_id)));
        }
        results.push(Json::object(entry));
        let _ = fs::remove_dir_all(&mutant_dir);
    }
    let _ = fs::remove_dir_all(&mutants_root);

    let clean = killed > 0 && survived == 0 && inconclusive == 0;
    let passed = !opts.strict || clean;
    let _ = crate::audit::append_event(
        &opts.cwd,
        "mutate",
        Some(&manifest.unit),
        if clean { "pass" } else { "fail" },
        &format!(
            "{planned} planned, {killed} killed, {survived} survived, {inconclusive} inconclusive"
        ),
    );
    let report = Json::object(vec![
        ("schema", Json::Int(1)),
        ("unit", Json::string(&manifest.unit)),
        ("strict", Json::Bool(opts.strict)),
        ("limit", Json::Int(i64::try_from(limit).unwrap_or(i64::MAX))),
        (
            "planned",
            Json::Int(i64::try_from(planned).unwrap_or(i64::MAX)),
        ),
        ("truncated", Json::Bool(truncated)),
        (
            "killed",
            Json::Int(i64::try_from(killed).unwrap_or(i64::MAX)),
        ),
        (
            "survived",
            Json::Int(i64::try_from(survived).unwrap_or(i64::MAX)),
        ),
        (
            "inconclusive",
            Json::Int(i64::try_from(inconclusive).unwrap_or(i64::MAX)),
        ),
        ("clean", Json::Bool(clean)),
        ("passed", Json::Bool(passed)),
        ("mutations", Json::Array(results.clone())),
    ]);
    let _ = write_file_atomic(
        &receipt_dir(&paths).join("last-mutate.json"),
        &format!("{}\n", report.to_pretty_string()),
    );
    let text = if opts.json {
        report.to_compact_string()
    } else {
        let mut out = format!(
            "mutate '{}': {planned} mutant(s) ({killed} killed, {survived} survived, {inconclusive} inconclusive){}\n",
            manifest.unit,
            if truncated { " [limit reached]" } else { "" }
        );
        for entry in &results {
            let status = entry.get_str("status").unwrap_or("?").to_ascii_uppercase();
            out.push_str(&format!(
                "  [{status}] line {}:{} {} -> {} ({})\n    {}\n",
                entry.get_i64("line").unwrap_or(0),
                entry.get_i64("column").unwrap_or(0),
                entry.get_str("from").unwrap_or("?"),
                entry.get_str("to").unwrap_or("?"),
                entry.get_str("operator").unwrap_or(""),
                entry.get_str("detail").unwrap_or("")
            ));
        }
        out
    };
    Ok((passed, text))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Fail,
    Skip,
}

impl CheckStatus {
    fn as_str(self) -> &'static str {
        match self {
            CheckStatus::Pass => "pass",
            CheckStatus::Fail => "fail",
            CheckStatus::Skip => "skip",
        }
    }

    fn label(self) -> &'static str {
        match self {
            CheckStatus::Pass => "PASS",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Skip => "SKIP",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
}

impl Check {
    fn new(name: &'static str, status: CheckStatus, detail: impl Into<String>) -> Self {
        Self {
            name,
            status,
            detail: detail.into(),
        }
    }

    fn pass(name: &'static str, detail: impl Into<String>) -> Self {
        Self::new(name, CheckStatus::Pass, detail)
    }

    fn fail(name: &'static str, detail: impl Into<String>) -> Self {
        Self::new(name, CheckStatus::Fail, detail)
    }

    fn skip(name: &'static str, detail: impl Into<String>) -> Self {
        Self::new(name, CheckStatus::Skip, detail)
    }
}

#[derive(Debug, Clone)]
pub struct GateReport {
    pub unit: String,
    pub checks: Vec<Check>,
    pub matched: usize,
    pub total: usize,
    pub compiler: Option<String>,
    pub original_cmd: Option<String>,
    pub differential_checked: usize,
    pub differential_matched: usize,
    pub differential_seed: Option<u64>,
    pub recording_status: String,
    pub receipt: Option<String>,
}

impl GateReport {
    pub fn passed(&self) -> bool {
        self.checks
            .iter()
            .all(|check| check.status != CheckStatus::Fail)
    }

    pub fn verdict(&self) -> &'static str {
        if self.passed() { "PASS" } else { "FAIL" }
    }

    pub fn to_json(&self) -> String {
        let checks = Json::Array(
            self.checks
                .iter()
                .map(|check| {
                    Json::object(vec![
                        ("name", Json::string(check.name)),
                        ("status", Json::string(check.status.as_str())),
                        ("detail", Json::string(&check.detail)),
                    ])
                })
                .collect(),
        );
        Json::object(vec![
            ("schema", Json::Int(2)),
            ("unit", Json::string(&self.unit)),
            ("verdict", Json::string(self.verdict())),
            ("passed", Json::Bool(self.passed())),
            ("compiler", Json::opt_string(self.compiler.as_deref())),
            (
                "original_cmd",
                Json::opt_string(self.original_cmd.as_deref()),
            ),
            (
                "matched",
                Json::Int(i64::try_from(self.matched).unwrap_or(i64::MAX)),
            ),
            (
                "total",
                Json::Int(i64::try_from(self.total).unwrap_or(i64::MAX)),
            ),
            (
                "differential_checked",
                Json::Int(i64::try_from(self.differential_checked).unwrap_or(i64::MAX)),
            ),
            (
                "differential_matched",
                Json::Int(i64::try_from(self.differential_matched).unwrap_or(i64::MAX)),
            ),
            (
                "differential_seed",
                match self.differential_seed {
                    Some(seed) => Json::Int(i64::try_from(seed).unwrap_or(i64::MAX)),
                    None => Json::Null,
                },
            ),
            ("recording_status", Json::string(&self.recording_status)),
            ("receipt", Json::opt_string(self.receipt.as_deref())),
            ("checks", checks),
        ])
        .to_compact_string()
    }

    pub fn to_human(&self) -> String {
        let mut out = format!("gate '{}': {}\n", self.unit, self.verdict());
        for check in &self.checks {
            out.push_str(&format!(
                "  {:<14} : {} ({})\n",
                check.name,
                check.status.label(),
                preview(&check.detail, 200)
            ));
        }
        if let Some(receipt) = &self.receipt {
            out.push_str(&format!("  receipt        : {receipt}\n"));
        }
        out
    }
}

fn limit_detail(text: &str, limit: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= limit {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(limit).collect();
        out.push('…');
        out
    }
}

fn differential_check(
    command: &str,
    cwd: &Path,
    binary: &Path,
    cases: &[Case],
    count: usize,
    seed: u64,
    manifest: &UnitManifest,
) -> Result<(usize, usize, Option<String>), String> {
    let function_mode = manifest.is_function_mode();
    let inputs = generated_inputs(manifest, cases, count, seed, true);
    let mut matched = 0usize;
    let mut first_failure: Option<String> = None;
    for (idx, input) in inputs.iter().enumerate() {
        let case_args = &cases[idx % cases.len()].args;
        let original = run_shell(command, case_args, cwd, input.as_bytes())
            .map_err(|err| format!("failed to run original command: {err}"))?;
        let port = run_program(binary, case_args, cwd, input.as_bytes())
            .map_err(|err| format!("failed to run port binary: {err}"))?;
        if outputs_match(
            function_mode,
            &original.stdout_str(),
            original.exit_code(),
            &port.stdout_str(),
            port.exit_code(),
        ) {
            matched += 1;
        } else if first_failure.is_none() {
            let signature = classify_output(
                function_mode,
                &original.stdout_str(),
                original.exit_code(),
                &port.stdout_str(),
                port.exit_code(),
            );
            let location = signature
                .first_diff
                .as_ref()
                .map(|diff| {
                    format!(
                        " at line {} col {}: {}",
                        diff.line, diff.column, diff.context
                    )
                })
                .unwrap_or_default();
            first_failure = Some(format!(
                "input \"{}\" (group {} [{}]{}): original exit {} output \"{}\", port exit {} output \"{}\"",
                preview(input, 80),
                signature.id,
                signature.category,
                location,
                original.exit_code(),
                preview(&original.stdout_str(), 80),
                port.exit_code(),
                preview(&port.stdout_str(), 80)
            ));
        }
    }
    Ok((inputs.len(), matched, first_failure))
}

pub fn run_gate(opts: &Options, raw_unit: &str) -> Result<GateReport, String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let function_mode = manifest.is_function_mode();
    let mut checks = Vec::new();
    checks.push(Check::pass(
        "manifest",
        format!(
            "blood-anything.json (schema {}, {})",
            manifest.schema,
            if function_mode {
                "json-function protocol"
            } else {
                "stdio protocol"
            }
        ),
    ));

    let source = fs::read_to_string(&paths.source).unwrap_or_default();
    if source.trim().is_empty() {
        checks.push(Check::fail(
            "no_unsafe",
            format!("source missing or empty: {}", paths.source.display()),
        ));
    } else if let Some(line) = source_has_unsafe(&source) {
        checks.push(Check::fail(
            "no_unsafe",
            format!("unsafe keyword found at {}:{line}", manifest.source),
        ));
    } else if !balanced_delimiters(&source) {
        checks.push(Check::fail(
            "no_unsafe",
            "source contains unbalanced delimiters",
        ));
    } else {
        checks.push(Check::pass("no_unsafe", "no unsafe keyword found"));
    }

    let mut cases_ok = false;
    let mut recorded: Vec<Case> = Vec::new();
    match load_cases(&paths.cases) {
        Ok(cases) => match validate_recorded(&cases) {
            Ok(()) => {
                cases_ok = true;
                let count = cases.len();
                recorded = cases;
                checks.push(Check::pass("cases", format!("{count} recorded cases")));
            }
            Err(err) => checks.push(Check::fail("cases", err)),
        },
        Err(err) => checks.push(Check::fail("cases", err)),
    }

    let mut recording_status = "missing".to_string();
    if cases_ok {
        let integrity = check_integrity(&opts.cwd, &paths, &manifest, &recorded);
        recording_status = integrity.status.as_str().to_string();
        if integrity.ok() {
            checks.push(Check::pass("recording", integrity.detail));
        } else {
            checks.push(Check::fail(
                "recording",
                format!(
                    "recording {}: {}; re-run `blood-anything record {}` on the current source and cases",
                    integrity.status.as_str(),
                    integrity.detail,
                    manifest.unit
                ),
            ));
        }
    } else {
        checks.push(Check::skip(
            "recording",
            "recorded cases missing or invalid",
        ));
    }

    if cases_ok && !source.trim().is_empty() {
        let expected_outputs: Vec<String> = recorded
            .iter()
            .filter_map(|case| case.expected.clone())
            .collect();
        let hardcoded = find_hardcoded_outputs(&source, &expected_outputs);
        if hardcoded.offending() {
            checks.push(Check::fail("literals", hardcoded.detail()));
        } else {
            checks.push(Check::pass("literals", hardcoded.detail()));
        }
    } else {
        checks.push(Check::skip("literals", "recorded cases or source missing"));
    }

    let compiler = find_compiler();
    let compiler_ok = compiler.is_some();
    match &compiler {
        Some(compiler) => checks.push(Check::pass("compiler", compiler.describe())),
        None => checks.push(Check::fail("compiler", compiler_missing_error())),
    }

    let mut check_ok = false;
    if compiler_ok {
        match run_check(&paths) {
            Ok(captured) if captured.success => {
                check_ok = true;
                checks.push(Check::pass("blood_check", "blood check passed"));
            }
            Ok(captured) => checks.push(Check::fail(
                "blood_check",
                limit_detail(&captured.diagnostic(), 2000),
            )),
            Err(err) => checks.push(Check::fail("blood_check", err)),
        }
    } else {
        checks.push(Check::skip("blood_check", "compiler missing"));
    }

    let mut build_ok = false;
    if check_ok {
        match build_unit(&paths, &manifest) {
            Ok(result) => {
                build_ok = true;
                checks.push(Check::pass(
                    "blood_build",
                    format!(
                        "{} (sha256 {})",
                        result.binary.display(),
                        &result.source_sha256[..12.min(result.source_sha256.len())]
                    ),
                ));
            }
            Err(err) => checks.push(Check::fail("blood_build", limit_detail(&err, 2000))),
        }
    } else if compiler_ok {
        checks.push(Check::skip("blood_build", "blood check failed"));
    } else {
        checks.push(Check::skip("blood_build", "compiler missing"));
    }

    let mut matched = 0usize;
    let total = recorded.len();
    let port_binary = std::path::absolute(&paths.binary).unwrap_or_else(|_| paths.binary.clone());
    if build_ok && cases_ok {
        match replay_cases(&port_binary, &opts.cwd, &recorded, function_mode) {
            Ok(report) => {
                matched = report.matched;
                if report.passed() {
                    checks.push(Check::pass(
                        "replay",
                        format!("{}/{} cases matched", report.matched, report.total),
                    ));
                } else {
                    let groups = mismatch_groups(&report.outcomes);
                    let first = report
                        .outcomes
                        .iter()
                        .find(|outcome| !outcome.passed)
                        .map(|outcome| {
                            format!(
                                "case '{}' (group {}; expected exit {}, got {}; expected \"{}\", got \"{}\")",
                                outcome.id,
                                outcome
                                    .signature
                                    .as_ref()
                                    .map(|sig| sig.id.as_str())
                                    .unwrap_or("?"),
                                outcome.expected_exit,
                                outcome.got_exit,
                                preview(&outcome.expected, 80),
                                preview(&outcome.got, 80)
                            )
                        })
                        .unwrap_or_default();
                    checks.push(Check::fail(
                        "replay",
                        format!(
                            "{}/{} cases matched ({} distinct mismatch group(s)); first mismatch: {first}",
                            report.matched,
                            report.total,
                            groups.len()
                        ),
                    ));
                }
            }
            Err(err) => checks.push(Check::fail("replay", err)),
        }
    } else {
        checks.push(Check::skip("replay", "build or recorded cases missing"));
    }

    if compiler_ok {
        if !detect_tests(&paths) {
            checks.push(Check::skip("blood_tests", "no tests declared"));
        } else {
            match run_tests(&paths) {
                Ok(captured) if captured.success => {
                    checks.push(Check::pass("blood_tests", "blood test passed"));
                }
                Ok(captured) if captured.exit_code() == 2 => {
                    checks.push(Check::skip("blood_tests", "no tests matched"));
                }
                Ok(captured) => checks.push(Check::fail(
                    "blood_tests",
                    limit_detail(&captured.diagnostic(), 2000),
                )),
                Err(err) => checks.push(Check::fail("blood_tests", err)),
            }
        }
    } else {
        checks.push(Check::skip("blood_tests", "compiler missing"));
    }

    let command = if let Some(cmd) = opts
        .cmd
        .as_deref()
        .map(str::trim)
        .filter(|cmd| !cmd.is_empty())
    {
        Some(cmd.to_string())
    } else if let Some(cmd) = manifest.original_cmd.clone() {
        Some(cmd)
    } else if function_mode {
        harness::resolve_oracle(&manifest, &opts.cwd, None).ok()
    } else {
        None
    };
    let mut differential_checked = 0usize;
    let mut differential_matched = 0usize;
    let mut differential_seed: Option<u64> = None;
    if let Some(command) = &command {
        if build_ok && cases_ok {
            let count = opts.iterations.unwrap_or(16).min(1000);
            let seed = opts.seed.unwrap_or(0x00b1_00d5_eed0_0001);
            differential_seed = Some(seed);
            match differential_check(
                command,
                &opts.cwd,
                &port_binary,
                &recorded,
                count,
                seed,
                &manifest,
            ) {
                Ok((checked, matched_diff, failure)) => {
                    differential_checked = checked;
                    differential_matched = matched_diff;
                    if let Some(failure) = failure {
                        checks.push(Check::fail(
                            "differential",
                            format!(
                                "{matched_diff}/{checked} held-out inputs matched (seed {seed}); {failure}"
                            ),
                        ));
                    } else {
                        checks.push(Check::pass(
                            "differential",
                            format!("{checked}/{checked} held-out inputs matched (seed {seed})"),
                        ));
                    }
                }
                Err(err) => checks.push(Check::fail("differential", err)),
            }
        } else {
            checks.push(Check::skip(
                "differential",
                "build or recorded cases missing",
            ));
        }
    } else {
        checks.push(Check::skip(
            "differential",
            "no original oracle configured (record --cmd or --language/--file/--function enables held-out checks)",
        ));
    }

    let source_sha256 = fs::read(&paths.source)
        .map(|bytes| sha256_hex(&bytes))
        .unwrap_or_default();
    let cases_sha256 = cases_digest(&recorded);
    let verdict = if checks.iter().all(|check| check.status != CheckStatus::Fail) {
        "PASS"
    } else {
        "FAIL"
    };
    let receipt = GateReceipt {
        unit: manifest.unit.clone(),
        verdict: verdict.to_string(),
        passed: verdict == "PASS",
        tool_version: VERSION.to_string(),
        source_sha256,
        cases_sha256,
        recording_status: recording_status.clone(),
        compiler: compiler.as_ref().map(|c| c.describe()),
        verifier_sha256: current_verifier_sha256(),
        matched,
        total,
        differential_seed,
        differential_checked,
        differential_matched,
        created_at: now_epoch_secs(),
    };
    let mut receipt_path: Option<String> = None;
    match write_gate_receipt(&paths, &receipt) {
        Ok(()) => {
            receipt_path = Some(
                receipt_dir(&paths)
                    .join("last-gate.json")
                    .display()
                    .to_string(),
            );
        }
        Err(err) => checks.push(Check::fail("receipt", err)),
    }

    Ok(GateReport {
        unit: manifest.unit,
        checks,
        matched,
        total,
        compiler: compiler.map(|c| c.describe()),
        original_cmd: command,
        differential_checked,
        differential_matched,
        differential_seed,
        recording_status,
        receipt: receipt_path,
    })
}

pub fn cmd_gate(opts: &Options, raw_unit: &str) -> Result<(bool, String), String> {
    let report = run_gate(opts, raw_unit)?;
    let text = if opts.json {
        report.to_json()
    } else {
        report.to_human()
    };
    Ok((report.passed(), text))
}

pub fn cmd_shadow(opts: &Options, raw_unit: &str) -> Result<(bool, String), String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let function_mode = manifest.is_function_mode();
    let command = resolve_oracle_command(opts, &manifest, "shadow")?;
    let cases = load_cases(&paths.cases)?;
    validate_recorded(&cases)?;
    let binary = ensure_built(&paths, &manifest)?;

    let mut outcomes = Vec::new();
    let mut matched = 0usize;
    for case in &cases {
        let original = run_shell(&command, &case.args, &opts.cwd, case.input.as_bytes())?;
        let port = run_program(&binary, &case.args, &opts.cwd, case.input.as_bytes())?;
        let passed = outputs_match(
            function_mode,
            &original.stdout_str(),
            original.exit_code(),
            &port.stdout_str(),
            port.exit_code(),
        );
        if passed {
            matched += 1;
        }
        let mut entries = vec![
            ("id", Json::string(&case.id)),
            ("passed", Json::Bool(passed)),
            ("original_output", Json::string(original.stdout_str())),
            ("port_output", Json::string(port.stdout_str())),
            (
                "original_exit_code",
                Json::Int(i64::from(original.exit_code())),
            ),
            ("port_exit_code", Json::Int(i64::from(port.exit_code()))),
        ];
        if !passed {
            let signature = classify_output(
                function_mode,
                &original.stdout_str(),
                original.exit_code(),
                &port.stdout_str(),
                port.exit_code(),
            );
            entries.push(("mismatch", signature_json(&signature)));
        }
        outcomes.push(Json::object(entries));
    }
    let passed = matched == cases.len();
    let report_json = Json::object(vec![
        ("schema", Json::Int(1)),
        ("unit", Json::string(&manifest.unit)),
        ("passed", Json::Bool(passed)),
        (
            "matched",
            Json::Int(i64::try_from(matched).unwrap_or(i64::MAX)),
        ),
        (
            "total",
            Json::Int(i64::try_from(cases.len()).unwrap_or(i64::MAX)),
        ),
        ("original_cmd", Json::string(&command)),
        ("cases", Json::Array(outcomes)),
    ]);
    let json_path = paths.dir.join("shadow-report.json");
    write_file_atomic(&json_path, &format!("{}\n", report_json.to_pretty_string()))?;

    let mut markdown = format!(
        "# Shadow comparison — {}\n\n- Verdict: **{}**\n- Original command: {}\n- Matched: {}/{}\n\n",
        manifest.unit,
        if passed { "PASS" } else { "FAIL" },
        md_inline_code(&command),
        matched,
        cases.len()
    );
    for case in report_json
        .get("cases")
        .and_then(Json::as_array)
        .unwrap_or(&[])
    {
        let id = case.get_str("id").unwrap_or("?");
        let ok = case.get_bool("passed").unwrap_or(false);
        if ok {
            markdown.push_str(&format!("- `{id}`: match\n"));
        } else {
            let category = case
                .get("mismatch")
                .and_then(|m| m.get_str("category"))
                .unwrap_or("content");
            let group = case
                .get("mismatch")
                .and_then(|m| m.get_str("id"))
                .unwrap_or("?");
            markdown.push_str(&format!("- `{id}`: MISMATCH (group {group}, {category})\n"));
        }
    }
    let md_path = paths.dir.join("shadow-report.md");
    write_file_atomic(&md_path, &markdown)?;

    let text = if opts.json {
        let mut out = report_json;
        out.set("report", Json::string(md_path.display().to_string()));
        out.to_compact_string()
    } else {
        format!(
            "shadow '{}': {}/{} cases matched ({})\n  reports: {} and {}",
            manifest.unit,
            matched,
            cases.len(),
            if passed { "PASS" } else { "FAIL" },
            md_path.display(),
            json_path.display()
        )
    };
    Ok((passed, text))
}

pub fn cmd_fuzz(opts: &Options, raw_unit: &str) -> Result<(bool, String), String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let function_mode = manifest.is_function_mode();
    let command = resolve_oracle_command(opts, &manifest, "fuzz")?;
    let cases = load_cases(&paths.cases)?;
    if cases.is_empty() {
        return Err(format!(
            "fuzz requires at least one recorded case in {} to seed inputs",
            paths.cases.display()
        ));
    }
    let binary = ensure_built(&paths, &manifest)?;
    let count = opts.iterations.unwrap_or(50).min(10_000);
    let seed = opts.seed.unwrap_or(1);
    let inputs = generated_inputs(&manifest, &cases, count, seed, false);

    let mut failures = Vec::new();
    let mut regression_cases: Vec<Case> = Vec::new();
    let mut matched = 0usize;
    for (idx, input) in inputs.iter().enumerate() {
        let case_args = &cases[idx % cases.len()].args;
        let mut original = run_shell(&command, case_args, &opts.cwd, input.as_bytes())?;
        let mut port = run_program(&binary, case_args, &opts.cwd, input.as_bytes())?;
        if outputs_match(
            function_mode,
            &original.stdout_str(),
            original.exit_code(),
            &port.stdout_str(),
            port.exit_code(),
        ) {
            matched += 1;
        } else {
            let mut effective_input = input.clone();
            let mut shrink_trials: Option<usize> = None;
            let mut shrink_budget_exhausted = false;
            if opts.shrink && failures.len() < MAX_SHRUNK_FAILURES {
                let budget = opts.budget.unwrap_or(32);
                let shrunk = shrink_mismatch_input(
                    &command, &binary, &opts.cwd, case_args, input, budget, &manifest,
                );
                if shrunk.trials > 0
                    && let (Ok(src), Ok(dst)) = (
                        run_shell(&command, case_args, &opts.cwd, shrunk.input.as_bytes()),
                        run_program(&binary, case_args, &opts.cwd, shrunk.input.as_bytes()),
                    )
                    && !outputs_match(
                        function_mode,
                        &src.stdout_str(),
                        src.exit_code(),
                        &dst.stdout_str(),
                        dst.exit_code(),
                    )
                {
                    effective_input = shrunk.input;
                    original = src;
                    port = dst;
                    shrink_trials = Some(shrunk.trials);
                    shrink_budget_exhausted = shrunk.budget_exhausted;
                }
            }
            let signature = classify_output(
                function_mode,
                &original.stdout_str(),
                original.exit_code(),
                &port.stdout_str(),
                port.exit_code(),
            );
            let mut entries = vec![
                ("index", Json::Int(i64::try_from(idx).unwrap_or(i64::MAX))),
                ("input", Json::string(&effective_input)),
                ("original_output", Json::string(original.stdout_str())),
                ("port_output", Json::string(port.stdout_str())),
                (
                    "original_exit_code",
                    Json::Int(i64::from(original.exit_code())),
                ),
                ("port_exit_code", Json::Int(i64::from(port.exit_code()))),
                ("group", Json::string(&signature.id)),
                ("category", Json::string(signature.category)),
            ];
            if let Some(trials) = shrink_trials {
                entries.push(("original_input", Json::string(input)));
                entries.push((
                    "shrink_trials",
                    Json::Int(i64::try_from(trials).unwrap_or(i64::MAX)),
                ));
                entries.push((
                    "shrink_budget_exhausted",
                    Json::Bool(shrink_budget_exhausted),
                ));
            }
            if let Some(diff) = &signature.first_diff {
                entries.push((
                    "first_diff",
                    Json::object(vec![
                        (
                            "line",
                            Json::Int(i64::try_from(diff.line).unwrap_or(i64::MAX)),
                        ),
                        (
                            "column",
                            Json::Int(i64::try_from(diff.column).unwrap_or(i64::MAX)),
                        ),
                        ("kind", Json::string(diff.kind)),
                        ("context", Json::string(&diff.context)),
                    ]),
                ));
            }
            failures.push(Json::object(entries));
            if opts.keep {
                let expected = if function_mode {
                    protocol::canonical_response(&original.stdout_str())
                        .unwrap_or_else(|_| original.stdout_str())
                } else {
                    original.stdout_str()
                };
                regression_cases.push(Case {
                    id: format!("fuzz-{seed}-{idx}"),
                    input: effective_input,
                    args: case_args.clone(),
                    expected: Some(expected),
                    exit_code: Some(original.exit_code()),
                    source: Some("fuzz".to_string()),
                });
            }
        }
    }
    let failed = failures.len();
    let passed = failed == 0;
    let mut kept = 0usize;
    let mut provenance_updated = false;
    if opts.keep && !regression_cases.is_empty() {
        let integrity_was_ok = check_integrity(&opts.cwd, &paths, &manifest, &cases).ok();
        let mut all_cases = cases;
        kept = merge_cases(&mut all_cases, regression_cases);
        if kept > 0 {
            write_cases(&paths.cases, &all_cases)?;
            if integrity_was_ok {
                write_recording_meta(&opts.cwd, &paths, &manifest, &all_cases, VERSION)?;
                provenance_updated = true;
            }
        }
    }
    let _ = crate::audit::append_event(
        &opts.cwd,
        "fuzz",
        Some(&manifest.unit),
        if passed { "pass" } else { "fail" },
        &format!(
            "{matched}/{} fresh inputs matched (seed {seed}, kept {kept}, provenance_updated={provenance_updated})",
            inputs.len()
        ),
    );
    let text = if opts.json {
        Json::object(vec![
            ("schema", Json::Int(2)),
            ("unit", Json::string(&manifest.unit)),
            ("passed", Json::Bool(passed)),
            ("seed", Json::Int(i64::try_from(seed).unwrap_or(i64::MAX))),
            (
                "checked",
                Json::Int(i64::try_from(inputs.len()).unwrap_or(i64::MAX)),
            ),
            (
                "matched",
                Json::Int(i64::try_from(matched).unwrap_or(i64::MAX)),
            ),
            (
                "failed",
                Json::Int(i64::try_from(failed).unwrap_or(i64::MAX)),
            ),
            ("kept", Json::Int(i64::try_from(kept).unwrap_or(i64::MAX))),
            ("provenance_updated", Json::Bool(provenance_updated)),
            ("original_cmd", Json::string(&command)),
            ("failures", Json::Array(failures)),
        ])
        .to_compact_string()
    } else {
        let mut out = format!(
            "fuzz '{}': {}/{} fresh inputs matched (seed {})\n",
            manifest.unit,
            matched,
            inputs.len(),
            seed
        );
        for failure in failures.iter().take(5) {
            let input = failure.get_str("input").unwrap_or("");
            let original = failure.get_str("original_output").unwrap_or("");
            let port = failure.get_str("port_output").unwrap_or("");
            let oexit = failure.get_i64("original_exit_code").unwrap_or(-1);
            let pexit = failure.get_i64("port_exit_code").unwrap_or(-1);
            let group = failure.get_str("group").unwrap_or("?");
            let category = failure.get_str("category").unwrap_or("content");
            out.push_str(&format!(
                "  MISMATCH [{group} {category}] input \"{}\": original exit {oexit} \"{}\", port exit {pexit} \"{}\"\n",
                preview(input, 80),
                preview(original, 80),
                preview(port, 80)
            ));
            if let Some(orig) = failure.get_str("original_input") {
                out.push_str(&format!(
                    "    shrunk from \"{}\" in {} trial(s){}\n",
                    preview(orig, 60),
                    failure.get_i64("shrink_trials").unwrap_or(0),
                    if failure.get_bool("shrink_budget_exhausted").unwrap_or(false) {
                        " (budget exhausted)"
                    } else {
                        ""
                    }
                ));
            }
        }
        if failed > 5 {
            out.push_str(&format!("  ... {} more mismatches\n", failed - 5));
        }
        if kept > 0 {
            out.push_str(&format!(
                "  kept {kept} failing input(s) in {} (source=fuzz)\n",
                paths.cases.display()
            ));
        }
        if provenance_updated {
            out.push_str("  updated recorded-from.json for the appended regression cases\n");
        }
        out
    };
    Ok((passed, text))
}

pub fn cmd_bench(opts: &Options, raw_unit: &str) -> Result<String, String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let cases = load_cases(&paths.cases)?;
    if cases.is_empty() {
        return Err(format!(
            "bench requires at least one recorded case in {}",
            paths.cases.display()
        ));
    }
    let binary = ensure_built(&paths, &manifest)?;
    let function_mode = manifest.is_function_mode();
    let parity = replay_cases(&binary, &opts.cwd, &cases, function_mode)?;
    if !parity.passed() {
        let mut detail = format!(
            "bench requires a passing port before timing: {}/{} recorded cases match",
            parity.matched, parity.total
        );
        if let Some(first) = parity.outcomes.iter().find(|outcome| {
            !outputs_match(
                function_mode,
                &outcome.expected,
                outcome.expected_exit,
                &outcome.got,
                outcome.got_exit,
            )
        }) {
            detail.push_str(&format!("; first mismatch is case '{}'", first.id));
            if let Some(signature) = &first.signature {
                detail.push_str(&format!(" ({})", signature.category));
                if let Some(diff) = &signature.first_diff {
                    detail.push_str(&format!(": {}", diff.context));
                }
            }
        }
        return Err(format!(
            "{detail}; run `blood-anything diff {}`",
            manifest.unit
        ));
    }
    let iterations = opts.iterations.unwrap_or(20).min(1000);
    let total_runs = cases.len().saturating_mul(iterations);
    let command = opts
        .cmd
        .clone()
        .or_else(|| manifest.original_cmd.clone())
        .filter(|cmd| !cmd.trim().is_empty())
        .or_else(|| {
            if manifest.is_function_mode() {
                harness::resolve_oracle(&manifest, &opts.cwd, None).ok()
            } else {
                None
            }
        });

    // Warm up once before collecting timed samples so cold filesystem/runtime caches
    // do not skew the first iteration.
    if let Some(first_case) = cases.first() {
        let _ = time_case(&binary, &opts.cwd, first_case, false)?;
        if let Some(cmd) = command.as_deref() {
            let _ = time_case(Path::new(cmd), &opts.cwd, first_case, true)?;
        }
    }

    let mut port_samples = Vec::with_capacity(total_runs);
    let mut original_samples = Vec::new();
    if command.is_some() {
        original_samples.reserve(total_runs);
    }
    for iteration in 0..iterations {
        for case in &cases {
            // Alternate which side runs first so drift and cache warming do
            // not systematically favor one implementation.
            if iteration % 2 == 0 {
                port_samples.push(time_case(&binary, &opts.cwd, case, false)?);
                if let Some(cmd) = command.as_deref() {
                    original_samples.push(time_case(Path::new(cmd), &opts.cwd, case, true)?);
                }
            } else {
                if let Some(cmd) = command.as_deref() {
                    original_samples.push(time_case(Path::new(cmd), &opts.cwd, case, true)?);
                }
                port_samples.push(time_case(&binary, &opts.cwd, case, false)?);
            }
        }
    }

    let port_total_ms: f64 = port_samples.iter().sum();
    let port_mean_ms = port_total_ms / f64_from_usize(total_runs);
    let (port_median_ms, port_p95_ms) = sample_median_p95(&port_samples);
    let cases_per_sec = if port_total_ms > 0.0 {
        f64_from_usize(total_runs) / (port_total_ms / 1000.0)
    } else {
        0.0
    };
    let original_stats = if original_samples.is_empty() {
        None
    } else {
        let total: f64 = original_samples.iter().sum();
        let mean = total / f64_from_usize(total_runs);
        let (median, p95) = sample_median_p95(&original_samples);
        Some((total, mean, median, p95))
    };
    let speedup = match (original_stats, port_total_ms) {
        (Some((original_total, _, _, _)), port) if port > 0.0 => Some(original_total / port),
        _ => None,
    };

    let source_sha = fs::read(&paths.source)
        .map(|bytes| sha256_hex(&bytes))
        .unwrap_or_default();
    let bench_receipt = crate::scorecard::BenchReceipt {
        unit: manifest.unit.clone(),
        source_sha256: source_sha,
        cases_sha256: cases_digest(&cases),
        iterations,
        port_median_ms,
        port_p95_ms,
        original_median_ms: original_stats.map(|(_, _, median, _)| median),
        original_p95_ms: original_stats.map(|(_, _, _, p95)| p95),
        speedup,
        created_at: now_epoch_secs(),
    };
    let _ = crate::scorecard::write_bench_receipt(&paths, &bench_receipt);

    if opts.json {
        let mut entries = vec![
            ("schema", Json::Int(1)),
            ("unit", Json::string(&manifest.unit)),
            (
                "cases",
                Json::Int(i64::try_from(cases.len()).unwrap_or(i64::MAX)),
            ),
            (
                "iterations",
                Json::Int(i64::try_from(iterations).unwrap_or(i64::MAX)),
            ),
            (
                "total_runs",
                Json::Int(i64::try_from(total_runs).unwrap_or(i64::MAX)),
            ),
            ("parity_checked", Json::Bool(true)),
            ("interleaved", Json::Bool(command.is_some())),
            ("port_total_ms", Json::Float(port_total_ms)),
            ("port_mean_ms", Json::Float(port_mean_ms)),
            ("port_median_ms", Json::Float(port_median_ms)),
            ("port_p95_ms", Json::Float(port_p95_ms)),
            ("port_cases_per_sec", Json::Float(cases_per_sec)),
        ];
        if let Some((total, mean, median, p95)) = original_stats {
            entries.push(("original_total_ms", Json::Float(total)));
            entries.push(("original_mean_ms", Json::Float(mean)));
            entries.push(("original_median_ms", Json::Float(median)));
            entries.push(("original_p95_ms", Json::Float(p95)));
        }
        if let Some(speedup) = speedup {
            entries.push(("speedup", Json::Float(speedup)));
        }
        if let Some(command) = &command {
            entries.push(("original_cmd", Json::string(command)));
        }
        return Ok(Json::object(entries).to_compact_string());
    }

    let mut out = format!(
        "bench '{}': {total_runs} runs ({iterations} x {} cases, parity checked)\n  port: {:.3} ms total, {:.3} ms/run, {:.1} runs/s (median {:.3} ms, p95 {:.3} ms)\n",
        manifest.unit,
        cases.len(),
        port_total_ms,
        port_mean_ms,
        cases_per_sec,
        port_median_ms,
        port_p95_ms
    );
    if let Some((total, mean, median, p95)) = original_stats {
        out.push_str(&format!(
            "  original: {total:.3} ms total, {mean:.3} ms/run (median {median:.3} ms, p95 {p95:.3} ms)\n"
        ));
    }
    if let Some(speedup) = speedup {
        out.push_str(&format!("  speedup: {speedup:.2}x\n"));
    }
    Ok(out)
}

fn f64_from_usize(value: usize) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}

fn time_case(target: &Path, cwd: &Path, case: &Case, shell_command: bool) -> Result<f64, String> {
    let target_string = target.to_string_lossy().into_owned();
    let start = Instant::now();
    if shell_command {
        run_shell(&target_string, &case.args, cwd, case.input.as_bytes())?;
    } else {
        run_program(target, &case.args, cwd, case.input.as_bytes())?;
    }
    Ok(start.elapsed().as_secs_f64() * 1000.0)
}

fn sample_median_p95(samples: &[f64]) -> (f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let len = sorted.len();
    let median = if len.is_multiple_of(2) {
        (sorted[len / 2 - 1] + sorted[len / 2]) / 2.0
    } else {
        sorted[len / 2]
    };
    let rank = (len * 95).div_ceil(100).max(1);
    let p95 = sorted[(rank - 1).min(len - 1)];
    (median, p95)
}

fn md_inline_code(text: &str) -> String {
    let sanitized: String = text
        .chars()
        .map(|ch| if matches!(ch, '\r' | '\n') { ' ' } else { ch })
        .collect();
    let max_ticks = sanitized
        .split(|ch| ch != '`')
        .map(str::len)
        .max()
        .unwrap_or(0);
    let fence = "`".repeat(max_ticks + 1);
    if sanitized.starts_with('`') || sanitized.ends_with('`') {
        format!("{fence} {sanitized} {fence}")
    } else {
        format!("{fence}{sanitized}{fence}")
    }
}

pub fn cmd_report(opts: &Options, raw_unit: &str) -> Result<String, String> {
    let report = run_gate(opts, raw_unit)?;
    let (paths, manifest) = load_unit(&opts.cwd, &report.unit)?;
    let cases = load_cases(&paths.cases).unwrap_or_default();
    let card_path = paths.dir.join("card.svg");
    let card_svg = crate::scorecard::render_scorecard_svg(&report, &paths, &manifest, &cases);
    write_file_atomic(&card_path, &card_svg)?;

    let bench = crate::scorecard::load_current_bench_receipt(&paths, &cases);
    let mutate = crate::scorecard::load_mutate_summary(&paths);
    let cutover = crate::cutover::load_cutover_state(&paths);
    let path = paths.dir.join("REPORT.md");
    let mut markdown = format!(
        "# Blood Port Report — {}\n\n![Scorecard](./card.svg)\n\nVerdict: **{}**\n\n- Compiler: {}\n- Cases: {}/{}\n- Original command: {}\n- Cutover: {}\n",
        report.unit,
        report.verdict(),
        report.compiler.as_deref().unwrap_or("missing"),
        report.matched,
        report.total,
        report
            .original_cmd
            .as_deref()
            .map(md_inline_code)
            .unwrap_or_else(|| "(none)".to_string()),
        if cutover.as_ref().is_some_and(|c| c.enabled) {
            "enabled"
        } else if report.passed() {
            "ready (`blood-anything enable`)"
        } else {
            "blocked"
        }
    );
    if let Some(b) = &bench {
        if let Some(speedup) = b.speedup {
            markdown.push_str(&format!(
                "- Benchmark: **{speedup:.2}x** speedup (port median {:.3} ms, p95 {:.3} ms)\n",
                b.port_median_ms, b.port_p95_ms
            ));
        } else {
            markdown.push_str(&format!(
                "- Benchmark: port median {:.3} ms, p95 {:.3} ms\n",
                b.port_median_ms, b.port_p95_ms
            ));
        }
    }
    if let Some(m) = &mutate {
        markdown.push_str(&format!(
            "- Mutation testing: {}/{} killed ({} survived)\n",
            m.killed, m.planned, m.survived
        ));
    }
    markdown.push_str(&format!(
        "- Generated by: blood-anything {VERSION}\n\n## Checks\n\n| Check | Status | Detail |\n| --- | --- | --- |\n"
    ));
    for check in &report.checks {
        let detail = check.detail.replace('|', "\\|").replace('\n', " ");
        markdown.push_str(&format!(
            "| {} | {} | {} |\n",
            check.name,
            check.status.label(),
            detail
        ));
    }
    if let Ok(rules) = crate::scorecard::load_project_rules(&opts.cwd)
        && !rules.is_empty()
    {
        markdown.push_str("\n## Project rules\n\n");
        for rule in rules {
            markdown.push_str(&format!("- {rule}\n"));
        }
    }
    markdown.push_str(
        "\nRe-run `blood-anything gate <unit>` after changing the port or the recording.\n",
    );
    write_file_atomic(&path, &markdown)?;
    let mut junit_written: Option<PathBuf> = None;
    if let Some(raw_junit) = &opts.junit {
        let junit_path = if raw_junit.is_absolute() {
            raw_junit.clone()
        } else {
            opts.cwd.join(raw_junit)
        };
        let xml = render_junit(&report);
        write_file_atomic(&junit_path, &xml)?;
        junit_written = Some(junit_path);
    }
    if opts.json {
        let mut entries = vec![
            ("schema", Json::Int(1)),
            ("unit", Json::string(&report.unit)),
            ("verdict", Json::string(report.verdict())),
            ("passed", Json::Bool(report.passed())),
            ("path", Json::string(path.display().to_string())),
            ("card", Json::string(card_path.display().to_string())),
        ];
        if let Some(junit) = &junit_written {
            entries.push(("junit", Json::string(junit.display().to_string())));
        }
        Ok(Json::object(entries).to_compact_string())
    } else if let Some(junit) = &junit_written {
        Ok(format!(
            "Wrote report for '{}' ({}) -> {}\nWrote scorecard SVG -> {}\nWrote JUnit XML -> {}",
            report.unit,
            report.verdict(),
            path.display(),
            card_path.display(),
            junit.display()
        ))
    } else {
        Ok(format!(
            "Wrote report for '{}' ({}) -> {}\nWrote scorecard SVG -> {}",
            report.unit,
            report.verdict(),
            path.display(),
            card_path.display()
        ))
    }
}

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && !matches!(c, '\n' | '\t') => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Render gate checks as a single JUnit testsuite. Failing checks become
/// `<failure>` elements; skipped checks are recorded as `<skipped>`.
fn render_junit(report: &GateReport) -> String {
    let total = report.checks.len();
    let failures = report
        .checks
        .iter()
        .filter(|check| check.status == CheckStatus::Fail)
        .count();
    let skipped = report
        .checks
        .iter()
        .filter(|check| check.status == CheckStatus::Skip)
        .count();
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuite name=\"blood-anything:{}\" tests=\"{}\" failures=\"{}\" errors=\"0\" skipped=\"{}\">\n",
        xml_escape(&report.unit),
        total,
        failures,
        skipped
    );
    for check in &report.checks {
        let classname = format!("blood-anything.{}", report.unit);
        xml.push_str(&format!(
            "  <testcase classname=\"{}\" name=\"{}\">",
            xml_escape(&classname),
            xml_escape(check.name)
        ));
        match check.status {
            CheckStatus::Pass => xml.push_str("</testcase>\n"),
            CheckStatus::Fail => xml.push_str(&format!(
                "<failure message=\"gate check failed\">{}</failure></testcase>\n",
                xml_escape(&check.detail)
            )),
            CheckStatus::Skip => xml.push_str(&format!(
                "<skipped message=\"{}\" /></testcase>\n",
                xml_escape(&check.detail)
            )),
        }
    }
    xml.push_str("</testsuite>\n");
    xml
}

pub fn cmd_package(opts: &Options, raw_unit: &str) -> Result<String, String> {
    let (paths, manifest) = load_unit(&opts.cwd, raw_unit)?;
    let package_source = fs::read_to_string(&paths.package).map_err(|err| {
        format!(
            "missing or unreadable package manifest {}: {err}",
            paths.package.display()
        )
    })?;
    if !package_source.contains(&format!("name: \"{}\"", manifest.package)) {
        return Err(format!(
            "{} does not declare package name \"{}\"",
            paths.package.display(),
            manifest.package
        ));
    }
    let build = build_unit(&paths, &manifest)?;
    let dist_root = paths.dir.join("dist");
    if crate::fs_util::is_symlink(&dist_root) {
        return Err(format!(
            "refusing to write package through symlinked dist directory {}",
            dist_root.display()
        ));
    }
    let dist = dist_root.join(&manifest.unit);
    if crate::fs_util::is_symlink(&dist) {
        return Err(format!(
            "refusing to clean symlinked dist directory {}",
            dist.display()
        ));
    }
    if dist.exists() {
        fs::remove_dir_all(&dist)
            .map_err(|err| format!("failed to clean old dist {}: {err}", dist.display()))?;
    }
    let bin_dir = dist.join("bin");
    fs::create_dir_all(&bin_dir)
        .map_err(|err| format!("failed to create {}: {err}", bin_dir.display()))?;
    let binary_name = paths
        .binary
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from(&manifest.package));
    let dest_binary = bin_dir.join(&binary_name);
    fs::copy(&paths.binary, &dest_binary)
        .map_err(|err| format!("failed to copy binary to {}: {err}", dest_binary.display()))?;
    let binary_bytes = fs::read(&dest_binary).map_err(|err| {
        format!(
            "failed to read built binary {}: {err}",
            dest_binary.display()
        )
    })?;
    let binary_sha256 = sha256_hex(&binary_bytes);

    let readme = format!(
        "# {}\n\nBuilt from Blood package `{}` with `{}` by blood-anything.\n\n## Run\n\n```sh\n./bin/{} < input.txt\n```\n\nThe port reads UTF-8 input from stdin and writes its result to stdout. Cases: {}. Entry: `{}`.\n",
        manifest.unit,
        manifest.package,
        build.compiler.describe(),
        binary_name.to_string_lossy(),
        paths.cases.display(),
        manifest.entry
    );
    write_file_atomic(&dist.join("README.md"), &readme)?;

    let metadata = Json::object(vec![
        ("schema", Json::Int(1)),
        ("name", Json::string(&manifest.unit)),
        ("package", Json::string(&manifest.package)),
        ("version", Json::string("0.1.0")),
        ("entry", Json::string(&manifest.entry)),
        (
            "binary",
            Json::string(format!("bin/{}", binary_name.to_string_lossy())),
        ),
        ("sha256", Json::string(&binary_sha256)),
        (
            "binary_bytes",
            Json::Int(i64::try_from(binary_bytes.len()).unwrap_or(i64::MAX)),
        ),
        ("source_sha256", Json::string(&build.source_sha256)),
        ("compiler", Json::string(build.compiler.describe())),
        (
            "cases",
            Json::Int(
                i64::try_from(load_cases(&paths.cases).map(|c| c.len()).unwrap_or(0))
                    .unwrap_or(i64::MAX),
            ),
        ),
        (
            "effects",
            Json::Array(manifest.effects.iter().cloned().map(Json::Str).collect()),
        ),
        (
            "original_cmd",
            Json::opt_string(manifest.original_cmd.as_deref()),
        ),
    ]);
    let metadata_path = dist.join("blood-anything-package.json");
    write_file_atomic(
        &metadata_path,
        &format!("{}\n", metadata.to_pretty_string()),
    )?;

    if opts.json {
        Ok(Json::object(vec![
            ("schema", Json::Int(1)),
            ("unit", Json::string(&manifest.unit)),
            ("path", Json::string(dist.display().to_string())),
            ("binary", Json::string(dest_binary.display().to_string())),
            ("sha256", Json::string(&binary_sha256)),
            (
                "metadata",
                Json::string(metadata_path.display().to_string()),
            ),
        ])
        .to_compact_string())
    } else {
        Ok(format!(
            "Packaged '{}' -> {} (sha256 {})",
            manifest.unit,
            dist.display(),
            binary_sha256
        ))
    }
}

pub fn cmd_map(opts: &Options) -> Result<String, String> {
    let root = opts.cwd.join("blood");
    if crate::fs_util::is_symlink(&root) {
        return Err(format!(
            "refusing to map symlinked blood directory {}",
            root.display()
        ));
    }
    let mut names = Vec::new();
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() || !file_type.is_dir() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_string());
            }
        }
    }
    names.sort();

    let mut units_json = Vec::new();
    let mut human_lines = Vec::new();
    for name in &names {
        let dir = root.join(name);
        match UnitManifest::load(&dir).and_then(|manifest| {
            let paths = UnitPaths::new(&opts.cwd, name, &manifest);
            crate::blood::validate_unit_paths(&paths)?;
            Ok((paths, manifest))
        }) {
            Ok((paths, manifest)) => {
                let loaded_cases = load_cases(&paths.cases).unwrap_or_default();
                let cases = loaded_cases.len();
                let built = paths.binary.is_file();
                let source_exists = paths.source.is_file();
                let status = if source_exists {
                    "ready"
                } else {
                    "missing-source"
                };
                let integrity = check_integrity(&opts.cwd, &paths, &manifest, &loaded_cases);
                let (gate_status, gate_receipt) =
                    crate::provenance::gate_receipt_status(&paths, &loaded_cases, VERSION);
                let gate_label = match (gate_status, gate_receipt.as_ref().map(|r| r.passed)) {
                    ("current", Some(true)) => "PASS",
                    ("current", Some(false)) => "FAIL",
                    (other, _) => other,
                };
                let bench = crate::scorecard::load_current_bench_receipt(&paths, &loaded_cases);
                let enabled =
                    crate::cutover::load_cutover_state(&paths).is_some_and(|state| state.enabled);
                let mut parts = vec![
                    format!("{cases} cases"),
                    format!("recording: {}", integrity.status.as_str()),
                    format!("gate: {gate_label}"),
                ];
                if built {
                    parts.push("built".to_string());
                }
                if let Some(speedup) = bench.as_ref().and_then(|b| b.speedup) {
                    parts.push(format!("{speedup:.2}x"));
                }
                if enabled {
                    parts.push("ENABLED".to_string());
                }
                if manifest.original_cmd.is_some() {
                    parts.push("original cmd recorded".to_string());
                }
                human_lines.push(format!("  - {name}: {status} ({})", parts.join(", ")));
                let mut row = vec![
                    ("unit", Json::string(name)),
                    ("status", Json::string(status)),
                    ("package", Json::string(&manifest.package)),
                    ("entry", Json::string(&manifest.entry)),
                    ("cases", Json::Int(i64::try_from(cases).unwrap_or(i64::MAX))),
                    ("built", Json::Bool(built)),
                    ("source_exists", Json::Bool(source_exists)),
                    ("recording_status", Json::string(integrity.status.as_str())),
                    ("gate_status", Json::string(gate_label)),
                    ("enabled", Json::Bool(enabled)),
                    (
                        "original_cmd",
                        Json::opt_string(manifest.original_cmd.as_deref()),
                    ),
                ];
                if let Some(speedup) = bench.and_then(|b| b.speedup) {
                    row.push(("speedup", Json::Float(speedup)));
                }
                units_json.push(Json::object(row));
            }
            Err(err) => {
                human_lines.push(format!(
                    "  - {name}: invalid manifest ({})",
                    preview(&err, 120)
                ));
                units_json.push(Json::object(vec![
                    ("unit", Json::string(name)),
                    ("status", Json::string("invalid")),
                    ("error", Json::string(err)),
                ]));
            }
        }
    }

    if opts.json {
        Ok(Json::object(vec![
            ("schema", Json::Int(1)),
            ("units", Json::Array(units_json)),
        ])
        .to_compact_string())
    } else if names.is_empty() {
        Ok("map: no units found under blood/".to_string())
    } else {
        Ok(format!(
            "map ({} units):\n{}",
            names.len(),
            human_lines.join("\n")
        ))
    }
}

const EMBEDDED_SKILL_MD: &str = include_str!("../skills/blood-anything/SKILL.md");

pub fn cmd_setup(opts: &Options) -> Result<String, String> {
    let exe = env::current_exe()
        .ok()
        .filter(|path| path.is_file())
        .or_else(|| find_in_path("blood-anything"))
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "blood-anything".to_string());
    let server = Json::object(vec![
        ("command", Json::string(&exe)),
        ("args", Json::Array(vec![Json::string("mcp")])),
    ]);
    let config = Json::object(vec![(
        "mcpServers",
        Json::object(vec![("blood-anything", server)]),
    )]);

    let mut written_path: Option<PathBuf> = None;
    let mut written_skill: Option<PathBuf> = None;
    if opts.write {
        let path = opts.cwd.join(".mcp.json");
        if crate::fs_util::is_symlink(&path) {
            return Err(format!(
                "refusing to overwrite symlinked {}",
                path.display()
            ));
        }
        let mut root = if path.exists() {
            let text = fs::read_to_string(&path)
                .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
            let parsed = crate::json::parse(&text).map_err(|err| {
                format!("refusing to overwrite invalid {}: {err}", path.display())
            })?;
            if parsed.as_object().is_none() {
                return Err(format!(
                    "refusing to overwrite {}: top-level value is not an object",
                    path.display()
                ));
            }
            parsed
        } else {
            Json::Object(Vec::new())
        };
        let servers_ok = match root.get("mcpServers") {
            None => {
                root.set("mcpServers", Json::Object(Vec::new()));
                true
            }
            Some(Json::Object(_)) => true,
            Some(_) => false,
        };
        if !servers_ok {
            return Err(format!(
                "refusing to overwrite {}: \"mcpServers\" is not an object",
                path.display()
            ));
        }
        if let Some(servers) = root.get_mut("mcpServers") {
            servers.set(
                "blood-anything",
                Json::object(vec![
                    ("command", Json::string(&exe)),
                    ("args", Json::Array(vec![Json::string("mcp")])),
                ]),
            );
        }
        write_file_atomic(&path, &format!("{}\n", root.to_pretty_string()))?;
        written_path = Some(path);

        if opts.skill {
            let skill_path = opts
                .cwd
                .join(".agents")
                .join("skills")
                .join("blood-anything")
                .join("SKILL.md");
            crate::fs_util::ensure_within_dir(&opts.cwd, &skill_path, "agent skill")?;
            write_file_atomic(&skill_path, EMBEDDED_SKILL_MD)?;
            written_skill = Some(skill_path);
        }
    }

    if opts.json {
        let mut entries = vec![
            ("schema", Json::Int(1)),
            ("config", config),
            ("binary", Json::string(&exe)),
        ];
        if let Some(path) = &written_path {
            entries.push(("written", Json::string(path.display().to_string())));
        }
        if let Some(skill) = &written_skill {
            entries.push(("skill_written", Json::string(skill.display().to_string())));
        }
        Ok(Json::object(entries).to_compact_string())
    } else {
        let mut out = String::new();
        if let Some(path) = &written_path {
            out.push_str(&format!("Wrote MCP server config -> {}\n", path.display()));
            if let Some(skill) = &written_skill {
                out.push_str(&format!("Installed agent skill -> {}\n", skill.display()));
            }
        } else {
            out.push_str("Add this MCP server to your agent config:\n");
        }
        out.push_str(&config.to_pretty_string());
        out.push('\n');
        Ok(out)
    }
}

pub fn cmd_clean(opts: &Options) -> Result<String, String> {
    let root = opts.cwd.join("blood");
    if crate::fs_util::is_symlink(&root) {
        return Err(format!(
            "refusing to clean symlinked blood directory {}",
            root.display()
        ));
    }
    let mut removed_targets = 0usize;
    let mut removed_caches = 0usize;
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() || !file_type.is_dir() {
                continue;
            }
            let unit_path = entry.path();
            let target = unit_path.join("target");
            if target.exists() && !crate::fs_util::is_symlink(&target) {
                fs::remove_dir_all(&target)
                    .map_err(|err| format!("failed to remove {}: {err}", target.display()))?;
                removed_targets += 1;
            }
            let cache = unit_path.join(".blood");
            if cache.exists() && !crate::fs_util::is_symlink(&cache) {
                fs::remove_dir_all(&cache)
                    .map_err(|err| format!("failed to remove {}: {err}", cache.display()))?;
                removed_caches += 1;
            }
        }
    }
    if opts.json {
        Ok(Json::object(vec![
            ("schema", Json::Int(1)),
            (
                "removed_targets",
                Json::Int(i64::try_from(removed_targets).unwrap_or(i64::MAX)),
            ),
            (
                "removed_caches",
                Json::Int(i64::try_from(removed_caches).unwrap_or(i64::MAX)),
            ),
        ])
        .to_compact_string())
    } else {
        Ok(format!(
            "clean: removed {removed_targets} target director{} and {removed_caches} Blood cache{}",
            if removed_targets == 1 { "y" } else { "ies" },
            if removed_caches == 1 { "y" } else { "s" }
        ))
    }
}

fn demo_port_source() -> String {
    let template = r#"// Blood port generated by blood-anything (unit: greet).
// Original: sample.ts greet() run through original.mjs.

namespace greet

pub fn port_greet(input: str) -> str {
    if input.is_empty() { "hello, " } else { "hello, $input" }
}

pub fn main() -> u8 needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let input = read_stdin()?
    std.sys.Stdio.write_out(port_greet(input))?
    0
}

priv fn read_stdin() -> str needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let buf = std.bytes.Bytes.new()
    while std.sys.Stdio.read_in(mut buf)? > 0 {}
    buf.to_str()?
}

test "greets like the original" {
    assert port_greet("") == "hello, "
    assert port_greet("world") == "hello, world"
}
"#;
    template.to_string()
}

pub fn cmd_demo(opts: &Options) -> Result<String, String> {
    crate::blood::require_compiler()?;
    if find_in_path("node").is_none() {
        return Err("demo requires `node` on PATH to run the original sample program".to_string());
    }
    let demo_dir = if opts.cwd == Path::new(".") {
        PathBuf::from("blood-demo")
    } else {
        opts.cwd.clone()
    };
    fs::create_dir_all(&demo_dir)
        .map_err(|err| format!("failed to create {}: {err}", demo_dir.display()))?;
    write_file_atomic(
        &demo_dir.join("sample.ts"),
        "export function greet(name: string): string {\n  return name.length === 0 ? \"hello, \" : `hello, ${name}`;\n}\n",
    )?;
    write_file_atomic(
        &demo_dir.join("original.mjs"),
        "let input = \"\";\nprocess.stdin.setEncoding(\"utf8\");\nprocess.stdin.on(\"data\", (chunk) => { input += chunk; });\nprocess.stdin.on(\"end\", () => {\n  process.stdout.write(input.length === 0 ? \"hello, \" : `hello, ${input}`);\n});\n",
    )?;
    let inputs_path = demo_dir.join("demo-inputs.jsonl");
    write_file_atomic(
        &inputs_path,
        "{\"id\":\"empty\",\"input\":\"\"}\n{\"id\":\"world\",\"input\":\"world\"}\n{\"id\":\"blood\",\"input\":\"blood\"}\n{\"id\":\"unicode\",\"input\":\"merhaba-dünya\"}\n",
    )?;

    let mut local = opts.clone();
    local.cwd = demo_dir.clone();
    local.json = false;
    local.force = true;
    local.cmd = Some("node original.mjs".to_string());
    local.cases_file = Some(inputs_path);
    local.effects = Some(vec!["Console".to_string()]);
    local.write = false;
    local.iterations = None;
    local.seed = None;

    let mut log = Vec::new();
    log.push(cmd_doctor(&Options {
        json: false,
        ..local.clone()
    }));
    let analysis = analyze_repo(&demo_dir)?;
    log.push(format_analysis_human(&analysis));
    log.push(cmd_bridge(&local, "greet")?);
    write_file_atomic(
        &demo_dir
            .join("blood")
            .join("greet")
            .join("src")
            .join("port.blood"),
        &demo_port_source(),
    )?;

    log.push(cmd_record(&local, "greet")?);
    log.push(cmd_build(&local, "greet")?);
    let (diff_passed, diff_text) = cmd_diff(&local, "greet")?;
    log.push(diff_text);
    if !diff_passed {
        return Err(format!("demo diff failed:\n{}", log.join("\n")));
    }
    let (shadow_passed, shadow_text) = cmd_shadow(&local, "greet")?;
    log.push(shadow_text);
    if !shadow_passed {
        return Err(format!("demo shadow failed:\n{}", log.join("\n")));
    }
    let gate = run_gate(&local, "greet")?;
    log.push(gate.to_human());
    if !gate.passed() {
        return Err(format!("demo gate failed:\n{}", log.join("\n")));
    }
    log.push(cmd_report(&local, "greet")?);
    Ok(log.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("blood-anything-{prefix}-{nanos}"))
    }

    fn write(path: &Path, content: &str) {
        write_file_atomic(path, content).unwrap();
    }

    #[test]
    fn bridge_scaffolds_valid_blood_package() {
        let dir = temp_dir("bridge");
        let opts = Options::for_cwd(dir.to_str().unwrap());
        let out = cmd_bridge(&opts, "math-core").unwrap();
        assert!(out.contains("math_core"));
        assert!(dir.join("blood/math-core/package.blood").exists());
        assert!(dir.join("blood/math-core/src/port.blood").exists());
        assert!(dir.join("blood/math-core/.gitignore").exists());
        let manifest = UnitManifest::load(&dir.join("blood/math-core")).unwrap();
        assert_eq!(manifest.package, "math_core");
        assert_eq!(manifest.entry, "math_core.main");
        assert!(cmd_bridge(&opts, "math-core").is_err());
        assert!(
            cmd_bridge(
                &Options {
                    force: true,
                    ..opts
                },
                "math-core"
            )
            .is_ok()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_without_cases_errors_and_manual_cases_round_trip() {
        let dir = temp_dir("record");
        let opts = Options::for_cwd(dir.to_str().unwrap());
        cmd_bridge(&opts, "echo").unwrap();
        assert!(cmd_record(&opts, "echo").is_err());

        let inputs = dir.join("inputs.jsonl");
        write(
            &inputs,
            "{\"id\":\"a\",\"input\":\"x\",\"expected\":\"x\"}\n",
        );
        let record_opts = Options {
            cases_file: Some(inputs),
            ..opts
        };
        let out = cmd_record(&record_opts, "echo").unwrap();
        assert!(out.contains("1 cases"));
        let cases = load_cases(&dir.join("blood/echo/cases/cases.jsonl")).unwrap();
        assert_eq!(cases[0].expected.as_deref(), Some("x"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_can_capture_original_output_with_shell_command() {
        let dir = temp_dir("record-cmd");
        let opts = Options::for_cwd(dir.to_str().unwrap());
        cmd_bridge(&opts, "upper").unwrap();
        let inputs = dir.join("inputs.jsonl");
        write(&inputs, "{\"id\":\"a\",\"input\":\"hello\"}\n");
        #[cfg(not(windows))]
        let command = "tr a-z A-Z";
        #[cfg(windows)]
        let command = "cmd /C more";
        let record_opts = Options {
            cases_file: Some(inputs),
            cmd: Some(command.to_string()),
            ..opts
        };
        cmd_record(&record_opts, "upper").unwrap();
        let cases = load_cases(&dir.join("blood/upper/cases/cases.jsonl")).unwrap();
        assert_eq!(cases[0].expected.as_deref(), Some("HELLO"));
        let manifest = UnitManifest::load(&dir.join("blood/upper")).unwrap();
        assert_eq!(manifest.original_cmd.as_deref(), Some(command));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_with_cmd_alone_adds_edge_cases_and_provenance() {
        let dir = temp_dir("record-edge");
        let opts = Options::for_cwd(dir.to_str().unwrap());
        cmd_bridge(&opts, "edge").unwrap();
        #[cfg(not(windows))]
        let command = "cat";
        #[cfg(windows)]
        let command = "cmd /C more";
        let record_opts = Options {
            cmd: Some(command.to_string()),
            ..opts.clone()
        };
        let out = cmd_record(&record_opts, "edge").unwrap();
        assert!(out.contains("generated edge cases added"));
        let expected_count = edge_cases().len();
        let cases = load_cases(&dir.join("blood/edge/cases/cases.jsonl")).unwrap();
        assert_eq!(cases.len(), expected_count);
        assert!(
            cases
                .iter()
                .all(|case| case.source.as_deref() == Some("edge"))
        );
        let (paths, manifest) = load_unit(&dir, "edge").unwrap();
        assert_eq!(manifest.original_cmd.as_deref(), Some(command));
        let meta = crate::provenance::load_recording_meta(&paths).unwrap();
        assert_eq!(meta.cases_count, expected_count);
        assert_eq!(meta.unit, "edge");
        assert_eq!(meta.original_cmd.as_deref(), Some(command));
        assert_eq!(meta.cases_sha256.len(), 64);
        assert_eq!(meta.source_sha256.len(), 64);

        let no_edge = Options {
            cmd: Some(command.to_string()),
            no_edge_cases: true,
            ..opts
        };
        assert!(cmd_record(&no_edge, "edge").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(windows))]
    #[test]
    fn record_rejects_unstable_oracle_unless_runs_is_one() {
        let dir = temp_dir("record-stable");
        let opts = Options::for_cwd(dir.to_str().unwrap());
        cmd_bridge(&opts, "flaky").unwrap();
        write(
            &dir.join("flaky.sh"),
            "#!/bin/sh\nn=0\n[ -f counter.txt ] && n=$(cat counter.txt)\nn=$((n + 1))\nprintf '%s' \"$n\"\nprintf '%s' \"$n\" > counter.txt\n",
        );
        let inputs = dir.join("inputs.jsonl");
        write(&inputs, "{\"id\":\"a\",\"input\":\"x\"}\n");
        let record_opts = Options {
            cases_file: Some(inputs),
            cmd: Some("sh flaky.sh".to_string()),
            no_edge_cases: true,
            ..opts
        };
        let err = cmd_record(&record_opts, "flaky").unwrap_err();
        assert!(err.contains("unstable oracle"), "unexpected error: {err}");
        assert!(err.contains("--runs 1"));
        assert!(!dir.join("blood/flaky/cases/cases.jsonl").exists());

        let _ = fs::remove_file(dir.join("counter.txt"));
        let single = Options {
            runs: Some(1),
            json: true,
            ..record_opts
        };
        let out = cmd_record(&single, "flaky").unwrap();
        let parsed = crate::json::parse(&out).unwrap();
        assert_eq!(parsed.get_bool("verified_with_oracle"), Some(true));
        assert_eq!(parsed.get_i64("oracle_runs"), Some(1));
        assert_eq!(parsed.get_bool("stability_checked"), Some(false));
        let cases = load_cases(&dir.join("blood/flaky/cases/cases.jsonl")).unwrap();
        assert_eq!(cases.len(), 1);
        assert_eq!(cases[0].expected.as_deref(), Some("1"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gate_flags_hardcoded_literals_and_tampered_recordings() {
        let dir = temp_dir("gate-static");
        let opts = Options::for_cwd(dir.to_str().unwrap());
        cmd_bridge(&opts, "guard").unwrap();
        #[cfg(not(windows))]
        let command = "cat";
        #[cfg(windows)]
        let command = "cmd /C more";
        let record_opts = Options {
            cmd: Some(command.to_string()),
            ..opts.clone()
        };
        cmd_record(&record_opts, "guard").unwrap();
        let cases_path = dir.join("blood/guard/cases/cases.jsonl");
        let cases = load_cases(&cases_path).unwrap();
        let mut values: Vec<String> = Vec::new();
        for case in &cases {
            let Some(value) = case.expected.as_ref() else {
                continue;
            };
            if value.len() >= 4
                && value.len() <= 20
                && value
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || " .,-_:/".contains(ch))
                && !values.contains(value)
            {
                values.push(value.clone());
                if values.len() == 3 {
                    break;
                }
            }
        }
        assert_eq!(values.len(), 3, "test needs three literal-friendly outputs");
        let source = format!(
            "namespace guard\n\npub fn port_guard(input: str) -> str {{\n    if input == \"a\" {{ \"{}\" }} else if input == \"b\" {{ \"{}\" }} else {{ \"{}\" }}\n}}\n",
            values[0], values[1], values[2]
        );
        write(&dir.join("blood/guard/src/port.blood"), &source);

        let gate = run_gate(&opts, "guard").unwrap();
        let find = |name: &str| gate.checks.iter().find(|check| check.name == name).unwrap();
        assert_eq!(find("recording").status, CheckStatus::Pass);
        assert_eq!(find("literals").status, CheckStatus::Fail);
        assert_eq!(gate.recording_status, "ok");
        assert!(gate.receipt.is_some());

        let mut tampered = cases;
        let first = tampered[0].expected.clone().unwrap_or_default();
        tampered[0].expected = Some(format!("{first}!"));
        write_cases(&cases_path, &tampered).unwrap();
        let gate = run_gate(&opts, "guard").unwrap();
        assert_eq!(gate.recording_status, "tampered");
        let recording = gate
            .checks
            .iter()
            .find(|check| check.name == "recording")
            .unwrap();
        assert_eq!(recording.status, CheckStatus::Fail);
        assert!(recording.detail.contains("tampered"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn function_mode_bridge_records_canonical_manifest_and_cases() {
        if crate::lang::find("python")
            .and_then(crate::lang::runtime_executable)
            .is_none()
        {
            eprintln!("skipping: python not installed");
            return;
        }
        let dir = temp_dir("fn-bridge");
        fs::create_dir_all(dir.join("src")).unwrap();
        write(&dir.join("src/ping.py"), "def ping():\n    return 'pong'\n");
        let base = Options::for_cwd(dir.to_str().unwrap());
        let bridge_opts = Options {
            language: Some("python".to_string()),
            source_file: Some(PathBuf::from("src/ping.py")),
            function: Some("ping".to_string()),
            protocol: Some("json-function".to_string()),
            arity: Some(0),
            ..base
        };
        let out = cmd_bridge(&bridge_opts, "fn-ping").unwrap();
        assert!(out.contains("json-function"));
        let manifest = UnitManifest::load(&dir.join("blood/fn-ping")).unwrap();
        assert!(manifest.is_function_mode());
        assert_eq!(manifest.language.as_deref(), Some("python"));
        assert_eq!(manifest.function.as_deref(), Some("ping"));
        assert_eq!(manifest.arity, Some(0));
        assert_eq!(manifest.original_file.as_deref(), Some("src/ping.py"));
        let source = fs::read_to_string(dir.join("blood/fn-ping/src/port.blood")).unwrap();
        assert!(source.contains("pub fn port_ping"));
        assert!(source.contains("response_ok"));
        assert!(source.contains("std.json.Value.parse"));

        cmd_record(&bridge_opts, "fn-ping").unwrap();
        let manifest = UnitManifest::load(&dir.join("blood/fn-ping")).unwrap();
        assert!(
            manifest
                .original_cmd
                .as_deref()
                .is_some_and(|cmd| cmd.contains("driver.py"))
        );
        let cases = load_cases(&dir.join("blood/fn-ping/cases/cases.jsonl")).unwrap();
        assert!(!cases.is_empty());
        for case in &cases {
            assert_eq!(case.input, r#"{"fn":"ping","args":[]}"#);
            let expected = case.expected.as_deref().unwrap();
            let response = crate::json::parse(expected).unwrap();
            assert_eq!(response.get_bool("ok"), Some(true));
            assert_eq!(response.get("value").and_then(Json::as_str), Some("pong"));
            assert_eq!(response.get_str("stdout"), Some(""));
            assert_eq!(response.get_str("stderr"), Some(""));
            assert_eq!(case.exit_code, Some(0));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn function_mode_gate_shadow_fuzz_drift_and_confidence_work_end_to_end() {
        if find_compiler().is_none()
            || crate::lang::find("python")
                .and_then(crate::lang::runtime_executable)
                .is_none()
        {
            eprintln!("skipping: blood compiler or python not installed");
            return;
        }
        let dir = temp_dir("fn-e2e");
        fs::create_dir_all(dir.join("src")).unwrap();
        write(&dir.join("src/ping.py"), "def ping():\n    return 'pong'\n");
        let base = Options::for_cwd(dir.to_str().unwrap());
        let setup = Options {
            language: Some("python".to_string()),
            source_file: Some(PathBuf::from("src/ping.py")),
            function: Some("ping".to_string()),
            protocol: Some("json-function".to_string()),
            arity: Some(0),
            ..base.clone()
        };
        cmd_bridge(&setup, "fn-ping").unwrap();
        cmd_record(&setup, "fn-ping").unwrap();
        let source_path = dir.join("blood/fn-ping/src/port.blood");
        let template = fs::read_to_string(&source_path).unwrap();
        let stub = "let arg0 = args.at(0) ?? std.json.Value.Null\n    response_ok(arg0)";
        let ported = "response_ok(std.json.Value.Str { value: \"pong\" })";
        assert!(template.contains(stub));
        write(&source_path, &template.replace(stub, ported));

        let gate = run_gate(&base, "fn-ping").unwrap();
        assert!(gate.passed(), "function gate failed: {}", gate.to_json());
        for name in ["replay", "differential", "blood_tests", "literals"] {
            let check = gate.checks.iter().find(|check| check.name == name).unwrap();
            assert_eq!(check.status, CheckStatus::Pass, "{name}: {}", check.detail);
        }
        let (canary_ok, canary) = cmd_canary(&base, "fn-ping").unwrap();
        assert!(canary_ok, "{canary}");
        let (shadow_ok, shadow) = cmd_shadow(&base, "fn-ping").unwrap();
        assert!(shadow_ok, "{shadow}");
        let fuzz_opts = Options {
            iterations: Some(4),
            seed: Some(7),
            shrink: true,
            ..base.clone()
        };
        let (fuzz_ok, fuzz) = cmd_fuzz(&fuzz_opts, "fn-ping").unwrap();
        assert!(fuzz_ok, "{fuzz}");
        let (drift_ok, drift) = crate::extras::cmd_drift(&base, "fn-ping").unwrap();
        assert!(drift_ok, "{drift}");
        let confidence = crate::extras::cmd_confidence(&base, "fn-ping").unwrap();
        assert!(confidence.contains("confidence 'fn-ping'"));
        assert!(confidence.contains("original_cmd  : yes"));
        assert!(confidence.contains("gate receipt  : current (passed: yes)"));

        write(
            &source_path,
            &template.replace(stub, "response_ok(std.json.Value.Str { value: \"pang\" })"),
        );
        let (diff_ok, diff) = cmd_diff(&base, "fn-ping").unwrap();
        assert!(!diff_ok, "{diff}");
        assert!(diff.contains("FAIL"));
        let gate = run_gate(&base, "fn-ping").unwrap();
        assert!(!gate.passed());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn demo_loop_passes_end_to_end_with_real_compiler() {
        if find_compiler().is_none() || find_in_path("node").is_none() {
            eprintln!("skipping: blood compiler or node not installed");
            return;
        }
        let dir = temp_dir("demo");
        fs::create_dir_all(&dir).unwrap();
        let opts = Options::for_cwd(dir.to_str().unwrap());
        let out = cmd_demo(&opts).unwrap();
        assert!(out.contains("verdict: PASS") || out.contains(": PASS"));
        assert!(dir.join("blood/greet/src/port.blood").exists());
        assert!(dir.join("blood/greet/target/greet").exists());
        assert!(dir.join("blood/greet/REPORT.md").exists());
        let gate = run_gate(&opts, "greet").unwrap();
        assert!(gate.passed());
        let (ok, _) = cmd_gate(&opts, "greet").unwrap();
        assert!(ok);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_rejects_unsafe_blood_code_with_real_compiler() {
        if find_compiler().is_none() {
            eprintln!("skipping: blood compiler not installed");
            return;
        }
        let dir = temp_dir("unsafe");
        let opts = Options::for_cwd(dir.to_str().unwrap());
        cmd_bridge(&opts, "bad").unwrap();
        write(
            &dir.join("blood/bad/src/port.blood"),
            "pub fn bad() { unsafe { } }\n",
        );
        assert!(cmd_build(&opts, "bad").is_err());
        let report = run_gate(&opts, "bad").unwrap();
        assert!(!report.passed());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_reports_mismatch_and_gate_fails_when_port_is_wrong() {
        if find_compiler().is_none() || find_in_path("node").is_none() {
            eprintln!("skipping: blood compiler or node not installed");
            return;
        }
        let dir = temp_dir("mismatch");
        fs::create_dir_all(&dir).unwrap();
        let opts = Options::for_cwd(dir.to_str().unwrap());
        cmd_bridge(&opts, "greet").unwrap();
        write(
            &dir.join("original.mjs"),
            "let d='';process.stdin.on('data',c=>d+=c).on('end',()=>process.stdout.write('hello, '+d));",
        );
        let inputs = dir.join("inputs.jsonl");
        write(&inputs, "{\"id\":\"w\",\"input\":\"world\"}\n");
        let record_opts = Options {
            cases_file: Some(inputs),
            cmd: Some("node original.mjs".to_string()),
            ..opts.clone()
        };
        cmd_record(&record_opts, "greet").unwrap();
        // The generated stub echoes input, which does not match "hello, world".
        let (passed, text) = cmd_diff(&opts, "greet").unwrap();
        assert!(!passed);
        assert!(text.contains("FAIL w"));
        let report = run_gate(&opts, "greet").unwrap();
        assert!(!report.passed());
        let failed: Vec<&str> = report
            .checks
            .iter()
            .filter(|check| check.status == CheckStatus::Fail)
            .map(|check| check.name)
            .collect();
        assert!(failed.contains(&"replay"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shadow_and_fuzz_compare_against_original_command() {
        if find_compiler().is_none() || find_in_path("node").is_none() {
            eprintln!("skipping: blood compiler or node not installed");
            return;
        }
        let dir = temp_dir("shadow-fuzz");
        fs::create_dir_all(&dir).unwrap();
        let opts = Options::for_cwd(dir.to_str().unwrap());
        cmd_demo(&opts).unwrap();
        let (shadow_ok, _) = cmd_shadow(&opts, "greet").unwrap();
        assert!(shadow_ok);
        let fuzz_opts = Options {
            iterations: Some(10),
            seed: Some(7),
            ..opts.clone()
        };
        let (fuzz_ok, fuzz_text) = cmd_fuzz(&fuzz_opts, "greet").unwrap();
        assert!(fuzz_ok);
        assert!(fuzz_text.contains("10/10"));
        let bench = cmd_bench(
            &Options {
                iterations: Some(1),
                ..opts.clone()
            },
            "greet",
        )
        .unwrap();
        assert!(bench.contains("port:"));
        assert!(bench.contains("parity checked"));
        assert!(bench.contains("median"));
        assert!(bench.contains("p95"));
        let package = cmd_package(&opts, "greet").unwrap();
        assert!(package.contains("Packaged 'greet'"));
        assert!(dir.join("blood/greet/dist/greet/bin/greet").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bench_rejects_mismatching_port_before_timing() {
        if find_compiler().is_none() {
            eprintln!("skipping: blood compiler not installed");
            return;
        }
        let dir = temp_dir("bench-parity");
        let opts = Options::for_cwd(dir.to_str().unwrap());
        cmd_bridge(&opts, "benchbad").unwrap();
        #[cfg(not(windows))]
        let command = "cat";
        #[cfg(windows)]
        let command = "cmd /C more";
        let record_opts = Options {
            cmd: Some(command.to_string()),
            ..opts.clone()
        };
        cmd_record(&record_opts, "benchbad").unwrap();
        let source = r#"namespace benchbad

pub fn port_benchbad(input: str) -> str {
    "wrong"
}

pub fn main() -> u8 needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let input = read_stdin()?
    std.sys.Stdio.write_out(port_benchbad(input))?
    0
}

priv fn read_stdin() -> str needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let buf = std.bytes.Bytes.new()
    while std.sys.Stdio.read_in(mut buf)? > 0 {}
    buf.to_str()?
}
"#;
        write(&dir.join("blood/benchbad/src/port.blood"), source);
        let err = cmd_bench(&opts, "benchbad").unwrap_err();
        assert!(
            err.contains("passing port before timing"),
            "unexpected: {err}"
        );
        assert!(err.contains("diff benchbad"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fuzz_keep_appends_failing_cases_and_preserves_provenance() {
        if find_compiler().is_none() || find_in_path("node").is_none() {
            eprintln!("skipping: blood compiler or node not installed");
            return;
        }
        let dir = temp_dir("fuzz-keep");
        fs::create_dir_all(&dir).unwrap();
        let opts = Options::for_cwd(dir.to_str().unwrap());
        cmd_demo(&opts).unwrap();
        let wrong_port = r#"namespace greet

pub fn port_greet(input: str) -> str {
    "wrong"
}

pub fn main() -> u8 needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let input = read_stdin()?
    std.sys.Stdio.write_out(port_greet(input))?
    0
}

priv fn read_stdin() -> str needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let buf = std.bytes.Bytes.new()
    while std.sys.Stdio.read_in(mut buf)? > 0 {}
    buf.to_str()?
}
"#;
        write(&dir.join("blood/greet/src/port.blood"), wrong_port);
        let fuzz_opts = Options {
            iterations: Some(6),
            seed: Some(11),
            keep: true,
            json: true,
            ..opts
        };
        let (ok, text) = cmd_fuzz(&fuzz_opts, "greet").unwrap();
        assert!(!ok, "wrong port must fail fuzz");
        let parsed = crate::json::parse(&text).unwrap();
        let kept = parsed.get_i64("kept").unwrap_or(0);
        assert!(kept > 0);
        assert_eq!(parsed.get_bool("provenance_updated"), Some(true));
        let cases = load_cases(&dir.join("blood/greet/cases/cases.jsonl")).unwrap();
        assert!(
            cases
                .iter()
                .any(|case| case.source.as_deref() == Some("fuzz"))
        );
        let (paths, manifest) = load_unit(&dir, "greet").unwrap();
        assert!(
            check_integrity(&dir, &paths, &manifest, &cases).ok(),
            "fuzz --keep should keep valid provenance"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fuzz_shrink_minimizes_failing_inputs() {
        if find_compiler().is_none() || find_in_path("node").is_none() {
            eprintln!("skipping: blood compiler or node not installed");
            return;
        }
        let dir = temp_dir("fuzz-shrink");
        fs::create_dir_all(&dir).unwrap();
        let opts = Options::for_cwd(dir.to_str().unwrap());
        cmd_demo(&opts).unwrap();
        let wrong_port = r#"namespace greet

pub fn port_greet(input: str) -> str {
    "wrong"
}

pub fn main() -> u8 needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let input = read_stdin()?
    std.sys.Stdio.write_out(port_greet(input))?
    0
}

priv fn read_stdin() -> str needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let buf = std.bytes.Bytes.new()
    while std.sys.Stdio.read_in(mut buf)? > 0 {}
    buf.to_str()?
}
"#;
        write(&dir.join("blood/greet/src/port.blood"), wrong_port);
        let fuzz_opts = Options {
            iterations: Some(4),
            seed: Some(11),
            shrink: true,
            budget: Some(8),
            json: true,
            ..opts
        };
        let (ok, text) = cmd_fuzz(&fuzz_opts, "greet").unwrap();
        assert!(!ok, "wrong port must fail fuzz");
        let parsed = crate::json::parse(&text).unwrap();
        let failures = parsed
            .get("failures")
            .and_then(Json::as_array)
            .unwrap_or(&[]);
        assert!(!failures.is_empty());
        let mut saw_non_empty = false;
        for failure in failures {
            assert_eq!(failure.get_str("input"), Some(""));
            assert!(failure.get_i64("shrink_trials").unwrap_or(0) >= 1);
            let original = failure.get_str("original_input").unwrap_or("");
            if !original.is_empty() {
                saw_non_empty = true;
            }
        }
        assert!(saw_non_empty, "expected at least one non-empty fuzz input");
        assert_eq!(parsed.get_i64("kept"), Some(0));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn canary_and_mutate_with_real_compiler() {
        if find_compiler().is_none() || find_in_path("node").is_none() {
            eprintln!("skipping: blood compiler or node not installed");
            return;
        }
        let dir = temp_dir("mutate");
        fs::create_dir_all(&dir).unwrap();
        let opts = Options::for_cwd(dir.to_str().unwrap());
        write(
            &dir.join("original.mjs"),
            "let input = '';\nprocess.stdin.setEncoding('utf8');\nprocess.stdin.on('data', (chunk) => { input += chunk; });\nprocess.stdin.on('end', () => {\n  process.stdout.write(input === 'world' ? 'WORLD!' : input.length === 0 ? 'empty' : input);\n});\n",
        );
        cmd_bridge(&opts, "ops").unwrap();
        let inputs = dir.join("inputs.jsonl");
        write(
            &inputs,
            "{\"id\":\"world\",\"input\":\"world\"}\n{\"id\":\"empty\",\"input\":\"\"}\n{\"id\":\"hello\",\"input\":\"hello\"}\n",
        );
        let record_opts = Options {
            cases_file: Some(inputs),
            cmd: Some("node original.mjs".to_string()),
            ..opts.clone()
        };
        cmd_record(&record_opts, "ops").unwrap();
        let port = r#"namespace ops

pub fn port_ops(input: str) -> str {
    if input == "world" { "WORLD!" } else if input.is_empty() { "empty" } else { input.clone() }
}

pub fn main() -> u8 needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let input = read_stdin()?
    std.sys.Stdio.write_out(port_ops(input))?
    0
}

priv fn read_stdin() -> str needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let buf = std.bytes.Bytes.new()
    while std.sys.Stdio.read_in(mut buf)? > 0 {}
    buf.to_str()?
}
"#;
        write(&dir.join("blood/ops/src/port.blood"), port);

        let canary_opts = Options {
            json: true,
            ..opts.clone()
        };
        let (canary_ok, canary_text) = cmd_canary(&canary_opts, "ops").unwrap();
        assert!(canary_ok, "canary failed: {canary_text}");
        let canary = crate::json::parse(&canary_text).unwrap();
        let total = canary.get_i64("cases").unwrap_or(0);
        assert!(total >= 3);
        assert_eq!(canary.get_i64("accepted"), Some(total));
        assert_eq!(canary.get_i64("altered_rejected"), Some(total));
        assert_eq!(canary.get_i64("altered_exit_rejected"), Some(total));

        let mutate_opts = Options {
            limit: Some(8),
            strict: true,
            json: true,
            ..opts
        };
        let (mutate_ok, mutate_text) = cmd_mutate(&mutate_opts, "ops").unwrap();
        assert!(mutate_ok, "mutate failed: {mutate_text}");
        let report = crate::json::parse(&mutate_text).unwrap();
        assert!(report.get_i64("planned").unwrap_or(0) >= 1);
        assert!(report.get_i64("killed").unwrap_or(0) >= 1);
        assert_eq!(report.get_i64("survived"), Some(0));
        assert_eq!(report.get_i64("inconclusive"), Some(0));
        assert_eq!(report.get_bool("clean"), Some(true));
        assert_eq!(report.get_bool("passed"), Some(true));
        let mutations = report
            .get("mutations")
            .and_then(Json::as_array)
            .unwrap_or(&[]);
        assert!(
            mutations
                .iter()
                .any(|entry| entry.get_str("operator") == Some("equality flip"))
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn challenge_compares_without_rebasing_and_keep_appends_regressions() {
        if find_compiler().is_none() || find_in_path("node").is_none() {
            eprintln!("skipping: blood compiler or node not installed");
            return;
        }
        let dir = temp_dir("challenge");
        fs::create_dir_all(&dir).unwrap();
        let opts = Options::for_cwd(dir.to_str().unwrap());
        cmd_demo(&opts).unwrap();
        let cases_path = dir.join("blood/greet/cases/cases.jsonl");
        let initial_count = load_cases(&cases_path).unwrap().len();
        // The external cases file lives outside blood/, so challenge --keep
        // must ignore it when validating the pre-existing recording.
        let extra = dir.join("extra.jsonl");
        write(
            &extra,
            "{\"id\":\"external\",\"input\":\"wonder\",\"expected\":\"hello, wonder\"}\n",
        );
        let clean_opts = Options {
            cases_file: Some(extra.clone()),
            ..opts.clone()
        };
        let (passed, text) = cmd_challenge(&clean_opts, "greet").unwrap();
        assert!(passed, "challenge should pass on correct port: {text}");
        assert_eq!(load_cases(&cases_path).unwrap().len(), initial_count);

        let conditional_wrong_port = r#"namespace greet

pub fn port_greet(input: str) -> str {
    if input == "wonder" { "wrong" } else if input.is_empty() { "hello, " } else { "hello, $input" }
}

pub fn main() -> u8 needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let input = read_stdin()?
    std.sys.Stdio.write_out(port_greet(input))?
    0
}

priv fn read_stdin() -> str needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let buf = std.bytes.Bytes.new()
    while std.sys.Stdio.read_in(mut buf)? > 0 {}
    buf.to_str()?
}
"#;
        write(
            &dir.join("blood/greet/src/port.blood"),
            conditional_wrong_port,
        );
        let keep_opts = Options {
            cases_file: Some(extra),
            keep: true,
            shrink: true,
            budget: Some(16),
            json: true,
            ..opts.clone()
        };
        let (passed, text) = cmd_challenge(&keep_opts, "greet").unwrap();
        assert!(!passed, "wrong port must fail challenge");
        let parsed = crate::json::parse(&text).unwrap();
        assert_eq!(parsed.get_i64("checked"), Some(1));
        assert_eq!(parsed.get_i64("matched"), Some(0));
        assert_eq!(parsed.get_i64("failed"), Some(1));
        assert_eq!(parsed.get_i64("kept"), Some(1));
        assert_eq!(parsed.get_bool("provenance_updated"), Some(true));
        let failures = parsed
            .get("failures")
            .and_then(Json::as_array)
            .unwrap_or(&[]);
        let failure = failures.first().expect("one failure");
        assert_eq!(failure.get_str("input"), Some("wonder"));
        assert_eq!(failure.get_str("original_input"), Some("wonder"));
        assert!(failure.get_i64("shrink_trials").unwrap_or(0) >= 1);

        let updated = load_cases(&cases_path).unwrap();
        assert_eq!(updated.len(), initial_count + 1);
        let appended = updated
            .iter()
            .find(|case| case.id == "external")
            .expect("appended challenge case");
        assert_eq!(appended.source.as_deref(), Some("challenge"));
        let (paths, manifest) = load_unit(&dir, "greet").unwrap();
        assert!(
            check_integrity(&dir, &paths, &manifest, &updated).ok(),
            "challenge --keep should preserve valid provenance"
        );

        let always_wrong_port = r#"namespace greet

pub fn port_greet(input: str) -> str {
    "wrong"
}

pub fn main() -> u8 needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let input = read_stdin()?
    std.sys.Stdio.write_out(port_greet(input))?
    0
}

priv fn read_stdin() -> str needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let buf = std.bytes.Bytes.new()
    while std.sys.Stdio.read_in(mut buf)? > 0 {}
    buf.to_str()?
}
"#;
        write(&dir.join("blood/greet/src/port.blood"), always_wrong_port);
        let shrink_opts = Options {
            input: Some("hello world".to_string()),
            json: true,
            ..opts
        };
        let (passed, text) = cmd_shrink(&shrink_opts, "greet").unwrap();
        assert!(passed, "known mismatch should shrink: {text}");
        let shrunk = crate::json::parse(&text).unwrap();
        assert_eq!(shrunk.get_bool("mismatch"), Some(true));
        assert_eq!(shrunk.get_bool("improved"), Some(true));
        assert_eq!(shrunk.get_str("minimized_input"), Some(""));
        assert_eq!(shrunk.get_str("port_output"), Some("wrong"));
        assert!(shrunk.get_i64("trials").unwrap_or(0) >= 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn junit_render_escapes_and_marks_failures() {
        let report = GateReport {
            unit: "u<&>".to_string(),
            checks: vec![
                Check::pass("ok", "fine"),
                Check::fail("bad", "expected <x> & got \"y\""),
                Check::skip("maybe", "not applicable"),
            ],
            matched: 1,
            total: 1,
            compiler: None,
            original_cmd: None,
            differential_checked: 0,
            differential_matched: 0,
            differential_seed: None,
            recording_status: "ok".to_string(),
            receipt: None,
        };
        let xml = render_junit(&report);
        assert!(xml.starts_with("<?xml version=\"1.0\""));
        assert!(xml.contains("name=\"blood-anything:u&lt;&amp;&gt;\""));
        assert!(xml.contains("tests=\"3\" failures=\"1\" errors=\"0\" skipped=\"1\""));
        assert!(xml.contains("<failure message=\"gate check failed\">expected &lt;x&gt; &amp; got &quot;y&quot;</failure>"));
        assert!(xml.contains("<skipped message=\"not applicable\" />"));
    }

    #[test]
    fn report_junit_verifier_and_receipt_verifier_staleness() {
        let verifier_text = crate::extras::cmd_verifier(&Options {
            json: true,
            ..Options::default()
        });
        let verifier = crate::json::parse(&verifier_text).unwrap();
        let sha = verifier.get_str("verifier_sha256").unwrap_or("");
        assert_eq!(sha.len(), 64);
        assert!(sha.chars().all(|ch| ch.is_ascii_hexdigit()));
        assert_eq!(verifier.get_str("tool_version"), Some(VERSION));
        assert!(verifier.get("runtimes").is_some());
        if find_compiler().is_some() {
            let compiler = verifier.get("compiler").expect("compiler fingerprint");
            let compiler_sha = compiler.get_str("sha256").unwrap_or("");
            assert_eq!(compiler_sha.len(), 64);
        }
        if find_compiler().is_none() || find_in_path("node").is_none() {
            eprintln!("skipping: blood compiler or node not installed");
            return;
        }
        let dir = temp_dir("report-junit");
        fs::create_dir_all(&dir).unwrap();
        let opts = Options::for_cwd(dir.to_str().unwrap());
        cmd_demo(&opts).unwrap();
        let junit = dir.join("out/junit.xml");
        let report_opts = Options {
            junit: Some(junit.clone()),
            json: true,
            ..opts
        };
        let out = cmd_report(&report_opts, "greet").unwrap();
        let parsed = crate::json::parse(&out).unwrap();
        assert_eq!(parsed.get_str("verdict"), Some("PASS"));
        assert_eq!(
            parsed.get_str("junit"),
            Some(junit.display().to_string().as_str())
        );
        let xml = fs::read_to_string(&junit).unwrap();
        assert!(xml.contains("<testsuite name=\"blood-anything:greet\""));
        assert!(xml.contains("<testcase classname=\"blood-anything.greet\""));
        assert!(!xml.contains("<failure"));

        let (paths, _manifest) = load_unit(&dir, "greet").unwrap();
        let cases = load_cases(&paths.cases).unwrap();
        let (status, receipt) = crate::provenance::gate_receipt_status(&paths, &cases, VERSION);
        assert_eq!(status, "current");
        let mut receipt_json = receipt.expect("gate receipt").to_json();
        receipt_json.set("verifier_sha256", Json::string("0".repeat(64)));
        let receipt_path = receipt_dir(&paths).join("last-gate.json");
        write(
            &receipt_path,
            &format!("{}\n", receipt_json.to_pretty_string()),
        );
        let (stale, _) = crate::provenance::gate_receipt_status(&paths, &cases, VERSION);
        assert_eq!(stale, "stale");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn clean_and_load_unit_refuse_symlinks_escaping_unit() {
        let dir = temp_dir("symlinks");
        let victim = dir.join("victim");
        let victim_target = victim.join("target");
        fs::create_dir_all(&victim_target).unwrap();
        let secret = victim.join("secret.blood");
        fs::write(&secret, "pub fn x() {}\n").unwrap();

        let blood_root = dir.join("blood");
        fs::create_dir_all(&blood_root).unwrap();
        std::os::unix::fs::symlink(&victim, blood_root.join("linked")).unwrap();

        let opts = Options::for_cwd(&dir.display().to_string());
        assert!(load_unit(&dir, "linked").is_err());
        let cleaned = cmd_clean(&opts).unwrap();
        assert!(cleaned.contains("removed 0 target"));
        assert!(victim_target.is_dir());

        let (paths, _manifest) =
            crate::blood::scaffold_unit(&dir, "real", vec!["Console".to_string()], None, false)
                .unwrap();
        fs::remove_file(&paths.source).unwrap();
        std::os::unix::fs::symlink(&secret, &paths.source).unwrap();
        assert!(load_unit(&dir, "real").is_err());

        std::os::unix::fs::symlink(&victim_target, &paths.target).unwrap();
        let _ = cmd_clean(&opts).unwrap();
        assert!(victim_target.is_dir());

        // Exact GHSA-v87r-3h3v-922p regression: symlinked cases/ parent dir must be
        // rejected by record, bridge --force, obligations, and map without writing outside.
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let (demo_paths, _) =
            crate::blood::scaffold_unit(&dir, "demo", vec!["Console".to_string()], None, false)
                .unwrap();
        fs::remove_dir_all(demo_paths.dir.join("cases")).unwrap();
        std::os::unix::fs::symlink(&outside, demo_paths.dir.join("cases")).unwrap();
        let manual = dir.join("manual.jsonl");
        fs::write(
            &manual,
            "{\"id\":\"a\",\"input\":\"hi\",\"expected\":\"hi\"}\n",
        )
        .unwrap();
        let mut rec_opts = Options::for_cwd(&dir.display().to_string());
        rec_opts.cases_file = Some(manual);
        assert!(cmd_record(&rec_opts, "demo").is_err());
        assert!(!outside.join("cases.jsonl").exists());

        let mut bridge_opts = Options::for_cwd(&dir.display().to_string());
        bridge_opts.force = true;
        assert!(cmd_bridge(&bridge_opts, "demo").is_err());
        assert!(!outside.join(".gitkeep").exists());

        fs::write(
            outside.join("cases.jsonl"),
            "{\"id\":\"x\",\"input\":\"a\",\"expected\":\"a\"}\n",
        )
        .unwrap();
        let mut ob_opts = Options::for_cwd(&dir.display().to_string());
        ob_opts.check = true;
        let (ob_ok, ob_text) = crate::extras::cmd_obligations(&ob_opts).unwrap();
        assert!(!ob_ok);
        assert!(ob_text.contains("unsafe unit path") || ob_text.contains("symlink"));
        let map_out = cmd_map(&opts).unwrap();
        assert!(map_out.contains("demo: invalid manifest"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn end_to_end_python_cutover_enable_disable_bench_and_scorecard() {
        if crate::blood::find_compiler().is_none() || find_in_path("python3").is_none() {
            return;
        }
        let dir = temp_dir("cutover-e2e");
        fs::create_dir_all(&dir).unwrap();
        let py_file = dir.join("echo_mod.py");
        let py_orig = "def echo(x):\n    return x\n";
        fs::write(&py_file, py_orig).unwrap();

        let analysis = analyze_repo(&dir).unwrap();
        assert_eq!(analysis.plan[0].functions, vec!["echo"]);

        let mut bridge_opts = Options::for_cwd(&dir.display().to_string());
        bridge_opts.language = Some("python".to_string());
        bridge_opts.source_file = Some(PathBuf::from("echo_mod.py"));
        bridge_opts.function = Some("echo".to_string());
        bridge_opts.arity = Some(1);
        cmd_bridge(&bridge_opts, "echo-py").unwrap();

        let cases_in = dir.join("in.jsonl");
        fs::write(
            &cases_in,
            "{\"id\":\"a\",\"input\":\"{\\\"fn\\\":\\\"echo\\\",\\\"args\\\":[\\\"hello\\\"]}\"}\n\
             {\"id\":\"b\",\"input\":\"{\\\"fn\\\":\\\"echo\\\",\\\"args\\\":[42]}\"}\n",
        )
        .unwrap();
        let mut rec_opts = Options::for_cwd(&dir.display().to_string());
        rec_opts.cases_file = Some(cases_in);
        rec_opts.no_edge_cases = true;
        cmd_record(&rec_opts, "echo-py").unwrap();

        // Enable must refuse before gate passes.
        let opts = Options::for_cwd(&dir.display().to_string());
        assert!(crate::cutover::cmd_enable(&opts, "echo-py").is_err());

        let (passed, _) = cmd_gate(&opts, "echo-py").unwrap();
        assert!(passed);

        let mut bench_opts = Options::for_cwd(&dir.display().to_string());
        bench_opts.iterations = Some(2);
        cmd_bench(&bench_opts, "echo-py").unwrap();

        let enable_out = crate::cutover::cmd_enable(&opts, "echo-py").unwrap();
        assert!(enable_out.contains("Enabled Blood port 'echo-py'"));
        assert!(
            fs::read_to_string(&py_file)
                .unwrap()
                .contains("blood-anything:begin echo-py")
        );

        // Execute live Python caller against the rewired module (calling compiled Blood binary).
        let py_bin = find_in_path("python3").unwrap();
        let live = run_program(
            &py_bin,
            &[
                "-c".to_string(),
                "import echo_mod; assert echo_mod.echo('hello') == 'hello'; assert echo_mod.echo(42) == 42; print(getattr(echo_mod.echo, '__blood_unit__', ''))".to_string(),
            ],
            &dir,
            b"",
        )
        .unwrap();
        assert!(
            live.success,
            "live python call failed: {}",
            live.diagnostic()
        );
        assert_eq!(live.stdout_str().trim(), "echo-py");

        let report_out = cmd_report(&opts, "echo-py").unwrap();
        assert!(report_out.contains("card.svg"));
        let svg = fs::read_to_string(dir.join("blood/echo-py/card.svg")).unwrap();
        assert!(svg.contains("<svg"));
        assert!(svg.contains("PASS"));
        assert!(svg.contains("0 unsafe"));

        let next_out = crate::scorecard::cmd_next(&opts, Some("echo-py")).unwrap();
        assert!(next_out.contains("report echo-py"));

        let disable_out = crate::cutover::cmd_disable(&opts, "echo-py").unwrap();
        assert!(disable_out.contains("restored original"));
        assert_eq!(fs::read_to_string(&py_file).unwrap(), py_orig);

        let mut setup_opts = Options::for_cwd(&dir.display().to_string());
        setup_opts.write = true;
        setup_opts.skill = true;
        cmd_setup(&setup_opts).unwrap();
        assert!(dir.join(".mcp.json").is_file());
        assert!(dir.join(".agents/skills/blood-anything/SKILL.md").is_file());

        let _ = fs::remove_dir_all(&dir);
    }
}
