use crate::analyze::{analyze_repo, format_analysis_human};
use crate::blood::{
    BuildResult, UnitManifest, UnitPaths, balanced_delimiters, build_unit, compiler_missing_error,
    detect_tests, ensure_built, find_compiler, load_unit, run_check, run_tests, scaffold_unit,
    source_has_unsafe, unit_dir,
};
use crate::cases::{
    Case, edge_cases, generate_held_out, generate_inputs, load_cases, merge_cases,
    validate_recorded, write_cases,
};
use crate::cli::{Options, VERSION};
use crate::diagnostics::{MismatchSignature, classify_mismatch, find_hardcoded_outputs};
use crate::fs_util::find_in_path;
use crate::fs_util::tool_version;
use crate::fs_util::write_file_atomic;
use crate::json::Json;
use crate::process::{run_program, run_shell};
use crate::provenance::{
    GateReceipt, cases_digest, check_integrity, now_epoch_secs, receipt_dir, write_gate_receipt,
    write_recording_meta,
};
use crate::sha256::sha256_hex;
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
    let (paths, manifest) =
        scaffold_unit(&opts.cwd, raw_unit, effects, opts.cmd.clone(), opts.force)?;
    let _ = crate::audit::append_event(
        &opts.cwd,
        "bridge",
        Some(&manifest.unit),
        "ok",
        &format!("scaffolded package {}", manifest.package),
    );
    if opts.json {
        Ok(Json::object(vec![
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
        ])
        .to_compact_string())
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

pub fn cmd_record(opts: &Options, raw_unit: &str) -> Result<String, String> {
    let (paths, mut manifest) = load_unit(&opts.cwd, raw_unit)?;
    if opts.cases_file.is_none() && opts.cmd.is_none() {
        return Err(format!(
            "record requires --cases <file> or --cmd '<original command>' for '{}' (with --cmd alone it records a built-in edge-case suite)",
            manifest.unit
        ));
    }
    let mut cases = match &opts.cases_file {
        Some(cases_file) => load_cases(cases_file)?,
        None => Vec::new(),
    };

    let used_oracle = opts.cmd.is_some();
    let mut edge_added = 0usize;
    if used_oracle && !opts.no_edge_cases {
        for case in &mut cases {
            if case.source.is_none() {
                case.source = Some("input".to_string());
            }
        }
        edge_added = merge_cases(&mut cases, edge_cases());
    }
    if let Some(command) = &opts.cmd {
        for case in &mut cases {
            let captured = run_shell(command, &case.args, &opts.cwd, case.input.as_bytes())
                .map_err(|err| {
                    format!(
                        "failed to run original command for case '{}': {err}",
                        case.id
                    )
                })?;
            case.expected = Some(captured.stdout_str());
            case.exit_code = Some(captured.exit_code());
        }
        manifest.with_original_cmd(Some(command.clone()));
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
    // Wrap very large outputs? No, store exact output. Reject pathological sizes
    // only when the recorded case makes the JSONL impossible to keep safe.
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
        Ok(Json::object(vec![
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
            ("cases_sha256", Json::string(&meta.cases_sha256)),
            ("source_sha256", Json::string(&meta.source_sha256)),
            (
                "original_cmd",
                Json::opt_string(manifest.original_cmd.as_deref()),
            ),
        ])
        .to_compact_string())
    } else {
        let note = if used_oracle {
            " (expected outputs captured from the original command)"
        } else {
            " (expected outputs taken from the cases file)"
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

fn replay_cases(binary: &Path, cwd: &Path, cases: &[Case]) -> Result<ReplayReport, String> {
    let mut outcomes = Vec::with_capacity(cases.len());
    let mut matched = 0usize;
    for case in cases {
        let expected = case.expected_output()?.to_string();
        let expected_exit = case.expected_exit_code();
        let captured = run_program(binary, &case.args, cwd, case.input.as_bytes())
            .map_err(|err| format!("failed to run port binary for case '{}': {err}", case.id))?;
        let got_exit = captured.exit_code();
        let got = captured.stdout_str();
        let output_match = captured.stdout == expected.as_bytes();
        let exit_match = got_exit == expected_exit;
        let passed = output_match && exit_match;
        if passed {
            matched += 1;
        }
        let signature = if passed {
            None
        } else {
            Some(classify_mismatch(&expected, &got, expected_exit, got_exit))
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
    let report = replay_cases(&binary, &opts.cwd, &cases)?;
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
) -> Result<(usize, usize, Option<String>), String> {
    let seeds: Vec<String> = cases.iter().map(|case| case.input.clone()).collect();
    let inputs = generate_held_out(&seeds, count, seed);
    let mut matched = 0usize;
    let mut first_failure: Option<String> = None;
    for (idx, input) in inputs.iter().enumerate() {
        let case_args = &cases[idx % cases.len()].args;
        let original = run_shell(command, case_args, cwd, input.as_bytes())
            .map_err(|err| format!("failed to run original command: {err}"))?;
        let port = run_program(binary, case_args, cwd, input.as_bytes())
            .map_err(|err| format!("failed to run port binary: {err}"))?;
        let same_output = original.stdout == port.stdout;
        let same_exit = original.exit_code() == port.exit_code();
        if same_output && same_exit {
            matched += 1;
        } else if first_failure.is_none() {
            let signature = classify_mismatch(
                &original.stdout_str(),
                &port.stdout_str(),
                original.exit_code(),
                port.exit_code(),
            );
            let location = signature
                .first_diff
                .as_ref()
                .map(|diff| format!(" at line {} col {}", diff.line, diff.column))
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
    let mut checks = Vec::new();
    checks.push(Check::pass(
        "manifest",
        format!("blood-anything.json (schema {})", manifest.schema),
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
    if build_ok && cases_ok {
        match replay_cases(&paths.binary, &opts.cwd, &recorded) {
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

    let command = opts.cmd.clone().or_else(|| manifest.original_cmd.clone());
    let mut differential_checked = 0usize;
    let mut differential_matched = 0usize;
    let mut differential_seed: Option<u64> = None;
    if let Some(command) = &command {
        if build_ok && cases_ok {
            let count = opts.iterations.unwrap_or(16).min(1000);
            let seed = opts.seed.unwrap_or(0x00b1_00d5_eed0_0001);
            differential_seed = Some(seed);
            match differential_check(command, &opts.cwd, &paths.binary, &recorded, count, seed) {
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
            "no original_cmd recorded (record --cmd enables held-out checks)",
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
    let command = opts
        .cmd
        .clone()
        .or_else(|| manifest.original_cmd.clone())
        .ok_or_else(|| {
            format!(
                "shadow requires an original command for '{}'; run `blood-anything record {} --cmd '<command>'` or pass --cmd",
                manifest.unit, manifest.unit
            )
        })?;
    let cases = load_cases(&paths.cases)?;
    validate_recorded(&cases)?;
    let binary = ensure_built(&paths, &manifest)?;

    let mut outcomes = Vec::new();
    let mut matched = 0usize;
    for case in &cases {
        let original = run_shell(&command, &case.args, &opts.cwd, case.input.as_bytes())?;
        let port = run_program(&binary, &case.args, &opts.cwd, case.input.as_bytes())?;
        let passed = original.stdout == port.stdout && original.exit_code() == port.exit_code();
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
            let signature = classify_mismatch(
                &original.stdout_str(),
                &port.stdout_str(),
                original.exit_code(),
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
        "# Shadow comparison — {}\n\n- Verdict: **{}**\n- Original command: `{}`\n- Matched: {}/{}\n\n",
        manifest.unit,
        if passed { "PASS" } else { "FAIL" },
        command,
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
    let command = opts
        .cmd
        .clone()
        .or_else(|| manifest.original_cmd.clone())
        .ok_or_else(|| {
            format!(
                "fuzz requires an original command for '{}'; run `blood-anything record {} --cmd '<command>'` or pass --cmd",
                manifest.unit, manifest.unit
            )
        })?;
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
    let seeds: Vec<String> = cases.iter().map(|case| case.input.clone()).collect();
    let inputs = generate_inputs(&seeds, count, seed);

    let mut failures = Vec::new();
    let mut regression_cases: Vec<Case> = Vec::new();
    let mut matched = 0usize;
    for (idx, input) in inputs.iter().enumerate() {
        let case_args = &cases[idx % cases.len()].args;
        let original = run_shell(&command, case_args, &opts.cwd, input.as_bytes())?;
        let port = run_program(&binary, case_args, &opts.cwd, input.as_bytes())?;
        let same_output = original.stdout == port.stdout;
        let same_exit = original.exit_code() == port.exit_code();
        if same_output && same_exit {
            matched += 1;
        } else {
            let signature = classify_mismatch(
                &original.stdout_str(),
                &port.stdout_str(),
                original.exit_code(),
                port.exit_code(),
            );
            let mut entries = vec![
                ("index", Json::Int(i64::try_from(idx).unwrap_or(i64::MAX))),
                ("input", Json::string(input)),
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
                regression_cases.push(Case {
                    id: format!("fuzz-{seed}-{idx}"),
                    input: input.clone(),
                    args: case_args.clone(),
                    expected: Some(original.stdout_str()),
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
    let iterations = opts.iterations.unwrap_or(20).min(1000);
    let total_runs = cases.len().saturating_mul(iterations);

    let port_duration = time_runs(&binary, &opts.cwd, &cases, iterations, false)?;
    let command = opts.cmd.clone().or_else(|| manifest.original_cmd.clone());
    let original_duration = match &command {
        Some(command) => Some(time_runs(
            Path::new(command),
            &opts.cwd,
            &cases,
            iterations,
            true,
        )?),
        None => None,
    };

    let port_total_ms = port_duration.as_secs_f64() * 1000.0;
    let port_mean_ms = port_total_ms / f64_from_usize(total_runs);
    let cases_per_sec = if port_duration.as_secs_f64() > 0.0 {
        f64_from_usize(total_runs) / port_duration.as_secs_f64()
    } else {
        0.0
    };
    let original_total_ms = original_duration.map(|d| d.as_secs_f64() * 1000.0);
    let original_mean_ms = original_total_ms.map(|total| total / f64_from_usize(total_runs));
    let speedup = match (original_duration, port_duration) {
        (Some(original), port) if port.as_secs_f64() > 0.0 => {
            Some(original.as_secs_f64() / port.as_secs_f64())
        }
        _ => None,
    };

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
            ("port_total_ms", Json::Float(port_total_ms)),
            ("port_mean_ms", Json::Float(port_mean_ms)),
            ("port_cases_per_sec", Json::Float(cases_per_sec)),
        ];
        if let Some(total) = original_total_ms {
            entries.push(("original_total_ms", Json::Float(total)));
        }
        if let Some(mean) = original_mean_ms {
            entries.push(("original_mean_ms", Json::Float(mean)));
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
        "bench '{}': {total_runs} runs ({iterations} x {} cases)\n  port: {:.3} ms total, {:.3} ms/run, {:.1} runs/s\n",
        manifest.unit,
        cases.len(),
        port_total_ms,
        port_mean_ms,
        cases_per_sec
    );
    if let (Some(total), Some(mean)) = (original_total_ms, original_mean_ms) {
        out.push_str(&format!(
            "  original: {total:.3} ms total, {mean:.3} ms/run\n"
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

fn time_runs(
    target: &Path,
    cwd: &Path,
    cases: &[Case],
    iterations: usize,
    shell_command: bool,
) -> Result<Duration, String> {
    let target_string = target.to_string_lossy().into_owned();
    let mut total = Duration::ZERO;
    for _ in 0..iterations {
        for case in cases {
            let start = Instant::now();
            let _ = if shell_command {
                run_shell(&target_string, &case.args, cwd, case.input.as_bytes())?
            } else {
                run_program(target, &case.args, cwd, case.input.as_bytes())?
            };
            total += start.elapsed();
        }
    }
    Ok(total)
}

pub fn cmd_report(opts: &Options, raw_unit: &str) -> Result<String, String> {
    let report = run_gate(opts, raw_unit)?;
    let path = unit_dir(&opts.cwd, &report.unit).join("REPORT.md");
    let mut markdown = format!(
        "# Blood Port Report — {}\n\nVerdict: **{}**\n\n- Compiler: {}\n- Cases: {}/{}\n- Original command: {}\n- Generated by: blood-anything {VERSION}\n\n## Checks\n\n| Check | Status | Detail |\n| --- | --- | --- |\n",
        report.unit,
        report.verdict(),
        report.compiler.as_deref().unwrap_or("missing"),
        report.matched,
        report.total,
        report
            .original_cmd
            .as_deref()
            .map(|cmd| format!("`{cmd}`"))
            .unwrap_or_else(|| "(none)".to_string())
    );
    for check in &report.checks {
        let detail = check.detail.replace('|', "\\|").replace('\n', " ");
        markdown.push_str(&format!(
            "| {} | {} | {} |\n",
            check.name,
            check.status.label(),
            detail
        ));
    }
    markdown.push_str(
        "\nRe-run `blood-anything gate <unit>` after changing the port or the recording.\n",
    );
    write_file_atomic(&path, &markdown)?;
    if opts.json {
        Ok(Json::object(vec![
            ("schema", Json::Int(1)),
            ("unit", Json::string(&report.unit)),
            ("verdict", Json::string(report.verdict())),
            ("passed", Json::Bool(report.passed())),
            ("path", Json::string(path.display().to_string())),
        ])
        .to_compact_string())
    } else {
        Ok(format!(
            "Wrote report for '{}' ({}) -> {}",
            report.unit,
            report.verdict(),
            path.display()
        ))
    }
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
    let dist = paths.dir.join("dist").join(&manifest.unit);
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
    let mut names = Vec::new();
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            if entry.path().is_dir()
                && let Some(name) = entry.file_name().to_str()
            {
                names.push(name.to_string());
            }
        }
    }
    names.sort();

    let mut units_json = Vec::new();
    let mut human_lines = Vec::new();
    for name in &names {
        let dir = root.join(name);
        match UnitManifest::load(&dir) {
            Ok(manifest) => {
                let paths = UnitPaths::new(&opts.cwd, name, &manifest);
                let cases = load_cases(&paths.cases).map(|c| c.len()).unwrap_or(0);
                let built = paths.binary.is_file();
                let source_exists = paths.source.is_file();
                let status = if source_exists {
                    "ready"
                } else {
                    "missing-source"
                };
                let mut parts = vec![format!("{cases} cases")];
                if built {
                    parts.push("built".to_string());
                }
                if manifest.original_cmd.is_some() {
                    parts.push("original cmd recorded".to_string());
                }
                human_lines.push(format!("  - {name}: {status} ({})", parts.join(", ")));
                units_json.push(Json::object(vec![
                    ("unit", Json::string(name)),
                    ("status", Json::string(status)),
                    ("package", Json::string(&manifest.package)),
                    ("entry", Json::string(&manifest.entry)),
                    ("cases", Json::Int(i64::try_from(cases).unwrap_or(i64::MAX))),
                    ("built", Json::Bool(built)),
                    ("source_exists", Json::Bool(source_exists)),
                    (
                        "original_cmd",
                        Json::opt_string(manifest.original_cmd.as_deref()),
                    ),
                ]));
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
    if opts.write {
        let path = opts.cwd.join(".mcp.json");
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
        Ok(Json::object(entries).to_compact_string())
    } else {
        let mut out = String::new();
        if let Some(path) = &written_path {
            out.push_str(&format!("Wrote MCP server config -> {}\n", path.display()));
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
    let mut removed_targets = 0usize;
    let mut removed_caches = 0usize;
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            let unit_path = entry.path();
            if !unit_path.is_dir() {
                continue;
            }
            let target = unit_path.join("target");
            if target.exists() {
                fs::remove_dir_all(&target)
                    .map_err(|err| format!("failed to remove {}: {err}", target.display()))?;
                removed_targets += 1;
            }
            let cache = unit_path.join(".blood");
            if cache.exists() {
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
        let package = cmd_package(&opts, "greet").unwrap();
        assert!(package.contains("Packaged 'greet'"));
        assert!(dir.join("blood/greet/dist/greet/bin/greet").exists());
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
}
