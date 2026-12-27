//! Guided `next` workflow engine, persistent `blood/RULES.md`, PR `card.svg`
//! scorecards, and benchmark receipts.

use crate::blood::{
    UnitManifest, UnitPaths, balanced_delimiters, binary_is_current, load_unit, source_has_unsafe,
    validate_unit_paths,
};
use crate::cases::{Case, load_cases};
use crate::cli::{Options, VERSION};
use crate::cutover::load_cutover_state;
use crate::diagnostics::find_hardcoded_outputs;
use crate::fs_util::{is_symlink, write_file_atomic};
use crate::json::{self, Json};
use crate::provenance::{cases_digest, check_integrity, gate_receipt_status, receipt_dir};
use crate::sha256::sha256_hex;
use crate::workflow::{GateReport, RULES_TEXT};
use std::fs;
use std::path::{Path, PathBuf};

const BENCH_RECEIPT_FILE: &str = "last-bench.json";
const RULES_FILE: &str = "RULES.md";

#[derive(Debug, Clone)]
pub struct BenchReceipt {
    pub unit: String,
    pub source_sha256: String,
    pub cases_sha256: String,
    pub iterations: usize,
    pub port_median_ms: f64,
    pub port_p95_ms: f64,
    pub original_median_ms: Option<f64>,
    pub original_p95_ms: Option<f64>,
    pub speedup: Option<f64>,
    pub created_at: u64,
}

impl BenchReceipt {
    pub fn to_json(&self) -> Json {
        let mut entries = vec![
            ("schema", Json::Int(1)),
            ("unit", Json::string(&self.unit)),
            ("source_sha256", Json::string(&self.source_sha256)),
            ("cases_sha256", Json::string(&self.cases_sha256)),
            (
                "iterations",
                Json::Int(i64::try_from(self.iterations).unwrap_or(i64::MAX)),
            ),
            ("port_median_ms", Json::Float(self.port_median_ms)),
            ("port_p95_ms", Json::Float(self.port_p95_ms)),
            (
                "created_at",
                Json::Int(i64::try_from(self.created_at).unwrap_or(i64::MAX)),
            ),
        ];
        if let Some(val) = self.original_median_ms {
            entries.push(("original_median_ms", Json::Float(val)));
        }
        if let Some(val) = self.original_p95_ms {
            entries.push(("original_p95_ms", Json::Float(val)));
        }
        if let Some(val) = self.speedup {
            entries.push(("speedup", Json::Float(val)));
        }
        Json::object(entries)
    }

    pub fn from_json(value: &Json) -> Option<Self> {
        Some(Self {
            unit: value.get_str("unit")?.to_string(),
            source_sha256: value.get_str("source_sha256").unwrap_or("").to_string(),
            cases_sha256: value.get_str("cases_sha256").unwrap_or("").to_string(),
            iterations: value
                .get("iterations")
                .and_then(Json::as_i64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0),
            port_median_ms: value
                .get("port_median_ms")
                .and_then(Json::as_f64)
                .unwrap_or(0.0),
            port_p95_ms: value
                .get("port_p95_ms")
                .and_then(Json::as_f64)
                .unwrap_or(0.0),
            original_median_ms: value.get("original_median_ms").and_then(Json::as_f64),
            original_p95_ms: value.get("original_p95_ms").and_then(Json::as_f64),
            speedup: value.get("speedup").and_then(Json::as_f64),
            created_at: value
                .get("created_at")
                .and_then(Json::as_i64)
                .and_then(|v| u64::try_from(v).ok())
                .unwrap_or(0),
        })
    }
}

pub fn write_bench_receipt(paths: &UnitPaths, receipt: &BenchReceipt) -> Result<(), String> {
    let path = receipt_dir(paths).join(BENCH_RECEIPT_FILE);
    write_file_atomic(
        &path,
        &format!("{}\n", receipt.to_json().to_pretty_string()),
    )
}

pub fn load_current_bench_receipt(paths: &UnitPaths, cases: &[Case]) -> Option<BenchReceipt> {
    let path = receipt_dir(paths).join(BENCH_RECEIPT_FILE);
    let text = fs::read_to_string(path).ok()?;
    let value = json::parse(&text).ok()?;
    let receipt = BenchReceipt::from_json(&value)?;
    let source_sha = fs::read(&paths.source)
        .map(|bytes| sha256_hex(&bytes))
        .unwrap_or_default();
    let digest = cases_digest(cases);
    if receipt.source_sha256 == source_sha && receipt.cases_sha256 == digest {
        Some(receipt)
    } else {
        None
    }
}

#[derive(Debug, Clone)]
pub struct MutateSummary {
    pub planned: usize,
    pub killed: usize,
    pub survived: usize,
}

pub fn load_mutate_summary(paths: &UnitPaths) -> Option<MutateSummary> {
    let path = receipt_dir(paths).join("last-mutate.json");
    let text = fs::read_to_string(path).ok()?;
    let value = json::parse(&text).ok()?;
    let planned = value
        .get("planned")
        .and_then(Json::as_i64)
        .and_then(|v| usize::try_from(v).ok())?;
    let killed = value
        .get("killed")
        .and_then(Json::as_i64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0);
    let survived = value
        .get("survived")
        .and_then(Json::as_i64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0);
    Some(MutateSummary {
        planned,
        killed,
        survived,
    })
}

fn svg_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Render a standalone, zero-dependency SVG scorecard for pull requests and READMEs.
pub fn render_scorecard_svg(
    report: &GateReport,
    paths: &UnitPaths,
    manifest: &UnitManifest,
    cases: &[Case],
) -> String {
    let passed = report.passed();
    let verdict = report.verdict();
    let badge_fill = if passed { "#15803d" } else { "#c41224" };
    let accent = if passed { "#22c55e" } else { "#ef4444" };

    let bench = load_current_bench_receipt(paths, cases);
    let speedup_label = match bench.as_ref().and_then(|b| b.speedup) {
        Some(speedup) => format!("{speedup:.2}x"),
        None => match bench.as_ref() {
            Some(b) => format!("{:.2} ms", b.port_median_ms),
            None => "not benched".to_string(),
        },
    };

    let mutate = load_mutate_summary(paths);
    let mutate_label = match mutate {
        Some(m) if m.planned > 0 => format!("{}/{} killed", m.killed, m.planned),
        Some(_) => "0 mutants".to_string(),
        None => "not run".to_string(),
    };

    let no_unsafe_ok = report
        .checks
        .iter()
        .find(|c| c.name == "no_unsafe")
        .is_some_and(|c| c.status == crate::workflow::CheckStatus::Pass);
    let safety_label = if no_unsafe_ok { "0 unsafe" } else { "flagged" };

    let cutover = load_cutover_state(paths);
    let cutover_label = if cutover.as_ref().is_some_and(|c| c.enabled) {
        "enabled"
    } else if passed {
        "ready"
    } else {
        "blocked"
    };
    let protocol_label = if manifest.is_function_mode() {
        "json-function"
    } else {
        "stdio"
    };
    let compiler_label = report
        .compiler
        .as_deref()
        .unwrap_or("compiler missing")
        .chars()
        .take(44)
        .collect::<String>();

    let unit_esc = svg_escape(&report.unit);
    let cases_val = format!("{}/{}", report.matched, report.total);
    let speedup_esc = svg_escape(&speedup_label);
    let mutate_esc = svg_escape(&mutate_label);
    let footer = svg_escape(&format!(
        "{compiler_label}  ·  protocol: {protocol_label}  ·  cutover: {cutover_label}  ·  blood-anything v{VERSION}"
    ));

    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="720" height="212" viewBox="0 0 720 212" role="img" aria-label="blood-anything scorecard for {unit_esc}: {verdict}">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0d0e12"/>
      <stop offset="100%" stop-color="#171923"/>
    </linearGradient>
  </defs>
  <rect width="720" height="212" rx="14" fill="url(#bg)" stroke="#272a36" stroke-width="1.5"/>
  <rect x="0" y="0" width="720" height="4" rx="2" fill="#c41224"/>
  <text x="28" y="42" fill="#9ca3af" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12" letter-spacing="1.5">BLOOD-ANYTHING VERIFIED PORT</text>
  <text x="28" y="72" fill="#f9fafb" font-family="system-ui,-apple-system,Segoe UI,sans-serif" font-size="24" font-weight="700">{unit_esc}</text>
  <rect x="596" y="34" width="96" height="32" rx="16" fill="{badge_fill}"/>
  <circle cx="614" cy="50" r="4.5" fill="{accent}"/>
  <text x="652" y="55" text-anchor="middle" fill="#ffffff" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="13" font-weight="700">{verdict}</text>

  <g font-family="ui-monospace,SFMono-Regular,Menlo,monospace">
    <rect x="28" y="94" width="154" height="68" rx="8" fill="#13151d" stroke="#262936"/>
    <text x="42" y="116" fill="#9ca3af" font-size="11">CASES MATCHED</text>
    <text x="42" y="144" fill="#f9fafb" font-size="20" font-weight="700">{cases_val}</text>

    <rect x="198" y="94" width="154" height="68" rx="8" fill="#13151d" stroke="#262936"/>
    <text x="212" y="116" fill="#9ca3af" font-size="11">SPEEDUP</text>
    <text x="212" y="144" fill="#f9fafb" font-size="18" font-weight="700">{speedup_esc}</text>

    <rect x="368" y="94" width="154" height="68" rx="8" fill="#13151d" stroke="#262936"/>
    <text x="382" y="116" fill="#9ca3af" font-size="11">MUTATION</text>
    <text x="382" y="144" fill="#f9fafb" font-size="16" font-weight="700">{mutate_esc}</text>

    <rect x="538" y="94" width="154" height="68" rx="8" fill="#13151d" stroke="#262936"/>
    <text x="552" y="116" fill="#9ca3af" font-size="11">SAFETY</text>
    <text x="552" y="144" fill="{accent}" font-size="18" font-weight="700">{safety_label}</text>
  </g>

  <text x="28" y="190" fill="#6b7280" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11">{footer}</text>
</svg>
"##
    )
}

pub fn rules_path(cwd: &Path) -> PathBuf {
    cwd.join("blood").join(RULES_FILE)
}

pub fn load_project_rules(cwd: &Path) -> Result<Vec<String>, String> {
    let blood_dir = cwd.join("blood");
    if is_symlink(&blood_dir) {
        return Err(format!(
            "refusing to read rules from symlinked directory {}",
            blood_dir.display()
        ));
    }
    let path = rules_path(cwd);
    if is_symlink(&path) {
        return Err(format!(
            "refusing to read symlinked rules file {}",
            path.display()
        ));
    }
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let mut rules = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(item) = trimmed.strip_prefix("- ") {
            let clean = item.trim();
            if !clean.is_empty() {
                rules.push(clean.to_string());
            }
        }
    }
    Ok(rules)
}

pub fn add_project_rule(
    cwd: &Path,
    raw_rule: &str,
) -> Result<(PathBuf, Vec<String>, bool), String> {
    let rule: String = raw_rule
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let rule = rule.trim().to_string();
    if rule.is_empty() {
        return Err("rule text cannot be empty".to_string());
    }
    let mut rules = load_project_rules(cwd)?;
    let added = if rules.iter().any(|existing| existing == &rule) {
        false
    } else {
        rules.push(rule.clone());
        true
    };
    let path = rules_path(cwd);
    let mut body = String::from(
        "# Blood Port Project Rules\n\n\
         Behavioral invariants learned during migration. Keep every rule true across ports:\n\n",
    );
    for item in &rules {
        body.push_str(&format!("- {item}\n"));
    }
    write_file_atomic(&path, &body)?;
    if added {
        let _ = crate::audit::append_event(cwd, "rules", None, "ok", &rule);
    }
    Ok((path, rules, added))
}

pub fn cmd_rules(opts: &Options, positionals: &[String]) -> Result<String, String> {
    if let Some(sub) = positionals.first().map(String::as_str) {
        if sub == "add" {
            let rule = positionals[1..].join(" ");
            if rule.trim().is_empty() {
                return Err("usage: blood-anything rules add \"<rule>\"".to_string());
            }
            let (path, rules, added) = add_project_rule(&opts.cwd, &rule)?;
            if opts.json {
                return Ok(Json::object(vec![
                    ("schema", Json::Int(1)),
                    ("path", Json::string(path.display().to_string())),
                    ("added", Json::Bool(added)),
                    (
                        "project_rules",
                        Json::Array(rules.into_iter().map(Json::Str).collect()),
                    ),
                ])
                .to_compact_string());
            }
            return Ok(if added {
                format!("Added rule to {} ({} total).", path.display(), rules.len())
            } else {
                format!("Rule already present in {}.", path.display())
            });
        }
        return Err(format!(
            "unknown rules subcommand '{sub}' (use `blood-anything rules` or `blood-anything rules add \"<rule>\"`)"
        ));
    }

    let project_rules = load_project_rules(&opts.cwd)?;
    if opts.json {
        return Ok(Json::object(vec![
            ("schema", Json::Int(1)),
            ("builtin", Json::string(RULES_TEXT)),
            (
                "project_rules",
                Json::Array(project_rules.into_iter().map(Json::Str).collect()),
            ),
            (
                "rules_file",
                Json::string(rules_path(&opts.cwd).display().to_string()),
            ),
        ])
        .to_compact_string());
    }
    let mut out = String::from(RULES_TEXT);
    if !project_rules.is_empty() {
        out.push_str("\nProject rules (blood/RULES.md):\n");
        for (idx, rule) in project_rules.iter().enumerate() {
            out.push_str(&format!("  {}. {rule}\n", idx + 1));
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct NextAction {
    unit: Option<String>,
    step: &'static str,
    command: String,
    reason: String,
    ready_for_cutover: bool,
    enabled: bool,
}

fn evaluate_unit_next(cwd: &Path, unit_name: &str) -> NextAction {
    let (paths, manifest) = match load_unit(cwd, unit_name) {
        Ok(loaded) => loaded,
        Err(err) => {
            return NextAction {
                unit: Some(unit_name.to_string()),
                step: "bridge",
                command: format!("blood-anything bridge {unit_name}"),
                reason: err,
                ready_for_cutover: false,
                enabled: false,
            };
        }
    };

    let source = fs::read_to_string(&paths.source).unwrap_or_default();
    if source.trim().is_empty() {
        return NextAction {
            unit: Some(manifest.unit),
            step: "port",
            command: format!("$EDITOR {}", paths.source.display()),
            reason: "port source file is missing or empty".to_string(),
            ready_for_cutover: false,
            enabled: false,
        };
    }
    if let Some(line) = source_has_unsafe(&source) {
        return NextAction {
            unit: Some(manifest.unit),
            step: "fix-unsafe",
            command: format!("$EDITOR {}:{}", paths.source.display(), line),
            reason: format!("remove `unsafe` keyword at line {line}"),
            ready_for_cutover: false,
            enabled: false,
        };
    }
    if !balanced_delimiters(&source) {
        return NextAction {
            unit: Some(manifest.unit),
            step: "fix-syntax",
            command: format!("$EDITOR {}", paths.source.display()),
            reason: "port source contains unbalanced delimiters".to_string(),
            ready_for_cutover: false,
            enabled: false,
        };
    }

    let cases = load_cases(&paths.cases).unwrap_or_default();
    if cases.is_empty() || cases.iter().any(|c| c.expected.is_none()) {
        let cmd = if manifest.is_function_mode() || manifest.original_cmd.is_some() {
            format!("blood-anything record {}", manifest.unit)
        } else {
            format!(
                "blood-anything record {} --cmd '<original command>'",
                manifest.unit
            )
        };
        return NextAction {
            unit: Some(manifest.unit),
            step: "record",
            command: cmd,
            reason: "no complete baseline cases recorded yet".to_string(),
            ready_for_cutover: false,
            enabled: false,
        };
    }

    let integrity = check_integrity(cwd, &paths, &manifest, &cases);
    if !integrity.ok() {
        return NextAction {
            unit: Some(manifest.unit.clone()),
            step: "record",
            command: format!("blood-anything record {}", manifest.unit),
            reason: format!(
                "recording is {}: {}",
                integrity.status.as_str(),
                integrity.detail
            ),
            ready_for_cutover: false,
            enabled: false,
        };
    }

    let expected_outputs: Vec<String> = cases
        .iter()
        .filter_map(|case| case.expected.clone())
        .collect();
    let hardcoded = find_hardcoded_outputs(&source, &expected_outputs);
    if hardcoded.offending() {
        return NextAction {
            unit: Some(manifest.unit),
            step: "fix-literals",
            command: format!("$EDITOR {}", paths.source.display()),
            reason: hardcoded.detail(),
            ready_for_cutover: false,
            enabled: false,
        };
    }

    let (gate_status, gate_receipt) = gate_receipt_status(&paths, &cases, VERSION);
    let gate_ok = gate_status == "current" && gate_receipt.as_ref().is_some_and(|r| r.passed);
    if !gate_ok {
        if !binary_is_current(&paths, &manifest) {
            return NextAction {
                command: format!("blood-anything build {}", manifest.unit),
                unit: Some(manifest.unit),
                step: "build",
                reason: "compiled Blood binary is missing or older than source/manifest"
                    .to_string(),
                ready_for_cutover: false,
                enabled: false,
            };
        }

        let diff_passed = fs::read_to_string(receipt_dir(&paths).join("last-diff.json"))
            .ok()
            .and_then(|text| json::parse(&text).ok())
            .is_some_and(|val| {
                val.get_bool("passed") == Some(true)
                    && val.get_str("source_sha256") == Some(sha256_hex(source.as_bytes()).as_str())
                    && val.get_str("cases_sha256") == Some(cases_digest(&cases).as_str())
            });
        if !diff_passed {
            return NextAction {
                command: format!("blood-anything diff {}", manifest.unit),
                unit: Some(manifest.unit),
                step: "diff",
                reason: "no current passing diff receipt for this source and case set".to_string(),
                ready_for_cutover: false,
                enabled: false,
            };
        }

        return NextAction {
            command: format!("blood-anything gate {}", manifest.unit),
            unit: Some(manifest.unit),
            step: "gate",
            reason: format!("gate receipt is {gate_status}; run gate to certify cutover"),
            ready_for_cutover: false,
            enabled: false,
        };
    }

    let enabled = load_cutover_state(&paths).is_some_and(|state| state.enabled);
    if !enabled {
        return NextAction {
            command: format!("blood-anything enable {}", manifest.unit),
            unit: Some(manifest.unit),
            step: "enable",
            reason: "gate passed and current; ready to generate bridge and enable cutover"
                .to_string(),
            ready_for_cutover: true,
            enabled: false,
        };
    }

    if load_current_bench_receipt(&paths, &cases).is_none() {
        return NextAction {
            command: format!("blood-anything bench {}", manifest.unit),
            unit: Some(manifest.unit),
            step: "bench",
            reason: "port is enabled; benchmark speedup for REPORT.md and card.svg".to_string(),
            ready_for_cutover: true,
            enabled: true,
        };
    }

    NextAction {
        command: format!("blood-anything report {}", manifest.unit),
        unit: Some(manifest.unit),
        step: "report",
        reason: "unit is verified, enabled, and benchmarked; refresh REPORT.md and card.svg"
            .to_string(),
        ready_for_cutover: true,
        enabled: true,
    }
}

pub fn cmd_next(opts: &Options, unit_opt: Option<&str>) -> Result<String, String> {
    let action = if let Some(unit) = unit_opt {
        evaluate_unit_next(&opts.cwd, unit)
    } else {
        let blood_root = opts.cwd.join("blood");
        if is_symlink(&blood_root) {
            return Err(format!(
                "refusing to inspect symlinked blood directory {}",
                blood_root.display()
            ));
        }
        let mut names = Vec::new();
        if let Ok(entries) = fs::read_dir(&blood_root) {
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_dir() {
                    continue;
                }
                if let Some(name) = entry.file_name().to_str() {
                    let dir = blood_root.join(name);
                    if let Ok(manifest) = UnitManifest::load(&dir) {
                        let paths = UnitPaths::new(&opts.cwd, name, &manifest);
                        if validate_unit_paths(&paths).is_ok() {
                            names.push(name.to_string());
                        }
                    }
                }
            }
        }
        names.sort();
        if names.is_empty() {
            NextAction {
                unit: None,
                step: "analyze",
                command: "blood-anything analyze .".to_string(),
                reason: "no units scaffolded under blood/ yet".to_string(),
                ready_for_cutover: false,
                enabled: false,
            }
        } else {
            let mut chosen = None;
            for name in &names {
                let candidate = evaluate_unit_next(&opts.cwd, name);
                if !candidate.ready_for_cutover || !candidate.enabled {
                    chosen = Some(candidate);
                    break;
                }
            }
            chosen.unwrap_or_else(|| evaluate_unit_next(&opts.cwd, &names[0]))
        }
    };

    if opts.json {
        return Ok(Json::object(vec![
            ("schema", Json::Int(1)),
            ("unit", Json::opt_string(action.unit.as_deref())),
            ("step", Json::string(action.step)),
            ("command", Json::string(&action.command)),
            ("reason", Json::string(&action.reason)),
            ("ready_for_cutover", Json::Bool(action.ready_for_cutover)),
            ("enabled", Json::Bool(action.enabled)),
        ])
        .to_compact_string());
    }

    let header = match &action.unit {
        Some(unit) => format!("next ({unit}): {}", action.step),
        None => format!("next: {}", action.step),
    };
    Ok(format!(
        "{header}\n  reason : {}\n  run    : {}\n",
        action.reason, action.command
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_util::unique_temp_suffix;

    #[test]
    fn project_rules_persist_and_deduplicate() {
        let dir = std::env::temp_dir().join(format!("blood-rules-{}", unique_temp_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let (_, rules, added) = add_project_rule(&dir, "Preserve -0.0 sign").unwrap();
        assert!(added);
        assert_eq!(rules, vec!["Preserve -0.0 sign"]);
        let (_, rules_again, added_again) = add_project_rule(&dir, "Preserve -0.0 sign").unwrap();
        assert!(!added_again);
        assert_eq!(rules_again.len(), 1);
        let loaded = load_project_rules(&dir).unwrap();
        assert_eq!(loaded, vec!["Preserve -0.0 sign"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn next_guides_empty_workspace_then_scaffolded_unit() {
        let dir = std::env::temp_dir().join(format!("blood-next-{}", unique_temp_suffix()));
        fs::create_dir_all(&dir).unwrap();
        let opts = Options::for_cwd(&dir.display().to_string());
        let out = cmd_next(&opts, None).unwrap();
        assert!(out.contains("blood-anything analyze ."));

        let _ =
            crate::blood::scaffold_unit(&dir, "calc", vec!["Console".into()], None, false).unwrap();
        let out_unit = cmd_next(&opts, None).unwrap();
        assert!(out_unit.contains("record calc"));
        let _ = fs::remove_dir_all(&dir);
    }
}
