use crate::fs_util::{collect_files, count_lines, json_str};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const MAX_SCAN_FILES: usize = 5000;
const MAX_PLAN_ITEMS: usize = 12;

#[derive(Debug, Clone)]
pub struct UnitCandidate {
    pub unit: String,
    pub path: String,
    pub language: String,
    pub lines: usize,
    pub effects: Vec<&'static str>,
    pub priority: &'static str,
}

#[derive(Debug, Clone)]
pub struct AnalysisReport {
    pub root: String,
    pub total_files: usize,
    pub total_lines: usize,
    pub languages: BTreeMap<String, usize>,
    pub plan: Vec<UnitCandidate>,
}

fn detect_language(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    let lang = match ext.as_str() {
        "ts" | "tsx" | "mts" | "cts" => "TypeScript",
        "js" | "jsx" | "mjs" | "cjs" => "JavaScript",
        "py" => "Python",
        "go" => "Go",
        "rs" => "Rust",
        "c" | "h" => "C",
        "cpp" | "cc" | "hpp" => "C++",
        "java" => "Java",
        "kt" | "kts" => "Kotlin",
        "rb" => "Ruby",
        "php" => "PHP",
        "cs" => "C#",
        "ps1" => "PowerShell",
        "blood" => "Blood",
        _ => return None,
    };
    Some(lang)
}

fn infer_effects(content: &str) -> Vec<&'static str> {
    let lower = content.to_ascii_lowercase();
    let mut effects = Vec::new();
    if lower.contains("readfile")
        || lower.contains("writefile")
        || lower.contains("std::fs")
        || lower.contains("os.open")
        || lower.contains("fopen(")
        || lower.contains("open(")
    {
        effects.push("Fs");
    }
    if lower.contains("fetch(")
        || lower.contains("http")
        || lower.contains("tcpstream")
        || lower.contains("socket")
    {
        effects.push("Net");
    }
    if lower.contains("console.log")
        || lower.contains("println!")
        || lower.contains("print(")
        || lower.contains("fmt.print")
    {
        effects.push("Console");
    }
    if lower.contains("try ")
        || lower.contains("catch")
        || lower.contains("result<")
        || lower.contains("throw ")
        || lower.contains("panic!")
    {
        effects.push("Error");
    }
    if effects.is_empty() {
        effects.push("Pure");
    }
    effects
}

fn priority_for(lines: usize, effects: &[&'static str]) -> &'static str {
    let pure = effects.len() == 1 && effects[0] == "Pure";
    if pure && lines <= 250 {
        "P1-leaf-pure"
    } else if lines <= 350 {
        "P2-bounded"
    } else {
        "P3-split-first"
    }
}

fn slug_for(rel: &str) -> String {
    let mut out = String::new();
    for ch in rel.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

pub fn analyze_repo(root: &Path) -> Result<AnalysisReport, String> {
    if !root.exists() {
        return Err(format!("path does not exist: {}", root.display()));
    }
    let files = collect_files(root, MAX_SCAN_FILES)?;
    let mut languages: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_files = 0usize;
    let mut total_lines = 0usize;
    let mut candidates = Vec::new();

    for path in files {
        let Some(lang) = detect_language(&path) else {
            continue;
        };
        let lines = count_lines(&path);
        total_files += 1;
        total_lines += lines;
        *languages.entry(lang.to_string()).or_insert(0) += lines;

        if lang != "Blood" && lines > 0 {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let content = fs::read_to_string(&path).unwrap_or_default();
            let effects = infer_effects(&content);
            let priority = priority_for(lines, &effects);
            candidates.push(UnitCandidate {
                unit: slug_for(&rel),
                path: rel,
                language: lang.to_string(),
                lines,
                effects,
                priority,
            });
        }
    }

    candidates.sort_by(|a, b| {
        a.priority
            .cmp(b.priority)
            .then_with(|| a.lines.cmp(&b.lines))
            .then_with(|| a.path.cmp(&b.path))
    });
    candidates.truncate(MAX_PLAN_ITEMS);

    Ok(AnalysisReport {
        root: root.display().to_string(),
        total_files,
        total_lines,
        languages,
        plan: candidates,
    })
}

pub fn format_analysis_human(report: &AnalysisReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "[DEMO] blood-anything analyze: {}\nFiles: {}  Lines: {}\n\nLanguages:\n",
        report.root, report.total_files, report.total_lines
    ));
    if report.languages.is_empty() {
        out.push_str("  (no supported source files found)\n");
    } else {
        for (lang, lines) in &report.languages {
            out.push_str(&format!("  {lang:<12} {lines} lines\n"));
        }
    }

    out.push_str("\nRanked Blood migration plan (suggested effects):\n");
    if report.plan.is_empty() {
        out.push_str("  (no migration candidates found)\n");
    } else {
        for (idx, item) in report.plan.iter().enumerate() {
            let effects = item.effects.join(", ");
            out.push_str(&format!(
                "  {}. [{}] {} ({}, {} lines) needs [{}]\n     -> blood-anything bridge {}\n",
                idx + 1,
                item.priority,
                item.path,
                item.language,
                item.lines,
                effects,
                item.unit
            ));
        }
    }
    out.push_str("\nNote: Blood lang is not released yet; execution steps run in demo mode.\n");
    out
}

pub fn format_analysis_json(report: &AnalysisReport) -> String {
    let langs = report
        .languages
        .iter()
        .map(|(k, v)| format!("{}: {v}", json_str(k)))
        .collect::<Vec<_>>()
        .join(", ");
    let plan = report
        .plan
        .iter()
        .map(|item| {
            let effects = item
                .effects
                .iter()
                .map(|e| json_str(e))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "{{\"unit\": {}, \"path\": {}, \"language\": {}, \"lines\": {}, \"priority\": {}, \"effects\": [{effects}]}}",
                json_str(&item.unit),
                json_str(&item.path),
                json_str(&item.language),
                item.lines,
                json_str(item.priority)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");

    format!(
        "{{\"mode\": \"demo\", \"compiler_status\": \"blood-lang-unreleased\", \"root\": {}, \"total_files\": {}, \"total_lines\": {}, \"languages\": {{{langs}}}, \"plan\": [{plan}]}}",
        json_str(&report.root),
        report.total_files,
        report.total_lines
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn analyzes_temp_repo_and_detects_effects() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("blood-anything-analyze-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("pure.ts"),
            "export const add = (a: number, b: number) => a + b;\n",
        )
        .unwrap();
        fs::write(
            dir.join("io.py"),
            "def load(p):\n    return open(p).read()\n",
        )
        .unwrap();

        let report = analyze_repo(&dir).unwrap();
        assert_eq!(report.total_files, 2);
        assert_eq!(report.plan.len(), 2);
        assert_eq!(report.plan[0].effects, vec!["Pure"]);
        assert_eq!(report.plan[1].effects, vec!["Fs"]);

        let _ = fs::remove_dir_all(&dir);
    }
}
