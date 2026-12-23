use crate::fs_util::{collect_files, count_lines};
use crate::json::Json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const MAX_SCAN_FILES: usize = 20_000;
const MAX_PLAN_ITEMS: usize = 25;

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
    pub scanned_files: usize,
    pub truncated: bool,
}

fn detect_language(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    let lang = match ext.as_str() {
        "ts" | "tsx" | "mts" | "cts" => "TypeScript",
        "js" | "jsx" | "mjs" | "cjs" => "JavaScript",
        "py" | "pyw" => "Python",
        "go" => "Go",
        "rs" => "Rust",
        "c" | "h" => "C",
        "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" => "C++",
        "java" => "Java",
        "kt" | "kts" => "Kotlin",
        "rb" => "Ruby",
        "php" => "PHP",
        "cs" => "C#",
        "swift" => "Swift",
        "ps1" | "psm1" => "PowerShell",
        "blood" => "Blood",
        _ => return None,
    };
    Some(lang)
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn infer_effects(content: &str) -> Vec<&'static str> {
    let lower = content.to_ascii_lowercase();
    let mut effects = Vec::new();
    if contains_any(
        &lower,
        &[
            "readfile",
            "writefile",
            "readfilesync",
            "writefilesync",
            "read_to_string",
            "fs::",
            "std::fs",
            "std.fs",
            "std.sys.fs",
            "os.open",
            "fopen(",
            "open(",
            "file(",
            "filesystem",
            "get-content",
            "set-content",
            "out-file",
        ],
    ) {
        effects.push("Fs");
    }
    if contains_any(
        &lower,
        &[
            "fetch(",
            "axios",
            "http://",
            "https://",
            "http.get",
            "http.request",
            "http.server",
            "requests.",
            "urllib",
            "net/http",
            "net.connect",
            "tcpstream",
            "tcplistener",
            "socket",
            "websocket",
            "invoke-webrequest",
            "invoke-restmethod",
        ],
    ) {
        effects.push("Net");
    }
    if contains_any(
        &lower,
        &[
            "console.log",
            "console.error",
            "console.warn",
            "println!",
            "eprintln!",
            "print(",
            "fmt.print",
            "system.out",
            "console.write",
            "puts ",
            "write-output",
            "write-host",
            "std.sys.stdio",
        ],
    ) {
        effects.push("Console");
    }
    if contains_any(
        &lower,
        &[
            "try ",
            "catch",
            "except",
            "raise ",
            "throw ",
            "result<",
            "panic!",
            "unwrap()",
            "error{",
            "std.error",
            "try {",
        ],
    ) {
        effects.push("Error");
    }
    if effects.is_empty() {
        effects.push("Pure");
    }
    effects
}

fn priority_for(lines: usize, effects: &[&'static str]) -> &'static str {
    let pure = effects.len() == 1 && effects[0] == "Pure";
    let leaf = lines > 0 && lines <= 250;
    if pure && leaf {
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
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "unit".to_string()
    } else if trimmed
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
    {
        trimmed
    } else {
        format!("unit-{trimmed}")
    }
}

pub fn analyze_repo(root: &Path) -> Result<AnalysisReport, String> {
    if !root.exists() {
        return Err(format!("path does not exist: {}", root.display()));
    }
    if !root.is_dir() && !root.is_file() {
        return Err(format!(
            "path is not a file or directory: {}",
            root.display()
        ));
    }
    let files = collect_files(root, MAX_SCAN_FILES)?;
    let truncated = files.len() >= MAX_SCAN_FILES;
    let scanned_files = files.len();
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
            let rel = if root.is_file() {
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.to_string_lossy().into_owned())
            } else {
                path.strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/")
            };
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
        scanned_files,
        truncated,
    })
}

pub fn format_analysis_human(report: &AnalysisReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "blood-anything analyze: {}\nFiles: {}  Lines: {}\n\nLanguages:\n",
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
                "  {}. [{}] {} ({}, {} lines) needs [{}]\n     -> blood-anything bridge {} --cmd '<original command>'\n",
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
    if report.truncated {
        out.push_str(&format!(
            "\nNote: scan stopped at {} files; point analyze at a subdirectory for a complete plan.\n",
            report.scanned_files
        ));
    }
    out
}

pub fn format_analysis_json(report: &AnalysisReport) -> String {
    let languages = Json::Object(
        report
            .languages
            .iter()
            .map(|(k, v)| (k.clone(), Json::Int(i64::try_from(*v).unwrap_or(i64::MAX))))
            .collect(),
    );
    let plan = Json::Array(
        report
            .plan
            .iter()
            .map(|item| {
                Json::object(vec![
                    ("unit", Json::string(&item.unit)),
                    ("path", Json::string(&item.path)),
                    ("language", Json::string(&item.language)),
                    (
                        "lines",
                        Json::Int(i64::try_from(item.lines).unwrap_or(i64::MAX)),
                    ),
                    ("priority", Json::string(item.priority)),
                    (
                        "effects",
                        Json::Array(
                            item.effects
                                .iter()
                                .map(|effect| Json::string(*effect))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect(),
    );
    Json::object(vec![
        ("schema", Json::Int(1)),
        ("root", Json::string(&report.root)),
        (
            "total_files",
            Json::Int(i64::try_from(report.total_files).unwrap_or(i64::MAX)),
        ),
        (
            "total_lines",
            Json::Int(i64::try_from(report.total_lines).unwrap_or(i64::MAX)),
        ),
        (
            "scanned_files",
            Json::Int(i64::try_from(report.scanned_files).unwrap_or(i64::MAX)),
        ),
        ("truncated", Json::Bool(report.truncated)),
        ("languages", languages),
        ("plan", plan),
    ])
    .to_compact_string()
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
        fs::write(dir.join("net.js"), "fetch('https://example.com')\n").unwrap();

        let report = analyze_repo(&dir).unwrap();
        assert_eq!(report.total_files, 3);
        assert_eq!(report.plan.len(), 3);
        let effects_for = |path: &str| -> Vec<&'static str> {
            report
                .plan
                .iter()
                .find(|item| item.path == path)
                .unwrap()
                .effects
                .clone()
        };
        assert_eq!(effects_for("pure.ts"), vec!["Pure"]);
        assert_eq!(effects_for("io.py"), vec!["Fs"]);
        assert_eq!(effects_for("net.js"), vec!["Net"]);
        assert!(
            report
                .plan
                .iter()
                .all(|item| item.unit.chars().next().unwrap().is_ascii_alphabetic())
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn analyzes_single_file() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("blood-anything-single-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("only.js");
        fs::write(&file, "console.log('hi')\n").unwrap();
        let report = analyze_repo(&file).unwrap();
        assert_eq!(report.total_files, 1);
        assert_eq!(report.plan.len(), 1);
        assert_eq!(report.plan[0].path, "only.js");
        assert_eq!(report.plan[0].effects, vec!["Console"]);
        let _ = fs::remove_dir_all(&dir);
    }
}
