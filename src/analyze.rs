use crate::fs_util::{collect_files, count_lines};
use crate::json::Json;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::fs;
use std::path::Path;

const MAX_SCAN_FILES: usize = 20_000;
const MAX_PLAN_ITEMS: usize = 25;

#[derive(Debug, Clone)]
pub struct RiskHit {
    pub kind: &'static str,
    pub severity: &'static str,
    pub line: usize,
    pub evidence: String,
}

#[derive(Debug, Clone)]
pub struct UnitCandidate {
    pub unit: String,
    pub path: String,
    pub language: String,
    pub language_id: String,
    pub lines: usize,
    pub effects: Vec<&'static str>,
    pub priority: &'static str,
    pub imports: Vec<String>,
    pub imported_by: usize,
    pub functions: Vec<String>,
    pub risks: Vec<RiskHit>,
    pub reason: String,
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
    pub internal_dependencies: usize,
    pub risk_count: usize,
}

fn detect_language(path: &Path) -> Option<&'static crate::lang::Language> {
    crate::lang::from_path(path)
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
            "readfile",
            "read_file",
            "file.read",
            "file.open",
            "file.open",
            "fs.read",
            "fs.write",
            "readfilesync",
            "writefilesync",
            "filestream",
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
            "http.client",
            "httpx",
            "requests.get",
            "requests.post",
            "urllib.request",
            "urlopen",
            "curl ",
            "resty",
            "okhttp",
            "urlsession",
            "httpwebrequest",
            "lwp::",
            "deno.fetch",
            "bun.fetch",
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
            "console.writeline",
            "fmt.println",
            "fmt.print",
            "println!(",
            "println(",
            "print!(",
            "print(",
            "system.out.print",
            "puts",
            "echo ",
            "printf(",
            "io.writestring",
            "std.debug.print",
            "writeln!(",
            "say ",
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
            "err != nil",
            "if err",
            "throw ",
            "throws ",
            "fatal(",
            "die(",
            "try:",
            "catch (",
            "catch(",
            "rescue",
        ],
    ) {
        effects.push("Error");
    }
    if effects.is_empty() {
        effects.push("Pure");
    }
    effects
}

struct RiskPattern {
    kind: &'static str,
    severity: &'static str,
    needles: &'static [&'static str],
}

const RISK_PATTERNS: &[RiskPattern] = &[
    RiskPattern {
        kind: "dynamic-code",
        severity: "high",
        needles: &[
            "eval(",
            "exec(",
            "new Function",
            "Function(",
            "child_process",
            "subprocess",
            "os.system",
            "os.popen",
            "invoke-expression",
        ],
    },
    RiskPattern {
        kind: "concurrency",
        severity: "high",
        needles: &[
            "thread::spawn",
            "std::thread",
            "threading",
            "multiprocessing",
            "asyncio",
            "new worker(",
            "worker(",
            "goroutine",
            "go func",
            "pthread",
            "arc<mutex",
            "task.run(",
        ],
    },
    RiskPattern {
        kind: "native-ffi",
        severity: "high",
        needles: &[
            "ctypes",
            "cffi",
            "napi",
            "neon",
            "cgo",
            "extern \"c\"",
            "dlopen",
            "libloading",
            "dllimport",
        ],
    },
    RiskPattern {
        kind: "reflection",
        severity: "medium",
        needles: &[
            "reflect.",
            "proxy(",
            "getattr(",
            "setattr(",
            "globals(",
            "locals(",
            "class.forname",
            "methodinfo",
            "invokemember",
            "gettype(",
        ],
    },
    RiskPattern {
        kind: "clock-random",
        severity: "medium",
        needles: &[
            "date.now",
            "new date",
            "math.random",
            "time.time",
            "datetime.now",
            "random.",
            "get-random",
            "systemtime::now",
            "instant::now",
            "rand::",
        ],
    },
    RiskPattern {
        kind: "shared-state",
        severity: "low",
        needles: &[
            "global ",
            "nonlocal ",
            "static mut",
            "thread_local",
            "globalthis",
            "window.",
        ],
    },
    RiskPattern {
        kind: "regex",
        severity: "low",
        needles: &[
            "regexp",
            "re.compile",
            "re.match",
            "re.search",
            "regex::",
            "preg_match",
            "pattern.compile",
        ],
    },
    RiskPattern {
        kind: "number-semantics",
        severity: "low",
        needles: &[
            "parseint(",
            "parsefloat(",
            "math.floor",
            "bigint",
            ">>>",
            "wrapping_",
            "checked_",
        ],
    },
    RiskPattern {
        kind: "string-offsets",
        severity: "low",
        needles: &[
            "charat(",
            "charcodeat(",
            "substring(",
            "substr(",
            "slice(",
            "code_point",
        ],
    },
];

fn detect_risks(content: &str) -> Vec<RiskHit> {
    let mut hits = Vec::new();
    let mut seen: BTreeSet<&'static str> = BTreeSet::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
            || trimmed.starts_with("/*")
        {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        for pattern in RISK_PATTERNS {
            if seen.contains(pattern.kind) {
                continue;
            }
            if let Some(hit) = pattern
                .needles
                .iter()
                .find(|needle| lower.contains(**needle))
            {
                seen.insert(pattern.kind);
                let preview: String = trimmed.chars().take(96).collect();
                hits.push(RiskHit {
                    kind: pattern.kind,
                    severity: pattern.severity,
                    line: idx + 1,
                    evidence: format!("`{hit}` in `{preview}`"),
                });
            }
        }
    }
    hits
}

fn priority_for(
    lines: usize,
    effects: &[&'static str],
    imports: &[String],
    risk_weight: usize,
) -> &'static str {
    let pure = effects.len() == 1 && effects[0] == "Pure";
    let leaf = lines > 0 && lines <= 250;
    if pure && leaf && imports.is_empty() && risk_weight <= 1 {
        "P1-leaf-pure"
    } else if lines <= 350 && imports.len() <= 2 && risk_weight <= 3 {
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

fn parent_dir(rel: &str) -> &str {
    match rel.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

fn normalize_rel(base: &str, spec: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for segment in base.split('/').chain(spec.split('/')) {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

/// Extract local import specifiers with lightweight, comment-skipping scans.
fn extract_import_specs(lang: &str, content: &str) -> Vec<String> {
    let mut specs = Vec::new();
    let mut in_block_comment = false;
    for line in content.lines() {
        let mut trimmed = line.trim();
        if in_block_comment {
            if let Some(pos) = trimmed.find("*/") {
                in_block_comment = false;
                trimmed = trimmed[pos + 2..].trim();
            } else {
                continue;
            }
        }
        if trimmed.starts_with("/*") {
            if !trimmed.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        if trimmed.starts_with("//") || trimmed.starts_with('#') && lang != "Python" {
            // C/PHP include lines start with #, so only drop comment-like # lines when not C.
            if !(lang == "C" || lang == "C++" || lang == "PHP") || trimmed.starts_with("//") {
                continue;
            }
        }
        match lang {
            "TypeScript" | "JavaScript" => {
                let relevant = trimmed.starts_with("import")
                    || trimmed.starts_with("export")
                    || trimmed.contains("require(")
                    || trimmed.contains("import(");
                if relevant {
                    for quoted in quoted_strings(trimmed) {
                        if quoted.starts_with('.') || quoted.starts_with('/') {
                            specs.push(quoted);
                        }
                    }
                }
            }
            "Python" => {
                if let Some(rest) = trimmed.strip_prefix("from ") {
                    if let Some((module, _)) = rest.split_once(" import") {
                        let module = module.trim();
                        if !module.is_empty() {
                            specs.push(module.to_string());
                        }
                    }
                } else if let Some(rest) = trimmed.strip_prefix("import ") {
                    for part in rest.split(',') {
                        let module = part.split_whitespace().next().unwrap_or("").trim();
                        if !module.is_empty() {
                            specs.push(module.to_string());
                        }
                    }
                }
            }
            "C" | "C++" => {
                if trimmed.starts_with("#include") {
                    for quoted in quoted_strings(trimmed) {
                        specs.push(quoted);
                    }
                }
            }
            "Ruby" => {
                if trimmed.contains("require_relative") {
                    for quoted in quoted_strings(trimmed) {
                        specs.push(quoted);
                    }
                }
            }
            "Rust" => {
                if let Some(rest) = trimmed.strip_prefix("mod ")
                    && let Some(name) = rest.trim_end_matches(';').trim().split('{').next()
                    && !name.is_empty()
                {
                    specs.push(format!("mod:{name}"));
                }
            }
            "PHP" => {
                if trimmed.contains("require") || trimmed.contains("include") {
                    for quoted in quoted_strings(trimmed) {
                        specs.push(quoted);
                    }
                }
            }
            "Go" => {
                let starts_import = trimmed.starts_with("import ");
                let looks_quoted = trimmed.starts_with('"') || trimmed.starts_with('_');
                if starts_import || looks_quoted {
                    for quoted in quoted_strings(trimmed) {
                        specs.push(quoted);
                    }
                }
            }
            "Java" | "Kotlin" | "Scala" | "Groovy" => {
                if let Some(rest) = trimmed.strip_prefix("import ") {
                    let module = rest
                        .trim()
                        .trim_start_matches("static ")
                        .trim_end_matches(';')
                        .split_whitespace()
                        .next()
                        .unwrap_or("");
                    for part in module.split(',') {
                        let cleaned = part.trim().trim_end_matches(".*");
                        if !cleaned.is_empty() {
                            specs.push(cleaned.replace('.', "/"));
                        }
                    }
                }
            }
            "C#" | "F#" => {
                if let Some(rest) = trimmed.strip_prefix("using ") {
                    let module = rest
                        .trim()
                        .trim_start_matches("static ")
                        .trim_end_matches(';')
                        .split_whitespace()
                        .next()
                        .unwrap_or("");
                    if !module.is_empty() {
                        specs.push(module.replace('.', "/"));
                    }
                } else if let Some(rest) = trimmed.strip_prefix("open ") {
                    let module = rest.trim().trim_end_matches(';');
                    if !module.is_empty() {
                        specs.push(module.replace('.', "/"));
                    }
                }
            }
            "Swift" => {
                if trimmed.starts_with("import ") {
                    for quoted in quoted_strings(trimmed) {
                        specs.push(quoted);
                    }
                }
            }
            "Dart" => {
                if trimmed.starts_with("import ") || trimmed.starts_with("export ") {
                    for quoted in quoted_strings(trimmed) {
                        specs.push(quoted);
                    }
                }
            }
            "Lua" => {
                if trimmed.contains("require(") {
                    for quoted in quoted_strings(trimmed) {
                        specs.push(quoted.replace('.', "/"));
                    }
                }
            }
            "R" => {
                if trimmed.contains("source(") {
                    for quoted in quoted_strings(trimmed) {
                        specs.push(quoted);
                    }
                }
            }
            "Elixir" => {
                if let Some(rest) = trimmed.strip_prefix("import ") {
                    specs.push(rest.trim().to_string());
                } else if let Some(rest) = trimmed.strip_prefix("alias ") {
                    specs.push(rest.trim().split(',').next().unwrap_or("").to_string());
                }
            }
            "Objective-C" => {
                if trimmed.starts_with("#import") {
                    for quoted in quoted_strings(trimmed) {
                        specs.push(quoted);
                    }
                }
            }
            "Shell" if trimmed.starts_with("source ") || trimmed.starts_with(". ") => {
                for quoted in quoted_strings(trimmed) {
                    specs.push(quoted);
                }
            }
            _ => {}
        }
        if trimmed.starts_with("//") {
            continue;
        }
    }
    specs.sort();
    specs.dedup();
    specs
}

fn quoted_strings(line: &str) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < chars.len() {
        let ch = chars[idx];
        if ch == '"' || ch == '\'' {
            let quote = ch;
            idx += 1;
            let mut value = String::new();
            while idx < chars.len() && chars[idx] != quote {
                if chars[idx] == '\\' && idx + 1 < chars.len() {
                    idx += 1;
                    value.push(chars[idx]);
                } else {
                    value.push(chars[idx]);
                }
                idx += 1;
            }
            if idx < chars.len() {
                idx += 1;
            }
            out.push(value);
        } else {
            idx += 1;
        }
    }
    out
}

fn resolve_specifier(rel: &str, lang: &str, spec: &str, known: &BTreeSet<String>) -> Vec<String> {
    let mut targets = Vec::new();
    macro_rules! push_if_known {
        ($candidate:expr) => {{
            let candidate: String = $candidate;
            if known.contains(&candidate) {
                targets.push(candidate);
            }
        }};
    }
    match lang {
        "TypeScript" | "JavaScript" => {
            let base = normalize_rel(parent_dir(rel), spec);
            let exts = [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];
            push_if_known!(base.clone());
            for ext in exts {
                push_if_known!(format!("{base}{ext}"));
                push_if_known!(format!("{base}/index{ext}"));
            }
            // Handle imports written with explicit extension omitted by replacing.
            if let Some(stem) = base.rsplit_once('.').map(|(s, _)| s.to_string()) {
                for ext in exts {
                    push_if_known!(format!("{stem}{ext}"));
                }
            }
        }
        "Python" => {
            let leading_dots = spec.chars().take_while(|c| *c == '.').count();
            let rest = spec.trim_start_matches('.');
            let mut base = parent_dir(rel).to_string();
            for _ in 0..leading_dots.saturating_sub(1) {
                base = parent_dir(&base).to_string();
            }
            let module_path = rest.replace('.', "/");
            let joined = normalize_rel(&base, &module_path);
            if !joined.is_empty() {
                push_if_known!(format!("{joined}.py"));
                push_if_known!(format!("{joined}/__init__.py"));
            }
            if leading_dots == 0 {
                // `from pkg import name` where name is a submodule.
                push_if_known!(format!("{module_path}.py"));
            }
        }
        "C" | "C++" => {
            let base = normalize_rel(parent_dir(rel), spec);
            push_if_known!(base.clone());
            if !base.starts_with('/') {
                push_if_known!(format!("{base}.h"));
                push_if_known!(format!("{base}.hpp"));
            }
        }
        "Ruby" => {
            let base = normalize_rel(parent_dir(rel), spec);
            push_if_known!(base.clone());
            push_if_known!(format!("{base}.rb"));
        }
        "Rust" => {
            if let Some(name) = spec.strip_prefix("mod:") {
                let base = normalize_rel(parent_dir(rel), name);
                push_if_known!(format!("{base}.rs"));
                push_if_known!(format!("{base}/mod.rs"));
                if rel.starts_with("src/") {
                    push_if_known!(format!("src/{base}.rs"));
                    push_if_known!(format!("src/{base}/mod.rs"));
                }
            }
        }
        "PHP" => {
            let base = normalize_rel(parent_dir(rel), spec);
            push_if_known!(base.clone());
            push_if_known!(format!("{base}.php"));
        }
        "Go" => {
            let suffix = format!("{spec}/");
            for candidate in known {
                if candidate.ends_with(&format!("{spec}.go"))
                    || candidate.contains(&suffix) && candidate.starts_with(spec)
                {
                    targets.push(candidate.clone());
                }
            }
        }
        "Java" => {
            for ext in [".java"] {
                push_if_known!(format!("{spec}{ext}"));
                push_if_known!(normalize_rel(parent_dir(rel), &format!("{spec}{ext}")));
                if let Some(name) = spec.rsplit('/').next() {
                    for candidate in known {
                        if candidate.ends_with(&format!("/{name}{ext}")) {
                            targets.push(candidate.clone());
                        }
                    }
                }
            }
        }
        "Kotlin" | "Scala" | "Groovy" => {
            let ext = match lang {
                "Kotlin" => ".kt",
                "Scala" => ".scala",
                _ => ".groovy",
            };
            push_if_known!(format!("{spec}{ext}"));
            push_if_known!(normalize_rel(parent_dir(rel), &format!("{spec}{ext}")));
            if let Some(name) = spec.rsplit('/').next() {
                for candidate in known {
                    if candidate.ends_with(&format!("/{name}{ext}")) {
                        targets.push(candidate.clone());
                    }
                }
            }
        }
        "C#" | "F#" => {
            let ext = if lang == "C#" { ".cs" } else { ".fs" };
            push_if_known!(format!("{spec}{ext}"));
            push_if_known!(normalize_rel(parent_dir(rel), &format!("{spec}{ext}")));
            if let Some(name) = spec.rsplit('/').next() {
                for candidate in known {
                    if candidate.ends_with(&format!("/{name}{ext}")) {
                        targets.push(candidate.clone());
                    }
                }
            }
        }
        "Swift" | "Dart" | "Lua" | "R" | "Elixir" => {
            let exts: &[&str] = match lang {
                "Swift" => &[".swift"],
                "Dart" => &[".dart"],
                "Lua" => &[".lua"],
                "R" => &[".R", ".r"],
                _ => &[".ex", ".exs"],
            };
            let base = normalize_rel(parent_dir(rel), spec);
            for ext in exts {
                push_if_known!(format!("{base}{ext}"));
                push_if_known!(format!("{spec}{ext}"));
            }
        }
        "Objective-C" => {
            let base = normalize_rel(parent_dir(rel), spec);
            push_if_known!(base.clone());
            push_if_known!(format!("{base}.m"));
            push_if_known!(format!("{base}.mm"));
        }
        "Shell" => {
            let base = normalize_rel(parent_dir(rel), spec);
            push_if_known!(base.clone());
            push_if_known!(format!("{base}.sh"));
        }
        _ => {}
    }
    targets.sort();
    targets.dedup();
    targets
}

fn extract_ident_after(line: &str, prefix: &str) -> Option<String> {
    let rest = line.strip_prefix(prefix)?.trim_start();
    let ident: String = rest
        .chars()
        .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        .collect();
    if ident.is_empty()
        || ident.starts_with('_')
        || ident.chars().next().is_some_and(|ch| ch.is_ascii_digit())
    {
        return None;
    }
    Some(ident)
}

pub fn extract_exported_functions(language_id: &str, content: &str) -> Vec<String> {
    let mut found = Vec::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim_start();
        let indented = raw_line.len() != trimmed.len();
        let name = match language_id {
            "python" if !indented => extract_ident_after(trimmed, "def ")
                .or_else(|| extract_ident_after(trimmed, "async def ")),
            "javascript" | "typescript" => extract_ident_after(trimmed, "export function ")
                .or_else(|| extract_ident_after(trimmed, "export async function "))
                .or_else(|| {
                    if !indented {
                        extract_ident_after(trimmed, "function ")
                            .or_else(|| extract_ident_after(trimmed, "async function "))
                    } else {
                        None
                    }
                }),
            "rust" => extract_ident_after(trimmed, "pub fn ")
                .or_else(|| extract_ident_after(trimmed, "pub async fn ")),
            "go" if !indented => extract_ident_after(trimmed, "func ")
                .filter(|name| name.chars().next().is_some_and(|c| c.is_ascii_uppercase())),
            "ruby" if !indented => extract_ident_after(trimmed, "def "),
            "php" => extract_ident_after(trimmed, "function "),
            "perl" if !indented => extract_ident_after(trimmed, "sub "),
            "lua" if !indented => extract_ident_after(trimmed, "function "),
            "shell" if !indented => {
                if let Some(before) = trimmed.strip_suffix("() {") {
                    extract_ident_after(&format!("f {before}"), "f ")
                } else {
                    extract_ident_after(trimmed, "function ")
                }
            }
            _ => None,
        };
        if let Some(ident) = name
            && !matches!(ident.as_str(), "main" | "init" | "new" | "test")
            && !found.contains(&ident)
        {
            found.push(ident);
            if found.len() >= 8 {
                break;
            }
        }
    }
    found
}

struct Scanned {
    rel: String,
    lang: &'static str,
    lang_id: &'static str,
    lines: usize,
    effects: Vec<&'static str>,
    imports_raw: Vec<String>,
    functions: Vec<String>,
    risks: Vec<RiskHit>,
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
    let mut scanned: Vec<Scanned> = Vec::new();

    for path in files {
        let Some(language) = detect_language(&path) else {
            continue;
        };
        let lang = language.name;
        let lines = count_lines(&path);
        total_files += 1;
        total_lines += lines;
        *languages.entry(lang.to_string()).or_insert(0) += lines;

        if language.id != "blood" && lines > 0 {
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
            let imports_raw = extract_import_specs(lang, &content);
            let functions = extract_exported_functions(language.id, &content);
            let risks = detect_risks(&content);
            scanned.push(Scanned {
                rel,
                lang,
                lang_id: language.id,
                lines,
                effects,
                imports_raw,
                functions,
                risks,
            });
        }
    }

    let known: BTreeSet<String> = scanned.iter().map(|item| item.rel.clone()).collect();
    let mut candidates: Vec<UnitCandidate> = Vec::with_capacity(scanned.len());
    let mut imported_by: BTreeMap<String, usize> = BTreeMap::new();
    let mut internal_dependencies = 0usize;
    let mut risk_count = 0usize;
    for item in &scanned {
        let mut imports: Vec<String> = Vec::new();
        for spec in &item.imports_raw {
            for target in resolve_specifier(&item.rel, item.lang, spec, &known) {
                if target != item.rel {
                    imports.push(target);
                }
            }
        }
        imports.sort();
        imports.dedup();
        for target in &imports {
            *imported_by.entry(target.clone()).or_insert(0) += 1;
            internal_dependencies += 1;
        }
        risk_count += item.risks.len();
        let risk_weight: usize = item
            .risks
            .iter()
            .map(|risk| match risk.severity {
                "high" => 3,
                "medium" => 2,
                _ => 1,
            })
            .sum();
        let priority = priority_for(item.lines, &item.effects, &imports, risk_weight);
        let effects = item.effects.join(", ");
        let risks_summary = if item.risks.is_empty() {
            "no listed risks".to_string()
        } else {
            format!(
                "risks: {}",
                item.risks
                    .iter()
                    .map(|risk| risk.kind)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        let reason = format!(
            "{effects}; {} internal dep(s); {risks_summary}",
            imports.len()
        );
        candidates.push(UnitCandidate {
            unit: slug_for(&item.rel),
            path: item.rel.clone(),
            language: item.lang.to_string(),
            language_id: item.lang_id.to_string(),
            lines: item.lines,
            effects: item.effects.clone(),
            priority,
            imports,
            imported_by: 0,
            functions: item.functions.clone(),
            risks: item.risks.clone(),
            reason,
        });
    }
    for candidate in &mut candidates {
        candidate.imported_by = imported_by.get(&candidate.path).copied().unwrap_or(0);
    }

    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
    struct PlanKey {
        priority: u8,
        deps: usize,
        risk: usize,
        lines: usize,
        path: String,
        index: usize,
    }
    let priority_rank = |p: &str| -> u8 {
        match p {
            "P1-leaf-pure" => 0,
            "P2-bounded" => 1,
            _ => 2,
        }
    };
    let risk_score = |candidate: &UnitCandidate| -> usize {
        candidate
            .risks
            .iter()
            .map(|risk| match risk.severity {
                "high" => 3,
                "medium" => 2,
                _ => 1,
            })
            .sum()
    };
    let n = candidates.len();
    let keys: Vec<PlanKey> = candidates
        .iter()
        .enumerate()
        .map(|(index, candidate)| PlanKey {
            priority: priority_rank(candidate.priority),
            deps: candidate.imports.len(),
            risk: risk_score(candidate),
            lines: candidate.lines,
            path: candidate.path.clone(),
            index,
        })
        .collect();
    let path_index: BTreeMap<String, usize> = candidates
        .iter()
        .enumerate()
        .map(|(index, candidate)| (candidate.path.clone(), index))
        .collect();
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut indegree: Vec<usize> = vec![0; n];
    for (index, candidate) in candidates.iter().enumerate() {
        let mut deps: BTreeSet<usize> = BTreeSet::new();
        for dep in &candidate.imports {
            if let Some(&dep_index) = path_index.get(dep)
                && dep_index != index
            {
                deps.insert(dep_index);
            }
        }
        for dep_index in deps {
            dependents[dep_index].push(index);
            indegree[index] += 1;
        }
    }
    // Kahn's algorithm: always pick the highest-ranked candidate whose internal
    // dependencies are already scheduled, so leaves genuinely come first while
    // priority/risk/lines still break ties among ready files.
    let mut heap: BinaryHeap<Reverse<PlanKey>> = BinaryHeap::new();
    for (index, key) in keys.iter().enumerate() {
        if indegree[index] == 0 {
            heap.push(Reverse(key.clone()));
        }
    }
    let mut slots: Vec<Option<UnitCandidate>> = candidates.into_iter().map(Some).collect();
    let mut ordered: Vec<UnitCandidate> = Vec::with_capacity(n);
    while let Some(Reverse(key)) = heap.pop() {
        if let Some(candidate) = slots[key.index].take() {
            ordered.push(candidate);
            for &dependent in &dependents[key.index] {
                indegree[dependent] = indegree[dependent].saturating_sub(1);
                if indegree[dependent] == 0 {
                    heap.push(Reverse(keys[dependent].clone()));
                }
            }
        }
    }
    if ordered.len() < n {
        // Dependency cycles cannot be topologically ordered; append the rest in
        // rank order so the plan stays deterministic and complete.
        let mut remaining: Vec<usize> = (0..n).filter(|&i| slots[i].is_some()).collect();
        remaining.sort_by(|&a, &b| keys[a].cmp(&keys[b]));
        for index in remaining {
            if let Some(candidate) = slots[index].take() {
                ordered.push(candidate);
            }
        }
    }
    let mut candidates = ordered;
    candidates.truncate(MAX_PLAN_ITEMS);

    Ok(AnalysisReport {
        root: root.display().to_string(),
        total_files,
        total_lines,
        languages,
        plan: candidates,
        scanned_files,
        truncated,
        internal_dependencies,
        risk_count,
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

    out.push_str(&format!(
        "\nInternal dependency edges: {}  Risk flags: {}\n",
        report.internal_dependencies, report.risk_count
    ));
    out.push_str("\nRanked Blood migration plan (leaves first; risks with file:line):\n");
    if report.plan.is_empty() {
        out.push_str("  (no migration candidates found)\n");
    } else {
        for (idx, item) in report.plan.iter().enumerate() {
            let effects = item.effects.join(", ");
            out.push_str(&format!(
                "  {}. [{}] {} ({}, {} lines) needs [{}]\n     reason: {}\n",
                idx + 1,
                item.priority,
                item.path,
                item.language,
                item.lines,
                effects,
                item.reason
            ));
            if !item.imports.is_empty() {
                out.push_str(&format!(
                    "     internal deps: {}\n",
                    item.imports.join(", ")
                ));
            }
            if item.imported_by > 0 {
                out.push_str(&format!(
                    "     used by {} other scanned file(s)\n",
                    item.imported_by
                ));
            }
            if !item.functions.is_empty() {
                out.push_str(&format!("     functions: {}\n", item.functions.join(", ")));
            }
            for risk in &item.risks {
                out.push_str(&format!(
                    "     risk [{}] {}:{} {}\n",
                    risk.severity, item.path, risk.line, risk.evidence
                ));
            }
            let native_harness = crate::lang::find(&item.language_id)
                .is_some_and(|lang| lang.harness == crate::lang::HarnessKind::Native);
            if native_harness && let Some(first_fn) = item.functions.first() {
                out.push_str(&format!(
                    "     -> blood-anything bridge {} --language {} --file {} --function {}\n",
                    item.unit, item.language_id, item.path, first_fn
                ));
            } else {
                out.push_str(&format!(
                    "     -> blood-anything bridge {} --cmd '<original command>'\n",
                    item.unit
                ));
            }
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
                let risks = Json::Array(
                    item.risks
                        .iter()
                        .map(|risk| {
                            Json::object(vec![
                                ("kind", Json::string(risk.kind)),
                                ("severity", Json::string(risk.severity)),
                                (
                                    "line",
                                    Json::Int(i64::try_from(risk.line).unwrap_or(i64::MAX)),
                                ),
                                ("evidence", Json::string(&risk.evidence)),
                            ])
                        })
                        .collect(),
                );
                Json::object(vec![
                    ("unit", Json::string(&item.unit)),
                    ("path", Json::string(&item.path)),
                    ("language", Json::string(&item.language)),
                    ("language_id", Json::string(&item.language_id)),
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
                    (
                        "functions",
                        Json::Array(item.functions.iter().map(Json::string).collect()),
                    ),
                    (
                        "imports",
                        Json::Array(item.imports.iter().map(Json::string).collect()),
                    ),
                    (
                        "imported_by",
                        Json::Int(i64::try_from(item.imported_by).unwrap_or(i64::MAX)),
                    ),
                    ("risks", risks),
                    ("reason", Json::string(&item.reason)),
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
        (
            "internal_dependencies",
            Json::Int(i64::try_from(report.internal_dependencies).unwrap_or(i64::MAX)),
        ),
        (
            "risk_count",
            Json::Int(i64::try_from(report.risk_count).unwrap_or(i64::MAX)),
        ),
        ("languages", languages),
        ("plan", plan),
    ])
    .to_compact_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_repo(prefix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("blood-anything-analyze-{prefix}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn analyzes_temp_repo_and_detects_effects() {
        let dir = temp_repo("effects");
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
    fn orders_dependencies_before_dependents_even_if_leaf_ranks_lower() {
        let dir = temp_repo("topo");
        fs::write(
            dir.join("big.ts"),
            "export function add(a: number, b: number) { return a + b; }\n",
        )
        .unwrap();
        // Pad big.ts past the P1 line threshold while keeping it pure.
        let padding = "export const x = 1;\n".repeat(400);
        fs::write(
            dir.join("big.ts"),
            format!(
                "{}{padding}",
                "export function add(a: number, b: number) { return a + b; }\n"
            ),
        )
        .unwrap();
        fs::write(
            dir.join("main.ts"),
            "import { add } from './big';\nexport function run() { return add(1, 2); }\n",
        )
        .unwrap();
        let report = analyze_repo(&dir).unwrap();
        let big = report.plan.iter().position(|c| c.path == "big.ts").unwrap();
        let main = report
            .plan
            .iter()
            .position(|c| c.path == "main.ts")
            .unwrap();
        assert!(
            big < main,
            "dependency must precede dependent: {:?}",
            report.plan.iter().map(|c| &c.path).collect::<Vec<_>>()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn analyzes_single_file() {
        let dir = temp_repo("single");
        let file = dir.join("only.js");
        fs::write(&file, "console.log('hi')\n").unwrap();
        let report = analyze_repo(&file).unwrap();
        assert_eq!(report.total_files, 1);
        assert_eq!(report.plan.len(), 1);
        assert_eq!(report.plan[0].path, "only.js");
        assert_eq!(report.plan[0].effects, vec!["Console"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ranks_internal_dependencies_and_flags_risks() {
        let dir = temp_repo("deps");
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("src/util.ts"),
            "export function add(a: number, b: number) { return a + b; }\n",
        )
        .unwrap();
        fs::write(
            dir.join("src/main.ts"),
            "import { add } from './util';\nexport function run() { return add(1, Math.random()); }\n",
        )
        .unwrap();
        let report = analyze_repo(&dir).unwrap();
        assert_eq!(report.plan.len(), 2);
        assert_eq!(report.plan[0].path, "src/util.ts");
        let main = report
            .plan
            .iter()
            .find(|item| item.path == "src/main.ts")
            .unwrap();
        assert_eq!(main.imports, vec!["src/util.ts".to_string()]);
        assert!(main.risks.iter().any(|risk| risk.kind == "clock-random"));
        let util = report
            .plan
            .iter()
            .find(|item| item.path == "src/util.ts")
            .unwrap();
        assert_eq!(util.imported_by, 1);
        assert_eq!(report.internal_dependencies, 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
