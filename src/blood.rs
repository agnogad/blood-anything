//! Blood compiler integration, unit manifests, scaffolding, and source checks.

use crate::fs_util::{
    collect_files, ensure_within_dir, find_in_path, is_symlink, sanitize_unit_name,
    write_file_atomic,
};
use crate::json::{self, Json};
use crate::process::{Captured, run_program};
use crate::sha256::sha256_hex;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

pub const MIN_BLOOD_VERSION: &str = "0.0.19";

#[derive(Debug, Clone)]
pub struct Compiler {
    pub path: PathBuf,
    pub name: String,
    pub version_line: String,
    pub version: Option<(u64, u64, u64)>,
}

impl Compiler {
    pub fn describe(&self) -> String {
        self.version_line.clone()
    }

    pub fn is_supported(&self) -> bool {
        self.version.is_none_or(|version| version >= (0, 0, 19))
    }
}

/// Parse a `major.minor.patch` version out of a `blood --version` line.
pub fn parse_version(line: &str) -> Option<(u64, u64, u64)> {
    for token in
        line.split(|ch: char| ch.is_whitespace() || matches!(ch, ',' | '(' | ')' | '#' | ';'))
    {
        let cleaned = token.trim_start_matches('v');
        let parts: Vec<&str> = cleaned.split('.').collect();
        if parts.len() < 3 {
            continue;
        }
        if let (Ok(major), Ok(minor), Ok(patch)) = (
            parts[0].parse::<u64>(),
            parts[1].parse::<u64>(),
            parts[2].parse::<u64>(),
        ) {
            return Some((major, minor, patch));
        }
    }
    None
}

pub fn compiler_missing_error() -> String {
    "Blood compiler not found (requires `blood` 0.0.19 or newer).\n\
Install it from https://github.com/anomalyco/blood:\n\
  curl -fsSLO https://github.com/anomalyco/blood/raw/HEAD/tools/install/install.sh\n\
  sh install.sh\n\
  export PATH=\"$HOME/.blood/bin:$PATH\"\n\
Then run `blood-anything doctor` to verify the toolchain. \
Set BLOOD_BIN to point at a compiler in a custom location."
        .to_string()
}

pub fn find_compiler() -> Option<Compiler> {
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(custom) = env::var("BLOOD_BIN")
        && !custom.trim().is_empty()
    {
        candidates.push(custom.trim().to_string());
    }
    candidates.push("blood".to_string());
    candidates.push("bloodc".to_string());

    for candidate in candidates {
        let Some(path) = find_in_path(&candidate) else {
            continue;
        };
        let version_arg = vec!["--version".to_string()];
        let cwd = Path::new(".");
        let captured = match run_program(&path, &version_arg, cwd, &[]) {
            Ok(captured) => captured,
            Err(_) => continue,
        };
        let combined = captured.combined_trimmed();
        let version_line = combined
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("blood (version unknown)")
            .to_string();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("blood")
            .to_string();
        let version = parse_version(&version_line);
        return Some(Compiler {
            path,
            name,
            version_line,
            version,
        });
    }
    None
}

pub fn require_compiler() -> Result<Compiler, String> {
    let compiler = find_compiler().ok_or_else(compiler_missing_error)?;
    if !compiler.is_supported() {
        return Err(format!(
            "Blood compiler at {} is {} but blood-anything requires Blood {MIN_BLOOD_VERSION} or newer.\n\
             Upgrade it from https://github.com/anomalyco/blood or set BLOOD_BIN to a newer compiler.",
            compiler.path.display(),
            compiler.describe()
        ));
    }
    Ok(compiler)
}

pub fn clang_status() -> Option<String> {
    if let Ok(custom) = env::var("BLOOD_CC")
        && !custom.trim().is_empty()
    {
        let path = Path::new(custom.trim());
        if path.is_file() {
            return Some(custom.trim().to_string());
        }
    }
    find_in_path("clang").map(|path| path.display().to_string())
}

pub fn package_name_for(unit: &str) -> String {
    unit.replace('-', "_")
}

pub fn port_fn_name(unit: &str) -> String {
    format!("port_{}", package_name_for(unit))
}

pub fn default_binary_name(package: &str) -> String {
    if cfg!(windows) {
        format!("{package}.exe")
    } else {
        package.to_string()
    }
}

#[derive(Debug, Clone)]
pub struct UnitPaths {
    pub dir: PathBuf,
    pub manifest: PathBuf,
    pub package: PathBuf,
    pub source: PathBuf,
    pub cases: PathBuf,
    pub target: PathBuf,
    pub binary: PathBuf,
}

impl UnitPaths {
    pub fn new(cwd: &Path, unit: &str, manifest: &UnitManifest) -> Self {
        let dir = cwd.join("blood").join(unit);
        Self {
            manifest: dir.join("blood-anything.json"),
            package: dir.join("package.blood"),
            source: dir.join(&manifest.source),
            cases: dir.join(&manifest.cases),
            target: dir.join("target"),
            binary: dir.join(&manifest.binary),
            dir,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitManifest {
    pub schema: u32,
    pub unit: String,
    pub package: String,
    pub entry: String,
    pub source: String,
    pub cases: String,
    pub binary: String,
    pub effects: Vec<String>,
    pub original_cmd: Option<String>,
    /// Source language id from the built-in registry (e.g. "python").
    pub language: Option<String>,
    /// Original source file for function-level porting (relative to --cwd or absolute).
    pub original_file: Option<String>,
    /// Target function name for `json-function` protocol mode.
    pub function: Option<String>,
    /// `None`/`"stdio"` is legacy stdin/stdout byte replay; `"json-function"` is exact JSON function calls.
    pub protocol: Option<String>,
    /// Optional argument count used by deterministic function case generation.
    pub arity: Option<usize>,
}

impl UnitManifest {
    pub fn new(
        unit: &str,
        effects: Vec<String>,
        original_cmd: Option<String>,
    ) -> Result<Self, String> {
        let clean = sanitize_unit_name(unit)?;
        validate_effects(&effects)?;
        let package = package_name_for(&clean);
        let entry = format!("{package}.main");
        let binary = format!("target/{}", default_binary_name(&package));
        Ok(Self {
            schema: 1,
            unit: clean,
            package,
            entry,
            source: "src/port.blood".to_string(),
            cases: "cases/cases.jsonl".to_string(),
            binary,
            effects,
            original_cmd,
            language: None,
            original_file: None,
            function: None,
            protocol: None,
            arity: None,
        })
    }

    pub fn is_function_mode(&self) -> bool {
        self.protocol.as_deref() == Some("json-function")
            || (self.protocol.as_deref() != Some("stdio") && self.function.is_some())
    }

    pub fn configure_function(
        &mut self,
        language: Option<String>,
        original_file: Option<String>,
        function: Option<String>,
        protocol: Option<String>,
        arity: Option<usize>,
    ) -> Result<(), String> {
        if let Some(lang) = language {
            let resolved = crate::lang::find(&lang)
                .ok_or_else(|| format!("unsupported language '{lang}'; run `blood-anything languages` to list supported languages"))?;
            self.language = Some(resolved.id.to_string());
        }
        if let Some(file) = original_file {
            if file.trim().is_empty() {
                return Err("--file must not be empty".to_string());
            }
            self.original_file = Some(file);
        }
        if let Some(name) = function {
            let trimmed = name.trim();
            validate_function_name(trimmed)?;
            self.function = Some(trimmed.to_string());
        }
        if let Some(mode) = protocol {
            let normalized = mode.trim().to_ascii_lowercase();
            match normalized.as_str() {
                "auto" => {
                    self.protocol = if self.function.is_some() {
                        Some("json-function".to_string())
                    } else {
                        None
                    };
                }
                "stdio" => self.protocol = Some("stdio".to_string()),
                "json-function" => self.protocol = Some("json-function".to_string()),
                other => {
                    return Err(format!(
                        "unsupported protocol '{other}' (expected auto, stdio or json-function)"
                    ));
                }
            }
        } else if self.function.is_some() && self.protocol.as_deref() != Some("stdio") {
            self.protocol = Some("json-function".to_string());
        }
        if let Some(arity) = arity {
            self.arity = Some(arity);
        }
        Ok(())
    }

    pub fn to_json(&self) -> Json {
        let mut entries = vec![
            ("schema", Json::Int(i64::from(self.schema))),
            ("unit", Json::string(&self.unit)),
            ("package", Json::string(&self.package)),
            ("entry", Json::string(&self.entry)),
            ("source", Json::string(&self.source)),
            ("cases", Json::string(&self.cases)),
            ("binary", Json::string(&self.binary)),
            (
                "effects",
                Json::Array(self.effects.iter().cloned().map(Json::Str).collect()),
            ),
            (
                "original_cmd",
                Json::opt_string(self.original_cmd.as_deref()),
            ),
        ];
        if let Some(language) = &self.language {
            entries.push(("language", Json::string(language)));
        }
        if let Some(file) = &self.original_file {
            entries.push(("original_file", Json::string(file)));
        }
        if let Some(function) = &self.function {
            entries.push(("function", Json::string(function)));
        }
        if let Some(protocol) = &self.protocol {
            entries.push(("protocol", Json::string(protocol)));
        }
        if let Some(arity) = self.arity {
            entries.push(("arity", Json::Int(i64::try_from(arity).unwrap_or(i64::MAX))));
        }
        Json::Object(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_string(), value))
                .collect(),
        )
    }

    pub fn from_json(value: &Json) -> Result<Self, String> {
        if value.as_object().is_none() {
            return Err("manifest must be a JSON object".to_string());
        }
        let unit = value
            .get_str("unit")
            .ok_or_else(|| "manifest is missing string field \"unit\"".to_string())?
            .to_string();
        let clean = sanitize_unit_name(&unit)?;
        let package = value
            .get_str("package")
            .map(str::to_string)
            .unwrap_or_else(|| package_name_for(&clean));
        let entry = value
            .get_str("entry")
            .map(str::to_string)
            .unwrap_or_else(|| format!("{package}.main"));
        let source = value
            .get_str("source")
            .unwrap_or("src/port.blood")
            .to_string();
        let cases = value
            .get_str("cases")
            .unwrap_or("cases/cases.jsonl")
            .to_string();
        let binary = value
            .get_str("binary")
            .map(str::to_string)
            .unwrap_or_else(|| format!("target/{}", default_binary_name(&package)));
        let effects = match value.get("effects") {
            Some(Json::Array(items)) => {
                let mut effects = Vec::with_capacity(items.len());
                for item in items {
                    let Some(effect) = item.as_str() else {
                        return Err("manifest field \"effects\" must contain strings".to_string());
                    };
                    effects.push(effect.to_string());
                }
                effects
            }
            Some(_) => return Err("manifest field \"effects\" must be an array".to_string()),
            None => vec!["Console".to_string()],
        };
        let original_cmd = match value.get("original_cmd") {
            Some(Json::Str(cmd)) if !cmd.trim().is_empty() => Some(cmd.clone()),
            Some(Json::Str(_)) | Some(Json::Null) | None => None,
            Some(_) => return Err("manifest field \"original_cmd\" must be a string".to_string()),
        };
        let schema = match value.get("schema") {
            Some(Json::Int(schema)) => u32::try_from(*schema)
                .map_err(|_| "manifest field \"schema\" out of range".to_string())?,
            Some(_) => return Err("manifest field \"schema\" must be an integer".to_string()),
            None => 1,
        };
        validate_package_name(&package)?;
        validate_entry_name(&entry)?;
        validate_effects(&effects)?;
        validate_relative_path("source", &source)?;
        validate_relative_path("cases", &cases)?;
        validate_relative_path("binary", &binary)?;
        let language = match value.get("language") {
            Some(Json::Str(lang)) if !lang.trim().is_empty() => Some(lang.trim().to_string()),
            Some(Json::Str(_)) | Some(Json::Null) | None => None,
            Some(_) => return Err("manifest field \"language\" must be a string".to_string()),
        };
        let original_file = match value.get("original_file") {
            Some(Json::Str(file)) if !file.trim().is_empty() => Some(file.clone()),
            Some(Json::Str(_)) | Some(Json::Null) | None => None,
            Some(_) => {
                return Err("manifest field \"original_file\" must be a string".to_string());
            }
        };
        let function = match value.get("function") {
            Some(Json::Str(name)) if !name.trim().is_empty() => {
                let trimmed = name.trim();
                validate_function_name(trimmed)?;
                Some(trimmed.to_string())
            }
            Some(Json::Str(_)) | Some(Json::Null) | None => None,
            Some(_) => return Err("manifest field \"function\" must be a string".to_string()),
        };
        let protocol = match value.get("protocol") {
            Some(Json::Str(protocol)) if !protocol.trim().is_empty() => {
                let normalized = protocol.trim().to_ascii_lowercase();
                if !matches!(normalized.as_str(), "stdio" | "json-function" | "auto") {
                    return Err(format!(
                        "manifest field \"protocol\" has unsupported value '{protocol}'"
                    ));
                }
                Some(normalized)
            }
            Some(Json::Str(_)) | Some(Json::Null) | None => None,
            Some(_) => return Err("manifest field \"protocol\" must be a string".to_string()),
        };
        let arity = match value.get("arity") {
            Some(Json::Int(raw)) => Some(
                usize::try_from(*raw)
                    .map_err(|_| "manifest field \"arity\" out of range".to_string())?,
            ),
            Some(Json::Null) | None => None,
            Some(_) => return Err("manifest field \"arity\" must be an integer".to_string()),
        };
        Ok(Self {
            schema,
            unit: clean,
            package,
            entry,
            source,
            cases,
            binary,
            effects,
            original_cmd,
            language,
            original_file,
            function,
            protocol,
            arity,
        })
    }

    pub fn load(dir: &Path) -> Result<Self, String> {
        let path = dir.join("blood-anything.json");
        let text = fs::read_to_string(&path)
            .map_err(|err| format!("failed to read manifest {}: {err}", path.display()))?;
        let value = json::parse(&text)
            .map_err(|err| format!("invalid manifest {}: {err}", path.display()))?;
        Self::from_json(&value).map_err(|err| format!("{}: {err}", path.display()))
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        let path = dir.join("blood-anything.json");
        let text = format!("{}\n", self.to_json().to_pretty_string());
        write_file_atomic(&path, &text)
    }

    pub fn with_original_cmd(&mut self, cmd: Option<String>) -> &mut Self {
        if let Some(cmd) = cmd
            && !cmd.trim().is_empty()
        {
            self.original_cmd = Some(cmd);
        }
        self
    }
}

fn is_valid_ident(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
        && text
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn validate_package_name(package: &str) -> Result<(), String> {
    if !is_valid_ident(package) {
        return Err(format!(
            "manifest field \"package\" has invalid identifier '{package}'"
        ));
    }
    Ok(())
}

fn validate_entry_name(entry: &str) -> Result<(), String> {
    if entry.is_empty()
        || entry.starts_with('-')
        || entry.split('.').any(|part| !is_valid_ident(part))
    {
        return Err(format!(
            "manifest field \"entry\" must be a dot-separated identifier (got '{entry}')"
        ));
    }
    Ok(())
}

fn validate_effects(effects: &[String]) -> Result<(), String> {
    for effect in effects {
        let valid = !effect.is_empty()
            && effect
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_alphabetic())
            && effect
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '.');
        if !valid {
            return Err(format!("invalid effect name '{effect}'"));
        }
    }
    Ok(())
}

fn validate_function_name(name: &str) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("--function must not be empty".to_string());
    }
    if name.chars().any(char::is_control) {
        return Err("invalid function name: control characters are not allowed".to_string());
    }
    Ok(())
}

fn sanitize_comment_line(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn replace_placeholders(template: &str, replacements: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while !rest.is_empty() {
        let mut matched = None;
        for (needle, value) in replacements {
            if let Some(after) = rest.strip_prefix(needle) {
                matched = Some((*value, after));
                break;
            }
        }
        if let Some((value, after)) = matched {
            out.push_str(value);
            rest = after;
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        } else {
            break;
        }
    }
    out
}

fn has_windows_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn validate_relative_path(field: &str, path: &str) -> Result<(), String> {
    if path.is_empty()
        || path.contains('\0')
        || Path::new(path).is_absolute()
        || path.starts_with(['/', '\\'])
        || has_windows_drive_prefix(path)
        || path.split(['/', '\\']).any(|part| part == "..")
    {
        return Err(format!(
            "manifest field \"{field}\" must be a relative path inside the unit directory"
        ));
    }
    let mut has_normal = false;
    for component in Path::new(path).components() {
        match component {
            std::path::Component::Normal(_) => has_normal = true,
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(format!(
                    "manifest field \"{field}\" must be a relative path inside the unit directory"
                ));
            }
        }
    }
    if !has_normal {
        return Err(format!(
            "manifest field \"{field}\" must be a relative path inside the unit directory"
        ));
    }
    Ok(())
}

pub fn unit_dir(cwd: &Path, unit: &str) -> PathBuf {
    cwd.join("blood").join(unit)
}

pub fn validate_unit_paths(paths: &UnitPaths) -> Result<(), String> {
    if let Some(blood_root) = paths.dir.parent()
        && is_symlink(blood_root)
    {
        return Err(format!(
            "refusing to use symlinked blood directory {}",
            blood_root.display()
        ));
    }
    if is_symlink(&paths.dir) {
        return Err(format!(
            "refusing to use symlinked unit directory {}",
            paths.dir.display()
        ));
    }
    if paths.dir.exists() {
        for sub in [
            "src",
            "cases",
            "target",
            ".blood-anything",
            "dist",
            "bridge",
        ] {
            let sub_path = paths.dir.join(sub);
            if is_symlink(&sub_path) {
                return Err(format!(
                    "refusing to use symlinked unit subdirectory {}",
                    sub_path.display()
                ));
            }
        }
        ensure_within_dir(&paths.dir, &paths.source, "manifest source")?;
        ensure_within_dir(&paths.dir, &paths.cases, "manifest cases")?;
        ensure_within_dir(&paths.dir, &paths.binary, "manifest binary")?;
        ensure_within_dir(&paths.dir, &paths.package, "package manifest")?;
        ensure_within_dir(&paths.dir, &paths.manifest, "unit manifest")?;
    }
    Ok(())
}

pub fn load_unit(cwd: &Path, raw_unit: &str) -> Result<(UnitPaths, UnitManifest), String> {
    let unit = sanitize_unit_name(raw_unit)?;
    let blood_root = cwd.join("blood");
    if is_symlink(&blood_root) {
        return Err(format!(
            "refusing to load unit '{unit}' from symlinked directory {}",
            blood_root.display()
        ));
    }
    let dir = unit_dir(cwd, &unit);
    if is_symlink(&dir) {
        return Err(format!(
            "refusing to load unit '{unit}' from symlinked directory {}",
            dir.display()
        ));
    }
    if !dir.exists() {
        return Err(format!(
            "unit '{unit}' not found at {}; run `blood-anything bridge {unit}` first",
            dir.display()
        ));
    }
    let manifest = UnitManifest::load(&dir)?;
    if manifest.unit != unit {
        return Err(format!(
            "manifest in {} declares unit '{}' but directory is '{}'",
            dir.display(),
            manifest.unit,
            unit
        ));
    }
    let paths = UnitPaths::new(cwd, &unit, &manifest);
    validate_unit_paths(&paths)?;
    Ok((paths, manifest))
}

pub fn package_template(package: &str, entry: &str) -> String {
    format!(
        "Package {{\n    name: \"{package}\"\n    version: \"0.1.0\"\n    entry: \"{entry}\"\n}}\n"
    )
}

pub fn port_stub_template(unit: &str, effects: &[String]) -> String {
    let package = package_name_for(unit);
    let func = port_fn_name(unit);
    let effect_line = if effects.is_empty() {
        "Console".to_string()
    } else {
        effects.join(", ")
    };
    let mapped_services: Vec<&str> = effects
        .iter()
        .filter_map(|e| match e.as_str() {
            "Fs" => Some("std.sys.Fs (test with: provide { std.sys.MemFs })"),
            "Net" => Some("std.sys.Net (test with: provide { http.Call.Loopback })"),
            "Clock" => Some("std.sys.Clock (mockable in tests)"),
            "Console" => Some("std.sys.Stdio"),
            "Tasks" => Some("std.tasks.Tasks (test with: Tasks.Deterministic)"),
            _ => None,
        })
        .collect();
    let services_hint = if mapped_services.is_empty() {
        "Pure (no ambient services required)".to_string()
    } else {
        mapped_services.join("; ")
    };
    let template = r#"// Blood port generated by blood-anything (unit: __UNIT__).
// Suggested effects from analysis: __EFFECTS__
// Blood services: __SERVICES__
//
// Harness contract: `main` reads UTF-8 input from stdin, calls __FUNC__,
// and writes the returned string to stdout. Replace the body of __FUNC__
// with the ported logic and keep `main`/`read_stdin` as the CLI adapter.
//
// Blood tips:
//   - Declare capabilities with `needs { ... }` and errors with `fails { ... }`.
//   - Use `@derive(std.Json, Eq, Show)` for structured payloads.
//   - Replace live services in tests with `provide { std.sys.MemFs } { ... }`.
//   - Add property tests with shrinking via `(seed: u64, mut random: std.Tape)`.

namespace __PACKAGE__

pub fn __FUNC__(input: str) -> str {
    input.clone()
}

pub fn main() -> u8 needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let input = read_stdin()?
    std.sys.Stdio.write_out(__FUNC__(input))?
    0
}

priv fn read_stdin() -> str needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let buf = std.bytes.Bytes.new()
    while std.sys.Stdio.read_in(mut buf)? > 0 {}
    buf.to_str()?
}

test "port stub identity" {
    assert __FUNC__("blood") == "blood"
}

// Example property test (uncomment once ported):
// test "never panics on generated input" (seed: u64, mut random: std.Tape) {
//     let n = random.pick(128)
//     let _ = __FUNC__("x")
//     assert n <= 128
// }
"#;
    let effect_comment = sanitize_comment_line(&effect_line);
    replace_placeholders(
        template,
        &[
            ("__UNIT__", unit),
            ("__EFFECTS__", &effect_comment),
            ("__SERVICES__", &services_hint),
            ("__FUNC__", &func),
            ("__PACKAGE__", &package),
        ],
    )
}

fn blood_ident(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
        out.insert(0, '_');
    }
    out
}

/// Blood scaffold for a `json-function` port unit. The request on stdin is
/// `{"fn":"<function>","args":[...]}` and `main` emits the canonical
/// `{ok,value|error,stdout,stderr}` JSON response.
pub fn function_port_template(
    unit: &str,
    function: &str,
    arity: Option<usize>,
    effects: &[String],
    language: Option<&str>,
    original_file: Option<&str>,
) -> String {
    let package = package_name_for(unit);
    let fn_ident = format!("port_{}", blood_ident(function));
    let fn_json = crate::json::Json::string(function).to_compact_string();
    let req_json = crate::json::Json::string(
        crate::json::Json::object(vec![
            ("fn", crate::json::Json::string(function)),
            ("args", crate::json::Json::Array(Vec::new())),
        ])
        .to_compact_string(),
    )
    .to_compact_string();
    let fn_comment = sanitize_comment_line(function);
    let effect_line = if effects.is_empty() {
        "Console".to_string()
    } else {
        effects.join(", ")
    };
    let effect_comment = sanitize_comment_line(&effect_line);
    let mut arg_lines = String::new();
    let listed = arity.unwrap_or(1);
    for idx in 0..listed.min(16) {
        arg_lines.push_str(&format!(
            "//   let a{idx} = args.at({idx}) ?? std.json.Value.Null\n"
        ));
    }
    if arg_lines.is_empty() {
        arg_lines.push_str("//   (zero-argument function: use `args` directly if needed)\n");
    }
    let language_label = sanitize_comment_line(language.unwrap_or("original language"));
    let file_label = sanitize_comment_line(original_file.unwrap_or("(unknown original file)"));
    let template = r#"// Blood port generated by blood-anything (unit: __UNIT__).
// Function port: __FUNCTION__  (language: __LANGUAGE__, source: __FILE__)
// Suggested effects from analysis: __EFFECTS__
//
// Harness contract (`json-function` protocol):
//   stdin  : {"fn":"__FUNCTION__","args":[...]}   (one JSON request)
//   stdout : {"ok":true,"value":...,"stdout":"","stderr":""}
//         or {"ok":false,"error":{"type":"...","message":"..."},"stdout":"","stderr":""}
//
// Values use the same type-preserving markers as rust-anything when JSON alone
// would lose a distinction: {"$float":"1.0"}, {"$num":"NaN"} / "Infinity" /
// "-0", {"$int":"9007199254740993"}, {"$undefined":true}, {"$sym":"name"},
// {"$bytes":"<base64>"}, {"$tuple":[...]}, {"$set":[...]}, {"$hash":[[k,v]]}.
// The comparator checks types, values, object key sets, error type/message,
// stdout, stderr and the protocol envelope exactly (key order is ignored).
//
// Blood tips:
//   - Declare capabilities with `needs { ... }` and errors with `fails { ... }`.
//   - Keep ported logic pure; wire stdin/stdout only in `main`/`handle`.
//   - Replace the body of __FUNC__ with a faithful port of __FUNCTION__.
//   - Inputs available as:
__ARG_HINTS__

namespace __PACKAGE__

pub fn __FUNC__(args: std.json.Value) -> std.json.Value {
    let arg0 = args.at(0) ?? std.json.Value.Null
    response_ok(arg0)
}

priv fn response_ok(value: std.json.Value) -> std.json.Value {
    let obj = std.json.object()
    obj.push("ok", std.json.Value.Bool { value: true })
    obj.push("value", value)
    obj.push("stdout", std.json.Value.Str { value: "" })
    obj.push("stderr", std.json.Value.Str { value: "" })
    obj.finish()
}

priv fn response_err(kind: str, message: str) -> std.json.Value {
    let err = std.json.object()
    err.push("type", std.json.Value.Str { value: kind.clone() })
    err.push("message", std.json.Value.Str { value: message.clone() })
    let obj = std.json.object()
    obj.push("ok", std.json.Value.Bool { value: false })
    obj.push("error", err.finish())
    obj.push("stdout", std.json.Value.Str { value: "" })
    obj.push("stderr", std.json.Value.Str { value: "" })
    obj.finish()
}

pub fn handle(request: std.json.Value) -> std.json.Value {
    let name = request.get_view("fn") ?? return response_err("BadRequest", "missing fn")
    let fn_name = name.as_str() ?? ""
    let args = request.get_view("args") ?? std.json.Value.Null
    match fn_name {
        __FUNCTION_JSON__ => __FUNC__(args),
        _ => response_err("UnknownFunction", fn_name),
    }
}

pub fn main() -> u8 needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed, std.json.Bad } {
    let input = read_stdin()?
    let request = std.json.Value.parse(input)?
    let response = handle(request)
    std.sys.Stdio.write_out(response.encode())?
    0
}

priv fn read_stdin() -> str needs { std.sys.Stdio } fails { std.sys.IoError, std.Malformed } {
    let buf = std.bytes.Bytes.new()
    while std.sys.Stdio.read_in(mut buf)? > 0 {}
    buf.to_str()?
}

test "response envelope" {
    let request = std.json.Value.parse(__REQUEST_JSON__)?
    let response = handle(request)
    let ok = try { response.get("ok")? } catch { _ => std.json.Value.Null }
    assert ok.as_bool().is_some()
}
"#;
    replace_placeholders(
        template,
        &[
            ("__REQUEST_JSON__", &req_json),
            ("__FUNCTION_JSON__", &fn_json),
            ("__FUNCTION__", &fn_comment),
            ("__LANGUAGE__", &language_label),
            ("__FILE__", &file_label),
            ("__EFFECTS__", &effect_comment),
            ("__ARG_HINTS__", arg_lines.trim_end()),
            ("__UNIT__", unit),
            ("__FUNC__", &fn_ident),
            ("__PACKAGE__", &package),
        ],
    )
}

pub fn gitignore_template() -> &'static str {
    ".blood/\ntarget/\ndist/\n"
}

#[cfg(test)]
pub fn scaffold_unit(
    cwd: &Path,
    raw_unit: &str,
    effects: Vec<String>,
    original_cmd: Option<String>,
    force: bool,
) -> Result<(UnitPaths, UnitManifest), String> {
    let manifest = UnitManifest::new(raw_unit, effects, original_cmd)?;
    scaffold_unit_with_manifest(cwd, manifest, force)
}

pub fn scaffold_unit_with_manifest(
    cwd: &Path,
    manifest: UnitManifest,
    force: bool,
) -> Result<(UnitPaths, UnitManifest), String> {
    let unit = manifest.unit.clone();
    let dir = unit_dir(cwd, &unit);
    let manifest_path = dir.join("blood-anything.json");
    if manifest_path.exists() && !force {
        return Err(format!(
            "unit '{unit}' already exists at {} (use --force to overwrite)",
            dir.display()
        ));
    }
    let paths = UnitPaths::new(cwd, &unit, &manifest);
    validate_unit_paths(&paths)?;
    write_file_atomic(
        &paths.package,
        &package_template(&manifest.package, &manifest.entry),
    )?;
    manifest.save(&dir)?;
    let source = if manifest.is_function_mode() {
        function_port_template(
            &unit,
            manifest.function.as_deref().unwrap_or("main"),
            manifest.arity,
            &manifest.effects,
            manifest.language.as_deref(),
            manifest.original_file.as_deref(),
        )
    } else {
        port_stub_template(&unit, &manifest.effects)
    };
    write_file_atomic(&paths.source, &source)?;
    write_file_atomic(&dir.join("cases").join(".gitkeep"), "")?;
    write_file_atomic(&dir.join(".gitignore"), gitignore_template())?;
    Ok((paths, manifest))
}

#[derive(Debug, Clone)]
pub struct BuildResult {
    pub compiler: Compiler,
    pub binary: PathBuf,
    pub source_bytes: usize,
    pub source_sha256: String,
}

pub fn build_unit(paths: &UnitPaths, manifest: &UnitManifest) -> Result<BuildResult, String> {
    let compiler = require_compiler()?;
    let source = fs::read_to_string(&paths.source)
        .map_err(|err| format!("failed to read {}: {err}", paths.source.display()))?;
    if let Some(parent) = paths.binary.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }
    // `blood build` runs with its working directory inside the unit, so a
    // relative `-o` path (e.g. when `--cwd` is relative) must be anchored to
    // the caller's working directory first.
    let output = std::path::absolute(&paths.binary).unwrap_or_else(|_| paths.binary.clone());
    let args = vec![
        "build".to_string(),
        manifest.entry.clone(),
        "-o".to_string(),
        output.to_string_lossy().into_owned(),
    ];
    let captured = run_program(&compiler.path, &args, &paths.dir, &[])?;
    if !captured.success {
        return Err(format!(
            "blood build failed for '{}':\n{}",
            manifest.unit,
            captured.diagnostic()
        ));
    }
    if !output.is_file() {
        return Err(format!(
            "blood build reported success but did not produce {}",
            output.display()
        ));
    }
    let source_sha256 = sha256_hex(source.as_bytes());
    let metadata = Json::object(vec![
        ("schema", Json::Int(1)),
        ("status", Json::string("ok")),
        ("unit", Json::string(&manifest.unit)),
        ("package", Json::string(&manifest.package)),
        ("entry", Json::string(&manifest.entry)),
        ("compiler", Json::string(compiler.describe())),
        ("source", Json::string(&manifest.source)),
        ("source_sha256", Json::string(&source_sha256)),
        (
            "source_bytes",
            Json::Int(i64::try_from(source.len()).unwrap_or(i64::MAX)),
        ),
        ("binary", Json::string(&manifest.binary)),
    ]);
    write_file_atomic(
        &paths.target.join("build.json"),
        &format!("{}\n", metadata.to_pretty_string()),
    )?;
    Ok(BuildResult {
        compiler,
        binary: paths.binary.clone(),
        source_bytes: source.len(),
        source_sha256,
    })
}

pub fn check_unit(cwd: &Path, args: &[&str]) -> Result<Captured, String> {
    let compiler = require_compiler()?;
    let positional: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    run_program(&compiler.path, &positional, cwd, &[])
}

pub fn run_check(paths: &UnitPaths) -> Result<Captured, String> {
    check_unit(&paths.dir, &["check"])
}

pub fn run_tests(paths: &UnitPaths) -> Result<Captured, String> {
    check_unit(&paths.dir, &["test"])
}

pub fn binary_is_current(paths: &UnitPaths, _manifest: &UnitManifest) -> bool {
    let Ok(binary_meta) = fs::metadata(&paths.binary) else {
        return false;
    };
    let Ok(binary_time) = binary_meta.modified() else {
        return false;
    };
    let inputs = [&paths.source, &paths.package, &paths.manifest];
    for input in inputs {
        match fs::metadata(input).and_then(|meta| meta.modified()) {
            Ok(time) => {
                if time > binary_time {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    true
}

pub fn ensure_built(paths: &UnitPaths, manifest: &UnitManifest) -> Result<PathBuf, String> {
    // Replay commands run with their working directory set to `--cwd`, which
    // may itself be relative. Return an absolute executable path so a relative
    // `--cwd` never resolves the binary twice.
    let absolute = std::path::absolute(&paths.binary).unwrap_or_else(|_| paths.binary.clone());
    if binary_is_current(paths, manifest) {
        return Ok(absolute);
    }
    build_unit(paths, manifest)?;
    Ok(absolute)
}

pub fn detect_tests(paths: &UnitPaths) -> bool {
    if let Ok(source) = fs::read_to_string(&paths.source) {
        for line in source.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("test ") || trimmed.starts_with("test\t") {
                return true;
            }
        }
    }
    if let Ok(files) = collect_files(&paths.dir, 200) {
        for file in files {
            let name = file
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if name.ends_with("_tests.blood")
                || name.ends_with("_spec.blood")
                || name == "tests.blood"
            {
                return true;
            }
        }
    }
    false
}

/// Replace comments and string/char literal contents with spaces (keeping
/// newlines) so keyword and delimiter checks ignore them.
pub fn code_only(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while idx < bytes.len() {
        let byte = bytes[idx];
        if byte == b'/' && idx + 1 < bytes.len() && bytes[idx + 1] == b'/' {
            while idx < bytes.len() && bytes[idx] != b'\n' {
                out.push(b' ');
                idx += 1;
            }
            continue;
        }
        if byte == b'/' && idx + 1 < bytes.len() && bytes[idx + 1] == b'*' {
            let mut depth = 1usize;
            out.push(b' ');
            out.push(b' ');
            idx += 2;
            while idx < bytes.len() && depth > 0 {
                if bytes[idx] == b'/' && idx + 1 < bytes.len() && bytes[idx + 1] == b'*' {
                    depth += 1;
                    out.push(b' ');
                    out.push(b' ');
                    idx += 2;
                } else if bytes[idx] == b'*' && idx + 1 < bytes.len() && bytes[idx + 1] == b'/' {
                    depth -= 1;
                    out.push(b' ');
                    out.push(b' ');
                    idx += 2;
                } else {
                    out.push(if bytes[idx] == b'\n' { b'\n' } else { b' ' });
                    idx += 1;
                }
            }
            continue;
        }
        if byte == b'r' || byte == b'b' {
            // Raw string: r"..." / r#"..."# / br#"..."#
            let mut probe = idx + 1;
            if byte == b'b' && probe < bytes.len() && bytes[probe] == b'r' {
                probe += 1;
            }
            let mut hashes = 0usize;
            while probe < bytes.len() && bytes[probe] == b'#' {
                hashes += 1;
                probe += 1;
            }
            if probe < bytes.len() && bytes[probe] == b'"' {
                let is_raw = byte == b'r'
                    || (byte == b'b' && idx + 1 < bytes.len() && bytes[idx + 1] == b'r');
                if is_raw {
                    for &raw in &bytes[idx..=probe] {
                        out.push(if raw == b'\n' { b'\n' } else { b' ' });
                    }
                    idx = probe + 1;
                    while idx < bytes.len() {
                        if bytes[idx] == b'"' {
                            let mut check = idx + 1;
                            let mut matched = 0usize;
                            while check < bytes.len() && bytes[check] == b'#' && matched < hashes {
                                matched += 1;
                                check += 1;
                            }
                            if matched == hashes {
                                for &raw in &bytes[idx..check] {
                                    out.push(if raw == b'\n' { b'\n' } else { b' ' });
                                }
                                idx = check;
                                break;
                            }
                        }
                        out.push(if bytes[idx] == b'\n' { b'\n' } else { b' ' });
                        idx += 1;
                    }
                    continue;
                }
            }
        }
        if byte == b'"' {
            out.push(b' ');
            idx += 1;
            while idx < bytes.len() {
                let current = bytes[idx];
                if current == b'\\' {
                    out.push(b' ');
                    idx += 1;
                    if idx < bytes.len() {
                        out.push(if bytes[idx] == b'\n' { b'\n' } else { b' ' });
                        idx += 1;
                    }
                    continue;
                }
                if current == b'"' {
                    out.push(b' ');
                    idx += 1;
                    break;
                }
                out.push(if current == b'\n' { b'\n' } else { b' ' });
                idx += 1;
            }
            continue;
        }
        if byte == b'\'' {
            // Only mask complete single-line char literals ('a', '\n', '\u{...}'),
            // never lifetimes like `'a` that could hide subsequent code.
            let mut probe = idx + 1;
            if probe < bytes.len() && bytes[probe] == b'\\' {
                probe += 1;
                if probe < bytes.len()
                    && bytes[probe] == b'u'
                    && bytes.get(probe + 1) == Some(&b'{')
                {
                    probe += 2;
                    while probe < bytes.len() && bytes[probe] != b'}' && bytes[probe] != b'\n' {
                        probe += 1;
                    }
                    if bytes.get(probe) == Some(&b'}') {
                        probe += 1;
                    }
                } else if probe < bytes.len() && bytes[probe] != b'\n' {
                    probe += 1;
                }
            } else if probe < bytes.len() && bytes[probe] != b'\n' {
                let ch_len = source[probe..].chars().next().map_or(1, char::len_utf8);
                probe += ch_len;
            }
            if bytes.get(probe) == Some(&b'\'') {
                out.extend(std::iter::repeat_n(b' ', probe - idx + 1));
                idx = probe + 1;
                continue;
            }
        }
        out.push(byte);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn source_has_unsafe(source: &str) -> Option<usize> {
    let cleaned = code_only(source);
    for (idx, line) in cleaned.lines().enumerate() {
        for token in line.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_')) {
            if token == "unsafe" {
                return Some(idx + 1);
            }
        }
    }
    None
}

pub fn balanced_delimiters(source: &str) -> bool {
    let cleaned = code_only(source);
    let mut braces = 0i64;
    let mut parens = 0i64;
    let mut brackets = 0i64;
    for ch in cleaned.chars() {
        match ch {
            '{' => braces += 1,
            '}' => {
                braces -= 1;
                if braces < 0 {
                    return false;
                }
            }
            '(' => parens += 1,
            ')' => {
                parens -= 1;
                if parens < 0 {
                    return false;
                }
            }
            '[' => brackets += 1,
            ']' => {
                brackets -= 1;
                if brackets < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    braces == 0 && parens == 0 && brackets == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_compiler_versions_and_checks_minimum() {
        assert_eq!(
            parse_version("blood 0.0.19 (#5e13f0cd, store vintage #c0ae8ad1)"),
            Some((0, 0, 19))
        );
        assert_eq!(parse_version("blood v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("blood unknown"), None);
        let old = Compiler {
            path: PathBuf::from("blood"),
            name: "blood".to_string(),
            version_line: "blood 0.0.18".to_string(),
            version: Some((0, 0, 18)),
        };
        assert!(!old.is_supported());
        let current = Compiler {
            path: PathBuf::from("blood"),
            name: "blood".to_string(),
            version_line: "blood 0.0.19".to_string(),
            version: Some((0, 0, 19)),
        };
        assert!(current.is_supported());
        let unknown = Compiler {
            path: PathBuf::from("blood"),
            name: "blood".to_string(),
            version_line: "blood custom build".to_string(),
            version: None,
        };
        assert!(unknown.is_supported());
    }

    #[test]
    fn detects_unsafe_only_in_code() {
        assert_eq!(source_has_unsafe("pub fn f() { unsafe { } }"), Some(1));
        assert_eq!(
            source_has_unsafe("// unsafe in comment\npub fn f() { let s = \"unsafe\"; }"),
            None
        );
        assert_eq!(
            source_has_unsafe("pub fn f() { let s = r#\"unsafe\"#; }"),
            None
        );
        assert_eq!(source_has_unsafe("pub fn f() { let unsafe_fn = 1; }"), None);
        assert_eq!(source_has_unsafe("pub fn f() {\n  unsafe\n}"), Some(2));
    }

    #[test]
    fn balances_delimiters_ignoring_literals_and_comments() {
        assert!(balanced_delimiters("pub fn f() { let s = \"({\"; }"));
        assert!(balanced_delimiters("// {\n"));
        assert!(!balanced_delimiters("pub fn f() { "));
        assert!(!balanced_delimiters("pub fn f()) {}"));
        assert!(!balanced_delimiters("let x = [1, 2;"));
    }

    #[test]
    fn manifest_round_trips_and_upgrades_legacy_demo_manifest() {
        let manifest = UnitManifest::new("greet-api", vec!["Console".to_string()], None).unwrap();
        let parsed = UnitManifest::from_json(&manifest.to_json()).unwrap();
        assert_eq!(parsed, manifest);
        assert_eq!(parsed.package, "greet_api");
        assert_eq!(parsed.entry, "greet_api.main");

        let legacy = json::parse(
            r#"{"unit":"greet","mode":"demo","source":"src/port.blood","cases":"cases/cases.jsonl","effects":["Console","Error"]}"#,
        )
        .unwrap();
        let upgraded = UnitManifest::from_json(&legacy).unwrap();
        assert_eq!(upgraded.package, "greet");
        assert_eq!(upgraded.entry, "greet.main");
        assert!(upgraded.binary.starts_with("target/"));
        assert!(upgraded.original_cmd.is_none());
    }

    #[test]
    fn rejects_manifest_paths_that_escape_the_unit() {
        let value = json::parse(r#"{"unit":"x","source":"../../etc/passwd"}"#).unwrap();
        assert!(UnitManifest::from_json(&value).is_err());
        let win_drive = json::parse(r#"{"unit":"x","source":"C:secret.blood"}"#).unwrap();
        assert!(UnitManifest::from_json(&win_drive).is_err());
        let dot_only = json::parse(r#"{"unit":"x","binary":"."}"#).unwrap();
        assert!(UnitManifest::from_json(&dot_only).is_err());
        let bad_entry = json::parse(r#"{"unit":"x","entry":"--flag"}"#).unwrap();
        assert!(UnitManifest::from_json(&bad_entry).is_err());
        let bad_effect = json::parse(r#"{"unit":"x","effects":["Console\nunsafe {}"]}"#).unwrap();
        assert!(UnitManifest::from_json(&bad_effect).is_err());
        let bad_fn = json::parse(r#"{"unit":"x","function":"foo\nunsafe {}"}"#).unwrap();
        assert!(UnitManifest::from_json(&bad_fn).is_err());
    }

    #[test]
    fn detects_unsafe_across_block_comments_and_lifetimes() {
        assert_eq!(source_has_unsafe("/* \" */ unsafe { } /* \" */"), Some(1));
        assert_eq!(
            source_has_unsafe("/* outer /* \" */ inner */ unsafe { }"),
            Some(1)
        );
        assert_eq!(
            source_has_unsafe("fn f<'a>(x: &'a str) { unsafe { } let y = 'b'; }"),
            Some(1)
        );
        assert_eq!(
            source_has_unsafe("/* unsafe */ fn f() { let c = 'a'; }"),
            None
        );
    }

    #[test]
    fn function_template_does_not_reexpand_placeholders_or_break_comments() {
        let rendered = function_port_template(
            "demo",
            "__PACKAGE__\nunsafe {}",
            Some(1),
            &["Console\nunsafe {}".to_string()],
            Some("python\nunsafe {}"),
            Some("a.py\nunsafe {}"),
        );
        assert!(source_has_unsafe(&rendered).is_none());
        assert!(rendered.contains("match fn_name {\n        \"__PACKAGE__\\nunsafe {}\" =>"));
    }

    #[test]
    fn templates_generate_valid_shaped_blood() {
        let stub = port_stub_template("greet-api", &["Console".to_string()]);
        assert!(stub.contains("pub fn port_greet_api(input: str) -> str"));
        assert!(stub.contains("needs { std.sys.Stdio }"));
        assert!(balanced_delimiters(&stub));
        assert!(source_has_unsafe(&stub).is_none());
    }
}
