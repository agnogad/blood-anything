use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn unique_temp_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}-{nanos}-{seq}", std::process::id())
}

/// Create a new private directory under `std::env::temp_dir()` exclusively so
/// a pre-existing directory or symlink can never be hijacked.
pub fn create_private_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let base = env::temp_dir();
    for _ in 0..64 {
        let candidate = base.join(format!("{prefix}-{}", unique_temp_suffix()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "failed to create temp dir {}: {err}",
                    candidate.display()
                ));
            }
        }
    }
    Err(format!("failed to create unique temp dir for '{prefix}'"))
}

/// Return true if `path` exists as a symlink itself (without following it).
pub fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

/// Return true if `candidate` resolves to a location inside `root` after
/// verifying no component beneath `root` is a symlink and canonicalizing
/// existing components, rejecting symlink escapes.
pub fn ensure_within_dir(root: &Path, candidate: &Path, label: &str) -> Result<(), String> {
    if let Ok(rel) = candidate.strip_prefix(root) {
        let mut cursor = root.to_path_buf();
        for component in rel.components() {
            cursor.push(component);
            if is_symlink(&cursor) {
                return Err(format!(
                    "{label} {} traverses symlink component {}",
                    candidate.display(),
                    cursor.display()
                ));
            }
        }
    }
    let root_canon = fs::canonicalize(root)
        .map_err(|err| format!("failed to resolve directory {}: {err}", root.display()))?;
    // Walk up until we find an existing ancestor to canonicalize so new output
    // files (like a not-yet-built binary) are still verified against symlinks.
    let mut existing = candidate;
    while !existing.exists() && !is_symlink(existing) {
        match existing.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => existing = parent,
            _ => return Err(format!("{label} escapes directory {}", root.display())),
        }
    }
    let resolved = fs::canonicalize(existing)
        .map_err(|err| format!("failed to resolve {label} {}: {err}", candidate.display()))?;
    if !resolved.starts_with(&root_canon) {
        return Err(format!(
            "{label} {} resolves outside {}",
            candidate.display(),
            root.display()
        ));
    }
    Ok(())
}

pub const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".blood",
    ".venv",
    ".tox",
    ".pytest_cache",
    ".gradle",
    ".idea",
    ".vs",
    "target",
    "node_modules",
    "dist",
    "build",
    "out",
    ".next",
    ".cache",
    "vendor",
    "coverage",
    "__pycache__",
    "blood-demo",
];

pub fn write_file_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create directory {}: {err}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    let mut tmp_path = None;
    let mut tmp_file = None;
    for _ in 0..64 {
        let candidate = path.with_file_name(format!(".{file_name}.tmp-{}", unique_temp_suffix()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                tmp_path = Some(candidate);
                tmp_file = Some(file);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!("failed to create {}: {err}", candidate.display()));
            }
        }
    }
    let (Some(tmp_path), Some(mut file)) = (tmp_path, tmp_file) else {
        return Err(format!(
            "failed to allocate temporary file for {}",
            path.display()
        ));
    };
    if let Err(err) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.flush())
    {
        drop(file);
        if let Err(rm_err) = fs::remove_file(&tmp_path) {
            let _ = rm_err;
        }
        return Err(format!("failed to write {}: {err}", tmp_path.display()));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp_path, path) {
        if let Err(rm_err) = fs::remove_file(&tmp_path) {
            let _ = rm_err;
        }
        return Err(format!("failed to replace {}: {err}", path.display()));
    }
    Ok(())
}

pub fn collect_files(root: &Path, max_files: usize) -> Result<Vec<PathBuf>, String> {
    if root.is_file() {
        return Ok(vec![root.to_path_buf()]);
    }
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if out.len() >= max_files {
            break;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            if out.len() >= max_files {
                break;
            }
            let path = entry.path();
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                if !SKIP_DIRS.contains(&name.as_ref()) {
                    stack.push(path);
                }
            } else if file_type.is_file() {
                out.push(path);
            }
        }
    }

    out.sort();
    Ok(out)
}

pub fn count_lines(path: &Path) -> usize {
    match fs::read_to_string(path) {
        Ok(text) => text.lines().count(),
        Err(_) => 0,
    }
}

fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn find_in_path(bin: &str) -> Option<PathBuf> {
    if bin.contains('/') || bin.contains('\\') {
        let path = PathBuf::from(bin);
        if is_executable(&path) {
            return Some(path);
        }
        #[cfg(windows)]
        {
            let exe = PathBuf::from(format!("{bin}.exe"));
            if is_executable(&exe) {
                return Some(exe);
            }
        }
        return None;
    }
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if is_executable(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{bin}.exe"));
            if is_executable(&exe) {
                return Some(exe);
            }
        }
    }
    None
}

pub fn tool_version(bin: &str, arg: &str) -> Option<String> {
    let path = find_in_path(bin)?;
    let output = Command::new(&path).arg(arg).output().ok()?;
    if !output.status.success() {
        return Some("present".to_string());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let first_line = stdout
        .lines()
        .chain(stderr.lines())
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("present");
    Some(first_line.to_string())
}

pub fn sanitize_unit_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("unit name cannot be empty".to_string());
    }
    if trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(format!(
            "invalid unit name '{trimmed}': path separators not allowed"
        ));
    }
    let valid = trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !valid {
        return Err(format!(
            "invalid unit name '{trimmed}': use ASCII letters, digits, '-' or '_'"
        ));
    }
    let Some(first) = trimmed.chars().next() else {
        return Err("unit name cannot be empty".to_string());
    };
    if !first.is_ascii_alphabetic() {
        return Err(format!(
            "invalid unit name '{trimmed}': must start with an ASCII letter"
        ));
    }
    if trimmed.len() > 64 {
        return Err(format!(
            "invalid unit name '{trimmed}': must be at most 64 characters"
        ));
    }
    if matches!(trimmed, "std" | "blood") {
        return Err(format!(
            "invalid unit name '{trimmed}': reserved by the Blood compiler"
        ));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn validates_unit_names() {
        assert_eq!(sanitize_unit_name("math-core").unwrap(), "math-core");
        assert_eq!(sanitize_unit_name("parser_2").unwrap(), "parser_2");
        assert!(sanitize_unit_name("../evil").is_err());
        assert!(sanitize_unit_name("a/b").is_err());
        assert!(sanitize_unit_name("").is_err());
        assert!(sanitize_unit_name("2fast").is_err());
        assert!(sanitize_unit_name("std").is_err());
    }

    #[test]
    fn writes_files_atomically_and_creates_parents() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("blood-anything-fs-{nanos}"));
        let path = dir.join("nested").join("file.txt");
        write_file_atomic(&path, "first").unwrap();
        write_file_atomic(&path, "second").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "second");
        let _ = fs::remove_dir_all(&dir);
    }
}
