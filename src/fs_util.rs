use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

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
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp-{}", std::process::id()));
    fs::write(&tmp_path, content)
        .map_err(|err| format!("failed to write {}: {err}", tmp_path.display()))?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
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
