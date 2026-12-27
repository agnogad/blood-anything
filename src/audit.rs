//! Append-only JSONL audit log at `blood/audit.jsonl`.

use crate::json::{self, Json};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub ts: u64,
    pub action: String,
    pub unit: Option<String>,
    pub status: String,
    pub detail: String,
}

impl AuditEntry {
    pub fn to_json(&self) -> Json {
        Json::object(vec![
            ("ts", Json::Int(i64::try_from(self.ts).unwrap_or(0))),
            ("action", Json::string(&self.action)),
            ("unit", Json::opt_string(self.unit.as_deref())),
            ("status", Json::string(&self.status)),
            ("detail", Json::string(&self.detail)),
        ])
    }

    pub fn from_json(value: &Json) -> Option<Self> {
        let ts = value
            .get("ts")
            .and_then(Json::as_i64)
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(0);
        let action = value.get("action").and_then(Json::as_str)?.to_string();
        let unit = value
            .get("unit")
            .and_then(Json::as_str)
            .map(ToString::to_string);
        let status = value
            .get("status")
            .and_then(Json::as_str)
            .unwrap_or("ok")
            .to_string();
        let detail = value
            .get("detail")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        Some(Self {
            ts,
            action,
            unit,
            status,
            detail,
        })
    }
}

pub fn audit_log_path(cwd: &Path) -> PathBuf {
    cwd.join("blood").join("audit.jsonl")
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn append_event(
    cwd: &Path,
    action: &str,
    unit: Option<&str>,
    status: &str,
    detail: &str,
) -> Result<(), String> {
    let blood_dir = cwd.join("blood");
    if crate::fs_util::is_symlink(&blood_dir) {
        return Err(format!(
            "refusing to write audit log through symlinked directory {}",
            blood_dir.display()
        ));
    }
    let path = audit_log_path(cwd);
    if crate::fs_util::is_symlink(&path) {
        return Err(format!(
            "refusing to append audit log to symlink {}",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }
    let entry = AuditEntry {
        ts: now_epoch_secs(),
        action: action.to_string(),
        unit: unit.map(ToString::to_string),
        status: status.to_string(),
        detail: detail.to_string(),
    };
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|err| format!("failed to open {}: {err}", path.display()))?;
    writeln!(file, "{}", entry.to_json().to_compact_string())
        .map_err(|err| format!("failed to write {}: {err}", path.display()))
}

pub fn load_events(cwd: &Path) -> Result<Vec<AuditEntry>, String> {
    let path = audit_log_path(cwd);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let mut entries = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(value) = json::parse(trimmed)
            && let Some(entry) = AuditEntry::from_json(&value)
        {
            entries.push(entry);
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_and_reads_audit_events() {
        let dir = std::env::temp_dir().join(format!("blood-audit-test-{}", now_epoch_secs()));
        let _ = fs::remove_dir_all(&dir);
        append_event(&dir, "bridge", Some("greet"), "ok", "scaffolded").unwrap();
        append_event(&dir, "gate", Some("greet"), "fail", "missing compiler").unwrap();
        let events = load_events(&dir).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].action, "bridge");
        assert_eq!(events[0].unit.as_deref(), Some("greet"));
        assert_eq!(events[1].status, "fail");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_audit_log() {
        let dir = std::env::temp_dir().join(format!(
            "blood-audit-symlink-{}",
            crate::fs_util::unique_temp_suffix()
        ));
        let blood = dir.join("blood");
        fs::create_dir_all(&blood).unwrap();
        let outside = dir.join("outside.jsonl");
        fs::write(&outside, "").unwrap();
        std::os::unix::fs::symlink(&outside, blood.join("audit.jsonl")).unwrap();
        assert!(append_event(&dir, "bridge", Some("g"), "ok", "x").is_err());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "");
        let _ = fs::remove_dir_all(&dir);
    }
}
