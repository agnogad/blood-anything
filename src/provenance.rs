//! Recording provenance, integrity checks, and local evidence receipts.
//!
//! A recording is only useful if it still describes the original program and
//! was not edited afterwards. `record` writes `recorded-from.json` with the
//! case digest and a fingerprint of the source tree; `diff`, `gate`,
//! `confidence`, `obligations` and `next` verify it.

use crate::blood::{UnitManifest, UnitPaths};
use crate::cases::{Case, cases_to_text};
use crate::fs_util::{collect_files, write_file_atomic};
use crate::json::{self, Json};
use crate::sha256::sha256_hex;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const META_FILE: &str = "recorded-from.json";
pub const RECEIPT_DIR: &str = ".blood-anything";
const MAX_FINGERPRINT_FILES: usize = 20_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityStatus {
    Ok,
    Missing,
    Invalid,
    Tampered,
    Stale,
}

impl IntegrityStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            IntegrityStatus::Ok => "ok",
            IntegrityStatus::Missing => "missing",
            IntegrityStatus::Invalid => "invalid",
            IntegrityStatus::Tampered => "tampered",
            IntegrityStatus::Stale => "stale",
        }
    }

    pub fn is_ok(&self) -> bool {
        matches!(self, IntegrityStatus::Ok)
    }
}

#[derive(Debug, Clone)]
pub struct RecordingMeta {
    pub schema: u32,
    pub unit: String,
    pub original_cmd: Option<String>,
    pub recorded_at: u64,
    pub tool_version: String,
    pub cases_sha256: String,
    pub cases_count: usize,
    pub source_files: usize,
    pub source_sha256: String,
}

impl RecordingMeta {
    pub fn to_json(&self) -> Json {
        Json::object(vec![
            ("schema", Json::Int(i64::from(self.schema))),
            ("unit", Json::string(&self.unit)),
            (
                "original_cmd",
                Json::opt_string(self.original_cmd.as_deref()),
            ),
            (
                "recorded_at",
                Json::Int(i64::try_from(self.recorded_at).unwrap_or(i64::MAX)),
            ),
            ("tool_version", Json::string(&self.tool_version)),
            ("cases_sha256", Json::string(&self.cases_sha256)),
            (
                "cases_count",
                Json::Int(i64::try_from(self.cases_count).unwrap_or(i64::MAX)),
            ),
            (
                "source_files",
                Json::Int(i64::try_from(self.source_files).unwrap_or(i64::MAX)),
            ),
            ("source_sha256", Json::string(&self.source_sha256)),
        ])
    }

    pub fn from_json(value: &Json) -> Result<Self, String> {
        if value.as_object().is_none() {
            return Err("recording metadata must be a JSON object".to_string());
        }
        let unit = value
            .get_str("unit")
            .ok_or_else(|| "recording metadata is missing string field \"unit\"".to_string())?
            .to_string();
        let original_cmd = match value.get("original_cmd") {
            Some(Json::Str(cmd)) if !cmd.trim().is_empty() => Some(cmd.clone()),
            Some(Json::Str(_)) | Some(Json::Null) | None => None,
            Some(_) => {
                return Err(
                    "recording metadata field \"original_cmd\" must be a string".to_string()
                );
            }
        };
        let recorded_at = value
            .get("recorded_at")
            .and_then(Json::as_i64)
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(0);
        let cases_sha256 = value
            .get_str("cases_sha256")
            .ok_or_else(|| {
                "recording metadata is missing string field \"cases_sha256\"".to_string()
            })?
            .to_string();
        let cases_count = value
            .get("cases_count")
            .and_then(Json::as_i64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        let source_files = value
            .get("source_files")
            .and_then(Json::as_i64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        let source_sha256 = value
            .get_str("source_sha256")
            .ok_or_else(|| {
                "recording metadata is missing string field \"source_sha256\"".to_string()
            })?
            .to_string();
        let schema =
            u32::try_from(value.get("schema").and_then(Json::as_i64).unwrap_or(1)).unwrap_or(1);
        Ok(Self {
            schema,
            unit,
            original_cmd,
            recorded_at,
            tool_version: value
                .get_str("tool_version")
                .unwrap_or("unknown")
                .to_string(),
            cases_sha256,
            cases_count,
            source_files,
            source_sha256,
        })
    }
}

#[derive(Debug, Clone)]
pub struct IntegrityReport {
    pub status: IntegrityStatus,
    pub detail: String,
}

impl IntegrityReport {
    pub fn ok(&self) -> bool {
        self.status.is_ok()
    }
}

#[derive(Debug, Clone)]
pub struct GateReceipt {
    pub unit: String,
    pub verdict: String,
    pub passed: bool,
    pub tool_version: String,
    pub source_sha256: String,
    pub cases_sha256: String,
    pub recording_status: String,
    pub compiler: Option<String>,
    pub verifier_sha256: String,
    pub matched: usize,
    pub total: usize,
    pub differential_seed: Option<u64>,
    pub differential_checked: usize,
    pub differential_matched: usize,
    pub created_at: u64,
}

impl GateReceipt {
    pub fn to_json(&self) -> Json {
        Json::object(vec![
            ("schema", Json::Int(1)),
            ("unit", Json::string(&self.unit)),
            ("verdict", Json::string(&self.verdict)),
            ("passed", Json::Bool(self.passed)),
            ("tool_version", Json::string(&self.tool_version)),
            ("source_sha256", Json::string(&self.source_sha256)),
            ("cases_sha256", Json::string(&self.cases_sha256)),
            ("recording_status", Json::string(&self.recording_status)),
            ("compiler", Json::opt_string(self.compiler.as_deref())),
            ("verifier_sha256", Json::string(&self.verifier_sha256)),
            (
                "matched",
                Json::Int(i64::try_from(self.matched).unwrap_or(i64::MAX)),
            ),
            (
                "total",
                Json::Int(i64::try_from(self.total).unwrap_or(i64::MAX)),
            ),
            (
                "differential_seed",
                match self.differential_seed {
                    Some(seed) => Json::Int(i64::try_from(seed).unwrap_or(i64::MAX)),
                    None => Json::Null,
                },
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
                "created_at",
                Json::Int(i64::try_from(self.created_at).unwrap_or(i64::MAX)),
            ),
        ])
    }

    pub fn from_json(value: &Json) -> Option<Self> {
        Some(Self {
            unit: value.get_str("unit")?.to_string(),
            verdict: value.get_str("verdict").unwrap_or("FAIL").to_string(),
            passed: value.get_bool("passed").unwrap_or(false),
            tool_version: value.get_str("tool_version").unwrap_or("").to_string(),
            source_sha256: value.get_str("source_sha256").unwrap_or("").to_string(),
            cases_sha256: value.get_str("cases_sha256").unwrap_or("").to_string(),
            recording_status: value
                .get_str("recording_status")
                .unwrap_or("missing")
                .to_string(),
            compiler: value.get_str("compiler").map(str::to_string),
            verifier_sha256: value.get_str("verifier_sha256").unwrap_or("").to_string(),
            matched: value
                .get("matched")
                .and_then(Json::as_i64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0),
            total: value
                .get("total")
                .and_then(Json::as_i64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0),
            differential_seed: value
                .get("differential_seed")
                .and_then(Json::as_i64)
                .and_then(|v| u64::try_from(v).ok()),
            differential_checked: value
                .get("differential_checked")
                .and_then(Json::as_i64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0),
            differential_matched: value
                .get("differential_matched")
                .and_then(Json::as_i64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0),
            created_at: value
                .get("created_at")
                .and_then(Json::as_i64)
                .and_then(|v| u64::try_from(v).ok())
                .unwrap_or(0),
        })
    }
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// SHA-256 of the currently running blood-anything executable. Gate receipts
/// record this so a different verifier build makes an old PASS stale.
pub fn current_verifier_sha256() -> String {
    match std::env::current_exe() {
        Ok(path) => file_sha256(&path),
        Err(_) => "unknown".to_string(),
    }
}

/// SHA-256 of an arbitrary file, or `"unknown"` when it cannot be read.
pub fn file_sha256(path: &Path) -> String {
    match fs::read(path) {
        Ok(bytes) => sha256_hex(&bytes),
        Err(_) => "unknown".to_string(),
    }
}

pub fn meta_path(paths: &UnitPaths) -> PathBuf {
    paths.dir.join(META_FILE)
}

/// Digest of the canonical JSONL representation of a case list.
pub fn cases_digest(cases: &[Case]) -> String {
    sha256_hex(cases_to_text(cases).as_bytes())
}

/// Fingerprint every project source file except the generated `blood/` output.
/// The digest binds each relative path to its content hash, so it is stable
/// across filesystems and directory iteration order.
pub fn source_fingerprint(root: &Path) -> Result<(usize, String), String> {
    source_fingerprint_skipping(root, None)
}

/// Like [`source_fingerprint`], but ignores one extra file (used when a
/// challenge cases file outside `blood/` is added to trigger regression
/// capture without invalidating the existing recording).
pub fn source_fingerprint_skipping(
    root: &Path,
    skip: Option<&Path>,
) -> Result<(usize, String), String> {
    let skip_key = skip.and_then(|path| {
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            root.join(path)
        };
        let root_canon = fs::canonicalize(root).ok()?;
        let skip_canon = fs::canonicalize(&absolute).ok()?;
        skip_canon
            .strip_prefix(&root_canon)
            .ok()
            .map(|rel| rel.to_string_lossy().replace('\\', "/"))
    });
    let files = collect_files(root, MAX_FINGERPRINT_FILES)?;
    let mut entries: Vec<(String, String)> = Vec::new();
    for path in files {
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
        let first = rel.split('/').next().unwrap_or("");
        if first == "blood" || first == RECEIPT_DIR {
            continue;
        }
        if skip_key.as_deref() == Some(rel.as_str()) {
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        let digest = match std::str::from_utf8(&bytes) {
            Ok(text) if text.contains("blood-anything:begin ") => {
                let normalized = crate::cutover::strip_all_cutover_blocks(text);
                sha256_hex(normalized.as_bytes())
            }
            _ => sha256_hex(&bytes),
        };
        entries.push((rel, digest));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut manifest = String::new();
    for (rel, digest) in &entries {
        manifest.push_str(rel);
        manifest.push('\0');
        manifest.push_str(digest);
        manifest.push('\n');
    }
    Ok((entries.len(), sha256_hex(manifest.as_bytes())))
}

pub fn write_recording_meta(
    cwd: &Path,
    paths: &UnitPaths,
    manifest: &UnitManifest,
    cases: &[Case],
    tool_version: &str,
) -> Result<RecordingMeta, String> {
    let (source_files, source_sha256) = source_fingerprint(cwd)?;
    let meta = RecordingMeta {
        schema: 1,
        unit: manifest.unit.clone(),
        original_cmd: manifest.original_cmd.clone(),
        recorded_at: now_epoch_secs(),
        tool_version: tool_version.to_string(),
        cases_sha256: cases_digest(cases),
        cases_count: cases.len(),
        source_files,
        source_sha256,
    };
    let path = meta_path(paths);
    write_file_atomic(&path, &format!("{}\n", meta.to_json().to_pretty_string()))?;
    Ok(meta)
}

pub fn load_recording_meta(paths: &UnitPaths) -> Result<RecordingMeta, String> {
    let path = meta_path(paths);
    let text = fs::read_to_string(&path).map_err(|err| {
        format!(
            "recording metadata {} is missing or unreadable: {err}",
            path.display()
        )
    })?;
    let value = json::parse(&text)
        .map_err(|err| format!("invalid recording metadata {}: {err}", path.display()))?;
    RecordingMeta::from_json(&value)
        .map_err(|err| format!("invalid recording metadata {}: {err}", path.display()))
}

pub fn check_integrity(
    cwd: &Path,
    paths: &UnitPaths,
    manifest: &UnitManifest,
    cases: &[Case],
) -> IntegrityReport {
    check_integrity_skipping(cwd, paths, manifest, cases, None)
}

/// Check integrity while ignoring one additional file in the source tree
/// fingerprint. Used by `challenge --keep` when the external cases file was
/// added after recording.
pub fn check_integrity_ignoring_file(
    cwd: &Path,
    paths: &UnitPaths,
    manifest: &UnitManifest,
    cases: &[Case],
    ignored: &Path,
) -> IntegrityReport {
    check_integrity_skipping(cwd, paths, manifest, cases, Some(ignored))
}

fn check_integrity_skipping(
    cwd: &Path,
    paths: &UnitPaths,
    manifest: &UnitManifest,
    cases: &[Case],
    skip_file: Option<&Path>,
) -> IntegrityReport {
    let meta = match load_recording_meta(paths) {
        Ok(meta) => meta,
        Err(err) => {
            let path = meta_path(paths);
            let (status, reason) = if !path.exists() {
                (
                    IntegrityStatus::Missing,
                    format!("missing {META_FILE}; re-run record to create provenance"),
                )
            } else {
                (IntegrityStatus::Invalid, err)
            };
            return IntegrityReport {
                status,
                detail: reason,
            };
        }
    };

    let mut reasons = Vec::new();
    let mut tampered = false;
    let mut stale = false;

    if meta.unit != manifest.unit {
        tampered = true;
        reasons.push(format!(
            "recording belongs to unit '{}' not '{}'",
            meta.unit, manifest.unit
        ));
    }
    if meta.original_cmd != manifest.original_cmd {
        tampered = true;
        reasons.push(
            "manifest original_cmd differs from the command the recording was made with"
                .to_string(),
        );
    }
    let digest = cases_digest(cases);
    if meta.cases_sha256 != digest || meta.cases_count != cases.len() {
        tampered = true;
        reasons.push(format!(
            "recorded cases changed since record (recorded {} cases sha256 {}, now {} cases sha256 {})",
            meta.cases_count,
            short_hash(&meta.cases_sha256),
            cases.len(),
            short_hash(&digest)
        ));
    }
    match source_fingerprint_skipping(cwd, skip_file) {
        Ok((files, source_sha)) => {
            if files != meta.source_files || source_sha != meta.source_sha256 {
                stale = true;
                reasons.push(format!(
                    "original source tree changed since record (recorded {} files sha256 {}, now {} files sha256 {})",
                    meta.source_files,
                    short_hash(&meta.source_sha256),
                    files,
                    short_hash(&source_sha)
                ));
            }
        }
        Err(err) => {
            stale = true;
            reasons.push(format!("failed to fingerprint source tree: {err}"));
        }
    }

    if tampered || stale {
        let status = if tampered {
            IntegrityStatus::Tampered
        } else {
            IntegrityStatus::Stale
        };
        return IntegrityReport {
            status,
            detail: reasons.join("; "),
        };
    }
    IntegrityReport {
        status: IntegrityStatus::Ok,
        detail: format!(
            "recording verified ({} cases, source tree {} files sha256 {})",
            meta.cases_count,
            meta.source_files,
            short_hash(&meta.source_sha256)
        ),
    }
}

fn short_hash(hash: &str) -> String {
    hash.chars().take(12).collect()
}

pub fn receipt_dir(paths: &UnitPaths) -> PathBuf {
    paths.dir.join(RECEIPT_DIR)
}

pub fn write_gate_receipt(paths: &UnitPaths, receipt: &GateReceipt) -> Result<(), String> {
    let path = receipt_dir(paths).join("last-gate.json");
    write_file_atomic(
        &path,
        &format!("{}\n", receipt.to_json().to_pretty_string()),
    )
}

pub fn load_gate_receipt(paths: &UnitPaths) -> Option<GateReceipt> {
    let path = receipt_dir(paths).join("last-gate.json");
    let text = fs::read_to_string(path).ok()?;
    let value = json::parse(&text).ok()?;
    GateReceipt::from_json(&value)
}

/// `current` means the saved gate receipt was made with this source, recording
/// and tool version. `stale` means something changed since; `absent` means no
/// gate has run here yet.
pub fn gate_receipt_status(
    paths: &UnitPaths,
    cases: &[Case],
    tool_version: &str,
) -> (&'static str, Option<GateReceipt>) {
    let Some(receipt) = load_gate_receipt(paths) else {
        return ("absent", None);
    };
    let source_sha = fs::read(&paths.source)
        .map(|bytes| sha256_hex(&bytes))
        .unwrap_or_default();
    let digest = cases_digest(cases);
    let verifier_sha = current_verifier_sha256();
    if receipt.tool_version != tool_version
        || receipt.source_sha256 != source_sha
        || receipt.cases_sha256 != digest
        || receipt.verifier_sha256 != verifier_sha
    {
        return ("stale", Some(receipt));
    }
    ("current", Some(receipt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blood::scaffold_unit;
    use crate::cases::Case;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("blood-anything-prov-{prefix}-{nanos}"))
    }

    #[test]
    fn detects_tampered_and_stale_recordings() {
        let dir = temp_dir("integrity");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("orig.py"), "print('hi')\n").unwrap();
        let (paths, manifest) = scaffold_unit(
            &dir,
            "probe",
            vec!["Console".into()],
            Some("cat".into()),
            false,
        )
        .unwrap();
        let cases = vec![Case {
            id: "a".into(),
            input: "hello".into(),
            args: Vec::new(),
            expected: Some("hello".into()),
            exit_code: Some(0),
            source: None,
        }];
        crate::cases::write_cases(&paths.cases, &cases).unwrap();
        manifest.save(&paths.dir).unwrap();
        write_recording_meta(&dir, &paths, &manifest, &cases, "test").unwrap();

        let report = check_integrity(&dir, &paths, &manifest, &cases);
        assert!(report.ok(), "{}", report.detail);

        // Editing a recorded case is tampering.
        let mut edited = cases.clone();
        edited[0].expected = Some("bye".into());
        let report = check_integrity(&dir, &paths, &manifest, &edited);
        assert_eq!(report.status, IntegrityStatus::Tampered);

        // Editing the original source makes the recording stale.
        fs::write(dir.join("orig.py"), "print('changed')\n").unwrap();
        let report = check_integrity(&dir, &paths, &manifest, &cases);
        assert_eq!(report.status, IntegrityStatus::Stale);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_metadata_is_reported() {
        let dir = temp_dir("missing");
        fs::create_dir_all(&dir).unwrap();
        let (paths, manifest) =
            scaffold_unit(&dir, "probe", vec!["Console".into()], None, false).unwrap();
        let report = check_integrity(&dir, &paths, &manifest, &[]);
        assert_eq!(report.status, IntegrityStatus::Missing);
        let _ = fs::remove_dir_all(&dir);
    }
}
