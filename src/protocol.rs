//! Exact comparison for the `json-function` port protocol.
//!
//! A function case is one JSON request on stdin:
//!
//! ```json
//! {"fn":"add","args":[1,2]}
//! ```
//!
//! and each side (original-language driver and Blood port) answers with one
//! canonical JSON response:
//!
//! ```json
//! {"ok":true,"value":3,"stdout":"","stderr":""}
//! {"ok":false,"error":{"type":"ValueError","message":"bad"},"stdout":"","stderr":""}
//! ```
//!
//! JSON alone loses several values that matter for bit-for-bit ports. The wire
//! format uses the same explicit markers as rust-anything:
//!
//! - `{"$num":"NaN"}` / `"Infinity"` / `"-Infinity"` / `"-0"`
//! - `{"$float":"1.0"}` for a whole-valued float in languages that distinguish
//!   ints from floats (Python, Ruby, PHP, Go, ...)
//! - `{"$int":"9007199254740993"}` for integers beyond JSON's exact range
//! - `{"$undefined":true}`, `{"$sym":"name"}`, `{"$bytes":"<base64>"}`
//! - `{"$tuple":[...]}`, `{"$set":[...]}`, `{"$hash":[[k,v],...]}`
//! - `{"$regexp":"pattern/flags"}`, `{"$date":"<iso>"}`,
//!   `{"$complex":[real,imag]}`, `{"$range":[start,end,step?]}`
//! - `{"$fn":"name"}`, `{"$error":{"type":"...","message":"..."}}`
//! - `{"$object":{...}}` escapes a real object whose single key would otherwise
//!   look like one of these markers.
//!
//! [`compare_responses`] checks types, values, key sets, error class/message,
//! stdout, stderr and the protocol envelope. It reports the first difference as
//! a channel, JSON path, kind, types and likely cause, mirroring rust-anything's
//! mismatch locator.

use crate::json::{self, Json};
use std::collections::BTreeSet;
use std::fmt::Write as _;

const MARKERS: &[&str] = &[
    "$num",
    "$float",
    "$int",
    "$bigint",
    "$undefined",
    "$sym",
    "$symbol",
    "$bytes",
    "$buffer",
    "$typed",
    "$tuple",
    "$set",
    "$hash",
    "$map",
    "$dict",
    "$regexp",
    "$date",
    "$datetime",
    "$time",
    "$timedelta",
    "$complex",
    "$range",
    "$path",
    "$fn",
    "$function",
    "$error",
    "$object",
    "$utf16",
    "$codepoints",
    "$cycle",
    "$repr",
    "$decimal",
    "$fraction",
    "$uuid",
    "$numpy",
    "$resource",
    "$sha256",
    "$accessor",
];

const ENVELOPE_KEYS: &[&str] = &["ok", "value", "error", "stdout", "stderr"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseDiff {
    pub channel: &'static str,
    pub path: String,
    pub kind: &'static str,
    pub cause: Option<&'static str>,
    pub expected_type: Option<String>,
    pub actual_type: Option<String>,
    pub expected: String,
    pub actual: String,
    pub line: Option<usize>,
    pub column: Option<usize>,
}

impl ResponseDiff {
    fn new(channel: &'static str, path: &str, kind: &'static str) -> Self {
        Self {
            channel,
            path: path.to_string(),
            kind,
            cause: None,
            expected_type: None,
            actual_type: None,
            expected: String::new(),
            actual: String::new(),
            line: None,
            column: None,
        }
    }

    fn with_values(mut self, expected: &Json, actual: &Json) -> Self {
        self.expected = preview_json(expected, 120);
        self.actual = preview_json(actual, 120);
        self
    }

    pub fn key(&self) -> String {
        let etype = self.expected_type.as_deref().unwrap_or("-");
        let atype = self.actual_type.as_deref().unwrap_or("-");
        format!(
            "response:{}:{}:{}:{etype}->{atype}",
            self.channel, self.path, self.kind
        )
    }

    pub fn category(&self) -> &'static str {
        match (self.channel, self.kind) {
            ("throw", "error class") => "error-class",
            ("throw", "error message") => "error-message",
            ("throw", "return vs throw") => "return-vs-throw",
            ("throw", _) => "error",
            ("stdout", _) => "stdout",
            ("stderr", _) => "stderr",
            ("protocol", _) => "protocol",
            (_, "type") => "type",
            (_, "missing key") => "missing-key",
            (_, "extra key") => "extra-key",
            (_, "length") => "length",
            _ => "value",
        }
    }

    pub fn describe(&self) -> String {
        let mut out = format!("{} {} ({})", self.channel, self.path, self.kind);
        if let Some(cause) = self.cause {
            let _ = write!(out, ", {cause}");
        }
        if let (Some(expected), Some(actual)) = (&self.expected_type, &self.actual_type)
            && expected != actual
        {
            let _ = write!(out, ", expected {expected}, got {actual}");
        }
        if !self.expected.is_empty() || !self.actual.is_empty() {
            let _ = write!(
                out,
                ": expected {}, got {}",
                if self.expected.is_empty() {
                    "∅"
                } else {
                    &self.expected
                },
                if self.actual.is_empty() {
                    "∅"
                } else {
                    &self.actual
                }
            );
        }
        out
    }
}

fn is_marker_key(key: &str) -> bool {
    MARKERS.contains(&key)
}

fn marker_key(value: &Json) -> Option<&str> {
    let entries = value.as_object()?;
    if entries.len() != 1 {
        return None;
    }
    let (key, _) = &entries[0];
    is_marker_key(key).then_some(key.as_str())
}

fn type_name(value: &Json) -> &'static str {
    match marker_key(value) {
        Some("$float") | Some("$num") => "float",
        Some("$int") | Some("$bigint") => "int",
        Some("$undefined") => "undefined",
        Some("$sym") | Some("$symbol") => "symbol",
        Some("$bytes") | Some("$buffer") => "bytes",
        Some("$typed") => "typed",
        Some("$tuple") => "tuple",
        Some("$set") => "set",
        Some("$hash") | Some("$map") | Some("$dict") => "map",
        Some("$regexp") => "regexp",
        Some("$date") | Some("$datetime") | Some("$time") => "date",
        Some("$complex") => "complex",
        Some("$range") => "range",
        Some("$path") => "path",
        Some("$fn") | Some("$function") => "function",
        Some("$error") => "error",
        Some("$object") => "object",
        Some("$utf16") | Some("$codepoints") => "string",
        Some("$cycle") => "cycle",
        Some("$resource") => "resource",
        _ => match value {
            Json::Null => "null",
            Json::Bool(_) => "boolean",
            Json::Int(_) => "int",
            Json::Float(_) => "float",
            Json::Str(_) => "string",
            Json::Array(_) => "array",
            Json::Object(_) => "object",
        },
    }
}

fn marker_payload<'a>(value: &'a Json, key: &str) -> Option<&'a Json> {
    let entries = value.as_object()?;
    if entries.len() != 1 || entries[0].0 != key {
        return None;
    }
    Some(&entries[0].1)
}

/// Keep previews single-line and compact. Values are still compared in full;
/// previews only make reports readable.
pub fn preview_json(value: &Json, limit: usize) -> String {
    let compact = value.to_compact_string();
    let escaped: String = compact
        .chars()
        .flat_map(|ch| match ch {
            '\n' => "\\n".chars().collect::<Vec<_>>(),
            '\r' => "\\r".chars().collect::<Vec<_>>(),
            '\t' => "\\t".chars().collect::<Vec<_>>(),
            other => vec![other],
        })
        .collect();
    if escaped.chars().count() <= limit {
        escaped
    } else {
        let mut out: String = escaped.chars().take(limit).collect();
        out.push('…');
        out
    }
}

/// Normalize a request to canonical `{"fn":"...","args":[...]}` JSON, filling
/// `fn` from `default_function` when omitted.
pub fn normalize_request(
    input: &str,
    default_function: Option<&str>,
) -> Result<(String, String), String> {
    let (function, args) = parse_request(input, default_function)?;
    Ok((function.clone(), request_json(&function, &args)))
}

/// Validate and canonicalize one oracle response. Missing `stdout`/`stderr`
/// default to empty strings; everything else must already have the canonical
/// envelope shape so recordings are stable regardless of JSON whitespace or
/// wrapper formatting.
pub fn canonical_response(text: &str) -> Result<String, String> {
    let value = json::parse(text).map_err(|err| format!("invalid JSON response: {err}"))?;
    let Some(entries) = value.as_object() else {
        return Err("response must be a JSON object".to_string());
    };
    for (key, _) in entries {
        if !ENVELOPE_KEYS.contains(&key.as_str()) {
            return Err(format!(
                "response has unexpected key \"{key}\"; allowed keys: ok, value, error, stdout, stderr"
            ));
        }
    }
    let ok = match value.get("ok") {
        Some(Json::Bool(flag)) => *flag,
        Some(_) => return Err("response field \"ok\" must be a boolean".to_string()),
        None => return Err("response is missing boolean field \"ok\"".to_string()),
    };
    let stdout = match value.get("stdout") {
        Some(Json::Str(text)) => text.clone(),
        Some(Json::Null) | None => String::new(),
        Some(_) => return Err("response field \"stdout\" must be a string".to_string()),
    };
    let stderr = match value.get("stderr") {
        Some(Json::Str(text)) => text.clone(),
        Some(Json::Null) | None => String::new(),
        Some(_) => return Err("response field \"stderr\" must be a string".to_string()),
    };
    let mut out = Vec::with_capacity(5);
    out.push(("ok".to_string(), Json::Bool(ok)));
    if ok {
        let Some(value) = value.get("value") else {
            return Err("successful response is missing field \"value\"".to_string());
        };
        if value.get("error").is_some() {
            return Err("successful response must not include an error".to_string());
        }
        out.push(("value".to_string(), value.clone()));
    } else {
        let Some(error) = value.get("error") else {
            return Err("error response is missing field \"error\"".to_string());
        };
        let Some(error_entries) = error.as_object() else {
            return Err("response field \"error\" must be an object".to_string());
        };
        let error_type = match error.get("type") {
            Some(Json::Str(kind)) => kind.clone(),
            _ => return Err("error object is missing string field \"type\"".to_string()),
        };
        let error_message = match error.get("message") {
            Some(Json::Str(message)) => message.clone(),
            _ => return Err("error object is missing string field \"message\"".to_string()),
        };
        for (key, _) in error_entries {
            if key != "type" && key != "message" {
                return Err(format!(
                    "error object has unexpected key \"{key}\"; allowed keys: type, message"
                ));
            }
        }
        out.push((
            "error".to_string(),
            Json::object(vec![
                ("type", Json::Str(error_type)),
                ("message", Json::Str(error_message)),
            ]),
        ));
        if value.get("value").is_some() {
            return Err("error response must not include a value".to_string());
        }
    }
    out.push(("stdout".to_string(), Json::Str(stdout)));
    out.push(("stderr".to_string(), Json::Str(stderr)));
    Ok(Json::Object(out).to_compact_string())
}

pub fn request_json(function: &str, args: &[Json]) -> String {
    let mut entries = vec![
        ("fn", Json::string(function)),
        ("args", Json::Array(args.to_vec())),
    ];
    let _ = &mut entries;
    Json::object(entries).to_compact_string()
}

/// Parse a function request. Missing `fn` defaults to `default_function` so
/// hand-written cases can use `{"args":[...]}`. Missing `args` means zero args.
pub fn parse_request(
    input: &str,
    default_function: Option<&str>,
) -> Result<(String, Vec<Json>), String> {
    let value = json::parse(input).map_err(|err| format!("invalid function request: {err}"))?;
    if value.as_object().is_none() {
        return Err("function request must be a JSON object".to_string());
    }
    let function = match value.get("fn") {
        Some(Json::Str(name)) if !name.trim().is_empty() => name.clone(),
        Some(Json::Str(_)) => {
            return Err("function request field \"fn\" must be non-empty".to_string());
        }
        Some(_) => return Err("function request field \"fn\" must be a string".to_string()),
        None => default_function
            .filter(|name| !name.trim().is_empty())
            .ok_or_else(|| "function request is missing \"fn\"".to_string())?
            .to_string(),
    };
    let args = match value.get("args") {
        Some(Json::Array(items)) => items.clone(),
        Some(_) => return Err("function request field \"args\" must be an array".to_string()),
        None => Vec::new(),
    };
    Ok((function, args))
}

/// True when two responses are exact under the protocol's type-preserving
/// comparison (object key order is the only ignored difference).
pub fn responses_match(expected: &str, actual: &str) -> bool {
    compare_responses(expected, actual).is_none()
}

/// Locate the first difference between two protocol responses.
pub fn compare_responses(expected_text: &str, actual_text: &str) -> Option<ResponseDiff> {
    let expected = match json::parse(expected_text) {
        Ok(value) => value,
        Err(err) => {
            let mut diff = ResponseDiff::new("protocol", "$", "invalid expected JSON");
            diff.expected = format!("parse error: {err}");
            diff.actual = preview_text(actual_text, 120);
            return Some(diff);
        }
    };
    let actual = match json::parse(actual_text) {
        Ok(value) => value,
        Err(err) => {
            let mut diff = ResponseDiff::new("protocol", "$", "invalid response JSON");
            diff.expected_type = Some("json".to_string());
            diff.actual_type = Some("invalid json".to_string());
            diff.expected = preview_json(&expected, 120);
            diff.actual = format!("parse error: {err}: {}", preview_text(actual_text, 80));
            return Some(diff);
        }
    };
    compare_envelope(&expected, &actual)
}

fn preview_text(text: &str, limit: usize) -> String {
    let escaped: String = text
        .chars()
        .flat_map(|ch| match ch {
            '\n' => "\\n".chars().collect::<Vec<_>>(),
            '\r' => "\\r".chars().collect::<Vec<_>>(),
            '\t' => "\\t".chars().collect::<Vec<_>>(),
            other => vec![other],
        })
        .collect();
    if escaped.chars().count() <= limit {
        escaped
    } else {
        let mut out: String = escaped.chars().take(limit).collect();
        out.push('…');
        out
    }
}

fn compare_envelope(expected: &Json, actual: &Json) -> Option<ResponseDiff> {
    if expected.as_object().is_none() || actual.as_object().is_none() {
        return compare_value(expected, actual, "protocol", "$");
    }

    let expected_ok = expected.get("ok");
    let actual_ok = actual.get("ok");
    match (expected_ok, actual_ok) {
        (None, _) => {
            let mut diff = ResponseDiff::new("protocol", "$.ok", "missing key");
            diff.expected_type = Some("boolean".to_string());
            diff.actual_type = Some(type_name(actual).to_string());
            return Some(diff);
        }
        (Some(expected), None) => {
            let mut diff = ResponseDiff::new("protocol", "$.ok", "missing key");
            diff.expected_type = Some(type_name(expected).to_string());
            diff.expected = preview_json(expected, 40);
            return Some(diff);
        }
        (Some(Json::Bool(left)), Some(Json::Bool(right))) if left != right => {
            let mut diff = ResponseDiff::new("protocol", "$.ok", "return vs throw");
            diff.expected_type = Some(if *left { "return" } else { "throw" }.to_string());
            diff.actual_type = Some(if *right { "return" } else { "throw" }.to_string());
            diff.expected = preview_json(expected, 40);
            diff.actual = preview_json(actual, 40);
            return Some(diff);
        }
        (Some(Json::Bool(left)), Some(_)) => {
            if *left {
                if let Some(diff) =
                    compare_envelope_field(expected, actual, "value", "return", "", &mut |a, b| {
                        compare_value(a, b, "return", "$")
                    })
                {
                    return Some(diff);
                }
                if actual.get("error").is_some() {
                    let mut diff = ResponseDiff::new("protocol", "$.error", "extra key");
                    diff.actual_type = Some("error".to_string());
                    diff.actual = preview_json(actual.get("error").unwrap_or(&Json::Null), 80);
                    return Some(diff);
                }
            } else if let Some(diff) = compare_error(expected, actual) {
                return Some(diff);
            }
        }
        (Some(expected), Some(actual)) => {
            let mut diff = ResponseDiff::new("protocol", "$.ok", "type");
            diff.expected_type = Some(type_name(expected).to_string());
            diff.actual_type = Some(type_name(actual).to_string());
            return Some(diff.with_values(expected, actual));
        }
    }

    for (key, channel) in [("stdout", "stdout"), ("stderr", "stderr")] {
        if let Some(diff) =
            compare_envelope_field(expected, actual, key, channel, "", &mut |a, b| {
                let path = format!("$.{key}");
                compare_value(a, b, channel, &path)
            })
        {
            return Some(diff);
        }
    }

    // Reject unexpected/missing top-level envelope keys.
    let expected_keys: BTreeSet<&str> = expected
        .as_object()
        .map(|entries| entries.iter().map(|(key, _)| key.as_str()).collect())
        .unwrap_or_default();
    let actual_keys: BTreeSet<&str> = actual
        .as_object()
        .map(|entries| entries.iter().map(|(key, _)| key.as_str()).collect())
        .unwrap_or_default();
    for key in expected_keys.union(&actual_keys) {
        if !ENVELOPE_KEYS.contains(key) {
            if expected_keys.contains(key) {
                let mut diff = ResponseDiff::new("protocol", &format!("$.{key}"), "extra key");
                diff.expected_type = Some("field".to_string());
                return Some(diff);
            }
            let mut diff = ResponseDiff::new("protocol", &format!("$.{key}"), "extra key");
            diff.actual_type = Some("field".to_string());
            return Some(diff);
        }
    }
    None
}

fn compare_envelope_field(
    expected: &Json,
    actual: &Json,
    key: &str,
    channel: &'static str,
    path: &str,
    compare: &mut dyn FnMut(&Json, &Json) -> Option<ResponseDiff>,
) -> Option<ResponseDiff> {
    let expected_value = expected.get(key);
    let actual_value = actual.get(key);
    match (expected_value, actual_value) {
        (Some(left), Some(right)) => {
            if let Some(mut diff) = compare(left, right) {
                if diff.path == "$" && !path.is_empty() {
                    diff.path = path.to_string();
                }
                if diff.channel == "return" && channel != "return" {
                    diff.channel = channel;
                }
                return Some(diff);
            }
            None
        }
        (Some(left), None) => {
            let mut diff = ResponseDiff::new("protocol", &format!("$.{key}"), "missing key");
            diff.expected_type = Some(type_name(left).to_string());
            diff.expected = preview_json(left, 80);
            Some(diff)
        }
        (None, Some(right)) => {
            let mut diff = ResponseDiff::new("protocol", &format!("$.{key}"), "missing key");
            diff.actual_type = Some(type_name(right).to_string());
            diff.actual = preview_json(right, 80);
            Some(diff)
        }
        (None, None) => None,
    }
}

fn compare_error(expected: &Json, actual: &Json) -> Option<ResponseDiff> {
    let expected_error = expected.get("error");
    let actual_error = actual.get("error");
    let (Some(left), Some(right)) = (expected_error, actual_error) else {
        let mut diff = ResponseDiff::new("protocol", "$.error", "missing key");
        diff.expected_type = Some("error".to_string());
        return Some(diff);
    };
    if left.as_object().is_none() || right.as_object().is_none() {
        return compare_value(left, right, "throw", "$.error");
    }
    if expected.get("value").is_some() || actual.get("value").is_some() {
        if expected.get("value").is_some() && actual.get("value").is_none() {
            let mut diff = ResponseDiff::new("protocol", "$.value", "missing key");
            diff.expected_type = Some("value".to_string());
            return Some(diff);
        }
        if expected.get("value").is_none() && actual.get("value").is_some() {
            let mut diff = ResponseDiff::new("protocol", "$.value", "extra key");
            diff.actual_type = Some("value".to_string());
            return Some(diff);
        }
    }
    for (field, kind) in [("type", "error class"), ("message", "error message")] {
        let left_value = left.get(field);
        let right_value = right.get(field);
        match (left_value, right_value) {
            (Some(Json::Str(a)), Some(Json::Str(b))) => {
                if a != b {
                    let mut diff = ResponseDiff::new("throw", &format!("$.error.{field}"), kind);
                    diff.expected_type = Some("string".to_string());
                    diff.actual_type = Some("string".to_string());
                    diff.expected = preview_text(a, 120);
                    diff.actual = preview_text(b, 120);
                    if kind == "error class" {
                        diff.cause = Some("error class");
                    } else if looks_like_wording_only(a, b) {
                        diff.cause = Some("error wording only");
                    }
                    return Some(diff);
                }
            }
            (Some(left_value), Some(right_value)) => {
                if let Some(mut diff) = compare_value(
                    left_value,
                    right_value,
                    "throw",
                    &format!("$.error.{field}"),
                ) {
                    if kind == "error class" {
                        diff.kind = "error class";
                    } else {
                        diff.kind = "error message";
                    }
                    return Some(diff);
                }
            }
            (Some(left_value), None) => {
                let mut diff =
                    ResponseDiff::new("protocol", &format!("$.error.{field}"), "missing key");
                diff.expected_type = Some(type_name(left_value).to_string());
                diff.expected = preview_json(left_value, 80);
                return Some(diff);
            }
            (None, Some(right_value)) => {
                let mut diff =
                    ResponseDiff::new("protocol", &format!("$.error.{field}"), "missing key");
                diff.actual_type = Some(type_name(right_value).to_string());
                diff.actual = preview_json(right_value, 80);
                return Some(diff);
            }
            (None, None) => {}
        }
    }
    None
}

fn looks_like_wording_only(a: &str, b: &str) -> bool {
    let left: Vec<&str> = a.split_whitespace().collect();
    let right: Vec<&str> = b.split_whitespace().collect();
    left.len() == right.len() && left.len() > 1 && left.iter().zip(&right).any(|(x, y)| x != y)
}

fn string_cause(expected: &str, actual: &str) -> Option<&'static str> {
    if expected.split_whitespace().eq(actual.split_whitespace()) {
        return Some("whitespace");
    }
    if expected.to_lowercase() == actual.to_lowercase() {
        return Some("letter case");
    }
    if !expected.is_ascii() || !actual.is_ascii() {
        return Some("unicode");
    }
    None
}

fn numeric_value(value: &Json) -> Option<(f64, bool)> {
    // Returns (value, is_float).
    match value {
        Json::Int(number) => Some((f64_from_i64(*number), false)),
        Json::Float(number) => Some((*number, true)),
        _ => match marker_key(value)? {
            "$float" => marker_payload(value, "$float")?
                .as_str()?
                .parse::<f64>()
                .ok()
                .map(|v| (v, true)),
            "$num" => match marker_payload(value, "$num")?.as_str()? {
                "NaN" => Some((f64::NAN, true)),
                "Infinity" => Some((f64::INFINITY, true)),
                "-Infinity" => Some((f64::NEG_INFINITY, true)),
                "-0" => Some((-0.0_f64, true)),
                _ => None,
            },
            "$int" | "$bigint" => marker_payload(value, marker_key(value)?)?
                .as_str()?
                .parse::<f64>()
                .ok()
                .map(|v| (v, false)),
            _ => None,
        },
    }
}

fn numeric_text(value: &Json) -> Option<String> {
    match value {
        Json::Int(number) => Some(number.to_string()),
        Json::Float(number) => Some(number.to_string()),
        _ => marker_key(value)
            .and_then(|key| marker_payload(value, key))
            .and_then(Json::as_str)
            .map(str::to_string),
    }
}

#[allow(
    clippy::cast_precision_loss,
    reason = "i64 -> f64 conversion is only used for approximate cause hints; exact integer equality is checked separately"
)]
fn f64_from_i64(value: i64) -> f64 {
    value as f64
}

fn int_value(value: &Json) -> Option<i128> {
    match value {
        Json::Int(number) => Some(i128::from(*number)),
        _ => match marker_key(value)? {
            "$int" | "$bigint" => marker_payload(value, marker_key(value)?)?
                .as_str()?
                .parse::<i128>()
                .ok(),
            _ => None,
        },
    }
}

fn is_negative_zero(value: &Json) -> bool {
    match value {
        Json::Float(number) => *number == 0.0 && number.is_sign_negative(),
        _ => {
            marker_key(value) == Some("$num")
                && marker_payload(value, "$num").and_then(Json::as_str) == Some("-0")
        }
    }
}

fn numbers_equal(left: &Json, right: &Json) -> bool {
    if let (Some(a), Some(b)) = (int_value(left), int_value(right)) {
        return a == b;
    }
    let Some((a, a_float)) = numeric_value(left) else {
        return false;
    };
    let Some((b, b_float)) = numeric_value(right) else {
        return false;
    };
    if a.is_nan() && b.is_nan() {
        return true;
    }
    if a == 0.0 && b == 0.0 {
        return is_negative_zero(left) == is_negative_zero(right);
    }
    if !a_float && !b_float {
        return a == b;
    }
    a == b
}

fn compare_numbers(
    left: &Json,
    right: &Json,
    channel: &'static str,
    path: &str,
) -> Option<ResponseDiff> {
    let left_type = type_name(left);
    let right_type = type_name(right);
    if int_value(left).is_some() && int_value(right).is_some() {
        if int_value(left) == int_value(right) {
            return None;
        }
        let mut diff = ResponseDiff::new(channel, path, "value");
        diff.expected_type = Some(left_type.to_string());
        diff.actual_type = Some(right_type.to_string());
        diff.expected = numeric_text(left).unwrap_or_default();
        diff.actual = numeric_text(right).unwrap_or_default();
        if let (Some(a), Some(b)) = (numeric_value(left), numeric_value(right)) {
            let (a, b) = (a.0, b.0);
            if a.abs().max(b.abs()) > 0.0
                && (a - b).abs() <= 4.0 * f64::EPSILON * a.abs().max(b.abs())
            {
                diff.cause = Some("float rounding");
            }
        }
        return Some(diff);
    }
    let left_float = left_type == "float";
    let right_float = right_type == "float";
    if numbers_equal(left, right) {
        if left_type != right_type {
            let mut diff = ResponseDiff::new(channel, path, "type");
            diff.expected_type = Some(left_type.to_string());
            diff.actual_type = Some(right_type.to_string());
            diff.expected = numeric_text(left).unwrap_or_default();
            diff.actual = numeric_text(right).unwrap_or_default();
            if left_type == "int" && right_type == "float"
                || left_type == "float" && right_type == "int"
            {
                diff.cause = Some("int vs float");
            }
            return Some(diff);
        }
        return None;
    }
    if is_negative_zero(left) && !is_negative_zero(right)
        || !is_negative_zero(left) && is_negative_zero(right)
    {
        let mut diff = ResponseDiff::new(channel, path, "value");
        diff.expected_type = Some(left_type.to_string());
        diff.actual_type = Some(right_type.to_string());
        diff.expected = numeric_text(left).unwrap_or_default();
        diff.actual = numeric_text(right).unwrap_or_default();
        diff.cause = Some("-0 vs 0");
        return Some(diff);
    }
    let mut diff = ResponseDiff::new(channel, path, "value");
    diff.expected_type = Some(left_type.to_string());
    diff.actual_type = Some(right_type.to_string());
    diff.expected = numeric_text(left).unwrap_or_default();
    diff.actual = numeric_text(right).unwrap_or_default();
    if (left_float || right_float)
        && let (Some((a, _)), Some((b, _))) = (numeric_value(left), numeric_value(right))
        && a.is_finite()
        && b.is_finite()
        && a != b
    {
        let scale = a.abs().max(b.abs());
        if scale > 0.0 && (a - b).abs() <= 4.0 * f64::EPSILON * scale {
            diff.cause = Some("float rounding");
        }
    }
    Some(diff)
}

fn unwrap_plain_object(value: &Json, wrapped: bool) -> Option<&Json> {
    if wrapped {
        marker_payload(value, "$object")
    } else if marker_key(value).is_none() && value.as_object().is_some() {
        Some(value)
    } else {
        None
    }
}

fn compare_value(
    expected: &Json,
    actual: &Json,
    channel: &'static str,
    path: &str,
) -> Option<ResponseDiff> {
    // `$object` escapes a genuine object; compare it as an object only against
    // a genuine (non-marker) object. A marker on the other side is a type diff.
    let expected_wrapped = marker_key(expected) == Some("$object");
    let actual_wrapped = marker_key(actual) == Some("$object");
    if expected_wrapped || actual_wrapped {
        if let (Some(left), Some(right)) = (
            unwrap_plain_object(expected, expected_wrapped),
            unwrap_plain_object(actual, actual_wrapped),
        ) {
            return compare_objects(left, right, channel, path);
        }
        let mut diff = ResponseDiff::new(channel, path, "type");
        diff.expected_type = Some(type_name(expected).to_string());
        diff.actual_type = Some(type_name(actual).to_string());
        diff.expected = preview_json(expected, 80);
        diff.actual = preview_json(actual, 80);
        return Some(diff);
    }

    let expected_marker = marker_key(expected);
    let actual_marker = marker_key(actual);

    let expected_type = type_name(expected);
    let actual_type = type_name(actual);

    // Numbers (including markers) need type-aware comparison.
    let expected_number = numeric_value(expected).is_some();
    let actual_number = numeric_value(actual).is_some();
    if expected_number && actual_number {
        return compare_numbers(expected, actual, channel, path);
    }
    if expected_number && matches!(actual, Json::Str(_))
        || actual_number && matches!(expected, Json::Str(_))
    {
        let (number, text) = if expected_number {
            (expected, actual)
        } else {
            (actual, expected)
        };
        let mut diff = ResponseDiff::new(channel, path, "type");
        diff.expected_type = Some(expected_type.to_string());
        diff.actual_type = Some(actual_type.to_string());
        diff.expected = preview_json(expected, 80);
        diff.actual = preview_json(actual, 80);
        if let (Some((num, _)), Some(Json::Str(text))) = (numeric_value(number), Some(text))
            && text.trim().parse::<f64>().ok() == Some(num)
        {
            diff.cause = Some("number as text");
        }
        return Some(diff);
    }
    if (matches!(expected, Json::Null) && actual_marker == Some("$undefined"))
        || (matches!(actual, Json::Null) && expected_marker == Some("$undefined"))
    {
        let mut diff = ResponseDiff::new(channel, path, "type");
        diff.expected_type = Some(expected_type.to_string());
        diff.actual_type = Some(actual_type.to_string());
        diff.expected = preview_json(expected, 40);
        diff.actual = preview_json(actual, 40);
        diff.cause = Some("null vs undefined");
        return Some(diff);
    }

    if expected_marker != actual_marker {
        let mut diff = ResponseDiff::new(channel, path, "type");
        diff.expected_type = Some(expected_type.to_string());
        diff.actual_type = Some(actual_type.to_string());
        diff.expected = preview_json(expected, 80);
        diff.actual = preview_json(actual, 80);
        return Some(diff);
    }

    if let Some(marker) = expected_marker {
        match marker {
            "$undefined" => None,
            "$sym" | "$symbol" | "$bytes" | "$buffer" | "$typed" | "$regexp" | "$date"
            | "$datetime" | "$time" | "$timedelta" | "$path" | "$fn" | "$function" | "$utf16"
            | "$codepoints" | "$cycle" | "$repr" | "$decimal" | "$fraction" | "$uuid"
            | "$numpy" | "$resource" | "$sha256" | "$accessor" => {
                compare_scalar_payload(expected, actual, channel, path, expected_type)
            }
            "$int" | "$bigint" => compare_numbers(expected, actual, channel, path),
            "$float" | "$num" => compare_numbers(expected, actual, channel, path),
            "$tuple" => {
                let left = marker_payload(expected, marker).unwrap_or(&Json::Null);
                let right = marker_payload(actual, marker).unwrap_or(&Json::Null);
                compare_arrays(left, right, channel, path)
            }
            "$set" => {
                let left = marker_payload(expected, marker).unwrap_or(&Json::Null);
                let right = marker_payload(actual, marker).unwrap_or(&Json::Null);
                compare_unordered(left, right, channel, path, "set")
            }
            "$hash" | "$map" | "$dict" => {
                let left = marker_payload(expected, marker).unwrap_or(&Json::Null);
                let right = marker_payload(actual, marker).unwrap_or(&Json::Null);
                compare_hash(left, right, channel, path)
            }
            "$complex" | "$range" | "$error" | "$object" => {
                let left = marker_payload(expected, marker).unwrap_or(&Json::Null);
                let right = marker_payload(actual, marker).unwrap_or(&Json::Null);
                compare_value(left, right, channel, path)
            }
            _ => None,
        }
    } else {
        match (expected, actual) {
            (Json::Null, Json::Null) => None,
            (Json::Bool(left), Json::Bool(right)) if left == right => None,
            (Json::Str(left), Json::Str(right)) => {
                if left == right {
                    return None;
                }
                let mut diff = ResponseDiff::new(channel, path, "value");
                diff.expected_type = Some("string".to_string());
                diff.actual_type = Some("string".to_string());
                diff.expected = preview_text(left, 120);
                diff.actual = preview_text(right, 120);
                diff.cause = string_cause(left, right);
                let (line, column) = first_string_difference(left, right);
                if let Some(cause) = diff.cause
                    && (cause == "unicode" || line > 1)
                {
                    diff.line = Some(line);
                    diff.column = Some(column);
                }
                Some(diff)
            }
            (Json::Array(_), Json::Array(_)) => compare_arrays(expected, actual, channel, path),
            (Json::Object(_), Json::Object(_)) => compare_objects(expected, actual, channel, path),
            (left, right) => {
                if left == right {
                    return None;
                }
                let kind = if expected_type == actual_type {
                    "value"
                } else {
                    "type"
                };
                let mut diff = ResponseDiff::new(channel, path, kind);
                diff.expected_type = Some(expected_type.to_string());
                diff.actual_type = Some(actual_type.to_string());
                diff.expected = preview_json(left, 80);
                diff.actual = preview_json(right, 80);
                Some(diff)
            }
        }
    }
}

fn compare_scalar_payload(
    expected: &Json,
    actual: &Json,
    channel: &'static str,
    path: &str,
    expected_type: &'static str,
) -> Option<ResponseDiff> {
    let marker = marker_key(expected).unwrap_or("$sym");
    let left = marker_payload(expected, marker)
        .cloned()
        .unwrap_or(Json::Null);
    let right = marker_payload(actual, marker)
        .cloned()
        .unwrap_or(Json::Null);
    if left == right {
        return None;
    }
    let mut diff = ResponseDiff::new(channel, path, "value");
    diff.expected_type = Some(expected_type.to_string());
    diff.actual_type = Some(type_name(actual).to_string());
    diff.expected = preview_json(&left, 120);
    diff.actual = preview_json(&right, 120);
    if let (Json::Str(a), Json::Str(b)) = (&left, &right) {
        diff.cause = string_cause(a, b);
    }
    Some(diff)
}

fn first_string_difference(expected: &str, actual: &str) -> (usize, usize) {
    let mut line = 1usize;
    let mut column = 1usize;
    for (left, right) in expected.chars().zip(actual.chars()) {
        if left != right {
            break;
        }
        if left == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    (line, column)
}

fn compare_arrays(
    expected: &Json,
    actual: &Json,
    channel: &'static str,
    path: &str,
) -> Option<ResponseDiff> {
    let Some(left) = expected.as_array() else {
        return Some(compare_value_types(expected, actual, channel, path));
    };
    let Some(right) = actual.as_array() else {
        return Some(compare_value_types(expected, actual, channel, path));
    };
    if left.len() != right.len() {
        let mut diff = ResponseDiff::new(channel, path, "length");
        diff.expected_type = Some(format!("array[{}]", left.len()));
        diff.actual_type = Some(format!("array[{}]", right.len()));
        diff.expected = format!("length {}", left.len());
        diff.actual = format!("length {}", right.len());
        return Some(diff);
    }
    for (idx, (left_item, right_item)) in left.iter().zip(right).enumerate() {
        let child = format!("{path}[{idx}]");
        if let Some(diff) = compare_value(left_item, right_item, channel, &child) {
            return Some(diff);
        }
    }
    None
}

fn canonical_item(value: &Json) -> String {
    value.to_compact_string()
}

fn compare_unordered(
    expected: &Json,
    actual: &Json,
    channel: &'static str,
    path: &str,
    label: &str,
) -> Option<ResponseDiff> {
    let (Some(left), Some(right)) = (expected.as_array(), actual.as_array()) else {
        return Some(compare_value_types(expected, actual, channel, path));
    };
    if left.len() != right.len() {
        let mut diff = ResponseDiff::new(channel, path, "length");
        diff.expected_type = Some(format!("{label}[{}]", left.len()));
        diff.actual_type = Some(format!("{label}[{}]", right.len()));
        diff.expected = format!("length {}", left.len());
        diff.actual = format!("length {}", right.len());
        return Some(diff);
    }
    let mut left_sorted: Vec<&Json> = left.iter().collect();
    let mut right_sorted: Vec<&Json> = right.iter().collect();
    left_sorted.sort_by_key(|item| canonical_item(item));
    right_sorted.sort_by_key(|item| canonical_item(item));
    for (idx, (left_item, right_item)) in left_sorted.iter().zip(&right_sorted).enumerate() {
        let child = format!("{path}[{idx}]");
        if let Some(diff) = compare_value(left_item, right_item, channel, &child) {
            return Some(diff);
        }
    }
    None
}

fn compare_hash(
    expected: &Json,
    actual: &Json,
    channel: &'static str,
    path: &str,
) -> Option<ResponseDiff> {
    let (Some(left), Some(right)) = (expected.as_array(), actual.as_array()) else {
        return Some(compare_value_types(expected, actual, channel, path));
    };
    let pair_key = |pair: &Json| -> String {
        pair.as_array()
            .and_then(|items| items.first())
            .map(canonical_item)
            .unwrap_or_else(|| canonical_item(pair))
    };
    if left.len() != right.len() {
        let mut diff = ResponseDiff::new(channel, path, "length");
        diff.expected_type = Some(format!("map[{}]", left.len()));
        diff.actual_type = Some(format!("map[{}]", right.len()));
        diff.expected = format!("length {}", left.len());
        diff.actual = format!("length {}", right.len());
        return Some(diff);
    }
    let mut left_sorted: Vec<&Json> = left.iter().collect();
    let mut right_sorted: Vec<&Json> = right.iter().collect();
    left_sorted.sort_by_key(|item| pair_key(item));
    right_sorted.sort_by_key(|item| pair_key(item));
    for (idx, (left_pair, right_pair)) in left_sorted.iter().zip(&right_sorted).enumerate() {
        let child = format!("{path}[{idx}]");
        if let Some(diff) = compare_value(left_pair, right_pair, channel, &child) {
            return Some(diff);
        }
    }
    None
}

fn compare_objects(
    expected: &Json,
    actual: &Json,
    channel: &'static str,
    path: &str,
) -> Option<ResponseDiff> {
    let Some(left_entries) = expected.as_object() else {
        return Some(compare_value_types(expected, actual, channel, path));
    };
    let Some(right_entries) = actual.as_object() else {
        return Some(compare_value_types(expected, actual, channel, path));
    };
    let mut keys: BTreeSet<&str> = BTreeSet::new();
    for (key, _) in left_entries {
        keys.insert(key.as_str());
    }
    for (key, _) in right_entries {
        keys.insert(key.as_str());
    }
    for key in keys {
        let left = left_entries
            .iter()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, value)| value);
        let right = right_entries
            .iter()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, value)| value);
        let child = child_path(path, key);
        match (left, right) {
            (Some(left), Some(right)) => {
                if let Some(diff) = compare_value(left, right, channel, &child) {
                    return Some(diff);
                }
            }
            (Some(left), None) => {
                let mut diff = ResponseDiff::new(channel, &child, "missing key");
                diff.expected_type = Some(type_name(left).to_string());
                diff.expected = preview_json(left, 80);
                if marker_key(left) == Some("$undefined") {
                    diff.cause = Some("undefined vs missing");
                }
                return Some(diff);
            }
            (None, Some(right)) => {
                let mut diff = ResponseDiff::new(channel, &child, "extra key");
                diff.actual_type = Some(type_name(right).to_string());
                diff.actual = preview_json(right, 80);
                return Some(diff);
            }
            (None, None) => {}
        }
    }
    None
}

fn compare_value_types(
    expected: &Json,
    actual: &Json,
    channel: &'static str,
    path: &str,
) -> ResponseDiff {
    let mut diff = ResponseDiff::new(channel, path, "type");
    diff.expected_type = Some(type_name(expected).to_string());
    diff.actual_type = Some(type_name(actual).to_string());
    diff.expected = preview_json(expected, 80);
    diff.actual = preview_json(actual, 80);
    diff
}

fn child_path(path: &str, key: &str) -> String {
    let simple = !key.is_empty()
        && key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-');
    if simple {
        format!("{path}.{key}")
    } else {
        let mut escaped = String::new();
        json::write_escaped(key, &mut escaped);
        format!("{path}[{escaped}]")
    }
}

/// Produce a deterministic altered response that must be rejected by the
/// comparator: same envelope, valid JSON, one value changed. Used by `canary`.
pub fn altered_response(expected_text: &str) -> String {
    let Ok(value) = json::parse(expected_text) else {
        return crate::workflow::altered_answer(expected_text);
    };
    let altered = mutate_envelope(&value);
    altered.to_compact_string()
}

fn mutate_envelope(value: &Json) -> Json {
    let mut entries = match value.as_object() {
        Some(entries) => entries.to_vec(),
        None => return mutate_value(value),
    };
    for (key, item) in &mut entries {
        if key == "ok" {
            continue;
        }
        if key == "value" {
            *item = mutate_value(item);
            return Json::Object(entries);
        }
        if key == "error" {
            if let Json::Object(error_entries) = item {
                for (error_key, error_value) in error_entries.iter_mut() {
                    if error_key == "message" {
                        *error_value = Json::Str(alter_text(error_value.as_str().unwrap_or("")));
                        return Json::Object(entries);
                    }
                    if error_key == "type" {
                        *error_value = Json::string(format!(
                            "{}Altered",
                            error_value.as_str().unwrap_or("Error")
                        ));
                        return Json::Object(entries);
                    }
                }
            }
            *item = mutate_value(item);
            return Json::Object(entries);
        }
        if key == "stdout" {
            *item = Json::Str(alter_text(item.as_str().unwrap_or("")));
            return Json::Object(entries);
        }
    }
    Json::Object(entries)
}

fn alter_text(text: &str) -> String {
    let mut out = text.to_string();
    out.push('!');
    out
}

fn mutate_value(value: &Json) -> Json {
    match value {
        Json::Null => Json::string("altered"),
        Json::Bool(flag) => Json::Bool(!flag),
        Json::Int(number) => Json::Int(number.saturating_add(1)),
        Json::Float(number) => Json::Float(number + 0.5),
        Json::Str(text) => Json::Str(alter_text(text)),
        Json::Array(items) => {
            let mut items = items.clone();
            items.push(Json::Null);
            Json::Array(items)
        }
        Json::Object(entries) => {
            let mut entries = entries.clone();
            let existing = entries.iter().any(|(key, _)| key == "__altered__");
            if existing {
                entries.push(("__altered_2__".to_string(), Json::Bool(true)));
            } else {
                entries.push(("__altered__".to_string(), Json::Bool(true)));
            }
            Json::Object(entries)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(value: &str) -> String {
        format!(r#"{{"ok":true,"value":{value},"stdout":"","stderr":""}}"#)
    }

    fn err(kind: &str, message: &str) -> String {
        format!(
            r#"{{"ok":false,"error":{{"type":"{kind}","message":"{message}"}},"stdout":"","stderr":""}}"#
        )
    }

    #[test]
    fn exact_values_match_and_type_changes_are_located() {
        assert!(responses_match(&ok("1"), &ok("1")));
        assert!(responses_match(
            r#"{"ok":true,"value":{"a":1,"b":[2,3]},"stdout":"","stderr":""}"#,
            r#"{"stderr":"","stdout":"","value":{"b":[2,3],"a":1},"ok":true}"#
        ));

        let diff = compare_responses(&ok("1"), &ok("1.0")).unwrap();
        assert_eq!(diff.channel, "return");
        assert_eq!(diff.path, "$");
        assert_eq!(diff.kind, "type");
        assert_eq!(diff.cause, Some("int vs float"));

        let diff = compare_responses(&ok(r#"{"user":{"age":30}}"#), &ok(r#"{"user":{"age":31}}"#))
            .unwrap();
        assert_eq!(diff.path, "$.user.age");
        assert_eq!(diff.kind, "value");
        assert_eq!(diff.expected, "30");
        assert_eq!(diff.actual, "31");
    }

    #[test]
    fn error_class_message_streams_and_markers_are_compared() {
        let diff = compare_responses(&err("ValueError", "bad"), &err("TypeError", "bad")).unwrap();
        assert_eq!(diff.path, "$.error.type");
        assert_eq!(diff.kind, "error class");
        assert_eq!(diff.category(), "error-class");

        let diff =
            compare_responses(&err("ValueError", "bad"), &err("ValueError", "worse")).unwrap();
        assert_eq!(diff.kind, "error message");

        let diff = compare_responses(&ok("1"), &err("ValueError", "bad")).unwrap();
        assert_eq!(diff.kind, "return vs throw");

        let diff = compare_responses(
            r#"{"ok":true,"value":"a","stdout":"x","stderr":""}"#,
            r#"{"ok":true,"value":"a","stdout":"y","stderr":""}"#,
        )
        .unwrap();
        assert_eq!(diff.channel, "stdout");
        assert_eq!(diff.path, "$.stdout");

        assert!(responses_match(
            &ok(r#"{"$num":"NaN"}"#),
            &ok(r#"{"$num":"NaN"}"#)
        ));
        let diff = compare_responses(&ok(r#"{"$num":"-0"}"#), &ok("0")).unwrap();
        assert!(diff.cause == Some("-0 vs 0") || diff.kind == "type");
        let diff = compare_responses(&ok(r#"{"$undefined":true}"#), &ok("null")).unwrap();
        assert_eq!(diff.cause, Some("null vs undefined"));

        assert!(responses_match(
            &ok(r#"{"$int":"9007199254740993"}"#),
            &ok(r#"{"$int":"9007199254740993"}"#)
        ));
        let diff = compare_responses(
            &ok(r#"{"$int":"9007199254740993"}"#),
            &ok(r#"{"$int":"9007199254740992"}"#),
        )
        .unwrap();
        assert_eq!(diff.kind, "value");
    }

    #[test]
    fn objects_check_missing_extra_keys_and_escaped_object_markers() {
        let diff = compare_responses(&ok(r#"{"a":1}"#), &ok(r#"{"b":1}"#)).unwrap();
        assert_eq!(diff.path, "$.a");
        assert_eq!(diff.kind, "missing key");

        let diff = compare_responses(&ok(r#"{"a":1}"#), &ok(r#"{"a":1,"b":2}"#)).unwrap();
        assert_eq!(diff.path, "$.b");
        assert_eq!(diff.kind, "extra key");

        assert!(responses_match(
            &ok(r#"{"$object":{"$num":"NaN"}}"#),
            &ok(r#"{"$object":{"$num":"NaN"}}"#)
        ));
        let diff = compare_responses(
            &ok(r#"{"$object":{"$num":"NaN"}}"#),
            &ok(r#"{"$num":"NaN"}"#),
        )
        .unwrap();
        assert_eq!(diff.kind, "type");
    }

    #[test]
    fn maps_sets_tuples_and_bytes_compare_semantically() {
        assert!(responses_match(
            &ok(r#"{"$hash":[[1,"a"],[2,"b"]]}"#),
            &ok(r#"{"$hash":[[2,"b"],[1,"a"]]}"#)
        ));
        assert!(responses_match(
            &ok(r#"{"$set":[1,2,3]}"#),
            &ok(r#"{"$set":[3,1,2]}"#)
        ));
        assert!(responses_match(
            &ok(r#"{"$bytes":"AQID"}"#),
            &ok(r#"{"$bytes":"AQID"}"#)
        ));
        let diff =
            compare_responses(&ok(r#"{"$tuple":[1,2]}"#), &ok(r#"{"$tuple":[1,2,3]}"#)).unwrap();
        assert_eq!(diff.kind, "length");
    }

    #[test]
    fn request_and_canary_helpers_round_trip() {
        let request = request_json("add", &[Json::Int(1), Json::Int(2)]);
        let (function, args) = parse_request(&request, None).unwrap();
        assert_eq!(function, "add");
        assert_eq!(args.len(), 2);

        let altered = altered_response(&ok(r#"{"a":1}"#));
        assert!(json::parse(&altered).is_ok());
        assert!(!responses_match(&ok(r#"{"a":1}"#), &altered));
    }
}
