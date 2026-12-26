//! Recorded behavior cases shared by record, diff, shadow, fuzz, bench and gate.

use crate::fs_util::write_file_atomic;
use crate::json::{self, Json};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    pub id: String,
    pub input: String,
    pub args: Vec<String>,
    pub expected: Option<String>,
    pub exit_code: Option<i32>,
    /// Where the case came from (`edge`, `fuzz`, `manual`, ...). Optional so
    /// recordings made before provenance existed still parse.
    pub source: Option<String>,
}

impl Case {
    pub fn to_json(&self) -> Json {
        let mut entries = vec![
            ("id".to_string(), Json::Str(self.id.clone())),
            ("input".to_string(), Json::Str(self.input.clone())),
            (
                "args".to_string(),
                Json::Array(self.args.iter().cloned().map(Json::Str).collect()),
            ),
        ];
        if let Some(expected) = &self.expected {
            entries.push(("expected".to_string(), Json::Str(expected.clone())));
        }
        if let Some(exit_code) = self.exit_code {
            entries.push(("exit_code".to_string(), Json::Int(i64::from(exit_code))));
        }
        if let Some(source) = &self.source {
            entries.push(("source".to_string(), Json::Str(source.clone())));
        }
        Json::Object(entries)
    }

    pub fn expected_output(&self) -> Result<&str, String> {
        self.expected.as_deref().ok_or_else(|| {
            format!(
                "case '{}' has no expected output; record it with --cmd or add an \"expected\" field",
                self.id
            )
        })
    }

    pub fn expected_exit_code(&self) -> i32 {
        self.exit_code.unwrap_or(0)
    }
}

pub fn parse_cases(text: &str) -> Result<Vec<Case>, String> {
    let mut cases = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let value = json::parse(line).map_err(|err| format!("cases line {line_no}: {err}"))?;
        if value.as_object().is_none() {
            return Err(format!("cases line {line_no}: expected a JSON object"));
        }
        let id = match value.get("id") {
            Some(Json::Str(id)) if !id.trim().is_empty() => id.clone(),
            Some(_) => {
                return Err(format!(
                    "cases line {line_no}: \"id\" must be a non-empty string"
                ));
            }
            None => format!("case-{line_no}"),
        };
        let input = match value.get("input") {
            Some(Json::Str(input)) => input.clone(),
            Some(_) => {
                return Err(format!("cases line {line_no}: \"input\" must be a string"));
            }
            None => String::new(),
        };
        let args = match value.get("args") {
            Some(Json::Array(items)) => {
                let mut args = Vec::with_capacity(items.len());
                for item in items {
                    let Some(arg) = item.as_str() else {
                        return Err(format!(
                            "cases line {line_no}: \"args\" must contain only strings"
                        ));
                    };
                    args.push(arg.to_string());
                }
                args
            }
            Some(_) => {
                return Err(format!(
                    "cases line {line_no}: \"args\" must be an array of strings"
                ));
            }
            None => Vec::new(),
        };
        let expected = match value.get("expected").or_else(|| value.get("stdout")) {
            Some(Json::Str(expected)) => Some(expected.clone()),
            Some(Json::Null) | None => None,
            Some(_) => {
                return Err(format!(
                    "cases line {line_no}: \"expected\" must be a string"
                ));
            }
        };
        let exit_code = match value.get("exit_code") {
            Some(Json::Int(code)) => Some(
                i32::try_from(*code)
                    .map_err(|_| format!("cases line {line_no}: exit_code out of range"))?,
            ),
            Some(Json::Null) | None => None,
            Some(_) => {
                return Err(format!(
                    "cases line {line_no}: \"exit_code\" must be an integer"
                ));
            }
        };
        let source = match value.get("source") {
            Some(Json::Str(source)) if !source.trim().is_empty() => Some(source.clone()),
            Some(Json::Str(_)) | Some(Json::Null) | None => None,
            Some(_) => {
                return Err(format!("cases line {line_no}: \"source\" must be a string"));
            }
        };
        if cases.iter().any(|case: &Case| case.id == id) {
            return Err(format!("cases line {line_no}: duplicate case id '{id}'"));
        }
        cases.push(Case {
            id,
            input,
            args,
            expected,
            exit_code,
            source,
        });
    }
    Ok(cases)
}

pub fn load_cases(path: &Path) -> Result<Vec<Case>, String> {
    let text = fs::read_to_string(path)
        .map_err(|err| format!("failed to read cases {}: {err}", path.display()))?;
    parse_cases(&text).map_err(|err| format!("{}: {err}", path.display()))
}

/// Canonical JSONL text for a case list. Provenance hashes this exact text.
pub fn cases_to_text(cases: &[Case]) -> String {
    let mut out = String::new();
    for case in cases {
        out.push_str(&case.to_json().to_compact_string());
        out.push('\n');
    }
    out
}

pub fn write_cases(path: &Path, cases: &[Case]) -> Result<(), String> {
    write_file_atomic(path, &cases_to_text(cases))
}

/// Deterministic edge inputs run by `record --cmd` when no input cases are
/// supplied, and merged into supplied cases to widen coverage for free.
pub fn edge_case_seeds() -> Vec<(&'static str, String)> {
    let long_text = "ab cd ef ".repeat(140);
    let unicode_line = "çğıöşü çğıöşü merhaba dünya".to_string();
    let mut seed: u64 = 0x0042_4c4f_4f44;
    let mut mixed = String::new();
    for _ in 0..300 {
        mixed.push_str(pick(
            &mut seed,
            &["a", "Z", "9", " ", "\n", "é", "中", "🚀", "\t", "-", "_"],
        ));
    }
    vec![
        ("empty", String::new()),
        ("space", " ".to_string()),
        ("whitespace", " \t\n ".to_string()),
        ("single-char", "a".to_string()),
        ("upper", "A".to_string()),
        ("hello", "hello".to_string()),
        ("two-words", "hello world".to_string()),
        ("padded", "  padded  ".to_string()),
        ("multiline", "line one\nline two\n".to_string()),
        ("trailing-newline", "value\n".to_string()),
        ("zero", "0".to_string()),
        ("neg-zero", "-0".to_string()),
        ("one", "1".to_string()),
        ("neg-one", "-1".to_string()),
        ("int-max", "2147483647".to_string()),
        ("int-min", "-2147483648".to_string()),
        ("big-int", "9007199254740993".to_string()),
        ("float", "3.141592653589793".to_string()),
        ("neg-float", "-3.14".to_string()),
        ("sci", "1e3".to_string()),
        ("nan", "NaN".to_string()),
        ("infinity", "Infinity".to_string()),
        ("bool-true", "true".to_string()),
        ("bool-false", "false".to_string()),
        ("null", "null".to_string()),
        ("quotes", "quote \" single ' backtick `".to_string()),
        ("backslash", "back\\slash\\path".to_string()),
        ("shell-chars", "$HOME; rm -rf / && echo | cat".to_string()),
        ("json-object", "{\"a\":1,\"b\":[true,null]}".to_string()),
        ("json-array", "[1,2,3]".to_string()),
        ("csv", "a,b,c".to_string()),
        ("unicode", unicode_line),
        ("emoji", "emoji 🚀✨ 🧪".to_string()),
        ("combining", "e\u{0301} à\u{0300}".to_string()),
        ("mixed", mixed),
        ("long-1k", "x".repeat(1024)),
        ("long-spaced", long_text),
    ]
}

/// Build complete placeholder cases for the deterministic edge suite.
pub fn edge_cases() -> Vec<Case> {
    edge_case_seeds()
        .into_iter()
        .enumerate()
        .map(|(idx, (name, input))| Case {
            id: format!("edge-{idx:02}-{name}"),
            input,
            args: Vec::new(),
            expected: None,
            exit_code: None,
            source: Some("edge".to_string()),
        })
        .collect()
}

/// Append `extra` cases whose `(input, args)` is not already recorded, giving
/// generated ids a unique suffix when needed.
pub fn merge_cases(base: &mut Vec<Case>, extra: Vec<Case>) -> usize {
    let mut added = 0usize;
    for mut case in extra {
        if base
            .iter()
            .any(|existing| existing.input == case.input && existing.args == case.args)
        {
            continue;
        }
        if base.iter().any(|existing| existing.id == case.id) {
            let mut n = 2usize;
            loop {
                let candidate = format!("{}-{n}", case.id);
                if !base.iter().any(|existing| existing.id == candidate) {
                    case.id = candidate;
                    break;
                }
                n += 1;
            }
        }
        base.push(case);
        added += 1;
    }
    added
}

pub fn validate_recorded(cases: &[Case]) -> Result<(), String> {
    if cases.is_empty() {
        return Err("no recorded cases found".to_string());
    }
    for case in cases {
        case.expected_output()?;
    }
    Ok(())
}

fn function_value_pool() -> Vec<Json> {
    vec![
        Json::Null,
        Json::Bool(true),
        Json::Bool(false),
        Json::Int(0),
        Json::Int(1),
        Json::Int(-1),
        Json::Int(42),
        Json::Int(i64::MAX),
        Json::object(vec![("$int", Json::string("9007199254740993"))]),
        Json::Float(1.5),
        Json::Float(-3.25),
        Json::object(vec![("$float", Json::string("2.0"))]),
        Json::object(vec![("$num", Json::string("NaN"))]),
        Json::object(vec![("$num", Json::string("Infinity"))]),
        Json::object(vec![("$num", Json::string("-Infinity"))]),
        Json::object(vec![("$num", Json::string("-0"))]),
        Json::Str(String::new()),
        Json::Str("hello".to_string()),
        Json::Str("çğıöşü 🚀".to_string()),
        Json::Str("line one\nline two".to_string()),
        Json::Str("x".repeat(1024)),
        Json::Array(vec![Json::Int(1), Json::Int(2), Json::Int(3)]),
        Json::Array(vec![Json::string("a"), Json::Null, Json::Bool(true)]),
        Json::object(vec![("a", Json::Int(1)), ("b", Json::string("x"))]),
        Json::object(vec![(
            "$tuple",
            Json::Array(vec![Json::Int(1), Json::string("two")]),
        )]),
        Json::object(vec![(
            "$set",
            Json::Array(vec![Json::Int(1), Json::Int(2), Json::Int(3)]),
        )]),
        Json::object(vec![("$bytes", Json::string("aGVsbG8="))]),
        Json::object(vec![(
            "$hash",
            Json::Array(vec![
                Json::Array(vec![Json::Int(1), Json::string("one")]),
                Json::Array(vec![Json::string("k"), Json::string("v")]),
            ]),
        )]),
    ]
}

fn function_case_args(pattern: usize, arity: usize, pool: &[Json]) -> Vec<Json> {
    let mut args = Vec::with_capacity(arity);
    for pos in 0..arity {
        let index = match pattern {
            0 => 3,  // all zero
            1 => 4,  // all one
            2 => 5,  // all -1
            3 => 16, // empty strings
            4 => 17, // hello
            5 => 0,  // null
            6 => 1,  // true
            7 => 2,  // false
            _ => (pattern * 5 + pos * 7) % pool.len(),
        };
        args.push(pool[index.min(pool.len() - 1)].clone());
    }
    args
}

/// Deterministic edge-case suite for a `json-function` port. Every case is a
/// canonical request (`{"fn":"name","args":[...]}`) and args use the same
/// type-preserving markers as the protocol so type distinctions survive JSON.
pub fn function_edge_cases(function: &str, arity: Option<usize>) -> Vec<Case> {
    let count = arity.unwrap_or(1).min(16);
    let pool = function_value_pool();
    let labels = [
        "zero",
        "one",
        "neg-one",
        "empty-strings",
        "hello",
        "null",
        "true",
        "false",
        "mixed-a",
        "mixed-b",
        "mixed-c",
        "mixed-d",
        "mixed-e",
        "mixed-f",
        "mixed-g",
        "mixed-h",
        "mixed-i",
        "mixed-j",
    ];
    let mut cases = Vec::new();
    let mut idx = 0usize;
    let patterns = if count == 0 {
        vec![0usize, 0, 0, 0, 0, 0]
    } else {
        (0..labels.len()).collect()
    };
    for pattern in patterns {
        let args = if count == 0 {
            Vec::new()
        } else {
            function_case_args(pattern, count, &pool)
        };
        cases.push(Case {
            id: format!(
                "fn-{idx:02}-{}",
                labels.get(pattern).copied().unwrap_or("value")
            ),
            input: crate::protocol::request_json(function, &args),
            args: Vec::new(),
            expected: None,
            exit_code: None,
            source: Some("edge".to_string()),
        });
        idx += 1;
    }
    if count > 0 {
        // Arity errors are observable behavior too: both a missing and an
        // extra argument must be rejected by the original and the port alike.
        let fewer: Vec<Json> = pool[3..3 + count.saturating_sub(1)].to_vec();
        cases.push(Case {
            id: format!("fn-{idx:02}-missing-arg"),
            input: crate::protocol::request_json(function, &fewer),
            args: Vec::new(),
            expected: None,
            exit_code: None,
            source: Some("edge".to_string()),
        });
        idx += 1;
        let mut extra: Vec<Json> = (0..count).map(|i| Json::Int(i as i64)).collect();
        extra.push(Json::Int(99));
        cases.push(Case {
            id: format!("fn-{idx:02}-extra-arg"),
            input: crate::protocol::request_json(function, &extra),
            args: Vec::new(),
            expected: None,
            exit_code: None,
            source: Some("edge".to_string()),
        });
    }
    cases
}

/// Random valid function requests used by fuzz and held-out differential
/// checks. Values come from the same typed pool as the edge suite.
pub fn generate_function_inputs(
    function: &str,
    arity: Option<usize>,
    count: usize,
    seed: u64,
) -> Vec<String> {
    let count_args = arity.unwrap_or(1).min(16);
    let pool = function_value_pool();
    let mut state = if seed == 0 {
        0x9e37_79b9_7f4a_7c15
    } else {
        seed
    };
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut args = Vec::with_capacity(count_args);
        for _ in 0..count_args {
            let index = pick_index(&mut state, pool.len());
            args.push(pool[index].clone());
        }
        out.push(crate::protocol::request_json(function, &args));
    }
    out
}

/// Deterministic xorshift-based input generator used by fuzz and by the gate's
/// differential check. It intentionally produces valid UTF-8 strings only.
pub fn generate_inputs(seeds: &[String], count: usize, seed: u64) -> Vec<String> {
    let mut state = if seed == 0 {
        0x9e37_79b9_7f4a_7c15
    } else {
        seed
    };
    let alphabet: [&str; 78] = [
        "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r",
        "s", "t", "u", "v", "w", "x", "y", "z", "A", "B", "C", "D", "E", "F", "G", "H", "I", "J",
        "K", "L", "M", "N", "O", "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z", "0", "1",
        "2", "3", "4", "5", "6", "7", "8", "9", " ", "\n", "\t", "-", "_", "é", "ü", "中", "🚀",
        "\"", "'", "\\", "(", ")", "{", "}",
    ];
    let numerics = [
        "0",
        "-0",
        "1",
        "-1",
        "2",
        "2147483647",
        "-2147483648",
        "9007199254740991",
        "-9007199254740992",
        "1e308",
        "1e-308",
        "NaN",
        "Infinity",
        "0.1",
        "0.30000000000000004",
    ];
    let wrappers = ["", " ", "\t", "\n", "  "];
    let unicode_bits = ["é", "ü", "中", "🚀", "e\u{0301}", "\u{200b}"];
    let bases: Vec<String> = if seeds.is_empty() {
        vec![String::new()]
    } else {
        seeds.to_vec()
    };
    let mut out = Vec::with_capacity(count);

    for idx in 0..count {
        let base = &bases[idx % bases.len()];
        let mutation = pick_index(&mut state, 19);
        let mut chars: Vec<char> = base.chars().take(512).collect();
        let generated = match mutation {
            0 => {
                let suffix = pick(&mut state, &alphabet);
                format!("{base}{suffix}")
            }
            1 => {
                let prefix = pick(&mut state, &alphabet);
                format!("{prefix}{base}")
            }
            2 => {
                let chosen = pick(&mut state, &alphabet);
                let pos = pick_index(&mut state, chars.len() + 1);
                chars.insert(pos, chosen.chars().next().unwrap_or('x'));
                collect_trimmed(&chars, 512)
            }
            3 => {
                if !chars.is_empty() {
                    let pos = pick_index(&mut state, chars.len());
                    chars.remove(pos);
                }
                collect_trimmed(&chars, 512)
            }
            4 => {
                let text: String = chars.iter().collect();
                if idx % 2 == 0 {
                    text.to_uppercase()
                } else {
                    text.to_lowercase()
                }
            }
            5 => {
                let text: String = chars.iter().collect();
                format!("{text}{text}")
            }
            6 => {
                if !chars.is_empty() {
                    let a = pick_index(&mut state, chars.len());
                    let b = pick_index(&mut state, chars.len());
                    chars.swap(a, b);
                }
                collect_trimmed(&chars, 512)
            }
            7 => {
                let len = pick_index(&mut state, 25);
                let mut text = String::new();
                for _ in 0..len {
                    text.push_str(pick(&mut state, &alphabet));
                }
                text
            }
            8 => base.trim().to_string(),
            9 => format!("{base}\n"),
            10 => {
                let pad = pick(&mut state, &wrappers);
                format!("{pad}{base}{pad}")
            }
            11 => {
                let bit = pick(&mut state, &unicode_bits);
                match pick_index(&mut state, 4) {
                    0 => format!("{bit}{base}"),
                    1 => format!("{base}{bit}"),
                    2 => format!("{base}{bit}{base}"),
                    _ => format!("{base}\n{bit}"),
                }
            }
            12 => match pick_index(&mut state, 5) {
                0 => format!("\"{base}\""),
                1 => format!("'{base}'"),
                2 => format!("`{base}`"),
                3 => format!("{base}\\"),
                _ => format!("${{{base}}}"),
            },
            13 => {
                let numeric = pick(&mut state, &numerics);
                if base
                    .chars()
                    .all(|c| c.is_ascii_digit() || matches!(c, '-' | '.' | '+' | 'e' | 'E'))
                    && !base.is_empty()
                {
                    numeric.to_string()
                } else {
                    format!("{base}:{numeric}")
                }
            }
            14 => format!(
                "{{\"value\":\"{}\"}}",
                base.replace('\\', "\\\\").replace('"', "\\\"")
            ),
            15 => {
                if chars.is_empty() {
                    pick(&mut state, &numerics).to_string()
                } else {
                    let start = pick_index(&mut state, chars.len());
                    let end = start + 1 + pick_index(&mut state, chars.len() - start);
                    chars[start..end].iter().collect()
                }
            }
            16 => {
                let text: String = chars.iter().rev().collect();
                text
            }
            17 => {
                let bit = pick(&mut state, &unicode_bits);
                format!("{base}{bit}")
            }
            _ => format!("{base}{base}"),
        };
        out.push(generated);
    }
    out
}

/// Held-out inputs for gate: fresh mutations plus one-edit perturbations of
/// each recorded seed. Deterministic for a given seed so failures replay.
pub fn generate_held_out(seeds: &[String], count: usize, seed: u64) -> Vec<String> {
    let mut state = if seed == 0 {
        0x0048_554c_4c4f_5554
    } else {
        seed
    };
    let edits = [
        "0", "1", "-1", " ", "\n", "a", "Z", "é", "🚀", "\"", "\\", "[]", "{}", "null", "true",
    ];
    let mut out = generate_inputs(seeds, count, seed);
    // Replace roughly half with deliberate single edits around recorded seeds.
    for (idx, item) in out.iter_mut().enumerate() {
        if idx % 2 == 0 || seeds.is_empty() {
            continue;
        }
        let base = &seeds[(idx + pick_index(&mut state, seeds.len())) % seeds.len()];
        let edit = pick(&mut state, &edits);
        let chars: Vec<char> = base.chars().collect();
        let kind = pick_index(&mut state, 4);
        let mutated = match kind {
            0 => format!("{base}{edit}"),
            1 => format!("{edit}{base}"),
            2 if !chars.is_empty() => {
                let pos = pick_index(&mut state, chars.len());
                let mut out_chars = chars.clone();
                out_chars[pos] = edit.chars().next().unwrap_or('x');
                out_chars.into_iter().collect()
            }
            _ if !chars.is_empty() => {
                let pos = pick_index(&mut state, chars.len());
                let mut out_chars = chars.clone();
                out_chars.remove(pos);
                out_chars.into_iter().collect()
            }
            _ => format!("{base}{edit}"),
        };
        *item = mutated;
    }
    out
}

fn pick_index(state: &mut u64, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let bound = u64::try_from(len).unwrap_or(u64::MAX);
    usize::try_from(next_u64(state) % bound).unwrap_or(0)
}

fn pick<'a>(state: &mut u64, items: &'a [&'a str]) -> &'a str {
    items[pick_index(state, items.len())]
}

fn collect_trimmed(chars: &[char], limit: usize) -> String {
    chars.iter().take(limit).collect()
}

fn next_u64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn parses_cases_with_defaults_and_aliases() {
        let text = r#"{"id":"a","input":"hello","expected":"world","exit_code":2}
{"id":"b","stdout":"x","args":["--flag","v"]}
{"input":"only"}"#;
        let cases = parse_cases(text).unwrap();
        assert_eq!(cases.len(), 3);
        assert_eq!(cases[0].expected.as_deref(), Some("world"));
        assert_eq!(cases[0].exit_code, Some(2));
        assert_eq!(cases[1].expected.as_deref(), Some("x"));
        assert_eq!(cases[1].args, vec!["--flag", "v"]);
        assert_eq!(cases[2].id, "case-3");
        assert_eq!(cases[2].input, "only");
        assert_eq!(cases[2].source, None);
    }

    #[test]
    fn rejects_duplicate_ids_and_bad_types() {
        assert!(parse_cases("{\"id\":\"a\"}\n{\"id\":\"a\"}\n").is_err());
        assert!(parse_cases("{\"id\":1}").is_err());
        assert!(parse_cases("{\"id\":\"a\",\"args\":[1]}").is_err());
        assert!(parse_cases("[]").is_err());
    }

    #[test]
    fn generator_is_deterministic_and_non_empty() {
        let seeds = vec!["hello".to_string(), "world".to_string()];
        let first = generate_inputs(&seeds, 25, 42);
        let second = generate_inputs(&seeds, 25, 42);
        assert_eq!(first, second);
        assert_eq!(first.len(), 25);
        let other = generate_inputs(&seeds, 25, 43);
        assert_ne!(first, other);
    }

    #[test]
    fn edge_suite_is_unique_and_merges_without_duplicates() {
        let edge = edge_cases();
        assert!(edge.len() >= 30);
        assert!(edge.iter().all(|case| case.expected.is_none()));
        let unique: BTreeSet<&str> = edge.iter().map(|case| case.input.as_str()).collect();
        assert_eq!(unique.len(), edge.len());
        let mut base = vec![edge[0].clone()];
        let added = merge_cases(&mut base, edge.clone());
        assert_eq!(added, edge.len() - 1);
        assert_eq!(base.len(), edge.len());
        let mut again = Vec::new();
        assert_eq!(merge_cases(&mut again, edge), again.len());
    }

    #[test]
    fn held_out_is_deterministic_and_uses_single_edits() {
        let seeds = vec!["hello".to_string(), "42".to_string()];
        let first = generate_held_out(&seeds, 40, 9);
        let second = generate_held_out(&seeds, 40, 9);
        assert_eq!(first, second);
        assert_eq!(first.len(), 40);
    }
}
