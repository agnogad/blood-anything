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
        if cases.iter().any(|case: &Case| case.id == id) {
            return Err(format!("cases line {line_no}: duplicate case id '{id}'"));
        }
        cases.push(Case {
            id,
            input,
            args,
            expected,
            exit_code,
        });
    }
    Ok(cases)
}

pub fn load_cases(path: &Path) -> Result<Vec<Case>, String> {
    let text = fs::read_to_string(path)
        .map_err(|err| format!("failed to read cases {}: {err}", path.display()))?;
    parse_cases(&text).map_err(|err| format!("{}: {err}", path.display()))
}

pub fn write_cases(path: &Path, cases: &[Case]) -> Result<(), String> {
    let mut out = String::new();
    for case in cases {
        out.push_str(&case.to_json().to_compact_string());
        out.push('\n');
    }
    write_file_atomic(path, &out)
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

/// Deterministic xorshift-based input generator used by fuzz and by the gate's
/// differential check. It intentionally produces valid UTF-8 strings only.
pub fn generate_inputs(seeds: &[String], count: usize, seed: u64) -> Vec<String> {
    let mut state = if seed == 0 {
        0x9e37_79b9_7f4a_7c15
    } else {
        seed
    };
    let alphabet: [&str; 70] = [
        "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r",
        "s", "t", "u", "v", "w", "x", "y", "z", "A", "B", "C", "D", "E", "F", "G", "H", "I", "J",
        "K", "L", "M", "N", "O", "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z", "0", "1",
        "2", "3", "4", "5", "6", "7", "8", "9", " ", "\n", "\t", "-", "_", "é", "ü", "中",
    ];
    let bases: Vec<String> = if seeds.is_empty() {
        vec![String::new()]
    } else {
        seeds.to_vec()
    };
    let mut out = Vec::with_capacity(count);

    for idx in 0..count {
        let base = &bases[idx % bases.len()];
        let mutation = pick_index(&mut state, 10);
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
            8 => {
                let text: String = chars.iter().collect();
                text.trim().to_string()
            }
            _ => {
                let text: String = chars.iter().collect();
                format!("{text}\n")
            }
        };
        out.push(generated);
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
}
