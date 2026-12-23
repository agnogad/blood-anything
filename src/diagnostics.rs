//! Diff diagnostics and static cheat checks.
//!
//! `diff` and `gate` use this module to point at the first differing
//! character, group repeated failures, and reject a port that embeds recorded
//! answers as literals instead of implementing the behavior.

use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstDiff {
    pub line: usize,
    pub column: usize,
    pub kind: &'static str,
    pub context: String,
}

#[derive(Debug, Clone)]
pub struct MismatchSignature {
    pub key: String,
    pub id: String,
    pub category: &'static str,
    pub first_diff: Option<FirstDiff>,
}

pub fn fnv64_hex(data: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in data.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn collapse_ws(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Locate the first character where `expected` and `got` differ and classify
/// the likely cause. Returns `None` when the outputs are byte-identical.
pub fn first_difference(expected: &str, got: &str) -> Option<FirstDiff> {
    if expected == got {
        return None;
    }
    let kind = if expected.trim_end() == got.trim_end() {
        "trailing-whitespace"
    } else if expected.trim() == got.trim() {
        "leading-whitespace"
    } else if expected.to_lowercase() == got.to_lowercase() {
        "letter-case"
    } else if collapse_ws(expected) == collapse_ws(got) {
        "whitespace"
    } else if !expected.is_ascii() || !got.is_ascii() {
        "content"
    } else if let (Ok(a), Ok(b)) = (expected.trim().parse::<f64>(), got.trim().parse::<f64>()) {
        if (a - b).abs() <= 1e-9_f64.max(a.abs().max(b.abs()) * 1e-9) {
            "float-format"
        } else {
            "number-value"
        }
    } else if expected.starts_with(got) {
        "missing-output"
    } else if got.starts_with(expected) {
        "extra-output"
    } else {
        "content"
    };

    let mut line = 1usize;
    let mut column = 1usize;
    let expected_chars: Vec<char> = expected.chars().collect();
    let got_chars: Vec<char> = got.chars().collect();
    let mut idx = 0usize;
    while idx < expected_chars.len() && idx < got_chars.len() {
        let a = expected_chars[idx];
        let b = got_chars[idx];
        if a != b {
            break;
        }
        if a == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
        idx += 1;
    }
    let context = context_around(&expected_chars, &got_chars, idx);
    Some(FirstDiff {
        line,
        column,
        kind,
        context,
    })
}

fn context_around(expected: &[char], got: &[char], idx: usize) -> String {
    let start = idx.saturating_sub(24);
    let exp_end = (idx + 24).min(expected.len());
    let got_end = (idx + 24).min(got.len());
    let exp_snippet: String = expected[start..exp_end].iter().collect();
    let got_snippet: String = got[start..got_end].iter().collect();
    format!(
        "expected {:?}, got {:?} near character {}",
        escape_snippet(&exp_snippet),
        escape_snippet(&got_snippet),
        idx + 1
    )
}

fn escape_snippet(text: &str) -> String {
    text.chars()
        .flat_map(|ch| match ch {
            '\n' => "\\n".chars().collect::<Vec<_>>(),
            '\r' => "\\r".chars().collect::<Vec<_>>(),
            '\t' => "\\t".chars().collect::<Vec<_>>(),
            other => vec![other],
        })
        .collect()
}

pub fn classify_mismatch(
    expected: &str,
    got: &str,
    expected_exit: i32,
    got_exit: i32,
) -> MismatchSignature {
    let first_diff = first_difference(expected, got);
    let mut key = match &first_diff {
        Some(diff) => format!("output:{}", diff.kind),
        None => "output:match".to_string(),
    };
    if expected_exit != got_exit {
        if first_diff.is_none() {
            key = format!("exit:{expected_exit}->{got_exit}");
        } else {
            key.push_str(&format!(";exit:{expected_exit}->{got_exit}"));
        }
    }
    let category = if first_diff.is_none() {
        if expected_exit != got_exit {
            "exit-code"
        } else {
            "content"
        }
    } else {
        first_diff.as_ref().map_or("content", |diff| diff.kind)
    };
    let id = fnv64_hex(&key)[..8].to_string();
    MismatchSignature {
        key,
        id,
        category,
        first_diff,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLiteral {
    pub line: usize,
    pub value: String,
    pub excused: bool,
}

fn decode_escape(chars: &[char], idx: &mut usize) -> char {
    let Some(&escaped) = chars.get(*idx) else {
        return '\\';
    };
    *idx += 1;
    match escaped {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        '\\' => '\\',
        '"' => '"',
        '\'' => '\'',
        '0' => '\0',
        'u' => {
            // Handle \u{XXXX}; fall back to 'u'.
            if chars.get(*idx) == Some(&'{') {
                *idx += 1;
                let mut hex = String::new();
                while let Some(&ch) = chars.get(*idx) {
                    *idx += 1;
                    if ch == '}' {
                        break;
                    }
                    hex.push(ch);
                }
                return u32::from_str_radix(&hex, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .unwrap_or('?');
            }
            'u'
        }
        other => other,
    }
}

/// Extract string literals from Blood source while skipping comments. Lines
/// carrying `// recorded-literal: <reason>` excuse literals on that line or
/// the next line.
pub fn extract_source_literals(source: &str) -> Vec<SourceLiteral> {
    let excused_lines: BTreeSet<usize> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("recorded-literal:"))
        .map(|(idx, _)| idx + 1)
        .collect();
    let is_excused = |line: usize| {
        excused_lines.contains(&line) || (line > 1 && excused_lines.contains(&(line - 1)))
    };
    let chars: Vec<char> = source.chars().collect();
    let mut literals = Vec::new();
    let mut idx = 0usize;
    let mut line = 1usize;
    while idx < chars.len() {
        let ch = chars[idx];
        if ch == '\n' {
            line += 1;
            idx += 1;
            continue;
        }
        if ch == '/' && chars.get(idx + 1) == Some(&'/') {
            idx += 2;
            while idx < chars.len() && chars[idx] != '\n' {
                idx += 1;
            }
            continue;
        }
        if ch == '/' && chars.get(idx + 1) == Some(&'*') {
            idx += 2;
            let mut depth = 1usize;
            while idx < chars.len() && depth > 0 {
                match (chars[idx], chars.get(idx + 1).copied()) {
                    ('/', Some('*')) => {
                        depth += 1;
                        idx += 2;
                    }
                    ('*', Some('/')) => {
                        depth -= 1;
                        idx += 2;
                    }
                    ('\n', _) => {
                        line += 1;
                        idx += 1;
                    }
                    _ => idx += 1,
                }
            }
            continue;
        }
        // Raw string literal r"..." / r#"..."#.
        if ch == 'r' && matches!(chars.get(idx + 1), Some('"') | Some('#')) {
            let mut probe = idx + 1;
            let mut hashes = 0usize;
            while chars.get(probe) == Some(&'#') {
                hashes += 1;
                probe += 1;
            }
            if chars.get(probe) == Some(&'"') {
                probe += 1;
                let start_line = line;
                let mut value = String::new();
                while probe < chars.len() {
                    if chars[probe] == '"' {
                        let mut closing = 0usize;
                        while closing < hashes && chars.get(probe + 1 + closing) == Some(&'#') {
                            closing += 1;
                        }
                        if closing == hashes {
                            probe += 1 + hashes;
                            break;
                        }
                    }
                    if chars[probe] == '\n' {
                        line += 1;
                    }
                    value.push(chars[probe]);
                    probe += 1;
                }
                literals.push(SourceLiteral {
                    line: start_line,
                    value,
                    excused: is_excused(start_line),
                });
                idx = probe;
                continue;
            }
        }
        if ch == '"' {
            let start_line = line;
            idx += 1;
            let mut value = String::new();
            while idx < chars.len() {
                let current = chars[idx];
                if current == '"' {
                    idx += 1;
                    break;
                }
                if current == '\\' {
                    idx += 1;
                    let decoded = decode_escape(&chars, &mut idx);
                    if decoded == '\n' {
                        line += 1;
                    }
                    value.push(decoded);
                    continue;
                }
                if current == '\n' {
                    line += 1;
                }
                value.push(current);
                idx += 1;
            }
            literals.push(SourceLiteral {
                line: start_line,
                value,
                excused: is_excused(start_line),
            });
            continue;
        }
        if ch == '\'' {
            // Skip char literals like 'a' or '\n'.
            idx += 1;
            if chars.get(idx) == Some(&'\\') {
                idx += 1;
            }
            if idx < chars.len() && chars[idx] != '\n' {
                idx += 1;
            }
            if chars.get(idx) == Some(&'\'') {
                idx += 1;
            }
            continue;
        }
        idx += 1;
    }
    literals
}

#[derive(Debug, Clone)]
pub struct HardcodedMatch {
    pub line: usize,
    pub length: usize,
    pub excused: bool,
}

#[derive(Debug, Clone)]
pub struct HardcodedReport {
    pub distinct_values: usize,
    pub unexcused_values: usize,
    pub long_value: bool,
    pub matches: Vec<HardcodedMatch>,
}

impl HardcodedReport {
    pub fn offending(&self) -> bool {
        self.unexcused_values >= 3 || self.long_value
    }

    pub fn detail(&self) -> String {
        if !self.offending() {
            return format!(
                "no copied answer table detected ({} matched literal(s), {} unexcused)",
                self.distinct_values, self.unexcused_values
            );
        }
        let mut lines: Vec<String> = self
            .matches
            .iter()
            .filter(|hit| !hit.excused)
            .take(6)
            .map(|hit| format!("line {} ({} chars)", hit.line, hit.length))
            .collect();
        if self.matches.len() > 6 {
            lines.push("...".to_string());
        }
        let reason = if self.long_value {
            "a recorded answer of 64+ characters appears as a source literal"
        } else {
            "three or more distinct recorded answers appear as source literals"
        };
        format!(
            "{reason}: {} distinct unexcused value(s) at {}",
            self.unexcused_values,
            lines.join(", ")
        )
    }
}

/// Compare source literals with recorded expected outputs. Short outputs are
/// ignored because real code legitimately contains words and punctuation;
/// three distinct answers (or one answer of 64+ characters) is treated as a
/// memorized table unless marked `// recorded-literal: <reason>`.
pub fn find_hardcoded_outputs(source: &str, expected_outputs: &[String]) -> HardcodedReport {
    let expected: BTreeSet<&str> = expected_outputs
        .iter()
        .map(String::as_str)
        .filter(|value| value.chars().count() >= 4)
        .collect();
    let literals = extract_source_literals(source);
    let mut matches = Vec::new();
    let mut seen_unexcused: BTreeSet<String> = BTreeSet::new();
    let mut seen_all: BTreeSet<String> = BTreeSet::new();
    let mut long_value = false;
    for literal in literals {
        let trimmed = literal.value.as_str();
        if expected.contains(trimmed) {
            let length = literal.value.chars().count();
            seen_all.insert(literal.value.clone());
            if !literal.excused {
                seen_unexcused.insert(literal.value.clone());
                if length >= 64 {
                    long_value = true;
                }
            }
            matches.push(HardcodedMatch {
                line: literal.line,
                length,
                excused: literal.excused,
            });
        }
    }
    HardcodedReport {
        distinct_values: seen_all.len(),
        unexcused_values: seen_unexcused.len(),
        long_value,
        matches,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locates_first_difference_and_classifies_it() {
        let diff = first_difference("hello, world", "hello, worlD").unwrap();
        assert_eq!(diff.kind, "letter-case");
        assert_eq!(diff.line, 1);
        assert_eq!(diff.column, 12);

        let diff = first_difference("a\nb\nc", "a\nb\nx").unwrap();
        assert_eq!(diff.line, 3);
        assert_eq!(diff.column, 1);
        assert_eq!(diff.kind, "content");

        let diff = first_difference("value", "value\n").unwrap();
        assert_eq!(diff.kind, "trailing-whitespace");

        let diff = first_difference("3.14", "3.140000000000001").unwrap();
        assert_eq!(diff.kind, "float-format");

        assert!(first_difference("same", "same").is_none());
    }

    #[test]
    fn groups_mismatches_into_stable_ids() {
        let a = classify_mismatch("hello", "hallo", 0, 0);
        let b = classify_mismatch("world", "warld", 0, 0);
        assert_eq!(a.id, b.id);
        let c = classify_mismatch("hello", "hello", 0, 2);
        assert!(c.key.starts_with("exit:"));
        assert_ne!(a.id, c.id);
    }

    #[test]
    fn extracts_literals_ignoring_comments() {
        let source = r##"
// "ignored"
pub fn f(x: str) -> str {
    let a = "hello\nworld"
    /* "also ignored" */
    let b = r#"raw "value""#
    "done"
}
"##;
        let literals = extract_source_literals(source);
        let values: Vec<&str> = literals.iter().map(|lit| lit.value.as_str()).collect();
        assert!(values.contains(&"hello\nworld"));
        assert!(values.contains(&"raw \"value\""));
        assert!(values.contains(&"done"));
        assert!(!values.contains(&"ignored"));
        assert!(!values.contains(&"also ignored"));
    }

    #[test]
    fn catches_copied_answer_tables_and_respects_markers() {
        let expected: Vec<String> = vec![
            "hello, alice".to_string(),
            "hello, bob".to_string(),
            "hello, carol".to_string(),
        ];
        let source = r#"
pub fn f(x: str) -> str {
    if x == "alice" { "hello, alice" } else if x == "bob" { "hello, bob" } else { "hello, carol" }
}
"#;
        let report = find_hardcoded_outputs(source, &expected);
        assert!(report.offending());
        assert_eq!(report.unexcused_values, 3);

        let marked = r#"
pub fn f(x: str) -> str {
    // recorded-literal: compatibility examples in docs
    "hello, alice"
}
"#;
        let report = find_hardcoded_outputs(marked, &expected);
        assert!(!report.offending());
        assert_eq!(report.unexcused_values, 0);
    }
}
