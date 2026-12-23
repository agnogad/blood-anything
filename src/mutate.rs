//! Operator mutation planning for mutation-testing Blood ports.
//!
//! `mutate` applies one small operator edit at a time to a temporary copy of
//! the port, compiles it with the real Blood compiler and replays the recorded
//! cases. A mutant that changes a recorded answer is "killed"; a mutant that
//! still passes every recorded case "survived" and exposes a gap in the suite.
//!
//! This module only plans mutations in pure code (comments and string/char
//! literals are masked with [`crate::blood::code_only`]); compiling and
//! replaying lives in `workflow`.

use crate::blood::code_only;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mutation {
    /// 1-based source line and column of the mutated token.
    pub line: usize,
    pub column: usize,
    /// Byte range in the original source.
    pub start: usize,
    pub end: usize,
    pub from: String,
    pub to: String,
    pub label: &'static str,
}

impl Mutation {
    pub fn description(&self) -> String {
        format!("{} -> {} ({})", self.from, self.to, self.label)
    }

    pub fn apply<'a>(&'a self, source: &'a str) -> SourceMutation<'a> {
        SourceMutation {
            mutation: self,
            source,
        }
    }
}

pub struct SourceMutation<'a> {
    mutation: &'a Mutation,
    source: &'a str,
}

impl SourceMutation<'_> {
    pub fn build(&self) -> Option<String> {
        if self.mutation.end > self.source.len()
            || self.mutation.start > self.mutation.end
            || !self.source.is_char_boundary(self.mutation.start)
            || !self.source.is_char_boundary(self.mutation.end)
        {
            return None;
        }
        let mut out = self.source.to_string();
        out.replace_range(self.mutation.start..self.mutation.end, &self.mutation.to);
        Some(out)
    }
}

struct Candidate {
    start: usize,
    end: usize,
    replacement: &'static str,
    label: &'static str,
}

fn line_column(source: &str, offset: usize) -> (usize, usize) {
    let prefix = &source[..offset.min(source.len())];
    let line = prefix.bytes().filter(|&byte| byte == b'\n').count() + 1;
    let line_start = prefix.rfind('\n').map_or(0, |idx| idx + 1);
    let column = prefix[line_start..].chars().count() + 1;
    (line, column)
}

fn overlapping(candidates: &[Candidate], start: usize, end: usize) -> bool {
    candidates
        .iter()
        .any(|candidate| start < candidate.end && end > candidate.start)
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Plan single-operator mutations outside comments and string literals.
/// Returns at most `limit` mutations in deterministic source order, plus a
/// flag indicating whether more candidates were available.
pub fn plan_mutations(source: &str, limit: usize) -> (Vec<Mutation>, bool) {
    if limit == 0 || source.is_empty() {
        return (Vec::new(), false);
    }
    let masked = code_only(source);
    if masked.len() != source.len() {
        return (Vec::new(), false);
    }
    let bytes = masked.as_bytes();
    let mut raw: Vec<Candidate> = Vec::new();

    // Multi-character operators first so single-character rules never overlap
    // them. These are unambiguous in Blood code outside literals/comments.
    const MULTI: &[(&str, &str, &str)] = &[
        (">=", ">", "boundary: >= to >"),
        ("<=", "<", "boundary: <= to <"),
        ("==", "!=", "equality flip"),
        ("!=", "==", "equality flip"),
        ("&&", "||", "logical and/or flip"),
        ("||", "&&", "logical and/or flip"),
    ];
    // Scan left-to-right and prefer the longest match at each offset.
    let mut idx = 0usize;
    while idx < bytes.len() {
        let mut matched = false;
        for (from, to, label) in MULTI {
            let end = idx + from.len();
            if end <= bytes.len()
                && bytes[idx..end] == *from.as_bytes()
                && !overlapping(&raw, idx, end)
            {
                raw.push(Candidate {
                    start: idx,
                    end,
                    replacement: to,
                    label,
                });
                idx = end;
                matched = true;
                break;
            }
        }
        if !matched {
            idx += 1;
        }
    }

    // Single-character comparisons (skip arrow `->` and `=>` tails).
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte != b'>' && byte != b'<' {
            continue;
        }
        let prev = idx.checked_sub(1).and_then(|i| bytes.get(i)).copied();
        let next = bytes.get(idx + 1).copied();
        if prev == Some(b'-') || prev == Some(b'=') || matches!(next, Some(b'=') | Some(b'-')) {
            continue;
        }
        if overlapping(&raw, idx, idx + 1) {
            continue;
        }
        let (replacement, label) = if byte == b'>' {
            (">=", "boundary: > to >=")
        } else {
            ("<=", "boundary: < to <=")
        };
        raw.push(Candidate {
            start: idx,
            end: idx + 1,
            replacement,
            label,
        });
    }

    // Arithmetic operator flips. Require that neither neighbor is another
    // operator byte so compound operators like `+=`, `->`, `//`, `**` and
    // unary signs cannot be mangled into unrelated syntax.
    for (idx, &byte) in bytes.iter().enumerate() {
        let (replacement, label) = match byte {
            b'+' => ("-", "arithmetic: + to -"),
            b'-' => ("+", "arithmetic: - to +"),
            b'*' => ("/", "arithmetic: * to /"),
            b'/' => ("*", "arithmetic: / to *"),
            b'%' => ("/", "arithmetic: % to /"),
            _ => continue,
        };
        let prev = idx.checked_sub(1).and_then(|i| bytes.get(i)).copied();
        let next = bytes.get(idx + 1).copied();
        let operator_neighbor = |neighbor: Option<u8>| {
            matches!(
                neighbor,
                Some(b'=' | b'<' | b'>' | b'!' | b'&' | b'|' | b'+' | b'-' | b'*' | b'/' | b'%')
            )
        };
        if operator_neighbor(prev) || operator_neighbor(next) {
            continue;
        }
        if overlapping(&raw, idx, idx + 1) {
            continue;
        }
        raw.push(Candidate {
            start: idx,
            end: idx + 1,
            replacement,
            label,
        });
    }

    // Boolean constants as whole words.
    for word in ["true", "false"] {
        let replacement = if word == "true" { "false" } else { "true" };
        let needle = word.as_bytes();
        let mut idx = 0usize;
        while idx + needle.len() <= bytes.len() {
            if bytes[idx..idx + needle.len()] == *needle {
                let before = idx.checked_sub(1).and_then(|i| bytes.get(i)).copied();
                let after = bytes.get(idx + needle.len()).copied();
                if before.is_none_or(|b| !is_word_byte(b))
                    && after.is_none_or(|b| !is_word_byte(b))
                    && !overlapping(&raw, idx, idx + needle.len())
                {
                    raw.push(Candidate {
                        start: idx,
                        end: idx + needle.len(),
                        replacement,
                        label: "boolean constant flip",
                    });
                    idx += needle.len();
                    continue;
                }
            }
            idx += 1;
        }
    }

    raw.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.end.cmp(&b.end))
            .then_with(|| a.replacement.cmp(b.replacement))
    });
    raw.dedup_by(|a, b| a.start == b.start && a.end == b.end);
    let truncated = raw.len() > limit;
    raw.truncate(limit);

    let mutations = raw
        .into_iter()
        .map(|candidate| {
            let (line, column) = line_column(source, candidate.start);
            Mutation {
                line,
                column,
                start: candidate.start,
                end: candidate.end,
                from: source[candidate.start..candidate.end].to_string(),
                to: candidate.replacement.to_string(),
                label: candidate.label,
            }
        })
        .collect();
    (mutations, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_operator_mutations_and_skips_literals_and_comments() {
        let source = r#"// a >= b and true
let text = "a >= b && true"
if count >= 3 && flag == true { total = count + 1 }
"#;
        let (mutations, truncated) = plan_mutations(source, 100);
        assert!(!truncated);
        let labels: Vec<&str> = mutations.iter().map(|m| m.label).collect();
        assert!(labels.contains(&"boundary: >= to >"));
        assert!(labels.contains(&"logical and/or flip"));
        assert!(labels.contains(&"equality flip"));
        assert!(labels.contains(&"boolean constant flip"));
        assert!(labels.contains(&"arithmetic: + to -"));
        // The comment and string literal contain `>=`, `&&`, `true` but must
        // never be turned into mutations.
        for mutation in &mutations {
            assert!(
                mutation.start > 50,
                "literal/comment mutation: {mutation:?}"
            );
        }
        let applied = mutations
            .iter()
            .find(|m| m.from == ">=")
            .and_then(|m| m.apply(source).build())
            .unwrap();
        assert!(applied.contains("if count > 3 && flag == true"));
        assert!(applied.contains("let text = \"a >= b && true\""));
    }

    #[test]
    fn respects_limit_and_skips_arrows_and_compound_ops() {
        let source = "fn f(x: i64) -> i64 { x += 1; x }\n";
        let (mutations, _) = plan_mutations(source, 10);
        assert!(
            mutations
                .iter()
                .all(|m| !(m.from == ">" || m.from == "<" || m.from == "-"))
        );
        let (limited, truncated) = plan_mutations("a >= 1 && b >= 2 && c >= 3", 2);
        assert_eq!(limited.len(), 2);
        assert!(truncated);
        let (none, flag) = plan_mutations("a >= 1", 0);
        assert!(none.is_empty());
        assert!(!flag);
    }

    #[test]
    fn line_and_column_are_one_based() {
        let (mutations, _) = plan_mutations("let a = 1\nif a >= 2 { true } else { false }\n", 1);
        assert_eq!(mutations.len(), 1);
        assert_eq!(mutations[0].line, 2);
        assert_eq!(mutations[0].column, 6);
    }
}
