//! Bounded delta-debugging shrinker for mismatching inputs.
//!
//! Given a predicate that returns true while a candidate input still
//! reproduces a mismatch, `shrink_with` greedily removes lines and characters
//! (largest chunks first, then single units) within a fixed trial budget. It
//! never touches recordings or expectations.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShrinkResult {
    pub input: String,
    pub initial_chars: usize,
    pub final_chars: usize,
    pub trials: usize,
    pub budget_exhausted: bool,
}

impl ShrinkResult {
    pub fn improved(&self) -> bool {
        self.final_chars < self.initial_chars
    }
}

fn try_candidate<F>(
    candidate: &str,
    predicate: &mut F,
    trials: &mut usize,
    budget: usize,
    exhausted: &mut bool,
) -> bool
where
    F: FnMut(&str) -> bool,
{
    if *trials >= budget {
        *exhausted = true;
        return false;
    }
    *trials += 1;
    predicate(candidate)
}

fn shrink_lines<F>(
    current: &mut String,
    predicate: &mut F,
    trials: &mut usize,
    budget: usize,
    exhausted: &mut bool,
) where
    F: FnMut(&str) -> bool,
{
    let mut pieces: Vec<String> = current.split_inclusive('\n').map(str::to_string).collect();
    if pieces.len() <= 1 {
        return;
    }
    let mut chunk = (pieces.len() / 2).max(1);
    loop {
        if chunk == 0 || pieces.len() <= 1 || *exhausted {
            break;
        }
        let mut i = 0usize;
        let mut removed_any = false;
        while i < pieces.len() && pieces.len() > 1 {
            if *trials >= budget {
                *exhausted = true;
                break;
            }
            let end = (i + chunk).min(pieces.len());
            let mut candidate = String::with_capacity(current.len());
            for (idx, piece) in pieces.iter().enumerate() {
                if idx < i || idx >= end {
                    candidate.push_str(piece);
                }
            }
            if candidate != *current
                && try_candidate(&candidate, predicate, trials, budget, exhausted)
            {
                pieces.drain(i..end);
                *current = candidate;
                removed_any = true;
            } else {
                i += chunk.max(1);
            }
        }
        if *exhausted {
            break;
        }
        if removed_any {
            chunk = (pieces.len() / 2).max(1);
        } else if chunk == 1 {
            break;
        } else {
            chunk = (chunk / 2).max(1);
        }
    }
}

fn shrink_chars<F>(
    current: &mut String,
    predicate: &mut F,
    trials: &mut usize,
    budget: usize,
    exhausted: &mut bool,
) where
    F: FnMut(&str) -> bool,
{
    let mut chars: Vec<char> = current.chars().collect();
    if chars.len() <= 1 {
        return;
    }
    let mut chunk = (chars.len() / 2).max(1);
    loop {
        if chunk == 0 || chars.len() <= 1 || *exhausted {
            break;
        }
        let mut i = 0usize;
        let mut removed_any = false;
        while i < chars.len() && !chars.is_empty() {
            if *trials >= budget {
                *exhausted = true;
                break;
            }
            let end = (i + chunk).min(chars.len());
            let candidate: String = chars
                .iter()
                .enumerate()
                .filter(|(idx, _)| *idx < i || *idx >= end)
                .map(|(_, ch)| *ch)
                .collect();
            if candidate != *current
                && try_candidate(&candidate, predicate, trials, budget, exhausted)
            {
                chars.drain(i..end);
                *current = candidate;
                removed_any = true;
            } else {
                i += chunk.max(1);
            }
        }
        if *exhausted {
            break;
        }
        if removed_any {
            chunk = (chars.len() / 2).max(1);
        } else if chunk == 1 {
            break;
        } else {
            chunk = (chunk / 2).max(1);
        }
    }
}

/// Minimize `initial` while `predicate` keeps returning true. The predicate is
/// called at most `budget` times; when the budget runs out the best candidate
/// found so far is returned with `budget_exhausted = true`.
pub fn shrink_with<F>(initial: &str, budget: usize, mut predicate: F) -> ShrinkResult
where
    F: FnMut(&str) -> bool,
{
    let initial_chars = initial.chars().count();
    let mut current = initial.to_string();
    let mut trials = 0usize;
    let mut exhausted = false;

    // Empty input is the smallest possible counterexample; try it first.
    if !current.is_empty()
        && budget > 0
        && try_candidate("", &mut predicate, &mut trials, budget, &mut exhausted)
    {
        return ShrinkResult {
            input: String::new(),
            initial_chars,
            final_chars: 0,
            trials,
            budget_exhausted: exhausted,
        };
    }

    shrink_lines(
        &mut current,
        &mut predicate,
        &mut trials,
        budget,
        &mut exhausted,
    );
    if !exhausted {
        shrink_chars(
            &mut current,
            &mut predicate,
            &mut trials,
            budget,
            &mut exhausted,
        );
    }

    let final_chars = current.chars().count();
    ShrinkResult {
        input: current,
        initial_chars,
        final_chars,
        trials,
        budget_exhausted: exhausted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shrinks_to_a_minimal_failing_input() {
        let result = shrink_with("xxbadxx", 200, |candidate| candidate.contains("bad"));
        assert!(result.improved());
        assert_eq!(result.input, "bad");
        assert!(!result.budget_exhausted);
        assert!(result.trials > 0);
    }

    #[test]
    fn dry_run_finds_empty_counterexample_immediately() {
        let mut calls = 0usize;
        let result = shrink_with("anything", 10, |candidate| {
            calls += 1;
            candidate.is_empty()
        });
        assert_eq!(result.input, "");
        assert_eq!(result.trials, 1);
        assert_eq!(calls, 1);
    }

    #[test]
    fn respects_budget_and_never_breaks_utf8() {
        let result = shrink_with("αβγ🚀XYZ", 3, |candidate| candidate.contains('🚀'));
        assert!(result.trials <= 3);
        assert!(result.budget_exhausted);
        // Every returned string is valid UTF-8 and still fails.
        assert!(result.input.contains('🚀'));
        let zero = shrink_with("abc", 0, |_| true);
        assert_eq!(zero.input, "abc");
        assert_eq!(zero.trials, 0);
    }
}
