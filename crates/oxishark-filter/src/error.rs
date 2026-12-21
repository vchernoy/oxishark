//! Errors from parsing a filter.

use std::fmt;

/// What went wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Not a valid expression.
    Syntax,
    /// A name that is neither a field nor a protocol (or one oxishark does not dissect yet).
    UnknownField,
    /// A literal or operator that does not fit the field's type.
    Type,
    /// Valid Wireshark syntax that is not implemented yet.
    Unsupported,
}

/// A parse error with the byte offset in the expression where it was noticed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterError {
    /// Category.
    pub kind: ErrorKind,
    /// Byte offset into the expression.
    pub offset: usize,
    /// Human-readable text.
    pub message: String,
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for FilterError {}

impl FilterError {
    /// Return the unknown name and up to three corrections, without changing parsing.
    #[must_use]
    pub fn suggestions<'a>(&self, source: &'a str) -> Option<(&'a str, Vec<&'static str>)> {
        use crate::registry::{PROTOCOLS, fields};
        if self.kind != ErrorKind::UnknownField {
            return None;
        }
        let word = source
            .get(self.offset..)?
            .split(|c| !crate::parser::is_word_char(c))
            .next()?;
        if !(2..=128).contains(&word.len()) || !word.is_ascii() {
            return None;
        }
        let candidates = PROTOCOLS
            .iter()
            .copied()
            .chain(fields().iter().map(|f| f.name));
        let names = rank(word, candidates);
        (!names.is_empty()).then_some((word, names))
    }
}

fn rank<'a>(word: &str, candidates: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let lower = word.to_ascii_lowercase();
    let mut matches = candidates
        .filter(|&name| name == lower || one_edit(lower.as_bytes(), name.as_bytes()))
        .collect::<Vec<_>>();
    matches.sort_unstable_by_key(|&name| (name != lower, name));
    matches.dedup();
    matches.truncate(3);
    matches
}

// Strip the common prefix, then try one insertion, deletion, substitution or swap.
fn one_edit(source: &[u8], target: &[u8]) -> bool {
    if source.len().abs_diff(target.len()) > 1 {
        return false;
    }
    let prefix = source
        .iter()
        .zip(target)
        .take_while(|(x, y)| x == y)
        .count();
    match (source.get(prefix..), target.get(prefix..)) {
        (Some([x, y, left @ ..]), Some([u, v, right @ ..]))
            if x == v && y == u && left == right =>
        {
            true
        }
        (Some([_, left @ ..]), Some([_, right @ ..])) if left == right => true,
        (Some([_, rest @ ..]), Some(other)) if rest == other => true,
        (Some(other), Some([_, rest @ ..])) => rest == other,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use crate::Filter;

    #[test]
    fn corrections() {
        for (word, first) in [
            ("TCP", "tcp"),
            ("TCP.port", "tcp.port"),
            ("tpc", "tcp"),
            ("ip.scr", "ip.src"),
            ("tc", "tcp"),
            ("tcpp", "tcp"),
        ] {
            let err = Filter::parse(word).unwrap_err();
            let (token, names) = err.suggestions(word).unwrap();
            assert_eq!(token, word);
            assert_eq!(names.first(), Some(&first), "{word}");
        }
        assert_eq!(
            super::rank("TCP", ["ucp", "scp", "acp", "tcp", "bcp"].into_iter()),
            ["tcp", "acp", "bcp"]
        );
        let err = Filter::parse("tp").unwrap_err();
        assert_eq!(err.suggestions("tp").unwrap().1, ["ip", "ntp", "tcp"]);
        let word = "unrelated.field";
        assert!(Filter::parse(word).unwrap_err().suggestions(word).is_none());
    }
}
