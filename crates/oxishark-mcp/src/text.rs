//! Text from a capture, made safe to show.

use std::borrow::Cow;
use std::fmt::Write as _;

/// Characters that a terminal obeys or a reader does not see: control characters, marks that turn
/// the direction of text, zero-width characters and the invisible "tag" letters, which can hide a
/// whole sentence from a person while a language model reads it.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{600}'..='\u{605}' | '\u{6dd}' | '\u{70f}' | '\u{890}' | '\u{891}' | '\u{8e2}'
            | '\u{2800}' | '\u{110bd}' | '\u{110cd}'
            | '\u{13430}'..='\u{1345f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e0fff}')
}

/// The text with every hidden character written out, as `\u{1b}`.
#[must_use]
pub fn visible(text: &str) -> Cow<'_, str> {
    if !text.chars().any(is_hidden) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if is_hidden(c) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// The beginning of a text with hidden characters written out, at most `max` bytes of the result, and
/// whether something was cut.
#[must_use]
pub fn visible_head(text: &str, max: usize) -> (String, bool) {
    let mut out = String::new();
    for c in text.chars() {
        let before = out.len();
        if is_hidden(c) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
        if out.len() > max {
            out.truncate(before);
            return (out, true);
        }
    }
    (out, false)
}

/// The beginning of a text, at most `max` bytes of it.
#[must_use]
pub fn head(text: &str, max: usize) -> &str {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_characters_are_written_out() {
        assert!(matches!(visible("plain café"), Cow::Borrowed(_)));
        assert_eq!(
            visible("a\x1b[31m\u{9b}\r\n"),
            "a\\u{1b}[31m\\u{9b}\\u{d}\\u{a}"
        );
        assert_eq!(
            visible("\u{202e}x\u{200b}\u{e0041}"),
            "\\u{202e}x\\u{200b}\\u{e0041}"
        );
    }

    #[test]
    fn a_visible_head_counts_what_is_written_out() {
        assert_eq!(visible_head("abc", 3), ("abc".into(), false));
        assert_eq!(visible_head("a\x1bbc", 7), ("a\\u{1b}".into(), true));
        assert_eq!(visible_head("a\x1bbc", 6), ("a".into(), true));
        assert_eq!(visible_head("caf\u{e9}", 4), ("caf".into(), true));
    }

    #[test]
    fn head_keeps_whole_characters() {
        assert_eq!(head("caf\u{e9}s", 4), "caf");
        assert_eq!(head("caf\u{e9}s", 5), "caf\u{e9}");
        assert_eq!(head("abc", 9), "abc");
    }
}
