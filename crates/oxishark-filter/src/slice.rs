//! The ranges of a slice: `f[0:3]`, `f[2-4]`, `f[:2]`, `f[3:]`, `f[-1]`, several separated by commas.

/// One range of a slice, in bytes or characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SliceRange {
    /// Where it starts; a negative number counts from the end of the value.
    start: i32,
    end: End,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// `[start:length]`, `[:length]` and `[start]` (length 1).
    Length(i32),
    /// `[start-last]`: the last position belongs to the range and has the sign of `start`.
    Last(i32),
    /// `[start:]`.
    Rest,
}

impl SliceRange {
    /// Whether the range has the layer with this number, the first being 1. `last` is the highest
    /// number, which is `-1` too. Unlike [`Self::resolve`] the range may go beyond it, and one
    /// between two negative numbers has nothing.
    pub(crate) fn holds(self, layer: usize, last: usize) -> bool {
        let (Ok(layer), Ok(last)) = (i32::try_from(layer), i32::try_from(last)) else {
            return false;
        };
        let start = match self.start {
            at if at < 0 => at.saturating_add(last).saturating_add(1),
            at => at,
        };
        layer >= start
            && match self.end {
                End::Length(n) => start.checked_add(n - 1).is_some_and(|last| layer <= last),
                End::Last(last) => layer <= last,
                End::Rest => true,
            }
    }

    /// The positions of the range in a value of `n` units. `None` if it does not lie in the value
    /// as a whole: a range is never cut short, it then gives nothing.
    #[must_use]
    pub fn resolve(self, n: usize) -> Option<std::ops::Range<usize>> {
        let from_start = |at: i32| {
            let at = i64::from(at);
            usize::try_from(if at < 0 {
                at + i64::try_from(n).ok()?
            } else {
                at
            })
            .ok()
        };
        let start = from_start(self.start)?;
        let end = match self.end {
            End::Length(k) => start.checked_add(usize::try_from(k).ok()?)?,
            End::Last(last) => from_start(last)?.checked_add(1)?,
            End::Rest => n,
        };
        (start < end && end <= n).then_some(start..end)
    }
}

/// A number of a range: decimal, `0x` hexadecimal or, with a leading zero, octal, with a sign.
fn number(text: &str) -> Result<i32, String> {
    let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
    let Some(n) = crate::number::parse_uint_text(digits) else {
        return Err(format!("\"{text}\" is not a valid number."));
    };
    let n = i32::try_from(n).map_err(|_| format!("\"{text}\" causes an integer overflow."))?;
    Ok(if text.starts_with('-') { -n } else { n })
}

/// One range from its text without spaces.
fn range(text: &str) -> Result<SliceRange, String> {
    if text.is_empty() {
        return Err("a range of a slice is empty".to_owned());
    }
    if let Some((start, length)) = text.split_once(':') {
        let start = if start.is_empty() { 0 } else { number(start)? };
        let end = if length.is_empty() {
            End::Rest
        } else {
            match number(length)? {
                n if n > 0 => End::Length(n),
                n => {
                    return Err(format!(
                        "Range {text} isn't valid because length {n} isn't positive"
                    ));
                }
            }
        };
        return Ok(SliceRange { start, end });
    }
    // The first character can be the sign of the start.
    let dash = text
        .char_indices()
        .skip(1)
        .find(|&(_, c)| c == '-')
        .map(|(i, _)| i);
    let Some((first, last)) = dash.and_then(|i| Some((text.get(..i)?, text.get(i + 1..)?))) else {
        return Ok(SliceRange {
            start: number(text)?,
            end: End::Length(1),
        });
    };
    let (start, last) = (number(first)?, number(last)?);
    if (start < 0) != (last < 0) {
        return Err(format!(
            "Range {text} isn't valid because {start} and {last} have different signs"
        ));
    }
    if start >= last {
        return Err(format!(
            "Range {text} isn't valid because {start} isn't less than {last}"
        ));
    }
    Ok(SliceRange {
        start,
        end: End::Last(last),
    })
}

/// The ranges between the brackets of a slice.
pub(crate) fn parse(text: &str) -> Result<Vec<SliceRange>, String> {
    text.split(',')
        .map(|part| range(&part.split_whitespace().collect::<String>()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cut(ranges: &str, value: &str) -> String {
        parse(ranges)
            .unwrap()
            .into_iter()
            .filter_map(|r| r.resolve(value.len()).and_then(|r| value.get(r)))
            .collect()
    }

    #[test]
    fn a_range_lies_in_the_value_or_gives_nothing() {
        for (ranges, want) in [
            ("0:3", "abc"),
            ("2", "c"),
            ("1-2", "bc"),
            (":2", "ab"),
            ("3:", "de"),
            ("5:", ""),
            ("-1", "e"),
            ("-2:2", "de"),
            ("-2:3", ""),
            ("-3--1", "cde"),
            ("-6:", ""),
            ("4:2", ""),
            ("0:5", "abcde"),
            ("0:6", ""),
            ("0-9", ""),
            ("0:2,9:2,4", "abe"),
            (" 0x1 : 01 ", "b"),
            ("+1", "b"),
            ("0 - 1", "ab"),
        ] {
            assert_eq!(cut(ranges, "abcde"), want, "[{ranges}]");
        }
    }

    #[test]
    fn ranges_that_are_refused() {
        for text in [
            "",
            ",",
            "0:0",
            ":0",
            "1:-1",
            "1-0",
            "1-1",
            "3-1",
            "-1--3",
            "-3-2",
            "2--1",
            "1:2:3",
            "a:3",
            "0.5",
            "99999999999",
            "0:99999999999",
            "-",
            ":-",
        ] {
            assert!(parse(text).is_err(), "[{text}]");
        }
    }
}
