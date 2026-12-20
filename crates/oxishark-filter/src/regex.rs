//! A small backtracking regular expression matcher for `matches`.
//!
//! Wireshark uses PCRE2; we support the subset that shows up in display filters: literals,
//! `.`, classes `[a-z]` / `[^x]`, the escapes `\d \D \w \W \s \S \b \B \xHH \n \r \t`, anchors
//! `^ $`, groups `( )` and `(?: )`, alternation, the quantifiers `* + ? {n} {n,} {n,m}` (greedy or
//! lazy with a trailing `?`) and the flags `(?i)` / `(?-i)`. Matching is case-insensitive unless
//! switched off, which is what tshark 4.2 does for `matches`. Back-references, look-around and
//! Unicode classes are rejected when the pattern is compiled.
//!
//! Matching works on bytes; `.` and negated classes consume one whole UTF-8 sequence. A step
//! budget keeps pathological patterns from running away (the match then simply fails).

/// Why a pattern was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegexError(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    Byte(u8),
    Any,
    Class(Vec<ClassItem>, bool),
    Start,
    End,
    WordB(bool),
    Group(Box<Node>),
    Alt(Vec<Node>),
    Seq(Vec<Node>),
    Repeat {
        node: Box<Node>,
        min: u32,
        max: Option<u32>,
        lazy: bool,
    },
    /// `(?i)` / `(?-i)`: changes case sensitivity for the rest of the pattern.
    Case(bool),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClassItem {
    Range(u8, u8),
    Digit,
    Word,
    Space,
}

/// A compiled pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Regex {
    root: Node,
}

const MAX_REPEAT: u32 = 1000;
const STEP_BUDGET: usize = 2_000_000;
/// Nesting of match calls (group repetitions recurse once per iteration) before a match gives up.
const MAX_DEPTH: usize = 1200;

struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
    depth: usize,
}

fn err<T>(m: &str) -> Result<T, RegexError> {
    Err(RegexError(m.to_string()))
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn alt(&mut self) -> Result<Node, RegexError> {
        let mut branches = vec![self.seq()?];
        while self.eat(b'|') {
            branches.push(self.seq()?);
        }
        Ok(match branches.pop() {
            Some(only) if branches.is_empty() => only,
            Some(last) => {
                branches.push(last);
                Node::Alt(branches)
            }
            None => Node::Seq(Vec::new()),
        })
    }

    fn seq(&mut self) -> Result<Node, RegexError> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == b'|' || c == b')' {
                break;
            }
            let atom = self.atom()?;
            items.push(self.quantified(atom)?);
        }
        Ok(Node::Seq(items))
    }

    fn quantified(&mut self, atom: Node) -> Result<Node, RegexError> {
        let (min, max) = match self.peek() {
            Some(b'*') => {
                self.pos += 1;
                (0, None)
            }
            Some(b'+') => {
                self.pos += 1;
                (1, None)
            }
            Some(b'?') => {
                self.pos += 1;
                (0, Some(1))
            }
            Some(b'{') => match self.braces() {
                Some(range) => range,
                None => return Ok(atom), // a literal `{`, read as an atom next round
            },
            _ => return Ok(atom),
        };
        let lazy = self.eat(b'?');
        if self.peek() == Some(b'+') {
            return err("possessive quantifiers are not supported");
        }
        if matches!(atom, Node::Start | Node::End | Node::Case(_)) {
            return err("nothing to repeat");
        }
        if max.is_some_and(|m| m < min) || min > MAX_REPEAT || max.is_some_and(|m| m > MAX_REPEAT) {
            return err("repeat count out of range");
        }
        Ok(Node::Repeat {
            node: Box::new(atom),
            min,
            max,
            lazy,
        })
    }

    /// Parses `{n}`, `{n,}` or `{n,m}` at `pos` and moves past it; `None` (and `pos` unchanged)
    /// if it is not a quantifier.
    fn braces(&mut self) -> Option<(u32, Option<u32>)> {
        let rest = self.s.get(self.pos..)?;
        let close = rest.iter().position(|&b| b == b'}')?;
        let inner = std::str::from_utf8(rest.get(1..close)?).ok()?;
        let (lo, hi) = match inner.split_once(',') {
            None => (inner, Some(inner)),
            Some((lo, "")) => (lo, None),
            Some((lo, hi)) => (lo, Some(hi)),
        };
        let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
        if !digits(lo) || hi.is_some_and(|h| !digits(h)) {
            return None;
        }
        let min = lo.parse().ok()?;
        let max = match hi {
            Some(h) => Some(h.parse().ok()?),
            None => None,
        };
        self.pos += close + 1;
        Some((min, max))
    }

    fn atom(&mut self) -> Result<Node, RegexError> {
        let Some(c) = self.peek() else {
            return err("unexpected end of pattern");
        };
        self.pos += 1;
        match c {
            b'.' => Ok(Node::Any),
            b'^' => Ok(Node::Start),
            b'$' => Ok(Node::End),
            b'(' => self.group(),
            b'[' => self.class(),
            b'\\' => self.escape(),
            b'*' | b'+' | b'?' => err("nothing to repeat"),
            c => Ok(Node::Byte(c)),
        }
    }

    fn group(&mut self) -> Result<Node, RegexError> {
        if self.eat(b'?') {
            let rest = self.s.get(self.pos..).unwrap_or(&[]);
            for (text, on) in [(&b"i)"[..], true), (&b"-i)"[..], false)] {
                if rest.starts_with(text) {
                    self.pos += text.len();
                    return Ok(Node::Case(on));
                }
            }
            if !self.eat(b':') {
                return err("unsupported group syntax");
            }
        }
        self.depth += 1;
        if self.depth > 100 {
            return err("groups nested too deeply");
        }
        let inner = self.alt()?;
        self.depth -= 1;
        if !self.eat(b')') {
            return err("missing )");
        }
        Ok(Node::Group(Box::new(inner)))
    }

    fn escape(&mut self) -> Result<Node, RegexError> {
        let Some(c) = self.peek() else {
            return err("\\ at end of pattern");
        };
        self.pos += 1;
        Ok(match c {
            b'd' => Node::Class(vec![ClassItem::Digit], false),
            b'D' => Node::Class(vec![ClassItem::Digit], true),
            b'w' => Node::Class(vec![ClassItem::Word], false),
            b'W' => Node::Class(vec![ClassItem::Word], true),
            b's' => Node::Class(vec![ClassItem::Space], false),
            b'S' => Node::Class(vec![ClassItem::Space], true),
            b'b' => Node::WordB(true),
            b'B' => Node::WordB(false),
            b'1'..=b'9' => return err("back-references are not supported"),
            c => Node::Byte(self.simple_escape(c)?),
        })
    }

    /// An escape that stands for one byte (`\n`, `\x41`, `\.`).
    fn simple_escape(&mut self, c: u8) -> Result<u8, RegexError> {
        Ok(match c {
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'f' => 0x0c,
            b'v' => 0x0b,
            b'a' => 0x07,
            b'e' => 0x1b,
            b'0' => 0,
            b'x' => {
                let hex = self.s.get(self.pos..self.pos + 2).unwrap_or(&[]);
                let text = std::str::from_utf8(hex).unwrap_or("");
                let Ok(v) = u8::from_str_radix(text, 16) else {
                    return err("bad \\x escape");
                };
                self.pos += 2;
                v
            }
            c if c.is_ascii_alphanumeric() => return err("unsupported escape"),
            c => c,
        })
    }

    fn class(&mut self) -> Result<Node, RegexError> {
        let negate = self.eat(b'^');
        let mut items = Vec::new();
        let mut first = true;
        loop {
            let Some(c) = self.peek() else {
                return err("missing ]");
            };
            self.pos += 1;
            if c == b']' && !first {
                break;
            }
            first = false;
            let lo = match c {
                b'\\' => {
                    let Some(e) = self.peek() else {
                        return err("missing ]");
                    };
                    self.pos += 1;
                    match e {
                        b'd' => {
                            items.push(ClassItem::Digit);
                            continue;
                        }
                        b'w' => {
                            items.push(ClassItem::Word);
                            continue;
                        }
                        b's' => {
                            items.push(ClassItem::Space);
                            continue;
                        }
                        b'D' | b'W' | b'S' => {
                            return err("negated escapes in classes are not supported");
                        }
                        b'b' => 0x08,
                        e => self.simple_escape(e)?,
                    }
                }
                b'[' if self.peek() == Some(b':') => {
                    return err("POSIX classes are not supported");
                }
                c => c,
            };
            // A range `a-z`; a `-` right before `]` is a literal.
            if self.peek() == Some(b'-') && self.s.get(self.pos + 1).is_some_and(|&n| n != b']') {
                self.pos += 1;
                let Some(h) = self.peek() else {
                    return err("missing ]");
                };
                self.pos += 1;
                let hi = if h == b'\\' {
                    let Some(e) = self.peek() else {
                        return err("missing ]");
                    };
                    self.pos += 1;
                    self.simple_escape(e)?
                } else {
                    h
                };
                if hi < lo {
                    return err("range out of order in class");
                }
                items.push(ClassItem::Range(lo, hi));
            } else {
                items.push(ClassItem::Range(lo, lo));
            }
        }
        Ok(Node::Class(items, negate))
    }
}

impl Regex {
    /// Compiles `pattern`.
    ///
    /// # Errors
    ///
    /// [`RegexError`] for a malformed pattern or syntax outside the supported subset.
    pub fn new(pattern: &str) -> Result<Self, RegexError> {
        let mut p = Parser {
            s: pattern.as_bytes(),
            pos: 0,
            depth: 0,
        };
        let root = p.alt()?;
        if p.pos < p.s.len() {
            return err("unmatched )");
        }
        Ok(Self { root })
    }

    /// True if the pattern matches anywhere in `text` (unanchored search, like `pcre2_match`
    /// as Wireshark uses it).
    #[must_use]
    pub fn is_match(&self, text: &[u8]) -> bool {
        let mut m = Matcher {
            text,
            steps: 0,
            depth: 0,
            fold: true,
        };
        (0..=text.len()).any(|start| {
            m.fold = true;
            m.node(&self.root, start, &mut |_, _| true)
        })
    }
}

struct Matcher<'a> {
    text: &'a [u8],
    steps: usize,
    depth: usize,
    /// Case-insensitive matching (changed by `(?i)` / `(?-i)` while walking a sequence).
    fold: bool,
}

type Cont<'c> = &'c mut dyn FnMut(&mut Matcher<'_>, usize) -> bool;

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

impl Matcher<'_> {
    /// Length of the UTF-8 sequence starting at `pos` (1 for stray bytes), `None` at the end.
    fn char_len(&self, pos: usize) -> Option<usize> {
        let b = *self.text.get(pos)?;
        let want = match b {
            0xc0..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf7 => 4,
            _ => 1,
        };
        match self.text.get(pos..pos + want) {
            Some(s) if std::str::from_utf8(s).is_ok() => Some(want),
            _ => Some(1),
        }
    }

    fn class_hit(&self, items: &[ClassItem], b: u8) -> bool {
        items.iter().any(|it| match *it {
            ClassItem::Range(lo, hi) => {
                (lo..=hi).contains(&b)
                    || (self.fold
                        && ((lo..=hi).contains(&b.to_ascii_lowercase())
                            || (lo..=hi).contains(&b.to_ascii_uppercase())))
            }
            ClassItem::Digit => b.is_ascii_digit(),
            ClassItem::Word => is_word(b),
            ClassItem::Space => matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c),
        })
    }

    /// Matches `node` at `pos`, then calls `k` with the position after it.
    fn node(&mut self, node: &Node, pos: usize, k: Cont<'_>) -> bool {
        self.steps += 1;
        if self.steps > STEP_BUDGET || self.depth >= MAX_DEPTH {
            return false;
        }
        self.depth += 1;
        let r = self.node_inner(node, pos, k);
        self.depth -= 1;
        r
    }

    /// Length of the text one match of a single-character node at `pos` consumes.
    fn single(&self, node: &Node, pos: usize) -> Option<usize> {
        let (b, n) = (*self.text.get(pos)?, self.char_len(pos)?);
        match node {
            Node::Byte(c) if b == *c || (self.fold && b.eq_ignore_ascii_case(c)) => Some(1),
            Node::Any if b != b'\n' => Some(n),
            Node::Class(items, negate) if (n == 1 && self.class_hit(items, b)) != *negate => {
                Some(n)
            }
            _ => None,
        }
    }

    fn node_inner(&mut self, node: &Node, pos: usize, k: Cont<'_>) -> bool {
        match node {
            Node::Byte(c) => match self.text.get(pos) {
                Some(&b) if b == *c || (self.fold && b.eq_ignore_ascii_case(c)) => k(self, pos + 1),
                _ => false,
            },
            Node::Any => match (self.text.get(pos), self.char_len(pos)) {
                (Some(&b), Some(n)) if b != b'\n' => k(self, pos + n),
                _ => false,
            },
            Node::Class(items, negate) => match (self.text.get(pos), self.char_len(pos)) {
                (Some(&b), Some(n)) => {
                    // A multi-byte character is never a member of a byte class.
                    let hit = n == 1 && self.class_hit(items, b);
                    hit != *negate && k(self, pos + n)
                }
                _ => false,
            },
            Node::Start => pos == 0 && k(self, pos),
            Node::End => {
                (pos == self.text.len()
                    || (pos + 1 == self.text.len() && self.text.get(pos) == Some(&b'\n')))
                    && k(self, pos)
            }
            Node::WordB(want) => {
                let before = pos > 0 && self.text.get(pos - 1).is_some_and(|&b| is_word(b));
                let after = self.text.get(pos).is_some_and(|&b| is_word(b));
                ((before != after) == *want) && k(self, pos)
            }
            Node::Group(inner) => {
                let saved = self.fold;
                let r = self.node(inner, pos, &mut |m, p| {
                    // Flags set inside a group end with it.
                    let inner_fold = m.fold;
                    m.fold = saved;
                    let r = k(m, p);
                    m.fold = inner_fold;
                    r
                });
                self.fold = saved;
                r
            }
            Node::Alt(branches) => {
                let saved = self.fold;
                for b in branches {
                    self.fold = saved;
                    if self.node(b, pos, k) {
                        return true;
                    }
                }
                self.fold = saved;
                false
            }
            Node::Seq(items) => self.seq(items, pos, k),
            Node::Case(on) => {
                let saved = self.fold;
                self.fold = *on;
                let r = k(self, pos);
                self.fold = saved;
                r
            }
            Node::Repeat {
                node,
                min,
                max,
                lazy,
            } => self.repeat(node, (*min, *max, *lazy), pos, 0, k),
        }
    }

    fn seq(&mut self, items: &[Node], pos: usize, k: Cont<'_>) -> bool {
        match items.split_first() {
            None => k(self, pos),
            Some((first, rest)) => self.node(first, pos, &mut |m, p| m.seq(rest, p, &mut *k)),
        }
    }

    /// `bounds` is (min, max, lazy); `count` the iterations done so far.
    fn repeat(
        &mut self,
        node: &Node,
        bounds: (u32, Option<u32>, bool),
        pos: usize,
        count: u32,
        k: Cont<'_>,
    ) -> bool {
        self.steps += 1;
        if self.steps > STEP_BUDGET {
            return false;
        }
        let (min, max, lazy) = bounds;
        if matches!(node, Node::Byte(_) | Node::Any | Node::Class(..)) {
            return self.repeat_single(node, bounds, pos, k);
        }
        let can_more = max.is_none_or(|m| count < m);
        let more = |m: &mut Matcher<'_>, k: Cont<'_>| {
            can_more
                && m.node(node, pos, &mut |m2, p| {
                    // An empty iteration cannot make progress: stop looping on it.
                    if p == pos && count >= min {
                        return false;
                    }
                    m2.repeat(node, bounds, p, count + 1, &mut *k)
                })
        };
        if count < min {
            return more(self, k);
        }
        if lazy {
            k(self, pos) || more(self, k)
        } else {
            more(self, &mut *k) || k(self, pos)
        }
    }
}

impl Matcher<'_> {
    /// `x*`, `x+`, `x{n,m}` on a single-character `x`: walked in a loop (no recursion per
    /// character), then the continuation is tried from the longest (greedy) or shortest (lazy).
    fn repeat_single(
        &mut self,
        node: &Node,
        (min, max, lazy): (u32, Option<u32>, bool),
        pos: usize,
        k: Cont<'_>,
    ) -> bool {
        let mut ends = vec![pos];
        let mut at = pos;
        while max.is_none_or(|m| (ends.len() as u32) <= m) {
            self.steps += 1;
            if self.steps > STEP_BUDGET {
                return false;
            }
            let Some(n) = self.single(node, at) else {
                break;
            };
            at += n;
            ends.push(at);
        }
        let first = min as usize;
        if ends.len() <= first {
            return false;
        }
        let candidates = ends.get(first..).unwrap_or(&[]);
        if lazy {
            candidates.iter().any(|&e| k(self, e))
        } else {
            candidates.iter().rev().any(|&e| k(self, e))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(p: &str, t: &str) -> bool {
        Regex::new(p).unwrap().is_match(t.as_bytes())
    }

    #[test]
    fn basics() {
        assert!(m("abc", "xxabcxx"));
        assert!(m("^abc$", "ABC"), "case-insensitive by default");
        assert!(!m("(?-i)^abc$", "ABC"));
        assert!(m("(?-i)abc", "abc"));
        assert!(m("a.c", "abc"));
        assert!(!m("a.c", "ac"));
        assert!(m("a|b", "xb"));
        assert!(m("^(ab|cd)+$", "abcdab"));
        assert!(!m("^(ab|cd)+$", "abc"));
        assert!(m("^a{2,3}$", "aaa"));
        assert!(!m("^a{2,3}$", "aaaa"));
        assert!(m("^a{2,}$", "aaaaa"));
        assert!(m("[a-c]+", "xxb"));
        assert!(m("^[^0-9]+$", "abc"));
        assert!(m("\\d+\\.\\d+", "v1.25"));
        assert!(m("\\bfoo\\b", "a foo b"));
        assert!(!m("\\bfoo\\b", "afoob"));
        assert!(m("a.*?b", "aXXb"));
        assert!(m("^$", ""));
        assert!(m("x*", ""));
        assert!(m("(?:a*)*b", "aab"));
        assert!(m("a{", "a{"));
        assert!(m("[]a]", "]"));
        assert!(m("[a-]", "-"));
        assert!(m("^.$", "é"));
    }

    #[test]
    fn rejects() {
        for p in [
            "(", ")", "[a", "*a", "a**", "\\", "\\1", "(?=a)", "a{3,2}", "[z-a]", "\\p{L}",
        ] {
            assert!(Regex::new(p).is_err(), "{p}");
        }
    }

    #[test]
    fn long_text_does_not_overflow_the_stack() {
        let text = "a".repeat(200_000);
        assert!(m("^a*$", &text));
        assert!(m("^(a|b)*$", &"ab".repeat(100)));
        assert!(
            !m("^(a|b)*$", &"ab".repeat(100_000)),
            "group loops give up past MAX_DEPTH"
        );
        assert!(m("a.*?z$", &format!("a{}z", "b".repeat(100_000))));
    }

    #[test]
    fn pathological_pattern_terminates() {
        let text = "a".repeat(40);
        assert!(!Regex::new("(a*)*b").unwrap().is_match(text.as_bytes()));
        assert!(!Regex::new("^(a+)+$b").unwrap().is_match(text.as_bytes()));
    }
}
