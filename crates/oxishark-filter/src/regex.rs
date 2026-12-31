//! A small linear-time regular expression matcher for `matches`.
//!
//! Wireshark uses PCRE2; we support the subset that shows up in display filters: literals,
//! `.`, classes `[a-z]` / `[^x]`, the escapes `\d \D \w \W \s \S \b \B \xHH \n \r \t`, anchors
//! `^ $`, groups `( )` and `(?: )`, alternation, the quantifiers `* + ? {n} {n,} {n,m}` (greedy or
//! lazy with a trailing `?`) and the flags `(?i)` / `(?-i)`. Matching is case-insensitive unless
//! switched off, which is what tshark 4.2 does for `matches`. Back-references, look-around and
//! Unicode classes are rejected when the pattern is compiled.
//!
//! Matching works on bytes; `.` and negated classes consume one whole UTF-8 sequence. The
//! pattern is compiled to an NFA that is simulated in lock step (Thompson/Pike style), so a
//! match costs at most `text length * program size` and a crafted pattern cannot blow up.
//! Only a yes/no answer is needed, so greedy and lazy quantifiers behave the same.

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
    prog: Vec<Inst>,
    starts: Option<Starts>,
}

/// The bytes a match can begin with: positions that hold no such byte are passed over without
/// starting a thread. A pattern that can match without consuming anything has none.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Starts {
    /// At the start of the text, where `^` holds.
    first: Box<[bool; 256]>,
    /// At any later position; empty for a pattern that begins with `^`.
    later: Box<[bool; 256]>,
}

/// One NFA instruction. The bool on `Byte` / `Class` is case-insensitive matching.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Inst {
    Byte(u8, bool),
    Any,
    Class(Vec<ClassItem>, bool, bool),
    Start,
    End,
    WordB(bool),
    Jmp(usize),
    Split(usize, usize),
    Match,
}

const MAX_REPEAT: u32 = 1000;
/// Largest compiled program (counted repeats are expanded); bigger patterns are rejected.
pub const MAX_PROGRAM: usize = 8192;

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
    /// [`RegexError`] for a malformed pattern, syntax outside the supported subset, or a pattern
    /// that expands to more than [`MAX_PROGRAM`] instructions (large counted repeats).
    pub fn new(pattern: &str) -> Result<Self, RegexError> {
        Self::from_bytes(pattern.as_bytes())
    }

    /// [`Self::new`] for a pattern that is not UTF-8 (`"\xff"` in a filter is that byte).
    ///
    /// # Errors
    ///
    /// [`RegexError`] as for [`Self::new`].
    pub fn from_bytes(pattern: &[u8]) -> Result<Self, RegexError> {
        let mut p = Parser {
            s: pattern,
            pos: 0,
            depth: 0,
        };
        let root = p.alt()?;
        if p.pos < p.s.len() {
            return err("unmatched )");
        }
        let mut c = Compiler { prog: Vec::new() };
        c.emit(&root, true)?;
        c.push(Inst::Match)?;
        let starts = start_bytes(&c.prog, true)
            .zip(start_bytes(&c.prog, false))
            .map(|(first, later)| Starts { first, later });
        Ok(Self {
            prog: c.prog,
            starts,
        })
    }

    /// The size of the compiled program: [`Self::is_match`] takes at most this many steps for
    /// every byte of the text and for its end.
    #[must_use]
    pub fn program_len(&self) -> usize {
        self.prog.len()
    }

    /// The first position from `pos` on where a match can begin.
    fn candidate(&self, text: &[u8], pos: usize) -> Option<usize> {
        let Some(starts) = &self.starts else {
            return (pos <= text.len()).then_some(pos);
        };
        let hit = |set: &[bool; 256], b: u8| set.get(usize::from(b)) == Some(&true);
        if pos == 0 && text.first().is_some_and(|&b| hit(&starts.first, b)) {
            return Some(0);
        }
        let from = pos.max(1);
        let rest = text.get(from..)?;
        rest.iter()
            .position(|&b| hit(&starts.later, b))
            .map(|i| from + i)
    }

    /// True if the pattern matches anywhere in `text` (unanchored search, like `pcre2_match`
    /// as Wireshark uses it).
    ///
    /// The pattern is run as an NFA simulation (all threads advance together), so the cost is
    /// at most `text.len() * program size` whatever the pattern: there is no backtracking and
    /// no step budget, and the answer is exact.
    #[must_use]
    pub fn is_match(&self, text: &[u8]) -> bool {
        // The next position where a new thread starts; without one nothing can match.
        let Some(mut start) = self.candidate(text, 0) else {
            return false;
        };
        let n = self.prog.len();
        // A thread moves forward by 1 to 4 bytes, so five position slots are enough.
        let mut slots = Ring {
            sets: (0..5).map(|_| Threads::new(n)).collect(),
            spare: Threads::new(0),
        };
        let mut stack = Vec::new();
        let mut pos = start;
        // The last position that a running thread waits at.
        let mut reach = pos;
        loop {
            let cur = pos % 5;
            if start == pos {
                if self.add(slots.at(cur), &mut stack, 0, pos, text) {
                    return true;
                }
                start = self.candidate(text, pos + 1).unwrap_or(usize::MAX);
            }
            let mut threads = std::mem::take(&mut slots.at(cur).waiting);
            for &pc in &threads {
                let Some(inst) = self.prog.get(pc) else {
                    continue;
                };
                if let Some(len) = step(inst, text, pos) {
                    let to = (pos + len) % 5;
                    if self.add(slots.at(to), &mut stack, pc + 1, pos + len, text) {
                        return true;
                    }
                    reach = reach.max(pos + len);
                }
            }
            threads.clear();
            slots.at(cur).waiting = threads;
            pos = if reach > pos { pos + 1 } else { start };
            if pos > text.len() {
                return false;
            }
        }
    }

    /// Adds the thread at `pc` (following jumps, splits and assertions at `pos`) to `set`.
    /// True if it reaches the end of the program, i.e. a match.
    fn add(
        &self,
        set: &mut Threads,
        stack: &mut Vec<usize>,
        mut pc: usize,
        pos: usize,
        text: &[u8],
    ) -> bool {
        loop {
            let mut next = None;
            if set.first_visit(pc, pos) {
                match self.prog.get(pc) {
                    Some(Inst::Match) => return true,
                    Some(Inst::Jmp(t)) => next = Some(*t),
                    Some(Inst::Split(a, b)) => {
                        stack.push(*b);
                        next = Some(*a);
                    }
                    Some(Inst::Start) => next = (pos == 0).then_some(pc + 1),
                    Some(Inst::End) => {
                        let end = pos == text.len()
                            || (pos + 1 == text.len() && text.get(pos) == Some(&b'\n'));
                        next = end.then_some(pc + 1);
                    }
                    Some(Inst::WordB(want)) => {
                        let before = pos > 0 && text.get(pos - 1).is_some_and(|&b| is_word(b));
                        let after = text.get(pos).is_some_and(|&b| is_word(b));
                        next = ((before != after) == *want).then_some(pc + 1);
                    }
                    Some(Inst::Byte(..) | Inst::Any | Inst::Class(..)) => set.waiting.push(pc),
                    None => {}
                }
            }
            pc = match next.or_else(|| stack.pop()) {
                Some(pc) => pc,
                None => return false,
            };
        }
    }
}

/// The position slots, indexed modulo their number.
struct Ring {
    sets: Vec<Threads>,
    spare: Threads,
}

impl Ring {
    fn at(&mut self, i: usize) -> &mut Threads {
        let n = self.sets.len().max(1);
        self.sets.get_mut(i % n).unwrap_or(&mut self.spare)
    }
}

/// The threads at one position of the text.
struct Threads {
    /// The instructions that wait for a byte.
    waiting: Vec<usize>,
    /// For every instruction the last position it was reached at, plus one. Positions only grow,
    /// so this never needs clearing.
    seen: Vec<usize>,
}

impl Threads {
    fn new(n: usize) -> Self {
        Self {
            waiting: Vec::new(),
            seen: vec![0; n],
        }
    }

    /// Notes that `pc` was reached at `pos`; false if it had been already.
    fn first_visit(&mut self, pc: usize, pos: usize) -> bool {
        match self.seen.get_mut(pc) {
            Some(last) if *last != pos + 1 => {
                *last = pos + 1;
                true
            }
            _ => false,
        }
    }
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Length of the UTF-8 sequence starting at `pos` (1 for stray bytes).
fn char_len(text: &[u8], pos: usize) -> usize {
    let want = match text.get(pos) {
        Some(0xc0..=0xdf) => 2,
        Some(0xe0..=0xef) => 3,
        Some(0xf0..=0xf7) => 4,
        _ => 1,
    };
    match text.get(pos..pos + want) {
        Some(s) if std::str::from_utf8(s).is_ok() => want,
        _ => 1,
    }
}

fn class_hit(items: &[ClassItem], fold: bool, b: u8) -> bool {
    items.iter().any(|it| match *it {
        ClassItem::Range(lo, hi) => {
            (lo..=hi).contains(&b)
                || (fold
                    && ((lo..=hi).contains(&b.to_ascii_lowercase())
                        || (lo..=hi).contains(&b.to_ascii_uppercase())))
        }
        ClassItem::Digit => b.is_ascii_digit(),
        ClassItem::Word => is_word(b),
        ClassItem::Space => matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c),
    })
}

/// How many bytes a consuming instruction takes at `pos`, `None` if it does not match there.
fn step(inst: &Inst, text: &[u8], pos: usize) -> Option<usize> {
    let b = *text.get(pos)?;
    match inst {
        Inst::Byte(c, fold) if b == *c || (*fold && b.eq_ignore_ascii_case(c)) => Some(1),
        Inst::Any if b != b'\n' => Some(char_len(text, pos)),
        Inst::Class(items, negate, fold) => {
            let n = char_len(text, pos);
            // A multi-byte character is never a member of a byte class.
            ((n == 1 && class_hit(items, *fold, b)) != *negate).then_some(n)
        }
        _ => None,
    }
}

/// The most instructions and class items that [`start_bytes`] looks at (each for 256 bytes).
const MAX_START_WORK: usize = 4096;

/// The bytes that a thread started at the beginning of `prog` can consume first, `None` if it can
/// match without consuming any. `^` holds only with `at_start`; the other assertions are taken as
/// true, so a byte outside the set never begins a match. `None` also for a pattern with so many ways
/// to begin that finding them would cost more than it saves.
fn start_bytes(prog: &[Inst], at_start: bool) -> Option<Box<[bool; 256]>> {
    let mut set = Box::new([false; 256]);
    let mut seen = Threads::new(prog.len());
    let mut stack = vec![0];
    let mut work = 0;
    while let Some(pc) = stack.pop() {
        if !seen.first_visit(pc, 0) {
            continue;
        }
        let inst = prog.get(pc)?;
        work += match inst {
            Inst::Class(items, ..) => 1 + items.len(),
            _ => 1,
        };
        if work > MAX_START_WORK {
            return None;
        }
        match inst {
            Inst::Match => return None,
            Inst::Jmp(t) => stack.push(*t),
            Inst::Split(a, b) => stack.extend([*a, *b]),
            Inst::Start if !at_start => {}
            Inst::Start | Inst::End | Inst::WordB(_) => stack.push(pc + 1),
            // (by far the most frequent one in large patterns)
            Inst::Byte(c, fold) => {
                let other = if *fold {
                    [c.to_ascii_lowercase(), c.to_ascii_uppercase()]
                } else {
                    [*c; 2]
                };
                for b in other {
                    if let Some(hit) = set.get_mut(usize::from(b)) {
                        *hit = true;
                    }
                }
            }
            inst => {
                // A lead byte may begin a longer character, which only a negated class takes.
                let wide = matches!(inst, Inst::Class(_, true, _));
                for (b, hit) in (0..=u8::MAX).zip(set.iter_mut()) {
                    *hit |= (wide && b >= 0xc0) || step(inst, &[b], 0).is_some();
                }
            }
        }
    }
    Some(set)
}

/// Translates the syntax tree into the NFA program.
struct Compiler {
    prog: Vec<Inst>,
}

impl Compiler {
    fn push(&mut self, i: Inst) -> Result<usize, RegexError> {
        if self.prog.len() >= MAX_PROGRAM {
            return err("pattern too large");
        }
        self.prog.push(i);
        Ok(self.prog.len() - 1)
    }

    fn set(&mut self, at: usize, i: Inst) {
        if let Some(slot) = self.prog.get_mut(at) {
            *slot = i;
        }
    }

    fn here(&self) -> usize {
        self.prog.len()
    }

    /// Emits `node` with case folding `fold`; returns the folding in effect after it (`(?i)`
    /// changes it for the rest of the enclosing sequence).
    fn emit(&mut self, node: &Node, fold: bool) -> Result<bool, RegexError> {
        match node {
            Node::Byte(c) => {
                self.push(Inst::Byte(*c, fold))?;
            }
            Node::Any => {
                self.push(Inst::Any)?;
            }
            Node::Class(items, negate) => {
                self.push(Inst::Class(items.clone(), *negate, fold))?;
            }
            Node::Start => {
                self.push(Inst::Start)?;
            }
            Node::End => {
                self.push(Inst::End)?;
            }
            Node::WordB(want) => {
                self.push(Inst::WordB(*want))?;
            }
            Node::Group(inner) => {
                self.emit(inner, fold)?;
            }
            Node::Alt(branches) => {
                // A flag set in one branch stays in effect in the branches after it, and after
                // the alternation (`(?-i)a|b` is case-sensitive in both branches).
                let mut jumps = Vec::new();
                let mut f = fold;
                for (i, b) in branches.iter().enumerate() {
                    if i + 1 < branches.len() {
                        let split = self.push(Inst::Split(0, 0))?;
                        f = self.emit(b, f)?;
                        jumps.push(self.push(Inst::Jmp(0))?);
                        let next = self.here();
                        self.set(split, Inst::Split(split + 1, next));
                    } else {
                        f = self.emit(b, f)?;
                    }
                }
                let end = self.here();
                for j in jumps {
                    self.set(j, Inst::Jmp(end));
                }
                return Ok(f);
            }
            Node::Seq(items) => {
                let mut f = fold;
                for it in items {
                    f = self.emit(it, f)?;
                }
                return Ok(f);
            }
            Node::Case(on) => return Ok(*on),
            Node::Repeat { node, min, max, .. } => {
                for _ in 0..*min {
                    let before = self.here();
                    self.emit(node, fold)?;
                    if self.here() == before {
                        // An empty node: more of it adds nothing, and nested counts would take
                        // for ever without reaching the limit of the program.
                        break;
                    }
                }
                match max {
                    None => {
                        let split = self.push(Inst::Split(0, 0))?;
                        self.emit(node, fold)?;
                        self.push(Inst::Jmp(split))?;
                        let out = self.here();
                        self.set(split, Inst::Split(split + 1, out));
                    }
                    Some(m) => {
                        let mut splits = Vec::new();
                        for _ in *min..*m {
                            splits.push(self.push(Inst::Split(0, 0))?);
                            self.emit(node, fold)?;
                        }
                        let out = self.here();
                        for s in splits {
                            self.set(s, Inst::Split(s + 1, out));
                        }
                    }
                }
            }
        }
        Ok(fold)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn repeated_empty_groups() {
        let t = Instant::now();
        let p = "(?:(?:(?:(?:){1000}){1000}){1000}){1000}x";
        assert!(m(p, "ax") && !m(p, "a"));
        assert!(t.elapsed().as_secs() < 5);
    }

    fn m(p: &str, t: &str) -> bool {
        Regex::new(p).unwrap().is_match(t.as_bytes())
    }

    #[test]
    fn basics() {
        assert!(m("abc", "xxabcxx"));
        assert!(m("^abc$", "ABC"), "case-insensitive by default");
        assert!(!m("(?-i)^abc$", "ABC"));
        assert!(m("(?-i)abc", "abc"));
        // A flag carries into the branches after it (tshark 4.2.2 answers, #899).
        assert!(!m("(?-i)zz|get", "GET"));
        assert!(m("(?-i)zz|GET", "GET"));
        assert!(!m("^(?-i)zz|get$", "GET"));
        assert!(!m("(?:(?-i)zz|get)", "GET"));
        assert!(
            m("(?:(?-i)zz|G)eT", "GET"),
            "a group restores the flag after it"
        );
        assert!(m("(?-i)zz|(?:(?i)get)|post", "GET"));
        assert!(!m("(?-i)zz|(?:(?i)get)|post", "POST"));
        assert!(m("zz|(?-i)get|(?i)post", "POST"));
        assert!(!m("zz|(?-i)get|(?i)post", "GET"));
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
            m("^(a|b)*$", &"ab".repeat(100_000)),
            "group loops run in a loop"
        );
        assert!(m("a.*?z$", &format!("a{}z", "b".repeat(100_000))));
    }

    #[test]
    fn pathological_pattern_terminates() {
        let text = "a".repeat(40);
        assert!(!Regex::new("(a*)*b").unwrap().is_match(text.as_bytes()));
        assert!(!Regex::new("^(a+)+$b").unwrap().is_match(text.as_bytes()));
        for p in ["(a|aa)+c", "(a?){30}a{30}b", "(.*a){12}x", "(a*)*b"] {
            let re = Regex::new(p).unwrap();
            let t = Instant::now();
            assert!(!re.is_match("a".repeat(3000).as_bytes()), "{p}");
            assert!(t.elapsed().as_millis() < 2000, "{p} is linear");
        }
    }

    /// A pattern can have thousands of ways to begin; parsing it must not look at them all.
    #[test]
    fn start_bytes_give_up_on_a_large_pattern() {
        let class = |items: usize| format!("(?:[{}]?){{1000}}x", "b".repeat(items));
        assert!(Regex::new(&class(2)).unwrap().starts.is_some());
        let large = Regex::new(&class(200)).unwrap();
        assert!(large.starts.is_none());
        assert!(large.is_match(b"abx") && !large.is_match(b"bba"));
    }

    /// Positions where no match can begin are passed over; the answer must not depend on it.
    #[test]
    fn start_bytes_do_not_change_the_answer() {
        const ATOMS: [&str; 24] = [
            "a",
            "B",
            ".",
            "\\n",
            "[^a]",
            "[a-c]",
            "[^\\d]",
            "\\w",
            "\\W",
            "\\s",
            "^",
            "$",
            "\\b",
            "\\B",
            "(?i)",
            "(?-i)",
            "(?:)",
            "(a|^b)",
            "(a|$)",
            "(|b)",
            "\\xc3",
            "é",
            "[\\x80-\\xff]",
            "(^|a)b",
        ];
        const TAILS: [&str; 8] = ["", "", "", "*", "+", "?", "{2}", "{0,2}"];
        const TEXT: [&[u8]; 12] = [
            b"a",
            b"b",
            b"A",
            b"B",
            b" ",
            b"\n",
            b"1",
            b"\xc3\xa9",
            b"\xc3",
            b"\xa9",
            b"\xf0\x9d\x84\x9e",
            b"_",
        ];
        let mut state = 886u64;
        let mut pick = |n: usize| {
            state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            usize::try_from((state >> 33) % n as u64).unwrap()
        };
        let (mut hits, mut skipping) = (0, 0);
        for _ in 0..4000 {
            let pattern: String = (0..=pick(4))
                .flat_map(|_| [ATOMS[pick(24)], TAILS[pick(8)]])
                .collect();
            let Ok(re) = Regex::new(&pattern) else {
                continue;
            };
            let plain = Regex {
                prog: re.prog.clone(),
                starts: None,
            };
            skipping += u32::from(re.starts.is_some());
            for _ in 0..12 {
                let text: Vec<u8> = (0..pick(9)).flat_map(|_| TEXT[pick(12)].to_vec()).collect();
                let want = plain.is_match(&text);
                hits += u32::from(want);
                assert_eq!(re.is_match(&text), want, "{pattern:?} on {text:?}");
            }
        }
        assert!(hits > 5000 && skipping > 1000, "{hits} {skipping}");
    }

    /// #886: eight patterns of this kind over long values without a single `a` made the fuzz
    /// target slow, although no thread has to run for them.
    #[test]
    fn text_without_a_start_byte_runs_no_thread() {
        let re = Regex::new("(a?){30}a{30}").unwrap();
        let text = "é".repeat(10_000);
        assert_eq!(re.candidate(text.as_bytes(), 0), None);
        assert_eq!(re.candidate(format!("{text}A").as_bytes(), 0), Some(20_000));
        // `^` holds only at the start, and a pattern that needs no byte starts everywhere.
        let re = Regex::new("^get").unwrap();
        assert_eq!(re.candidate(b"xget", 0), None);
        assert_eq!(re.candidate(b"get", 0), Some(0));
        assert_eq!(Regex::new("a*").unwrap().candidate(b"xx", 1), Some(1));
        assert_eq!(Regex::new("a*").unwrap().candidate(b"xx", 3), None);
    }

    #[test]
    fn oversized_program_is_rejected() {
        assert!(Regex::new("(a{1000}){1000}").is_err());
        assert!(Regex::new("[0-9]{1,1000}").is_ok());
    }
}
