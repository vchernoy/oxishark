//! Calculations in a condition (`orig_bytes * 8 / duration > 50000000`): `+`, `-`, `*` and `/` on
//! the numbers, times and durations of a row.
//!
//! Times and durations are whole microseconds here, as the cells have them, so adding and
//! subtracting them is exact and `==` works; a double holds them exactly for 285 years around 1970.
//! What has no value (an unset cell, a division by zero, a result that is too large) makes the
//! condition not hold.
use super::expr::{Op, is_set};
use std::borrow::Cow;

/// What a value measures. In a calculation with times or durations a plain number is seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unit {
    Number,
    Time,
    Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Arith {
    Add,
    Sub,
    Mul,
    Div,
}

/// A calculation. Times and durations are in microseconds.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Num {
    Const(f64),
    /// A column with numbers.
    Cell(usize),
    /// A column with seconds, as microseconds.
    CellMicros(usize),
    /// `len(column)`, and whether the column is a list.
    Len(usize, bool),
    /// Seconds as microseconds.
    Micros(Box<Num>),
    /// Microseconds as seconds.
    Seconds(Box<Num>),
    Two(Box<Num>, Arith, Box<Num>),
}

/// The most values in one calculation: it bounds how deep a [`Num`] is.
const MAX_PARTS: usize = 100;

/// Seconds as microseconds, whole ones where a double can only be meant so: the cells have six
/// decimals.
pub(super) fn micros(seconds: f64) -> f64 {
    let m = seconds * 1e6;
    let whole = m.round();
    if (m - whole).abs() <= 2.0 * f64::EPSILON * m.abs() {
        whole
    } else {
        m
    }
}

/// `cell.parse::<f64>()`, faster for the short numbers that most cells are.
pub(super) fn number(cell: &str) -> Option<f64> {
    /// The powers of ten that are used, all exact.
    const TENS: [f64; 18] = [
        1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
        1e17,
    ];
    let slow = || cell.parse().ok();
    if cell.len() > 18 {
        return slow();
    }
    let (mut digits, mut point) = (0_u64, None);
    for (i, b) in cell.bytes().enumerate() {
        match b {
            b'0'..=b'9' => digits = digits * 10 + u64::from(b - b'0'),
            b'.' if point.is_none() => point = Some(i + 1),
            _ => return slow(),
        }
    }
    let ten = TENS.get(point.map_or(0, |p| cell.len() - p));
    match ten {
        // Two exact doubles: their quotient is the nearest double to the number.
        #[allow(clippy::cast_precision_loss)]
        Some(ten) if digits <= 1 << 53 && cell.len() > usize::from(point.is_some()) => {
            Some(digits as f64 / ten)
        }
        _ => slow(),
    }
}

fn number_in(row: &[Cow<'_, str>], column: usize) -> Option<f64> {
    number(row.get(column)?).filter(|n| n.is_finite())
}

/// The number of characters of a text or of elements of a list; 0 when unset.
pub(super) fn len(cell: &str, list: bool) -> usize {
    match (is_set(cell), list) {
        (false, _) => 0,
        (true, true) => cell.split(',').count(),
        (true, false) => cell.chars().count(),
    }
}

impl Num {
    fn value(&self, row: &[Cow<'_, str>]) -> Option<f64> {
        match self {
            Num::Const(n) => Some(*n),
            Num::Cell(i) => number_in(row, *i),
            Num::CellMicros(i) => number_in(row, *i).map(micros),
            #[allow(clippy::cast_precision_loss)]
            Num::Len(i, list) => Some(row.get(*i).map_or(0, |c| len(c, *list)) as f64),
            Num::Micros(n) => n.value(row).map(micros),
            Num::Seconds(n) => n.value(row).map(|m| m / 1e6),
            Num::Two(a, op, b) => op.apply(a.value(row)?, b.value(row)?),
        }
        .filter(|n| n.is_finite())
    }

    /// Gives `take` every column that is read.
    fn columns(&self, take: &mut impl FnMut(usize)) {
        match self {
            Num::Const(_) => {}
            Num::Cell(i) | Num::CellMicros(i) | Num::Len(i, _) => take(*i),
            Num::Micros(n) | Num::Seconds(n) => n.columns(take),
            Num::Two(a, _, b) => {
                a.columns(take);
                b.columns(take);
            }
        }
    }
}

impl Arith {
    /// `None` when the result is no finite number.
    fn apply(self, a: f64, b: f64) -> Option<f64> {
        let n = match self {
            Arith::Add => a + b,
            Arith::Sub => a - b,
            Arith::Mul => a * b,
            Arith::Div => a / b,
        };
        n.is_finite().then_some(n)
    }
}

/// A calculation with what it measures, while the condition is parsed.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Sum {
    pub(super) num: Num,
    pub(super) unit: Unit,
    parts: usize,
}

impl Sum {
    pub(super) fn new(num: Num, unit: Unit) -> Self {
        Sum {
            num,
            unit,
            parts: 1,
        }
    }

    /// The number, when no column is read.
    pub(super) fn constant(&self) -> Option<f64> {
        match self.num {
            Num::Const(n) => Some(n),
            _ => None,
        }
    }

    /// The same in microseconds, for a calculation with a time or a duration.
    fn micros(self) -> Num {
        match (self.unit, self.num) {
            (Unit::Number, Num::Const(n)) => Num::Const(micros(n)),
            (Unit::Number, num) => Num::Micros(Box::new(num)),
            (_, num) => num,
        }
    }

    /// The same in seconds, to divide by.
    fn seconds(self) -> Num {
        match (self.unit, self.num) {
            (Unit::Number, num) => num,
            (_, Num::Const(n)) => Num::Const(n / 1e6),
            (_, num) => Num::Seconds(Box::new(num)),
        }
    }

    /// `self op other`.
    pub(super) fn then(self, op: Arith, other: Sum) -> Result<Sum, String> {
        use Unit::{Duration, Number, Time};
        let parts = self.parts + other.parts;
        if parts > MAX_PARTS {
            return Err(format!(
                "a calculation has at most {MAX_PARTS} numbers and columns"
            ));
        }
        if op == Arith::Div && other.constant() == Some(0.0) {
            return Err("division by zero".into());
        }
        let additive = matches!(op, Arith::Add | Arith::Sub);
        let unit = match (self.unit, op, other.unit) {
            (Number, _, Number) | (Number | Duration, Arith::Div, Duration) => Number,
            (Time, Arith::Sub, Time) => Duration,
            (Time, Arith::Add, Time) => return Err("two times cannot be added".into()),
            (Time, _, _) if additive => Time,
            (_, Arith::Add, Time) => Time,
            (_, Arith::Sub, Time) => {
                return Err("a time can only be subtracted from another time".into());
            }
            (Time, _, _) | (_, _, Time) => {
                return Err("a time cannot be multiplied or divided".into());
            }
            (Duration, Arith::Mul, Duration) => {
                return Err("two durations cannot be multiplied".into());
            }
            _ => Duration,
        };
        let (a, b) = match (self.unit, other.unit) {
            _ if additive && unit != Number => (self.micros(), other.micros()),
            (Number, Duration) if op == Arith::Div => (self.num, other.seconds()),
            _ => (self.num, other.num),
        };
        let num = match (&a, &b) {
            (Num::Const(a), Num::Const(b)) => {
                Num::Const(op.apply(*a, *b).ok_or("the number is too large")?)
            }
            _ => Num::Two(Box::new(a), op, Box::new(b)),
        };
        Ok(Sum { num, unit, parts })
    }
}

/// The left side of a comparison.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Left {
    Num(Num),
    /// `any(column)`, and whether the elements are seconds.
    Any(usize, bool),
}

/// Two calculations, compared.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Calc {
    left: Left,
    op: Op,
    right: Num,
}

impl Calc {
    /// `None` when the units do not go together. `any`: the left side is `any(<column>)`.
    pub(super) fn new(left: Sum, any: Option<usize>, op: Op, right: Sum) -> Option<Calc> {
        use Unit::{Duration, Number, Time};
        let seconds = match (left.unit, right.unit) {
            (Number, Number) => false,
            (Time, Time) | (Duration, Duration | Number) | (Number, Duration) => true,
            // The time as a number, as in the log; `ts > orig_bytes` is a mistake.
            (Time, Number) if right.constant().is_some() => true,
            (Number, Time) if left.constant().is_some() => true,
            _ => return None,
        };
        let (a, b) = if seconds {
            (left.micros(), right.micros())
        } else {
            (left.num, right.num)
        };
        let left = any.map_or(Left::Num(a), |i| Left::Any(i, seconds));
        Some(Calc { left, op, right: b })
    }

    pub(super) fn columns(&self, take: &mut impl FnMut(usize)) {
        match &self.left {
            Left::Num(n) => n.columns(take),
            Left::Any(i, _) => take(*i),
        }
        self.right.columns(take);
    }

    pub(super) fn matches(&self, row: &[Cow<'_, str>]) -> bool {
        let Some(right) = self.right.value(row) else {
            return false;
        };
        match &self.left {
            Left::Num(n) => n.value(row).is_some_and(|n| self.op.orders(n, right)),
            Left::Any(i, seconds) => row.get(*i).is_some_and(|cell| {
                let numbers = cell.split(',').filter_map(number);
                let mut numbers = numbers.filter(|n| n.is_finite());
                numbers.any(|n| self.op.orders(if *seconds { micros(n) } else { n }, right))
            }),
        }
    }
}

#[cfg(test)]
#[allow(clippy::many_single_char_names)]
mod tests {
    use super::super::expr::{self, Expr, Names};
    use super::super::list::{Kind, List};
    use std::borrow::Cow;
    use std::collections::HashMap;
    use std::sync::Arc;

    fn parse_noted(src: &str) -> Result<(Expr, Vec<String>), String> {
        let list = Arc::new(List::new(Kind::Addr));
        let names = Names {
            columns: ALL,
            lists: &HashMap::from([("inside".to_string(), list)]),
        };
        let mut notes = Vec::new();
        expr::parse(src, names, &mut notes).map(|e| (e, notes))
    }

    fn parse(src: &str) -> Result<Expr, String> {
        parse_noted(src).map(|(e, _)| e)
    }

    fn row<'a>(cells: &[&'a str]) -> Vec<Cow<'a, str>> {
        cells.iter().map(|s| Cow::Borrowed(*s)).collect()
    }

    /// Columns of every type, and a row of them.
    const ALL: &[(&str, &str)] = &[
        ("ts", "time"),
        ("end", "time"),
        ("duration", "interval"),
        ("orig_bytes", "count"),
        ("resp_bytes", "count"),
        ("id.orig_h", "addr"),
        ("id.resp_h", "addr"),
        ("id.orig_p", "port"),
        ("host", "string"),
        ("cert.subject", "string"),
        ("cert.issuer", "string"),
        ("answers", "vector[string]"),
        ("ttls", "vector[interval]"),
        ("local_orig", "bool"),
        ("local_resp", "bool"),
        ("unset", "count"),
        ("zero", "count"),
        ("no_time", "time"),
        ("empty", "string"),
    ];
    const ROW: [&str; 19] = [
        "1700000000.100000",
        "1700000000.300000",
        "0.200000",
        "1000",
        "1000",
        "::1",
        "0:0::1",
        "22",
        "0::1",
        "CN=a b",
        "CN=a b",
        "x.test,::1",
        "60.000000,300.000000",
        "T",
        "F",
        "-",
        "0",
        "-",
        "(empty)",
    ];

    fn holds(src: &str) -> bool {
        parse(src)
            .unwrap_or_else(|e| panic!("{src}: {e}"))
            .matches(&row(&ROW))
    }

    #[test]
    fn two_columns() {
        for (src, want) in [
            ("orig_bytes == resp_bytes", true),
            ("orig_bytes != resp_bytes", false),
            ("orig_bytes > id.orig_p", true),
            ("ts < end", true),
            ("ts >= end", false),
            ("cert.subject == cert.issuer", true),
            ("cert.subject != cert.issuer", false),
            ("cert.subject != host", true),
            // Quotes make it a text.
            (r#"cert.subject == "cert.issuer""#, false),
            (r#"cert.subject != "cert.issuer""#, true),
            // Addresses by value, against a text too.
            ("id.orig_h == id.resp_h", true),
            ("host == id.resp_h", true),
            ("id.resp_h != host", false),
            ("any(answers) == host", false),
            ("any(answers) == id.orig_h", true),
            ("local_orig == local_resp", false),
            ("cert.subject contains cert.issuer", true),
            ("cert.subject endswith host", false),
            ("any(ttls) > duration", true),
            ("any(ttls) == duration * 300", true),
            ("len(host) == len(answers) * 2", true),
            ("5 < orig_bytes and 5m >= duration", true),
            ("orig_bytes < 5", false),
        ] {
            assert_eq!(holds(src), want, "{src}");
        }
    }

    #[test]
    fn calculations() {
        for (src, want) in [
            ("orig_bytes * 8 / duration > 39999", true),
            ("orig_bytes * 8 / duration > 40001", false),
            ("(orig_bytes + resp_bytes) * 8 > 15999", true),
            ("orig_bytes + resp_bytes * 8 == 9000", true),
            ("orig_bytes - resp_bytes - 1 == -1", true),
            ("orig_bytes - (resp_bytes - 1) == 1", true),
            ("orig_bytes / 10 / 10 == 10", true),
            ("2 * orig_bytes*2 == 4 * 1000", true),
            ("orig_bytes > 1 * 1024", false),
            ("((orig_bytes)) == ((1000)) and (host)", true),
            ("not (orig_bytes == 1 or (resp_bytes) != 1000)", true),
            // Times and durations; a plain number is seconds.
            ("end - ts == duration", true),
            ("ts + duration == end", true),
            ("duration + ts == end", true),
            ("ts + 200ms == end", true),
            ("ts + 0.2 == end", true),
            ("end - 200001us < ts", true),
            ("ts < end + 30d", true),
            ("end + 30d < ts", false),
            ("end - ts < 1s", true),
            ("duration == 200ms and duration == 0.2", true),
            ("duration > 5m or duration * 2 != 0.4", false),
            ("duration / 2 == 100ms", true),
            ("duration / 100ms == 2", true),
            ("duration in {1s, 200ms}", true),
            ("ts > 1700000000 + 1", false),
            ("orig_bytes < duration * 5001", true),
            // Not signs in a word, nor where a value stands.
            ("host == a-b", false),
            ("unset == - and host != /", true),
            ("unset == -", true),
        ] {
            assert_eq!(holds(src), want, "{src}");
        }
    }

    /// No value: an unset cell, a division by zero, a number that is too large.
    #[test]
    fn nothing_to_compare() {
        let huge = format!("orig_bytes{}", " * 1e300".repeat(3));
        for side in [
            "unset",
            "unset + 1",
            "orig_bytes - unset",
            "orig_bytes / zero",
            "zero / zero",
            "len(host) / len(empty)",
            huge.as_str(),
            "1 / (orig_bytes * 1e300 * 1e300)",
        ] {
            for op in ["==", "!=", "<", "<=", ">", ">="] {
                assert!(!holds(&format!("{side} {op} resp_bytes")), "{side} {op}");
                assert!(!holds(&format!("resp_bytes {op} {side}")), "{op} {side}");
            }
        }
        for src in [
            "no_time < ts + 30d",
            "no_time - ts != duration",
            "empty == empty",
            "empty != host",
            "host != empty",
            "host contains empty",
        ] {
            assert!(!holds(src), "{src}");
        }
        for cell in ["inf", "nan", "-inf", "1e999", "x"] {
            let mut cells = ROW;
            cells[3] = cell;
            for src in ["orig_bytes != resp_bytes", "orig_bytes * 1 > 0"] {
                let e = parse(src).unwrap();
                assert!(!e.matches(&row(&cells)), "{src} {cell}");
            }
        }
        // As with a number that is not calculated.
        assert!(holds("unset != 10") && holds("unset != 5 * 2"));
    }

    #[test]
    fn mistakes_in_calculations() {
        for (src, want) in [
            ("host - 1 > 2", "host is a text: it cannot be calculated"),
            ("1 + host > 2", "host is a text"),
            ("orig_bytes + \"x\" > 2", "the text \"x\" cannot"),
            ("id.orig_h + 1 == id.resp_h", "id.orig_h is an address"),
            ("orig_bytes + 10.0.0.1 > 1", "the address 10.0.0.1"),
            ("orig_bytes + nope > 1", "unknown column 'nope'"),
            ("nope + 1 > 1", "unknown column 'nope'"),
            (
                "orig_bytes > nope",
                "'nope' is neither a number nor a column",
            ),
            ("end < tss", "'tss' is neither a time nor a column"),
            (
                "ts+30d > end",
                "unknown column 'ts+30d' (+, - and / need spaces",
            ),
            ("end < ts+30d", "nor a column (+, - and / need spaces"),
            ("ts + 30d -5 > end", "unexpected '-5' (+, - and /"),
            ("id.orig_h == id.rsp_h", "unknown column 'id.rsp_h'"),
            (
                "id.orig_h in {id.resp_h, 10.0.0.1}",
                "'id.resp_h' is a column, which cannot stand in a set",
            ),
            (
                "orig_bytes == host",
                "orig_bytes is a number: it cannot be compared with host, a text",
            ),
            ("host == orig_bytes", "host is a text"),
            ("host > cert.subject", "> compares numbers, not a text"),
            ("host == orig_bytes + 1", "host is a text"),
            ("orig_bytes + 1 == host", "host is a text"),
            ("orig_bytes == \"many\"", "compared with the text \"many\""),
            ("orig_bytes in {1, two}", "'two' is neither a number"),
            ("orig_bytes in {1, resp_bytes}", "not a set"),
            ("orig_bytes in resp_bytes", "is a column, not a list"),
            ("local_orig == host", "local_orig is T or F"),
            ("id.orig_h < 5", "< compares numbers, not an address"),
            ("ts + end > 5", "two times cannot be added"),
            ("ts * 2 > 5", "a time cannot be multiplied"),
            ("30d - ts > 5", "only be subtracted from another"),
            ("duration * duration > 5", "two durations cannot"),
            ("ts > duration", "a time is compared with a duration"),
            (
                "ts > 5m",
                "ts is a time: it cannot be compared with the duration 5m",
            ),
            ("ts > orig_bytes", "a time is compared with a number"),
            ("orig_bytes > 5m", "orig_bytes is a number"),
            ("orig_bytes / 0 > 5", "division by zero"),
            ("orig_bytes / (1 - 1) > 5", "division by zero"),
            ("orig_bytes > 1e300 * 1e300", "too large"),
            ("1 < 2 * 3", "no column"),
            ("orig_bytes * 2", "a calculation needs a comparison"),
            ("(orig_bytes * 2)", "a calculation needs a comparison"),
            ("orig_bytes * 2 in {4}", "'in' needs a column"),
            ("orig_bytes * 2 contains 4", "contains needs a column"),
            ("host contains orig_bytes * 2", "contains needs a column"),
            ("host == answers", "any(answers)"),
            ("answers == host", "write any(answers)"),
            ("host == any(answers)", "stands on the left"),
            ("any(ttls) + 1 > 2", "any(ttls) cannot be calculated"),
            ("orig_bytes * > 2", "expected a value, found '>'"),
            ("orig_bytes *", "expected a value at the end"),
            ("(orig_bytes + 1 > 2", "expected ')'"),
            ("(orig_bytes == 1) * 2 > 3", "expected ')', unexpected '=='"),
        ] {
            let e = parse(src).unwrap_err();
            assert!(e.contains(want), "{src}: {e}");
        }
    }

    /// Words that were texts before columns could be compared.
    #[test]
    fn notes_about_words() {
        for (src, want) in [
            ("cert.subject == host", "'host' is the column here"),
            ("answers contains host", "'host' is the column here"),
            (
                "host contains orig_bytes",
                "'orig_bytes' is the column here",
            ),
            (
                "host endswith cert.issuer",
                "'cert.issuer' is the column here",
            ),
            ("host in {a, host}", "'host' in a set is the text"),
            ("host == cert.isuer", "'cert.isuer' is no column"),
            ("local_orig == true", "never equal to 'true'"),
            ("id.orig_h != 22", "never equal to '22'"),
        ] {
            let (_, notes) = parse_noted(src).unwrap();
            assert!(
                notes.len() == 1 && notes[0].contains(want),
                "{src}: {notes:?}"
            );
        }
        for src in [
            "cert.subject == cert.issuer",
            "cert.subject == \"host\"",
            "host in {a, \"host\", \"cert.isuer\"}",
            "host == www.example.com",
            "local_orig == T and id.orig_h != - and id.orig_h != 10.0.0.0/8",
            "ts < end + 30d",
        ] {
            assert_eq!(parse_noted(src).unwrap().1, [""; 0], "{src}");
        }
        // In a set it is a text, as before.
        let mut cells = ROW;
        cells[8] = "host";
        let set = parse("host in {a, host}").unwrap();
        assert!(set.matches(&row(&cells)) && !set.matches(&row(&ROW)));
    }

    /// Long and deep conditions neither overflow the stack nor take long.
    #[test]
    fn hostile_conditions() {
        const N: usize = 200_000;
        for (src, want) in [
            ("(".repeat(N), "nested more than 100"),
            ("not ".repeat(N) + "host", "nested more than 100"),
            ("!(".repeat(N) + "host", "nested more than 100"),
            ("(".repeat(N) + "ts" + &")".repeat(N) + " > 1", "nested"),
            ("1 + ".repeat(N) + "ts > 1", "at most 100 numbers"),
            (
                "ts > 1".to_owned() + &" * 1".repeat(N),
                "at most 100 numbers",
            ),
            ("orig_bytes + (".repeat(N), "nested more than 100"),
        ] {
            let e = parse(&src).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        }
        let deep = format!("{}host{}", "(".repeat(100), ")".repeat(100));
        assert!(holds(&deep));
        let long = format!(
            "zero == 1{}",
            " or orig_bytes == 1000 and host".repeat(N / 10)
        );
        assert!(holds(&long));
        let sum = format!("orig_bytes{} == 1099", " + 1".repeat(99));
        assert!(holds(&sum));
    }

    /// A small generator (xorshift), so that a failure can be repeated.
    struct Random(u64);

    impl Random {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }

        fn pick<T: Copy>(&mut self, of: &[T]) -> T {
            of[usize::try_from(self.below(of.len() as u64)).unwrap()]
        }
    }

    /// A random calculation on `COUNTS` and its exact value as a fraction, `None` without one; the
    /// text has only the parentheses it needs, and `level` is how tightly its last sign binds.
    fn random_sum(r: &mut Random, depth: u32) -> (String, Option<(i128, i128)>, u8) {
        if depth == 0 || r.below(4) == 0 {
            let at = r.below(12);
            if let Some((name, value)) = COUNTS.get(usize::try_from(at).unwrap()) {
                return ((*name).into(), value.map(|v| (v, 1)), 3);
            }
            let n = r.below(20);
            return (n.to_string(), Some((n.into(), 1)), 3);
        }
        let (a, x, la) = random_sum(r, depth - 1);
        let (b, y, lb) = random_sum(r, depth - 1);
        let (sign, level) = r.pick(&[("+", 1), ("-", 1), ("*", 2), ("/", 2)]);
        let wrap = |t: String, inner: bool| if inner { format!("({t})") } else { t };
        let text = format!("{} {sign} {}", wrap(a, la < level), wrap(b, lb <= level));
        let value = x.zip(y).and_then(|((a, b), (c, d))| match sign {
            "+" => Some((a * d + c * b, b * d)),
            "-" => Some((a * d - c * b, b * d)),
            "*" => Some((a * c, b * d)),
            _ => (c != 0).then(|| (a * d * c.signum(), b * c.abs())),
        });
        (text, value, level)
    }

    const COUNTS: [(&str, Option<i128>); 4] = [
        ("orig_bytes", Some(1000)),
        ("id.orig_p", Some(22)),
        ("zero", Some(0)),
        ("unset", None),
    ];

    #[test]
    fn random_calculations() {
        let mut r = Random(0x877);
        let (mut held, mut without) = (0, 0);
        for _ in 0..20_000 {
            let (left, a, _) = random_sum(&mut r, 3);
            let (right, b, _) = random_sum(&mut r, 2);
            let op = r.pick(&["<", ">", "=="]);
            let src = format!("{left} {op} {right}");
            let e = match parse(&src) {
                Ok(e) => e,
                Err(e) if e == "division by zero" || e.contains("no column") => continue,
                Err(e) => panic!("{src}: {e}"),
            };
            let want = match a.zip(b) {
                None => {
                    without += 1;
                    false
                }
                Some(((a, b), (c, d))) => {
                    let (x, y) = (a * d, c * b);
                    // A third is no exact double, so equal fractions are not tested with it.
                    if x == y && src.contains('/') {
                        continue;
                    }
                    match op {
                        "<" => x < y,
                        ">" => x > y,
                        _ => x == y,
                    }
                }
            };
            held += u32::from(want);
            assert_eq!(e.matches(&row(&ROW)), want, "{src}");
        }
        assert!(held > 2000 && without > 2000, "{held} {without}");
    }

    /// The same double as the standard library reads.
    #[test]
    fn numbers_in_cells() {
        let mut r = Random(0x6e);
        let same = |s: &str| {
            let want = s.parse::<f64>().ok().map(f64::to_bits);
            assert_eq!(super::number(s).map(f64::to_bits), want, "{s:?}");
        };
        for s in [
            "",
            ".",
            "-",
            "5.",
            ".5",
            "0",
            "00",
            "1..2",
            "9007199254740992",
            "9007199254740993",
            "900719925474099.3",
            "999999999999999999",
            "0.00000000000000001",
            "1e5",
            "+1",
            "-0",
            "inf",
            "NaN",
            "(empty)",
            "1.7976931348623157e308",
            "\u{663}",
        ] {
            same(s);
        }
        for _ in 0..300_000 {
            let n = r.below(20);
            let digit = |r: &mut Random| r.pick(&b"00123456789.".map(char::from));
            same(&(0..n).map(|_| digit(&mut r)).collect::<String>());
        }
    }

    /// `==` on times tells one microsecond from the next.
    #[test]
    fn times_are_exact() {
        let mut r = Random(0x876);
        let cell = |t: i64| format!("{}.{:06}", t / 1_000_000, t % 1_000_000);
        let sum = parse("ts + duration == end").unwrap();
        let difference = parse("end - duration - 30d == ts - 30d").unwrap();
        let shifted = parse("end - 1us == ts + duration").unwrap();
        for _ in 0..20_000 {
            let mut below = |n| i64::try_from(r.below(n)).unwrap();
            let (ts, d) = (below(4_000_000_000_000_000), below(100_000_000_000));
            let mut cells = ROW.map(str::to_owned);
            (cells[0], cells[2]) = (cell(ts), cell(d));
            for (off, exact) in [(0, true), (1, false)] {
                cells[1] = cell(ts + d + off);
                let row: Vec<Cow<'_, str>> = cells.iter().map(Into::into).collect();
                let got = [&sum, &difference, &shifted].map(|e| e.matches(&row));
                assert_eq!(got, [exact, exact, !exact], "{cells:?}");
            }
        }
    }

    /// Any words in any order give a condition or a message, not a panic.
    #[test]
    fn random_words() {
        const WORDS: &[&str] = &[
            "ts",
            "end",
            "duration",
            "orig_bytes",
            "zero",
            "unset",
            "host",
            "answers",
            "ttls",
            "id.orig_h",
            "local_orig",
            "any",
            "len",
            "(",
            "(",
            ")",
            ")",
            "+",
            "-",
            "*",
            "/",
            "==",
            "!=",
            "<",
            ">=",
            "in",
            "{",
            "}",
            ",",
            "and",
            "or",
            "not",
            "contains",
            "matches",
            "\"a\"",
            "5",
            "0",
            "1e308",
            "30d",
            "-1",
            "x",
            "$inside",
            "10.0.0.0/8",
            "::1",
            "nan",
        ];
        let mut r = Random(0x756);
        let mut parsed = 0;
        for _ in 0..200_000 {
            let n = 1 + r.below(9);
            let src: Vec<&str> = (0..n).map(|_| r.pick(WORDS)).collect();
            if let Ok(e) = parse(&src.join(" ")) {
                parsed += 1;
                let _ = e.matches(&row(&ROW));
                let _ = e.matches(&[]);
            }
        }
        assert!(parsed > 5000, "{parsed}");
    }
}
