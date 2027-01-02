#![no_main]
mod capgen;
use capgen::Src;
use libfuzzer_sys::fuzz_target;
use oxishark_core::{Fields, Frame};
use oxishark_filter::ast::{Expr, Test};
use oxishark_filter::value::Value;
use oxishark_filter::{Filter, registry};
use std::fmt::Write;
use std::time::Instant;

const REGEX: &[&str] = &[
    "(a+)+$", "(a|aa)+$", "(a*)*b", "^(a+)+b", "(.*a){12}", "(a?){30}a{30}", "([a-z]+)*\\d", "(x+x+)+y",
    "\\w+\\s+\\w+$", "(?i)A+B", "(a|b|ab)*c", ".*.*.*.*.*x", "[^x]*[^y]*[^z]*$", "(\\d+)*$", "a{1000}", "(a{1,1000}){1,1000}",
    "((((((((((a))))))))))*", "\\xff+", "[\\x80-\\xff]+", "(?:)", "(?i)(?-i)a", "\\b\\B", "[a-", "(", "a**", "{1}",
];
const STRS: &[&str] = &[
    "a", "abc", "\\xff", "\\xc3\\x28", "\\x00", "\\u00e9", "\\n\\r\\t", "\\\\", "\\\"", "é☃𝄞", "A.B", "..", "\\xe2\\x82", "\\377",
];
const SLICES: &[&str] = &[
    "[0]", "[-1]", "[0:3]", "[1-2]", "[:2]", "[3:]", "[-3:2]", "[0:0]", "[2-1]", "[]", "[4294967296:1]", "[0:,0:]", "[1,2:3,-4:]",
    "[0:4294967295]", "[-9999999999]", "[0x1:2]",
];
/// The layers of a protocol, directly behind the field.
const LAYERS: &[&str] = &[
    "#0", "#1", "#2", "#[-1]", "#[1-2]", "#[2:]", "#[:2]", "#[-2:1]", "#[1,-1]", "#[2:2147483647]", "#[-2147483648]", "#-1", "#",
];
const FUNCTIONS: [&str; 10] = [
    "abs", "string", "hex", "vals", "ip_rfc1918", "ip_multicast", "ip_special_name", "ip_special_mask",
    "float", "double",
];
const NUMS: &[&str] = &[
    "0", "1", "255", "256", "65535", "65536", "4294967295", "4294967296", "18446744073709551615",
    "18446744073709551616", "-1", "0x", "0xffffffffffffffff", "0b101", "017", "1.5", "1e308", "1.5e-3", "1e+9", "0x1.8p1", "inf", "nan", "1.7976931348623157e309", "10.0.0.0/8",
    "10.0.0.1", "10.0.0.0/33", "::1", "fe80::/10", "::/129", "00:11:22:33:44:55", "00:11:22", "ff:ff:ff:ff:ff:ff:ff", "1.2.3", "1.2.3.4.5",
    "\"2020-01-01\"", "2020-01-01T00:00:00Z", "UDP", "\"tcp\"", "Unassigned", "AAAA", "Reserved", "Set", "\"Not set\"", "True",
    "\"Best Effort (default)\"", "Spare",
];

/// A frame with this number and these bytes.
fn frame(number: u64, data: &[u8]) -> Frame<'_> {
    Frame {
        number,
        ts_sec: 0,
        ts_nsec: 0,
        orig_len: 0,
        linktype: 1,
        data,
    }
}

struct G<'a> {
    s: Src<'a>,
    out: String,
    budget: usize,
    defs: &'static [registry::FieldDef],
}

impl G<'_> {
    fn field(&mut self) -> &'static str {
        let i = usize::from(self.s.u16()) % self.defs.len();
        self.defs[i].name
    }
    /// A pattern from the pool; with `FUZZ_SAFE_REGEX` set only the cheap ones (to look for other
    /// problems while a slow-regex issue is open).
    fn regex(&mut self) -> &'static str {
        let from = if std::env::var_os("FUZZ_SAFE_REGEX").is_some() { 16 } else { 0 };
        let pool = &REGEX[from..];
        pool[usize::from(self.s.u8()) % pool.len()]
    }
    fn string(&mut self) {
        self.out.push('"');
        let n = self.s.len(6);
        for _ in 0..n {
            match self.s.u8() % 4 {
                0 => self.out.push_str(STRS[usize::from(self.s.u8()) % STRS.len()]),
                1 => self.out.push_str(&"a".repeat(self.s.len(5000))),
                2 => self.out.push(char::from(b'a' + self.s.u8() % 26)),
                _ => {
                    let c = char::from_u32(self.s.u32() % 0x11_0000).unwrap_or('?');
                    if c != '"' && c != '\\' {
                        self.out.push(c);
                    }
                }
            }
        }
        self.out.push('"');
    }
    fn value(&mut self) {
        match self.s.u8() % 6 {
            0 => self.string(),
            1 => {
                let r = self.regex();
                let _ = write!(self.out, "\"{}\"", r.replace('\\', "\\\\"));
            }
            _ => self.out.push_str(NUMS[usize::from(self.s.u8()) % NUMS.len()]),
        }
    }
    /// A field, or something computed from one: slices, functions and calculations in each other.
    fn operand(&mut self) -> String {
        let mut a = match self.s.u8() % 16 {
            0 => "frame",
            1 => ["eth", "ip", "ipv6", "tcp", "udp", "arp"][usize::from(self.s.u8()) % 6],
            _ => self.field(),
        }
        .to_string();
        let k = usize::from(self.s.u8());
        if k % 4 == 0 {
            a += LAYERS[k / 4 % LAYERS.len()];
        }
        if self.s.u8() % 3 > 0 {
            return a;
        }
        for _ in 0..self.s.len(12) {
            let k = usize::from(self.s.u8());
            a = match k % 16 {
                0..=2 => a + SLICES[usize::from(self.s.u8()) % SLICES.len()],
                3 => format!("{{{a}}}"),
                4 => format!("-{a}"),
                5 | 6 | 12 | 13 => {
                    let sign = ["&", "+", "-", "*", "/", "%"][k / 16 % 6];
                    let other = if k % 2 == 1 {
                        NUMS[usize::from(self.s.u8()) % NUMS.len()]
                    } else {
                        self.field()
                    };
                    let (x, y) = if self.s.u8() % 4 == 0 { (other, a.as_str()) } else { (a.as_str(), other) };
                    match k {
                        k if k % 16 < 12 => format!("{x} {sign} {y}"),
                        k if k & 32 == 0 => format!("max({x}, {y})"),
                        _ => format!("min({x}, {y})"),
                    }
                }
                // (a chain of signs and braces that an integer keeps its type in)
                7 => format!("{{{a} + 1}} * 3"),
                14 | 15 => format!("{}({a})", FUNCTIONS[k / 16 % FUNCTIONS.len()]),
                k => format!("{}({a})", ["len", "count", "upper", "lower"][k - 8]),
            };
        }
        a
    }
    fn test(&mut self) {
        let f = self.operand();
        let op = ["==", "!=", "<", ">", "<=", ">=", "===", "!==", "eq", "ne", "gt", "lt", "ge", "le", "any_eq", "all_ne", "all_eq", "any_ne"];
        match self.s.u8() % 10 {
            0 => self.out.push_str(&f),
            1 => {
                let _ = write!(self.out, "{}{f} contains ", ["", "all "][usize::from(self.s.u8() % 2)]);
                self.string();
            }
            2 | 3 => {
                let _ = write!(self.out, "{f} {} ", if self.s.u8() % 2 == 0 { "matches" } else { "~" });
                if self.s.u8() % 4 == 0 {
                    self.string();
                } else {
                    let r = self.regex();
                    let _ = write!(self.out, "\"{}\"", r.replace('\\', "\\\\"));
                }
            }
            4 => {
                let _ = write!(self.out, "{f} {} {{", ["in", "not in"][usize::from(self.s.u8() % 2)]);
                let n = self.s.len(40);
                for i in 0..n {
                    self.out.push_str(if i > 0 { ", " } else { "" });
                    self.value();
                    if self.s.u8() % 5 == 0 {
                        self.out.push_str("..");
                        self.value();
                    }
                }
                self.out.push('}');
            }
            5 => {
                let _ = write!(self.out, "{f} & {}", NUMS[usize::from(self.s.u8()) % 9]);
            }
            6 => {
                let g = self.operand();
                let _ = write!(self.out, "{f} {} {g}", op[usize::from(self.s.u8()) % op.len()]);
                if self.s.u8() % 4 == 0 {
                    self.out.push_str(" < ");
                    self.value();
                }
            }
            _ => {
                let _ = write!(self.out, "{f} {} ", op[usize::from(self.s.u8()) % op.len()]);
                self.value();
            }
        }
    }
    fn expr(&mut self, depth: usize) {
        if self.budget == 0 || self.s.empty() {
            self.out.push_str("1");
            return;
        }
        self.budget -= 1;
        let c = self.s.u8();
        // Rarely a long chain at one nesting level or deep parentheses.
        match c % 12 {
            0 if depth < 400 => {
                self.out.push('(');
                self.expr(depth + 1);
                self.out.push(')');
            }
            1 if depth < 400 => {
                self.out.push_str(["not ", "!"][usize::from(c >> 7)]);
                self.expr(depth + 1);
            }
            2..=4 if depth < 400 => {
                self.expr(depth + 1);
                self.out.push_str([" and ", " or ", " xor ", " && ", " || ", " ^^ "][usize::from(self.s.u8()) % 6]);
                self.expr(depth + 1);
            }
            5 => {
                let n = self.s.len(400);
                for _ in 0..n {
                    self.out.push('(');
                }
                self.test();
                for _ in 0..n {
                    self.out.push(')');
                }
            }
            6 => {
                // A long flat chain.
                let n = self.s.len(600);
                for i in 0..n {
                    if i > 0 {
                        self.out.push_str([" or ", " and "][usize::from(c >> 7)]);
                    }
                    self.test();
                }
            }
            _ => self.test(),
        }
    }
}

/// The most steps the regex engine may take for `e` on one frame: for every `matches` test the
/// program size times the bytes of the values, which is the documented bound of the engine.
fn regex_steps(e: &Expr, frame: &Frame<'_>, fields: &Fields) -> usize {
    match e {
        Expr::Not(x) => regex_steps(x, frame, fields),
        Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) => {
            regex_steps(a, frame, fields).saturating_add(regex_steps(b, frame, fields))
        }
        Expr::Test(t @ Test::Matches(_, re, _)) => {
            // What a slice or function gives is not longer than the field, but for its many ranges.
            let bytes = |v: &Value| v.bytes().map_or(0, |b| b.len() + 1);
            let mut total = if t.reads_frame() { frame.data.len() + 1 } else { 0 };
            t.each_field(&mut |d| total += d.values(frame.number, fields).iter().map(bytes).sum::<usize>());
            total.saturating_mul(re.program_len())
        }
        _ => 0,
    }
}

/// Regex steps allowed for one frame. A step takes about 6 ns in a release build and up to 90 ns
/// here (address sanitizer and a callback for every comparison), and each of the four frames is
/// evaluated four times: at most 4 s at the bound, within the time limit of the target. An engine
/// that needs more steps than its bound still fails.
const MAX_STEPS: usize = 2_800_000;

/// Shortens the values and the bytes of a frame, and then drops fields, until the filter stays within
/// [`MAX_STEPS`]: many patterns on many long values are slow without anything being wrong.
fn limit_steps(f: &Filter, frame: &mut Frame<'_>, fr: &mut Fields) {
    while !(fr.0.is_empty() && frame.data.is_empty()) && regex_steps(f.expr(), frame, fr) > MAX_STEPS {
        frame.data = &frame.data[..frame.data.len() / 2];
        let longest = fr.0.iter().map(|(_, v)| v.len()).max().unwrap_or(0);
        if longest > 64 {
            for (_, v) in &mut fr.0 {
                v.truncate(v.floor_char_boundary(longest / 2));
            }
        } else {
            fr.0.truncate(fr.0.len() / 2);
        }
    }
}

// Structure-aware display filters: random field tests with nasty operands (huge sets, deep
// nesting, catastrophic regexes, long and non-ASCII strings, escapes that make invalid UTF-8)
// evaluated against frames that hold long values. The parser must not panic, every back end must
// give the reference answer, and parsing plus evaluating must stay fast.
fuzz_target!(|data: &[u8]| {
    let start = Instant::now();
    let defs = registry::fields();
    let mut g = G { s: Src(data), out: String::new(), budget: 3000, defs };
    let mode = g.s.u8();
    g.expr(0);
    let src = g.out;
    let Ok(f) = Filter::parse(&src) else {
        assert!(start.elapsed().as_secs() < 5, "slow rejection of {} bytes", src.len());
        return;
    };
    let long = |c: char, n: usize| c.to_string().repeat(n);
    let mut frames = vec![(frame(1, &[]), Fields::default())];
    let mut s = Src(g.s.0);
    for k in 0..3 {
        let mut fr = Fields::default();
        for _ in 0..s.len(30) {
            let d = &defs[usize::from(s.u16()) % defs.len()];
            let mut deps = Vec::new();
            d.each_dependency(|n| deps.push(n));
            let Some(&n) = deps.get(usize::from(s.u8()) % deps.len().max(1)) else { continue };
            let v = match s.u8() % 8 {
                0 => long('a', s.len(60_000) + 10 * k),
                1 => format!("{}b", long('a', s.len(30_000))),
                2 => String::from_utf8_lossy(&s.bytes(s.0.len().min(40))).into_owned(),
                3 => long('é', s.len(10_000)),
                4 => NUMS[usize::from(s.u8()) % NUMS.len()].to_string(),
                5 => format!("{}", s.u32()),
                6 => "0x0012".to_string(),
                _ => "10.0.0.1".to_string(),
            };
            if s.u8() % 4 == 0 {
                let notes = oxishark_core::layers::LAYERS;
                fr.0.push((notes[usize::from(s.u8()) % notes.len()].1, "20:4500".to_string()));
            }
            fr.0.push((n, v));
            if mode & 1 == 0 && s.u8() % 3 == 0 {
                // Repeated field: many values of one name.
                for _ in 0..s.len(50) {
                    fr.0.push((n, long('a', s.len(500))));
                }
            }
        }
        let mut bytes = frame(k as u64 + 2, &data[..data.len() / (k + 1)]);
        limit_steps(&f, &mut bytes, &mut fr);
        frames.push((bytes, fr));
    }
    let closure = f.compile_closure();
    for (bytes, fr) in &frames {
        let want = f.matches_reference(bytes, fr);
        assert_eq!(f.matches(bytes, fr), want, "matches: {src}");
        assert_eq!(f.matches_enum(bytes, fr), want, "enum: {src}");
        assert_eq!(closure.matches(bytes, fr), want, "closure: {src}");
    }
    assert!(start.elapsed().as_secs() < 5, "slow: {:?} for {src}", start.elapsed());
});
