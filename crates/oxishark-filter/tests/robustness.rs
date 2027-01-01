#![allow(clippy::panic, clippy::indexing_slicing)] // test code: a panic is the failure report
//! No expression may make the parser or the evaluator panic or hang. Deterministic, so it runs
//! in `cargo test`; the same checks run under libFuzzer in `fuzz/fuzz_targets/filter_parse.rs`.

use oxishark_core::{Fields, Frame};
use oxishark_filter::{Filter, registry};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const PIECES: &[&str] = &[
    "ip",
    "tcp",
    "dns",
    "not",
    "and",
    "or",
    "xor",
    "&&",
    "||",
    "^^",
    "!",
    "(",
    ")",
    "{",
    "}",
    ",",
    "==",
    "!=",
    ">",
    ">=",
    "<",
    "<=",
    "===",
    "!==",
    "eq",
    "ne",
    "in",
    "contains",
    "max(",
    "abs(",
    "string(",
    "matches",
    "~",
    "&",
    "ip.src",
    "ip.ttl",
    "tcp.port",
    "dns.qry.name",
    "eth.src",
    "frame.time_epoch",
    "tcp.flags.syn",
    "10.0.0.0/8",
    "::1",
    "fe80::/10",
    "00:11:22:33:44:55",
    "64",
    "0x40",
    "1..5",
    "\"abc\"",
    "\"",
    "'a'",
    "'",
    "\\",
    "\"(a|b)*\"",
    "\"[\"",
    "\"\\\\x\"",
    "-1",
    "+",
    "-",
    "*",
    "%",
    "[",
    "]",
    "any",
    "all",
    "999999999999999999999",
    "1.5",
    "é",
    "\u{0}",
    "/",
    ":",
    ".",
    "..",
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

fn sample_fields() -> Fields {
    let mut f = Fields::default();
    f.0 = vec![
        ("ip.version", "4".to_string()),
        ("ip.src", "10.1.2.3".to_string()),
        ("ip.ttl", "64".to_string()),
        ("tcp.srcport", "1234".to_string()),
        ("tcp.dstport", "80".to_string()),
        ("tcp.flags", "0x0012".to_string()),
        ("dns.qry.name", "a.b".to_string()),
        ("eth.src", "00:11:22:33:44:55".to_string()),
        ("frame.time_epoch", "1.000000001".to_string()),
    ];
    f
}

fn exercise(src: &str) {
    if let Ok(f) = Filter::parse(src) {
        let c = f.compile_closure();
        for (n, fields) in [(1, sample_fields()), (2, Fields::default())] {
            let want = f.matches_reference(&frame(n, b"ab\xff"), &fields);
            assert_eq!(f.matches(&frame(n, b"ab\xff"), &fields), want, "{src:?}");
            assert_eq!(
                f.matches_enum(&frame(n, b"ab\xff"), &fields),
                want,
                "{src:?}"
            );
            assert_eq!(c.matches(&frame(n, b"ab\xff"), &fields), want, "{src:?}");
        }
    }
}

#[test]
fn token_soup() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..30_000 {
        let n = 1 + rng.below(12);
        let mut s = String::new();
        for _ in 0..n {
            s.push_str(PIECES[rng.below(PIECES.len())]);
            if rng.below(4) != 0 {
                s.push(' ');
            }
        }
        exercise(&s);
    }
}

#[test]
fn random_bytes_and_mutations() {
    let mut rng = Rng(42);
    let seeds = [
        "tcp.port in {80, 443} and not ip.src == 10.0.0.0/8",
        "dns.qry.name matches \"^(a|b)+c{2,3}$\" or http.host contains \"x\"",
        "(ip.ttl > 5 && ip.ttl < 60) xor tcp.flags & 0x02",
    ];
    for i in 0..30_000 {
        let mut b: Vec<u8> = if i % 2 == 0 {
            (0..rng.below(40)).map(|_| rng.next() as u8).collect()
        } else {
            seeds[rng.below(seeds.len())].as_bytes().to_vec()
        };
        for _ in 0..rng.below(4) {
            if b.is_empty() {
                break;
            }
            let at = rng.below(b.len());
            match rng.below(3) {
                0 => b[at] = rng.next() as u8,
                1 => {
                    b.remove(at);
                }
                _ => b.insert(at, rng.next() as u8),
            }
        }
        exercise(&String::from_utf8_lossy(&b));
    }
}

#[test]
fn every_registered_field_parses_bare_and_compared() {
    for f in registry::fields() {
        for e in [
            f.name.to_string(),
            format!("not {}", f.name),
            format!("{} == {}", f.name, f.name),
            format!("{} in {{{}}}", f.name, "1"),
        ] {
            exercise(&e);
        }
    }
}

/// The slow input of the `filter_struct` fuzz target (#886): several patterns with a large program
/// over long and repeated values. There is no step budget to run out of, so every evaluator gives
/// the exact answer.
#[test]
fn many_patterns_over_many_long_values() {
    let field = "dns.naptr.flags";
    let test = format!("{field} ~ \"(a?){{30}}a{{30}}\"");
    let filter = Filter::parse(&vec![test; 7].join(" ^^ ")).unwrap();
    let closure = filter.compile_closure();
    let other = || vec!["é".repeat(83); 11];
    let long = "é".repeat(10_000);
    for (last, want) in [
        (long.clone(), false),
        (format!("{long}{}", "a".repeat(29)), false),
        (format!("{long}{}", "a".repeat(30)), true),
        ("a".repeat(20_000), true),
    ] {
        let mut fields = sample_fields();
        fields.0.extend(other().into_iter().map(|v| (field, v)));
        fields.0.push((field, last));
        let start = std::time::Instant::now();
        assert_eq!(
            filter.matches_reference(&frame(1, b"ab\xff"), &fields),
            want
        );
        assert_eq!(filter.matches(&frame(1, b"ab\xff"), &fields), want);
        assert_eq!(filter.matches_enum(&frame(1, b"ab\xff"), &fields), want);
        assert_eq!(closure.matches(&frame(1, b"ab\xff"), &fields), want);
        assert!(start.elapsed().as_secs() < 2, "{:?}", start.elapsed());
    }
}

#[test]
fn pathological_regexes_finish() {
    for pat in [
        "(a*)*b",
        "(a|aa)+$b",
        "((a+)+)+c",
        "(.*)*(.*)*(.*)*x",
        "a{1000}{1000}",
    ] {
        let e = format!("dns.qry.name matches \"{pat}\"");
        if let Ok(f) = Filter::parse(&e) {
            let mut fields = sample_fields();
            fields.0.push(("dns.qry.name", "a".repeat(5000)));
            let want = f.matches_reference(&frame(1, b"ab\xff"), &fields);
            assert_eq!(f.matches(&frame(1, b"ab\xff"), &fields), want);
        }
    }
}
