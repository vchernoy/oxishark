#![no_main]
use libfuzzer_sys::fuzz_target;
use oxishark_core::{Fields, Frame};
use oxishark_filter::{Filter, registry};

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

const TEXTS: &[&str] = &[
    "0",
    "1",
    "64",
    "80",
    "443",
    "0x0012",
    "0x8180",
    "10.1.2.3",
    "10.0.0.1",
    "::1",
    "fe80::1",
    "00:11:22:33:44:55",
    "1.000000001",
    "a.example",
    "ABC",
    "",
    "5353",
    "5355",
    "53",
    "1900",
];

// Any text may be a display filter: parsing must not panic or hang, and a filter that parses must
// evaluate without panicking, and the optimized evaluators (`matches`, `matches_enum`, the closure
// back end) must give the reference answer. The input is the filter up to the first NUL byte; the
// bytes after it pick extra frames (field names from the registry, values from a small pool), on
// top of a populated frame and an empty one.
fuzz_target!(|data: &[u8]| {
    let (text, rest) = data.split_at(data.iter().position(|&b| b == 0).unwrap_or(data.len()));
    let Ok(src) = std::str::from_utf8(text) else {
        return;
    };
    if let Ok(f) = Filter::parse(src) {
        let mut sample = Fields::default();
        sample.0 = vec![
            ("ip.version", "4".to_string()),
            ("ip.src", "10.1.2.3".to_string()),
            ("ip.ttl", "64".to_string()),
            ("tcp.srcport", "1234".to_string()),
            ("tcp.flags", "0x0012".to_string()),
            ("dns.qry.name", "a.example".to_string()),
            ("eth.src", "00:11:22:33:44:55".to_string()),
        ];
        let mut frames = vec![sample, Fields::default()];
        let defs = registry::fields();
        let mut extra = Fields::default();
        for pair in rest.get(1..).unwrap_or(&[]).chunks(2) {
            let (Some(&a), Some(&b)) = (pair.first(), pair.get(1)) else {
                break;
            };
            let d = &defs[usize::from(a) % defs.len()];
            let mut deps = Vec::new();
            d.each_dependency(|n| deps.push(n));
            if let Some(&n) = deps.get(usize::from(b) % deps.len().max(1)) {
                extra
                    .0
                    .push((n, TEXTS[usize::from(b) % TEXTS.len()].to_string()));
            }
        }
        frames.push(extra);
        let closure = f.compile_closure();
        for (i, fr) in frames.iter().enumerate() {
            let bytes = frame(i as u64 + 1, rest);
            let want = f.matches_reference(&bytes, fr);
            assert_eq!(f.matches(&bytes, fr), want, "matches: {src}");
            assert_eq!(f.matches_enum(&bytes, fr), want, "enum: {src}");
            assert_eq!(closure.matches(&bytes, fr), want, "closure: {src}");
        }
    }
});
