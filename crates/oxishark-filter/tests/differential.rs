#![allow(clippy::panic, clippy::indexing_slicing)] // test code: a panic is the failure report
//! The optimized evaluators against the reference (issue #35): [`Filter::matches`] (closures), the
//! `enum` back end and a separately compiled closure must give the answer of [`Filter::matches_reference`] on
//! every filter and frame. Filters are built from every registered field and protocol with every
//! operator, from literals that really occur, and combined at random; frames are the dissected
//! committed captures, byte-mutated copies of them (truncated and corrupt frames), and
//! hand-built field lists with several values, odd text and absent fields.
//!
//! The same comparison runs under libFuzzer in `fuzz/fuzz_targets/filter_eval.rs`.

use oxishark_core::dissect::FieldPlan;
use oxishark_core::{Compat, Fields, Frame, read_capture};
use oxishark_filter::value::FieldType;
use oxishark_filter::{Filter, registry};
use std::collections::BTreeMap;

// Debug builds (`cargo test`) are ten times slower than release ones: sample less there.
const FRAMES_PER_FILE: usize = if cfg!(debug_assertions) { 100 } else { 400 };
const COMBOS: usize = if cfg!(debug_assertions) { 250 } else { 1500 };
const ATOM_STRIDE: usize = if cfg!(debug_assertions) { 3 } else { 1 };
/// How much rarer the frames are that a filter on a rare field, which they do not have, is tried on.
const OTHERS: usize = 4;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// The frame with this number and these bytes, for a filter.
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

/// The bytes of a frame and what they were dissected into.
struct Packet {
    data: Vec<u8>,
    fields: Fields,
}

fn corpus_files() -> Vec<std::path::PathBuf> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut out = Vec::new();
    for dir in [
        "corpus/synthetic",
        "corpus/loopback",
        "corpus/reasm",
        "corpus/reasm_edge",
        "corpus/generated",
        "web/examples",
    ] {
        let Ok(rd) = std::fs::read_dir(root.join(dir)) else {
            continue;
        };
        let mut v: Vec<_> = rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "pcap" || e == "pcapng"))
            .collect();
        v.sort();
        out.extend(v);
    }
    out
}

/// Dissected frames of the committed captures and of mutated copies of them.
fn frames(rng: &mut Rng) -> Vec<Packet> {
    let mut out = Vec::new();
    // Every field, and the bytes of protocols.
    let notes = oxishark_core::layers::LAYERS.iter().map(|(_, note)| *note);
    let plan = FieldPlan::all_but_unread([FieldPlan::new(notes), FieldPlan::default()]);
    for path in corpus_files() {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if bytes.len() > 4_000_000 {
            continue;
        }
        let mut inputs = vec![bytes.clone()];
        for k in 0..2 {
            let mut m = bytes.clone();
            for _ in 0..(10 + 40 * k) {
                let at = 24 + rng.below(m.len().saturating_sub(24).max(1));
                if let Some(b) = m.get_mut(at) {
                    *b = rng.next() as u8;
                }
            }
            inputs.push(m);
        }
        for input in inputs {
            let Ok(cap) = read_capture(&input) else {
                continue;
            };
            for fr in cap.frames.iter().take(FRAMES_PER_FILE) {
                let mut fields = Fields::default();
                plan.extract(fr, Compat::default(), &mut fields, false);
                let data = fr.data.to_vec();
                out.push(Packet { data, fields });
            }
        }
    }
    out
}

/// Which frames have a field, by its name.
struct Holders(BTreeMap<&'static str, Vec<usize>>);

impl Holders {
    fn new(frames: &[Packet]) -> Self {
        let mut all: BTreeMap<&'static str, Vec<usize>> = BTreeMap::new();
        for (i, f) in frames.iter().enumerate() {
            for (name, _) in &f.fields.0 {
                let e = all.entry(*name).or_default();
                if e.last() != Some(&i) {
                    e.push(i);
                }
            }
        }
        Self(all)
    }

    /// The frames to try filter `f` on, `n` in all. A filter on fields that few frames have gets each
    /// of those and a fixed sample of the others, any other filter every `ATOM_STRIDE`th frame.
    fn sample(&self, f: &Filter, n: usize) -> Vec<usize> {
        let needs = f.needs();
        let with: Vec<&[usize]> = needs
            .fields
            .iter()
            .map(|name| self.0.get(name).map_or(&[][..], Vec::as_slice))
            .collect();
        let count: usize = with.iter().map(|w| w.len()).sum();
        if needs.fields.is_empty() || !needs.protocols.is_empty() || count > n / 8 {
            return (0..n).step_by(ATOM_STRIDE).collect();
        }
        let mut out: Vec<usize> = with.concat();
        out.extend((0..n).step_by(ATOM_STRIDE * OTHERS));
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// Hand-built field lists: repeated names (ICMP errors), unparsable text, hex and decimal.
fn odd_frames(rng: &mut Rng) -> Vec<Packet> {
    let texts = [
        "0",
        "1",
        "64",
        "80",
        "0x0012",
        "0x8180",
        "0x",
        "-1",
        "10.0.0.1",
        "10.1.2.3",
        "::1",
        "fe80::1",
        "00:11:22:33:44:55",
        "ff:ff:ff:ff:ff:ff",
        "1.000000001",
        "a.example",
        "ABC",
        "",
        "5353",
        "5355",
        "53",
        "443",
        "1900",
        "99999999999999999999",
        "8:0035003500080000",
        "20:4500",
    ];
    let names: Vec<&'static str> = registry::fields()
        .iter()
        .flat_map(|d| {
            let mut deps = Vec::new();
            d.each_dependency(|n| deps.push(n));
            deps
        })
        .chain(oxishark_core::layers::LAYERS.iter().map(|(_, note)| *note))
        .collect();
    let mut out = vec![Packet {
        data: Vec::new(),
        fields: Fields::default(),
    }];
    for _ in 0..600 {
        let mut f = Fields::default();
        for _ in 0..rng.below(14) {
            f.0.push((
                names[rng.below(names.len())],
                texts[rng.below(texts.len())].to_owned(),
            ));
        }
        let data = (0..rng.below(80)).map(|_| rng.next() as u8).collect();
        out.push(Packet { data, fields: f });
    }
    out
}

/// Values per dissector field name seen in the frames.
fn pool(frames: &[Packet]) -> BTreeMap<&'static str, Vec<String>> {
    let mut pool: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for f in frames {
        let fields = f.fields.0.iter();
        for (n, v) in fields.filter(|(n, _)| !oxishark_core::layers::is_note(n)) {
            let e = pool.entry(*n).or_default();
            if e.len() < 6 && !e.contains(v) {
                e.push(v.clone());
            }
        }
    }
    pool
}

/// Filter atoms for every field and protocol with every operator the type takes.
#[allow(clippy::too_many_lines)]
fn atoms(pool: &BTreeMap<&'static str, Vec<String>>) -> Vec<String> {
    let mut out: Vec<String> = registry::PROTOCOLS
        .iter()
        .map(|p| (*p).to_owned())
        .collect();
    out.push(String::new());
    for (name, _) in oxishark_core::layers::LAYERS {
        out.extend(
            [
                "@ contains 00:01",
                "@ contains \"a\"",
                "@ matches \"^[a-m]\"",
                "@[0:2] == 00:11",
                "@[-1]",
                "len(@) > 20",
                "count(@) > 1",
                "all @ > 45:00",
                "@ in {00:00..08:00}",
            ]
            .map(|test| test.replace('@', name)),
        );
    }
    let all = registry::fields();
    for d in all {
        out.push(d.name.to_owned());
        out.push(format!("not {}", d.name));
        let mut deps = Vec::new();
        d.each_dependency(|n| deps.push(n));
        let values: Vec<String> = deps
            .iter()
            .flat_map(|n| pool.get(n).cloned().unwrap_or_default())
            .collect();
        let lits: Vec<String> = match d.ty {
            _ if d.has_no_value() => Vec::new(),
            FieldType::Str => values
                .iter()
                .take(3)
                .map(|v| format!("\"{}\"", v.replace(['\\', '"'], "")))
                .collect(),
            FieldType::Bytes => values
                .iter()
                .take(3)
                .filter(|v| v.len() < 40 && v.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(|v| format!("{v}:"))
                .chain(["00:00".to_owned()])
                .collect(),
            FieldType::Bool => vec!["1".into(), "0".into()],
            FieldType::Time => vec!["1.5".into(), "0".into()],
            FieldType::Ipv4 => values
                .iter()
                .take(3)
                .cloned()
                .chain(["10.0.0.0/8".to_owned(), "0.0.0.0/0".to_owned()])
                .collect(),
            FieldType::Ipv6 => values
                .iter()
                .take(3)
                .cloned()
                .chain(["fe80::/10".to_owned(), "::/0".to_owned()])
                .collect(),
            FieldType::Mac => values.iter().take(3).cloned().collect(),
            FieldType::Int8 => vec!["-127".into(), "-1".into(), "0".into(), "127".into()],
            FieldType::Double => values
                .iter()
                .take(3)
                .cloned()
                .chain(["0".to_owned(), "1.5".to_owned(), "6.4e1".to_owned()])
                .collect(),
            FieldType::Uint(_) => values
                .iter()
                .take(3)
                .filter_map(|v| {
                    v.strip_prefix("0x").map_or_else(
                        || v.parse::<u64>().ok(),
                        |h| u64::from_str_radix(h, 16).ok(),
                    )
                })
                .map(|v| v.to_string())
                .chain([
                    "0".to_owned(),
                    "1".to_owned(),
                    "80".to_owned(),
                    "0x12".to_owned(),
                ])
                .collect(),
        };
        for l in &lits {
            let ops: &[&str] = match d.ty {
                FieldType::Str => &["==", "!=", "===", "!==", ">", "<=", "eq", "ne", "contains"],
                FieldType::Bool => &["==", "!=", "==="],
                _ => &["==", "!=", "===", "!==", ">", ">=", "<", "<="],
            };
            for op in ops {
                out.push(format!("{} {op} {l}", d.name));
                out.push(format!("not ({} {op} {l})", d.name));
            }
            if matches!(d.ty, FieldType::Uint(_)) {
                out.push(format!("{} & {l} == {l}", d.name));
                out.push(format!("{} & {l}", d.name));
                out.push(format!("{} & 0x0f > 1", d.name));
            }
            if !matches!(d.ty, FieldType::Bool) {
                out.push(format!("{} in {{{l}}}", d.name));
            }
            if d.ty == FieldType::Str {
                out.push(format!("{} matches {l}", d.name));
                out.push(format!("{} matches \"^[a-z]\"", d.name));
            }
            if matches!(d.ty, FieldType::Mac) {
                out.push(format!("{} contains 00:11", d.name));
            }
        }
        // What the reference evaluator computes for every back end: a few of each field.
        if let Some(l) = lits.first() {
            if d.ty == FieldType::Str {
                out.push(format!("all {} contains {l}", d.name));
                out.push(format!("lower({}) == {l}", d.name));
                out.push(format!("upper({0}) != {0}", d.name));
            }
            if !matches!(d.ty, FieldType::Bool | FieldType::Time | FieldType::Int8) {
                out.push(format!("{} not in {{{l}}}", d.name));
                out.push(format!("all {} in {{{l}}}", d.name));
                out.push(format!("all {} > {l}", d.name));
            }
        }
        if matches!(d.ty, FieldType::Mac | FieldType::Bytes) {
            out.push(format!("{} matches r\"^\\x00\"", d.name));
            out.push(format!("{}[0:2] == 00:11", d.name));
        }
        out.push(format!("count({}) > 1", d.name));
        for test in [
            "vals({}) != \"Reserved\"",
            "{} matches \"^[a-m]\"",
            "{} contains \"e\"",
        ] {
            let named = test.replace("{}", d.name);
            if matches!(d.ty, FieldType::Uint(_) | FieldType::Bool) && Filter::parse(&named).is_ok()
            {
                out.push(named);
            }
        }
        // (all back ends leave calculations to the reference: a few fields are enough)
        if d.name.starts_with("tcp.") || d.name.starts_with("ip.") {
            out.push(format!("{0} - {0} / 2 >= 3", d.name));
            out.push(format!("-{0} + {0} < -1", d.name));
            out.push(format!("max({0}, {0} / 2, 7) != abs(-{0})", d.name));
            out.push(format!("string({}) matches \"[13579]$\"", d.name));
        }
        if matches!(
            d.ty,
            FieldType::Str | FieldType::Bytes | FieldType::Mac | FieldType::Ipv4 | FieldType::Ipv6
        ) {
            out.push(format!("len({}) > 6", d.name));
            out.push(format!("{}[1:3]", d.name));
            out.push(format!("{0}[-2:] == {0}[0:2]", d.name));
        }
        if let (Some(a), Some(b)) = (lits.first(), lits.get(1)) {
            if matches!(d.ty, FieldType::Uint(_)) {
                out.push(format!("{} in {{{a}, {b}, 0..5, 200..300}}", d.name));
                out.push(format!("{} in {{{a}..{b}}}", d.name));
                out.push(format!("{} in {{{b}, {a}, {b}}}", d.name));
            } else if !matches!(d.ty, FieldType::Bool | FieldType::Str) {
                out.push(format!("{} in {{{a}, {b}}}", d.name));
            }
        }
        // Two fields of the same type compared with each other.
        for e in all
            .iter()
            .filter(|e| e.ty == d.ty && e.name != d.name)
            .filter(|e| !d.has_no_value() && !e.has_no_value())
            .take(2)
        {
            for op in ["==", "!=", "!==", "<", ">="] {
                out.push(format!("{} {op} {}", d.name, e.name));
            }
        }
    }
    // Literal on the left, and the all-values forms on the multi-valued fields.
    for e in [
        "80 == tcp.port",
        "80 < tcp.srcport",
        "1 == 1",
        "ip.addr == 10.1.2.3",
        "ip.addr != 10.1.2.3",
        "ip.addr === 10.1.2.3",
        "ip.addr !== 10.1.2.3",
        "ip.addr == ip.src",
        "eth.addr == eth.src",
        "tcp.port in {80, 443, 8080}",
        "tcp.flags & 0x02 && tcp.flags & 0x10",
        "frame.number > 3",
        "frame.number in {1, 3, 5..9}",
        "frame.number == frame.len",
        "1 < ip.ttl <= 64",
        "ip.addr & 255.0.0.0 == 10.0.0.0",
        "ip.src & ip.dst == ip.dst",
        "tcp.dstport - tcp.srcport < 0",
        "tcp.dstport - tcp.srcport",
        "all tcp.port + udp.port > 100",
        "tcp.port % 2 == {ip.ttl - 1} % 2",
        "tcp.srcport !== -1",
        "ip.ttl in {-1 .. 64, ip.ttl * 2}",
        "frame.cap_len - ip.len == 14",
        "ip.ttl / {ip.ttl - 64} != 1",
        "eth.src[0] & 1",
        "tcp.srcport in {tcp.dstport, 1..ip.ttl}",
        "count(ip.addr) == count(tcp.port)",
        "len(upper(http.host[1:])) & 3 == 1",
        "http.referer contains http.host",
        "max(tcp.port) - min(tcp.port) > 1000",
        "max(ip.src, ip.dst, 10.0.0.0/8) == 10.0.0.1",
        "http.request.uri contains max(http.host, \"a\")",
        "max(frame.time_epoch, 5) > abs(-5)",
        "upper(hex(tcp.flags)) == \"0X0018\"",
        "ip_rfc1918(ip.addr) and not ip_multicast(ip.dst)",
        "ip_special_name(ip.src) != \"Private-Use\" or ip_special_mask(ipv6.src) & 1",
        "ip.proto == TCP",
        "ip.proto in {ICMP, UDP}",
        "dns.qry.type in {A, AAAA}",
        "arp.opcode != reserved",
        "ip.proto !== Unassigned",
        "ip.proto in {Unassigned, TCP}",
        "len(vals(eth.type)) > 4 and upper(vals(ip.proto)) != \"UDP\"",
        "tcp.flags.syn == \"Not set\" or dns.flags.response == \"Message is a query\"",
        "frame contains \"GET\"",
        "frame contains 00:00:00",
        "frame contains \"\"",
        "frame matches \"^\"",
        "frame matches r\"get.*http/1\\.[01]\"",
        "all frame matches \"[\\\\x80-\\\\xff]{2}\"",
        "frame[0:6] == eth.dst",
        "frame[-2:]",
        "frame[12:2] == 08:00 and frame > 01:02:03",
        "frame[6:6] contains eth.src[0:3]",
        "frame in {00:00..frame, 00:01}",
        "frame not in {00:01}",
        "len(frame) == frame.cap_len",
        "len(frame[14:]) > 40",
        "ip.src#1 == 10.0.0.1 or ip.src#2 in {10.0.0.0/8}",
        "count(ip.addr#[-1]) == 2",
        "all ip.addr#[1-2] != 10.0.0.1",
        "ip#1 contains 00:01 and not udp#2",
        "udp#[1:][0:2] == 00:35",
        "ip.version#2 == ip.version#1",
        "ipv6.opt.type#[-1] == 1",
        "max(tcp.port#1, udp.port#1) > 80",
        "frame#2 or frame#1 contains \"GET\"",
    ] {
        out.push(e.to_owned());
    }
    let before = out.len();
    out.retain(|e| Filter::parse(e).is_ok());
    // Only the few atoms that make no sense for a field (a range of text) may be refused.
    assert!(
        out.len() * 10 > before * 7,
        "{} of {before} atoms parse",
        out.len()
    );
    out
}

/// A random combination of atoms with `and`, `or`, `xor`, `not` and parentheses.
fn combo(atoms: &[String], rng: &mut Rng, depth: u32) -> String {
    let leaf = |rng: &mut Rng| format!("({})", atoms[rng.below(atoms.len())]);
    if depth == 0 || rng.below(4) == 0 {
        return leaf(rng);
    }
    match rng.below(5) {
        0 => format!("not ({})", combo(atoms, rng, depth - 1)),
        1 => format!(
            "({}) xor ({})",
            combo(atoms, rng, depth - 1),
            combo(atoms, rng, depth - 1)
        ),
        2 | 3 => format!(
            "({}) and ({})",
            combo(atoms, rng, depth - 1),
            combo(atoms, rng, depth - 1)
        ),
        _ => format!(
            "({}) or ({})",
            combo(atoms, rng, depth - 1),
            combo(atoms, rng, depth - 1)
        ),
    }
}

fn parse(expr: &str) -> Filter {
    Filter::parse(expr).unwrap_or_else(|e| panic!("{expr}: {e}"))
}

fn check(
    (expr, f): (&str, &Filter),
    frames: &[Packet],
    which: impl IntoIterator<Item = usize>,
) -> usize {
    let c = f.compile_closure();
    let mut passed = 0;
    for (i, fr) in which.into_iter().filter_map(|i| Some((i, frames.get(i)?))) {
        let n = i as u64 + 1;
        let (fr, bytes) = (&fr.fields, frame(n, &fr.data));
        let want = f.matches_reference(&bytes, fr);
        assert_eq!(
            f.matches_enum(&bytes, fr),
            want,
            "enum: frame {n} filter {expr}\n{fr:?}"
        );
        assert_eq!(
            f.matches(&bytes, fr),
            want,
            "matches: frame {n} filter {expr}\n{fr:?}"
        );
        assert_eq!(
            c.matches(&bytes, fr),
            want,
            "closure: frame {n} filter {expr}\n{fr:?}"
        );
        passed += usize::from(want);
    }
    passed
}

#[test]
fn optimized_evaluators_agree_with_the_reference() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut frames = frames(&mut rng);
    let real = frames.len();
    assert!(real > 100, "the committed corpus is missing");
    frames.extend(odd_frames(&mut rng));
    let atoms = atoms(&pool(&frames[..real]));
    assert!(atoms.len() > 500, "{} atoms", atoms.len());
    let holders = Holders::new(&frames);
    let mut true_somewhere = 0;
    for a in &atoms {
        let f = parse(a);
        let which = holders.sample(&f, frames.len());
        true_somewhere += usize::from(check((a, &f), &frames, which) > 0);
    }
    // The comparison is only worth something if many atoms pass on some frames and fail on others.
    assert!(
        true_somewhere * 3 > atoms.len(),
        "{true_somewhere} of {}",
        atoms.len()
    );
    for _ in 0..COMBOS {
        let e = combo(&atoms, &mut rng, 4);
        if let Ok(f) = Filter::parse(&e) {
            check((&e, &f), &frames, (0..frames.len()).step_by(3));
        }
    }
}

#[test]
fn reordering_and_folding_keep_the_answer() {
    let mut rng = Rng(7);
    let mut frames = frames(&mut rng);
    frames.truncate(600);
    frames.extend(odd_frames(&mut rng));
    for e in [
        "",
        "not not tcp",
        "tcp and not tcp",
        "tcp or not tcp",
        "(tcp and udp) or (ip and ip.ttl > 3)",
        "dns.qry.name matches \"^a\" and tcp.port == 80 and frame.number > 2",
        "not (tcp.port == 80 and not (udp or icmp))",
        "tcp xor tcp",
        "(tcp xor ip) xor (udp xor ip)",
        "ip.addr == 10.1.2.3 or ip.addr == 10.1.2.4 or tcp.port in {80, 443} or dns",
        "not (not (tcp and ip) and not udp)",
    ] {
        check((e, &parse(e)), &frames, 0..frames.len());
    }
}
