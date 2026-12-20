#![allow(clippy::print_stdout, clippy::cast_precision_loss, clippy::panic)]
//! Benchmark of the display filter evaluators (issue #35): the reference tree walk, the optimized
//! `enum` evaluator and the closure evaluator, on frames dissected once.
//!
//! `cargo run --release -p oxishark-filter --example filter_bench -- <capture> [frames, default 4096] [repeats, default 200]`
//!
//! Prints a Markdown table: nanoseconds per frame (best of the repeats; the dissection is not
//! included, and a few thousand frames keep the working set in cache, as in the CLI where the
//! frame was dissected an instant before) and the number of frames that pass; all three evaluators must pass
//! the same number or the run stops.

use oxishark_core::{Compat, Fields, dissect::dissect_as, read_capture};
use oxishark_filter::Filter;
use std::time::Instant;

const FILTERS: &[&str] = &[
    "tcp",
    "ip.src == 10.1.2.3",
    "tcp.port == 80",
    "tcp.dstport in {80, 443, 8080}",
    "ip.ttl > 60 and tcp.flags.syn == 1",
    "ip.addr == 192.168.0.0/16 and udp.dstport == 53",
    "frame.len > 1000 or arp",
    "tcp.flags & 0x02 and not ip.dst == 10.0.0.0/8",
    "dns.qry.name contains \"example\"",
    "dns.qry.name matches \"^[a-c].*\\\\.com$\"",
    "http.host contains \"x\" or tcp.port == 22 or udp.port == 5353",
    "eth.src == 00:11:22:33:44:55",
    "ip.proto == 6 and ip.ttl >= 64 and tcp.srcport > 1024 and tcp.dstport < 1024 and frame.len < 200",
];

fn best_ms(repeats: usize, mut run: impl FnMut() -> usize) -> (f64, usize) {
    let mut best = f64::MAX;
    let mut n = 0;
    for _ in 0..repeats {
        let t = Instant::now();
        n = run();
        best = best.min(t.elapsed().as_secs_f64() * 1e9);
    }
    (best, n)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().unwrap_or_else(|| {
        panic!("usage: filter_bench <capture> [frames, default 4096] [repeats, default 200]")
    });
    let max: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(4096);
    let repeats: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(200);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let cap = read_capture(&bytes).unwrap_or_else(|e| panic!("{path}: {e:?}"));
    let frames: Vec<Fields> = cap
        .frames
        .iter()
        .take(max)
        .map(|f| dissect_as(f, Compat::default()))
        .collect();
    println!("{path}: {} frames", frames.len());
    println!(
        "| filter | pass | reference ns/frame | enum ns/frame | closures ns/frame | enum speedup | closures speedup |"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|");
    let mut totals = [0.0f64; 3];
    let per = frames.len().max(1) as f64;
    for src in FILTERS {
        let f = Filter::parse(src).unwrap_or_else(|e| panic!("{src}: {e}"));
        let c = f.compile_closure();
        let count = |m: &dyn Fn(u64, &Fields) -> bool| {
            frames
                .iter()
                .enumerate()
                .filter(|(i, fr)| m(*i as u64 + 1, fr))
                .count()
        };
        let (r, nr) = best_ms(repeats, || count(&|n, fr| f.matches_reference(n, fr)));
        let (e, ne) = best_ms(repeats, || count(&|n, fr| f.matches_enum(n, fr)));
        let (cl, nc) = best_ms(repeats, || count(&|n, fr| c.matches(n, fr)));
        assert!(nr == ne && nr == nc, "{src}: {nr} {ne} {nc}");
        let (r, e, cl) = (r / per, e / per, cl / per);
        totals[0] += r;
        totals[1] += e;
        totals[2] += cl;
        println!(
            "| `{src}` | {nr} | {r:.0} | {e:.0} | {cl:.0} | {:.1}x | {:.1}x |",
            r / e,
            r / cl
        );
    }
    println!(
        "| total | | {:.0} | {:.0} | {:.0} | {:.1}x | {:.1}x |",
        totals[0],
        totals[1],
        totals[2],
        totals[0] / totals[1],
        totals[0] / totals[2]
    );
}
