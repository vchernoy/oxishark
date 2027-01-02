//! Lazy dissection of `-Y` (issue #35): the frames are decided on a dissection that keeps only
//! the fields the filter reads, so every output must equal the one of `--reference` (the plain
//! full dissection and tree walk), for every kind of filter and of output.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;

const FILTERS: &[&str] = &[
    "tcp",
    "udp",
    "ip",
    "ipv6",
    "arp",
    "icmp",
    "icmpv6",
    "eth",
    "dns",
    "mdns",
    "llmnr",
    "http",
    "ssdp",
    "frame",
    "not tcp",
    "tcp or udp",
    "tcp and not http",
    "tcp.port == 80",
    "tcp.port in {80 443 8080}",
    "udp.port == 53 and dns",
    "udp[2:2] == 00:35 or tcp[13] & 2",
    "tcp contains \"HTTP\" and len(tcp) >= 20",
    "ip matches \"example\" or count(ip) > 1",
    "tcp.payload contains \"GET\" or udp.payload",
    "ip.src#1 == 127.0.0.1 or ip.ttl#2 or ipv6.src#[-1]",
    "udp#1[2:2] == 00:35 or tcp.port#[1-2] == 80 or not eth#1",
    "dns contains \"example\" or dhcp contains 35:01:01",
    "len(ntp) == 48 or count(dhcpv6) > 0 or mdns[2] or llmnr[2]",
    "dns.flags.response == 1",
    "dns.qry.name contains \"example\"",
    "http.request.method == \"GET\"",
    "http.host contains \"local\"",
    "http.response.code == 404",
    "ip.addr == 10.0.0.0/8",
    "ip.src == 127.0.0.1 or ip.dst == 127.0.0.1",
    "ip.ttl > 60 and frame.len < 200",
    "eth.src contains aa:bb",
    "frame.number > 3 and frame.number < 20",
    "frame.number % 2 == 0",
    "frame.len >= 100 xor tcp",
    "tcp.stream == 0",
    "tcp.stream >= 1 and tcp.flags.syn == 1",
    "tcp.analysis.flags",
    "tcp.analysis.retransmission or tcp.analysis.out_of_order",
    "tcp.len > 0 and not tcp.analysis.flags",
    "tcp.seq > 1000",
    "tcp.flags & 0x02",
    "tcp.segment",
    "tcp.reassembled.length > 0",
    "ipv6.addr == ::1",
    "icmp.type == 8",
    "arp.opcode == 1",
    "udp.dstport == 53 or udp.srcport == 53",
    "ip.flags.mf == 1 or ip.frag_offset > 0",
    "frame.time_epoch > 1000000000",
    "_ws.short",
    "_ws.malformed",
    "tls",
    "tls.handshake.type == 11",
    "x509ce.dNSName contains \"example\"",
];

/// Output arguments: a few columns, none that the filter reads, and every kind of format.
const OUTPUTS: &[&[&str]] = &[
    &["-T", "fields", "-e", "frame.number"],
    &[
        "-T",
        "fields",
        "-e",
        "frame.number",
        "-e",
        "ip.src",
        "-e",
        "tcp.dstport",
        "-e",
        "http.host",
    ],
    &[
        "-T",
        "fields",
        "-e",
        "tcp.stream",
        "-e",
        "dns.qry.name",
        "-e",
        "ip.dst",
    ],
    &["-T", "json"],
    &["-T", "jsonraw"],
    &["-x"],
];

fn captures() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus");
    let mut out = Vec::new();
    for dir in ["synthetic", "loopback"] {
        let mut files: Vec<_> = std::fs::read_dir(root.join(dir))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                matches!(
                    p.extension().and_then(|e| e.to_str()),
                    Some("pcap" | "pcapng")
                )
            })
            .collect();
        files.sort();
        out.extend(files);
    }
    out
}

fn run(args: &[&str], file: &Path, filter: &str, reference: bool) -> (Option<i32>, Vec<u8>) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_oxishark"));
    c.env("OXISHARK_COMPAT", "4.2")
        .arg("-r")
        .arg(file)
        .args(["-Y", filter]);
    if reference {
        c.arg("--reference");
    }
    let out = c.args(args).output().unwrap();
    (out.status.code(), out.stdout)
}

#[test]
fn malformed_includes_wrong_versions_on_an_ipv6_link() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/synthetic");
    let args = ["-T", "fields", "-e", "frame.number"];
    for (name, frames) in [
        ("rawip_229.pcap", 4..=7),
        ("rawip_229_malformed.pcap", 1..=36),
    ] {
        let want: Vec<u32> = frames.collect();
        for reference in [false, true] {
            let file = root.join(name);
            let (code, out) = run(&args, &file, "_ws.malformed", reference);
            assert_eq!(code, Some(0));
            let text = String::from_utf8(out).unwrap();
            let got: Vec<u32> = text.lines().map(|line| line.parse().unwrap()).collect();
            assert_eq!(got, want, "{name} reference={reference}");
        }
    }
}

#[test]
fn lazy_dissection_equals_reference() {
    let files = captures();
    assert_ne!(files.len(), 0);
    // Nearly all of the time goes to the programs that are started: as many at once as there are
    // processors.
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let checked: usize = std::thread::scope(|scope| {
        let runs: Vec<_> = (0..threads)
            .map(|k| files.iter().skip(k).step_by(threads))
            .map(|part| scope.spawn(move || part.map(|file| compare(file)).sum::<usize>()))
            .collect();
        runs.into_iter()
            .map(|run| run.join().expect("no difference"))
            .sum()
    });
    assert!(checked > 1000, "{checked}");
}

/// Compares every filter and output on one capture.
fn compare(file: &Path) -> usize {
    let mut checked = 0;
    for filter in FILTERS {
        for (i, args) in OUTPUTS.iter().enumerate() {
            // The structured and hex outputs are the same code path for every filter: run
            // them on every file but only for some of the filters.
            if i >= 3 && filter.len() % 3 != 0 {
                continue;
            }
            let lazy = run(args, file, filter, false);
            let full = run(args, file, filter, true);
            assert_eq!(lazy, full, "{} -Y '{filter}' {args:?}", file.display());
            checked += 1;
        }
    }
    checked
}
