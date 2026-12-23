//! A `-T fields` column must not depend on which other columns are asked for: the dissection and
//! the conversation table render only the requested fields, and rows are laid out from an index.
//! Every column of a small selection equals the same column of the run that asks for all of them.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use oxishark_core::table::COLUMNS;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Aliases, flags computed from another field, and generated columns.
const MORE: &[&str] = &[
    "ip.addr",
    "ip.host",
    "ip.src_host",
    "ipv6.addr",
    "tcp.port",
    "udp.port",
    "eth.addr",
    "eth.src_resolved",
    "tcp.flags.syn",
    "ip.flags.df",
    "dns.flags.response",
    "frame.time_relative",
];

fn captures() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus");
    let mut files: Vec<_> = ["synthetic", "loopback", "tls_reasm"]
        .iter()
        .flat_map(|dir| std::fs::read_dir(root.join(dir)).unwrap())
        .map(|entry| entry.unwrap().path())
        .filter(|p| {
            matches!(
                p.extension().and_then(|e| e.to_str()),
                Some("pcap" | "pcapng")
            )
        })
        .collect();
    files.sort();
    files
}

fn rows(file: &Path, compat: &str, options: &[&str], columns: &[&str]) -> Vec<Vec<String>> {
    let mut c = Command::new(env!("CARGO_BIN_EXE_oxishark"));
    c.env("OXISHARK_COMPAT", compat).arg("-r").arg(file);
    c.args(options).args(["-T", "fields"]);
    for name in columns {
        c.args(["-e", name]);
    }
    let out = c.output().unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| line.split('\t').map(str::to_owned).collect())
        .collect()
}

#[test]
fn a_column_does_not_depend_on_the_others() {
    const STEP: usize = 41;
    let all: Vec<&str> = COLUMNS.iter().chain(MORE).copied().collect();
    let modes: [&[&str]; 3] = [
        &[],
        &["-o", "tcp.desegment_tcp_streams:FALSE"],
        &["-o", "ip.defragment:TRUE", "-Y", "tcp or udp or icmp"],
    ];
    let mut filled = 0;
    for (n, file) in captures().iter().enumerate() {
        for (m, options) in modes.iter().enumerate() {
            let compat = ["4.2", "4.4", "4.6"][(n + m) % 3];
            let whole = rows(file, compat, options, &all);
            for start in (0..STEP).skip((n + m) % 8).step_by(8) {
                let picked: Vec<usize> = (start..all.len()).step_by(STEP).collect();
                let names: Vec<&str> = picked.iter().map(|&i| all[i]).collect();
                let some = rows(file, compat, options, &names);
                assert_eq!(some.len(), whole.len());
                for (few, full) in some.iter().zip(&whole) {
                    for (cell, &i) in few.iter().zip(&picked) {
                        assert_eq!(cell, &full[i], "{} {} {options:?}", file.display(), all[i]);
                        filled += usize::from(!cell.is_empty());
                    }
                }
            }
        }
    }
    assert!(filled > 10_000, "{filled}");
}

/// A protocol column is shown from the protocol's fields, which nobody asked for by name.
#[test]
fn a_protocol_column_works_alone() {
    let igmp = {
        let mut ip = vec![0x45, 0, 0, 28, 0, 1, 0, 0, 1, 2, 0, 0, 10, 0, 0, 1];
        ip.extend([224, 0, 0, 1, 0x11, 0x64, 0xee, 0x9b, 0, 0, 0, 0]);
        let mut frame = vec![1, 0, 0x5e, 0, 0, 1, 2, 0, 0, 0, 0, 1, 8, 0];
        frame.extend(ip);
        frame
    };
    let mut pcap = Vec::new();
    for word in [0xa1b2_c3d4_u32, 0x0004_0002, 0, 0, 65535, 1] {
        pcap.extend(word.to_le_bytes());
    }
    let len = u32::try_from(igmp.len()).unwrap();
    for word in [1, 0, len, len] {
        pcap.extend(word.to_le_bytes());
    }
    pcap.extend(igmp);
    let file = std::env::temp_dir().join(format!("oxishark-igmp-{}.pcap", std::process::id()));
    std::fs::write(&file, pcap).unwrap();
    let alone = rows(&file, "4.2", &[], &["igmp"]);
    let with_flows = rows(&file, "4.2", &[], &["igmp", "tcp.seq"]);
    std::fs::remove_file(&file).unwrap();
    assert_eq!(alone, [["igmp"]]);
    assert_eq!(with_flows, [["igmp", ""]]);
}
