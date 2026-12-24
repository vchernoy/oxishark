//! The HTTP object export never panics: every capture of the repository, and the HTTP ones with
//! bytes changed at random (a fixed seed), go through `HttpObjects` frame by frame.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cast_possible_truncation
)]

use oxishark_core::objects::{HttpObjects, names::Names};
use oxishark_core::{Compat, read_capture};
use std::path::Path;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

fn captures() -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for dir in [
        "web/examples",
        "corpus/synthetic",
        "corpus/loopback",
        "crates/oxishark-cli/tests/data",
    ] {
        for entry in std::fs::read_dir(Path::new(ROOT).join(dir)).unwrap() {
            let path = entry.unwrap().path();
            if path
                .extension()
                .is_some_and(|e| e == "pcap" || e == "pcapng")
            {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

fn export(data: &[u8], compat: Compat) -> usize {
    let Ok(cap) = read_capture(data) else {
        return 0;
    };
    let mut objects = HttpObjects::with_limit(compat, 1 << 20);
    let mut names = Names::new();
    let mut count = 0;
    for fr in &cap.frames {
        objects.frame(fr);
        while let Some(o) = objects.pop() {
            let name = names.unique(&o.name, |_| false).name;
            assert!(oxishark_core::objects::names::is_safe(&name));
            count += 1;
        }
    }
    count
}

#[test]
fn repository_captures() {
    let mut total = 0;
    for path in captures() {
        let data = std::fs::read(&path).unwrap();
        for compat in [Compat::V42, Compat::V46] {
            total += export(&data, compat);
        }
    }
    assert!(total > 300, "{total}");
}

#[test]
fn changed_bytes() {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for name in [
        "web/examples/varied.pcap",
        "web/examples/httppipe.pcap",
        "crates/oxishark-cli/tests/data/http_objects.pcap",
    ] {
        let data = std::fs::read(Path::new(ROOT).join(name)).unwrap();
        for _ in 0..20 {
            let mut copy = data.clone();
            // Keep the file header; change a few bytes of the packets.
            for _ in 0..(copy.len() / 200) {
                let at = 24 + (next() as usize) % (copy.len() - 24);
                copy[at] = next() as u8;
            }
            export(&copy, Compat::V42);
        }
    }
}
