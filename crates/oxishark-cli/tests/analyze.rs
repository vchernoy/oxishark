//! Native end-to-end contract for whole-capture analysis.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]
use serde_json::{Value, json};
use std::{
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../web/examples")
            .join(name),
    )
    .unwrap()
}
fn pipe(bytes: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .env("OXISHARK_COMPAT", "4.6.10")
        .env_remove("OXISHARK_MAX_FLOWS")
        .args(["analyze", "-", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    child.wait_with_output().unwrap()
}
fn report(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap()
}
fn group<'a>(v: &'a Value, id: &str) -> &'a Value {
    v["problems"]["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == id)
        .unwrap()
}

#[test]
fn exact_example_overview_and_problems() {
    let out = pipe(&fixture("nxdomain.pcap"));
    assert!(out.status.success(), "{out:?}");
    let v = report(&out);
    assert_eq!(v["kind"], "analyze");
    assert_eq!(v["capture"]["frames"], 16);
    // Exact same fixture as the Web Overview test.
    assert_eq!(v["capture"]["captured_bytes"], "1662");
    assert_eq!(v["capture"]["timed_frames"], 16);
    assert_eq!(v["capture"]["span_ns"], "7117000000");
    assert_eq!(v["capture"]["duration_status"], "complete");
    assert_eq!(v["protocols"]["dns"], 16);
    assert_eq!(v["connections"]["status"], "complete");
    assert_eq!(v["connections"]["connections"], 8);
    assert_eq!(v["connections"]["tcp_connections"], 0);
    assert_eq!(v["connections"]["failed_attempts"], 0);
    assert_eq!(v["notices"]["count"], Value::Null);
    assert_eq!(group(&v, "nxdomain")["frames"], json!([4, 8, 16]));
    assert_eq!(group(&v, "servfail")["frames"], json!([10]));
    let out = pipe(&fixture("retransmission.pcap"));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        group(&report(&out), "retransmission")["frames"],
        json!([14, 19])
    );
    let out = pipe(&fixture("reassembly.pcap"));
    assert!(out.status.success(), "{out:?}");
    let v = report(&out);
    assert_eq!(v["protocols"]["http"], 4);
    assert_eq!(v["protocols"]["tcp"], 28);
    assert_eq!(v["connections"]["tcp_connections"], 1);
}

/// Malformed frames have one count, that of their Problems group (#1353), and the object is a line.
#[test]
fn marks_are_not_protocols() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/synthetic/tls_messages.pcap");
    let bytes = std::fs::read(path).unwrap();
    let out = pipe(&bytes);
    assert!(out.status.success(), "{out:?}");
    let v = report(&out);
    assert_eq!(group(&v, "malformed")["count"], 3);
    let protocols = v["protocols"].as_object().unwrap();
    assert!(protocols.contains_key("tls"));
    assert!(protocols.keys().all(|name| !name.starts_with("_ws.")));
    assert_eq!(String::from_utf8(out.stdout).unwrap().lines().count(), 1);
}

#[test]
fn partial_empty_gzip_and_representative_cap() {
    let bytes = fixture("nxdomain.pcap");
    let mut many = bytes[..24].to_vec();
    for _ in 0..200 {
        many.extend_from_slice(&bytes[24..]);
    }
    let out = pipe(&many);
    assert!(out.status.success(), "{out:?}");
    let v = report(&out);
    assert_eq!(v["capture"]["frames"], 3200);
    let g = group(&v, "nxdomain");
    assert_eq!(g["count"], 600);
    assert_eq!(g["frames"].as_array().unwrap().len(), 5);
    assert_eq!(g["omitted_frames"], 595);
    assert!(out.stdout.len() < 32 * 1024);
    let mut gzip = oxishark_core::compress::Encoder::gzip(Vec::new());
    gzip.write_all(&many).unwrap();
    let gz = pipe(&gzip.finish().unwrap());
    assert!(gz.status.success(), "{gz:?}");
    assert_eq!(report(&gz), v);
    let partial = pipe(&bytes[..bytes.len() - 3]);
    assert_eq!(partial.status.code(), Some(14), "{partial:?}");
    let p = report(&partial);
    assert_eq!(p["capture"]["read_status"], "partial");
    assert_eq!(p["analysis_complete"], false);
    assert_eq!(p["connections"]["connections"], Value::Null);
    assert_eq!(p["capture"]["duration_status"], "partial");
    let empty = pipe(&bytes[..24]);
    assert!(empty.status.success(), "{empty:?}");
    let e = report(&empty);
    assert_eq!(e["capture"]["frames"], 0);
    assert_eq!(e["capture"]["span_ns"], Value::Null);
    assert_eq!(e["connections"]["connections"], 0);
}

/// Connections are counted to the end of a long capture, not to its first 100,000 frames or 64 MiB
/// (#1419).
#[test]
fn a_long_capture_has_connection_counts() {
    let bytes = fixture("portscan.pcap");
    let (header, records) = bytes.split_at(24);
    let mut frames = 0u32;
    let mut at = 0;
    while at < records.len() {
        let length: [u8; 4] = records[at + 8..at + 12].try_into().unwrap();
        at += 16 + u32::from_le_bytes(length) as usize;
        frames += 1;
    }
    let short = report(&pipe(&bytes));
    let copies = 100_000 / frames + 1;
    let mut long = header.to_vec();
    for day in 0..copies {
        // Each copy a day later, so that its connections are new ones.
        let mut copy = records.to_vec();
        let mut at = 0;
        while at < copy.len() {
            let field = |i: usize| u32::from_le_bytes(copy[at + i..at + i + 4].try_into().unwrap());
            let (seconds, length) = (field(0), field(8) as usize);
            let moved = seconds % 86_400 + day * 86_400;
            copy[at..at + 4].copy_from_slice(&moved.to_le_bytes());
            at += 16 + length;
        }
        long.extend_from_slice(&copy);
    }
    let out = pipe(&long);
    assert!(out.status.success(), "{out:?}");
    let long = report(&out);
    assert!(long["capture"]["frames"].as_u64().unwrap() > 100_000);
    assert_eq!(long["analysis_complete"], true);
    assert_eq!(long["connections"]["status"], "complete");
    for count in ["connections", "tcp_connections", "failed_attempts"] {
        let one = short["connections"][count].as_u64().unwrap();
        assert!(one > 0);
        assert_eq!(
            long["connections"][count].as_u64().unwrap(),
            one * u64::from(copies),
            "{count}"
        );
    }
}

/// A flood of connections that stay open does not take the memory for all of them.
#[test]
fn too_many_open_connections_are_not_counted() {
    let mut frame = vec![0; 54];
    frame[12..15].copy_from_slice(&[8, 0, 0x45]);
    frame[16..18].copy_from_slice(&40u16.to_be_bytes());
    frame[22..24].copy_from_slice(&[64, 6]);
    frame[34..38].copy_from_slice(&[0x9c, 0x40, 0, 80]);
    frame[46..48].copy_from_slice(&[0x50, 2]);
    let mut capture = fixture("portscan.pcap");
    capture.truncate(24);
    for (connections, status) in [(100_000u32, "complete"), (100_001, "unavailable")] {
        let mut bytes = capture.clone();
        for address in 0..connections {
            for word in [1_700_000_000, 0, 54, 54] {
                bytes.extend_from_slice(&u32::to_le_bytes(word));
            }
            frame[26..30].copy_from_slice(&(0x0a00_0000 + address).to_be_bytes());
            bytes.extend_from_slice(&frame);
        }
        let v = report(&pipe(&bytes));
        assert_eq!(v["capture"]["frames"], connections);
        assert_eq!(v["connections"]["status"], status);
        if status == "complete" {
            assert_eq!(v["connections"]["failed_attempts"], connections);
        } else {
            assert_eq!(v["connections"]["reason"], "too many open connections");
            assert_eq!(v["connections"]["connections"], Value::Null);
        }
    }
}

#[test]
fn text_has_a_readable_duration() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/examples/nxdomain.pcap");
    let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .args(["analyze", path.to_str().unwrap()])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("\nObserved duration: 7.117 s\n"), "{text}");
}

#[test]
fn incomplete_state_and_invalid_arguments_are_explicit() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/samples/tcp_eviction.pcap");
    let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .env("OXISHARK_COMPAT", "4.6.10")
        .env("OXISHARK_MAX_FLOWS", "1")
        .args(["analyze", path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let v = report(&out);
    assert_eq!(v["capture"]["read_status"], "complete");
    assert_eq!(v["analysis_complete"], false);
    assert!(
        v["problems"]["lost_state"]["tcp_conversations"]
            .as_u64()
            .unwrap()
            > 0
    );
    // The connections are counted without that state.
    let whole = report(&pipe(&std::fs::read(&path).unwrap()));
    assert_eq!(whole["analysis_complete"], true);
    assert_eq!(v["connections"]["status"], "complete");
    assert_eq!(v["connections"], whole["connections"]);
    for sub in ["analyze", "problems"] {
        let strict = Command::new(env!("CARGO_BIN_EXE_oxishark"))
            .env("OXISHARK_COMPAT", "4.6.10")
            .env("OXISHARK_MAX_FLOWS", "1")
            .args([sub, path.to_str().unwrap(), "--json", "--ox-strict"])
            .output()
            .unwrap();
        assert_eq!(strict.status.code(), Some(20), "{strict:?}");
        assert_eq!(report(&strict)["analysis_complete"], false);
        assert!(String::from_utf8_lossy(&strict.stderr).contains("--ox-strict"));
        let mut partial = std::fs::read(&path).unwrap();
        partial.truncate(partial.len() - 3);
        let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
            .env("OXISHARK_COMPAT", "4.6.10")
            .env("OXISHARK_MAX_FLOWS", "1")
            .args([sub, "-", "--json", "--ox-strict"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&partial).unwrap();
        let cut = child.wait_with_output().unwrap();
        assert_eq!(cut.status.code(), Some(14), "{cut:?}");
        assert_eq!(report(&cut)["analysis_complete"], false);
    }
    for flags in [
        &["-Y", "tcp"][..],
        &["-Y", ""][..],
        &["--group", "nxdomain"][..],
        &["--json", "--json"][..],
        &["extra.pcap"][..],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
            .args(["analyze", "missing.pcap"])
            .args(flags)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert_eq!(out.stdout, [] as [u8; 0]);
        assert!(String::from_utf8_lossy(&out.stderr).contains("analyze needs one capture file"));
    }
}
