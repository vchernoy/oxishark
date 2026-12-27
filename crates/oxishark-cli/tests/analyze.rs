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
    assert!(report(&out)["protocols"]["http"].as_u64().unwrap() > 0);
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
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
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
