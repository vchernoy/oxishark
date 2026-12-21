//! Classic capture output keeps original bytes and cannot overwrite an input.
#![allow(clippy::expect_used)]

use std::io::Write;
use std::process::{Command, Stdio};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_oxishark"))
}

fn convert(args: &[&str]) -> (Vec<u8>, Vec<u8>) {
    let mut data = vec![0x4d, 0x3c, 0xb2, 0xa1, 2, 0, 4, 0];
    for word in [0u32, 0, 65535, 1, 20, 123_456_789, 3, 80] {
        data.extend(word.to_le_bytes());
    }
    data.extend([1, 2, 3]);
    let result = pipe(args, &data);
    assert!(result.status.success());
    (data, result.stdout)
}

fn pipe(args: &[&str], data: &[u8]) -> std::process::Output {
    let mut child = cli()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("pipe")
        .write_all(data)
        .expect("input");
    child.wait_with_output().expect("child")
}

#[test]
fn convert_ethernet_sections_to_classic() {
    let (mut expected, ng) = convert(&["-r-", "-w-"]);
    expected.splice(16..20, 262_144u32.to_le_bytes());
    let args = ["-r-", "-Fnsecpcap", "-w-"];
    let result = pipe(&args, &ng);
    assert!(result.status.success());
    assert_eq!(result.stdout, expected);
    let mut other = ng.clone();
    // The second section declares LINKTYPE_RAW instead of Ethernet.
    other.splice(36..38, 101u16.to_le_bytes());
    let result = pipe(&args, &[ng, other].concat());
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("link type changed"));
}

#[test]
fn binary_stdout_truncates_nanoseconds_and_keeps_wire_length() {
    let (mut data, output) = convert(&["-r-", "-Fpcap", "-w-", "-c1"]);
    data.splice(..2, [0xd4, 0xc3]);
    data.splice(28..32, 123_456_u32.to_le_bytes());
    assert_eq!(output, data);
}

#[test]
fn snoop_truncates_nanoseconds_and_pads_outside_packet_data() {
    let (_, output) = convert(&["-r-", "-Fsnoop", "-w-"]);
    let mut expected = b"snoop\0\0\0".to_vec();
    for word in [2u32, 4, 80, 3, 28, 0, 20, 123_456] {
        expected.extend(word.to_be_bytes());
    }
    expected.extend([1, 2, 3, 0]);
    assert_eq!(output, expected);
    let parsed = oxishark_core::read_capture(&output).expect("snoop");
    let frame = parsed.frames.first().expect("one packet");
    assert_eq!(frame.data, [1, 2, 3]);
    assert_eq!(frame.orig_len, 80);
    assert_eq!(frame.ts_nsec, 123_456_000);
}

#[test]
fn snoop_from_pcapng_checks_ethernet_and_retains_the_first_packet() {
    let args = ["-r-", "-Fsnoop", "-w-"];
    let (_, ng) = convert(&["-r-", "-w-"]);
    let (_, expected) = convert(&args);
    let result = pipe(&args, &ng);
    assert!(result.status.success());
    assert_eq!(result.stdout, expected);

    let mut raw = ng.clone();
    raw.splice(36..38, 101u16.to_le_bytes());
    let result = pipe(&args, &raw);
    assert_eq!(result.status.code(), Some(2));
    assert_eq!(result.stdout, b"");
    let result = pipe(&args, &[ng, raw].concat());
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("link type changed"));
}

#[test]
fn snoop_rejects_non_ethernet_before_writing() {
    let input =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/synthetic/ppp.pcap");
    let result = cli()
        .arg("-r")
        .arg(input)
        .args(["-Fsnoop", "-w-"])
        .output()
        .expect("run");
    assert_eq!(result.status.code(), Some(2));
    assert_eq!(result.stdout, b"");
    assert!(String::from_utf8_lossy(&result.stderr).contains("snoop requires Ethernet"));
}

#[test]
fn existing_destination_is_untouched() {
    let path = std::env::temp_dir().join(format!("oxishark-save-{}.pcap", std::process::id()));
    let header = [
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0,
    ];
    std::fs::File::create_new(&path)
        .expect("new fixture")
        .write_all(&header)
        .expect("header");
    let result = cli()
        .arg("-r")
        .arg(&path)
        .args(["-F", "pcap", "-w"])
        .arg(&path)
        .output()
        .expect("run");
    let bytes = std::fs::read(&path).expect("original");
    std::fs::remove_file(path).expect("fixture");
    assert!(!result.status.success());
    assert_eq!(bytes, header);
}

#[test]
fn default_pcapng_preserves_nanoseconds() {
    let (_, output) = convert(&["-r-", "-w-"]);
    assert!(output.starts_with(&[10, 13, 13, 10]));
    let capture = oxishark_core::read_capture(&output).expect("pcapng");
    assert!(capture.warning.is_none());
    let frame = capture.frames.first().expect("one frame");
    assert_eq!(
        (frame.ts_sec, frame.ts_nsec, frame.orig_len),
        (20, 123_456_789, 80)
    );
    assert_eq!(frame.data, &[1, 2, 3]);
}

#[test]
fn section_comments_are_ordered_and_padded() {
    let (_, output) = convert(&[
        "-r-",
        "-w-",
        "--capture-comment",
        "one",
        "--capture-comment=",
        "--capture-comment=é",
    ]);
    assert_eq!(output.get(4..8), Some(48_u32.to_le_bytes().as_slice()));
    assert_eq!(
        output.get(24..44),
        Some(b"\x01\0\x03\0one\0\x01\0\x02\0\xc3\xa9\0\0\0\0\0\0".as_slice())
    );
    let capture = oxishark_core::read_capture(&output).expect("pcapng with comments");
    assert_eq!(capture.frames.len(), 1);
    assert!(capture.warning.is_none());
}

#[test]
fn comments_require_pcapng_output() {
    for args in [
        &["-r-", "-q", "--capture-comment", "one"][..],
        &["-r-", "-w-", "-Fpcap", "--capture-comment", "one"],
    ] {
        let output = cli().args(args).output().expect("run");
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(output.stdout, b"");
    }
}

#[test]
fn reject_mixed_binary_and_text_stdout() {
    let out = cli()
        .args(["-r-", "-P", "-Tfields", "-eframe.number", "-w-"])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(out.stdout, b"");
}

fn closed_field_pipe(truncated: bool, version: &str, expected: i32) {
    let path = std::env::temp_dir().join(format!(
        "oxishark-pipe-{}-{truncated}-{version}.pcap",
        std::process::id()
    ));
    let mut child = cli()
        .env("OXISHARK_COMPAT", version)
        .stderr(Stdio::piped())
        .args([
            "-r-",
            "-Pl",
            "-Tfields",
            "-eframe.number",
            "-Fnsecpcap",
            "-w",
        ])
        .arg(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    drop(child.stdout.take());
    let (mut data, _) = convert(&["-r-", "-Fnsecpcap", "-w-"]);
    data.extend_from_within(24..);
    let mut input = data.clone();
    if truncated {
        input.extend_from_slice(&[1, 2, 3]);
    }
    child
        .stdin
        .take()
        .expect("input")
        .write_all(&input)
        .expect("send");
    let output = child.wait_with_output().expect("finish");
    let bytes = std::fs::read(&path).expect("saved");
    std::fs::remove_file(path).expect("cleanup");
    assert_eq!(bytes, data);
    assert_eq!(output.status.code(), Some(expected));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).contains("cut short"),
        truncated
    );
}

#[test]
fn closed_field_pipe_keeps_saving_and_reports_truncation() {
    closed_field_pipe(false, "4.6.10", 0);
    closed_field_pipe(true, "4.6.10", 14);
    closed_field_pipe(true, "4.2.2", 2);
}
