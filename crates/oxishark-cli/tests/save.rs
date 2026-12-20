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
    let mut child = cli()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("pipe")
        .write_all(&data)
        .expect("input");
    let result = child.wait_with_output().expect("child");
    assert!(result.status.success());
    (data, result.stdout)
}

#[test]
fn binary_stdout_truncates_nanoseconds_and_keeps_wire_length() {
    let (mut data, output) = convert(&["-r-", "-Fpcap", "-w-", "-c1"]);
    data.splice(..2, [0xd4, 0xc3]);
    data.splice(28..32, 123_456_u32.to_le_bytes());
    assert_eq!(output, data);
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
