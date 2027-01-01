//! Helpers shared by the `cli_*` integration tests.

#![allow(dead_code, unreachable_pub)]

use std::io::Write;
use std::process::{Command, Stdio};

/// Ethernet + IPv4 + UDP frame, wrapped in a classic little-endian pcap with two copies.
pub fn sample_pcap() -> Vec<u8> {
    let mut frame = vec![
        0xaa, 0xbb, 0xcc, 0, 0, 2, 0xaa, 0xbb, 0xcc, 0, 0, 1, 0x08, 0x00,
    ];
    frame.extend([
        0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ]);
    frame.extend([0x04, 0xd2, 0x00, 0x35, 0, 8, 0, 0]);
    let mut p = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    p.extend([0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    for i in 0u8..2 {
        p.extend([i + 1, 0, 0, 0, 0, 0, 0, 0]);
        let len = u32::try_from(frame.len()).unwrap().to_le_bytes();
        p.extend(len);
        p.extend(len);
        p.extend(&frame);
    }
    p
}

/// Runs oxishark imitating tshark 4.2.2 (what most of these tests describe).
pub fn run(args: &[&str], stdin: &[u8]) -> (Option<i32>, String, String) {
    run_as("4.2", args, stdin)
}

/// Runs oxishark imitating the given tshark release (`OXISHARK_COMPAT`).
pub fn run_as(compat: &str, args: &[&str], stdin: &[u8]) -> (Option<i32>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .env("OXISHARK_COMPAT", compat)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = child.stdin.take().unwrap();
    let out = std::thread::scope(|scope| {
        // (beside the reading: a long input can have a long output before its end)
        scope.spawn(move || {
            // The child may exit before reading everything (bad arguments): ignore a broken pipe.
            let _ = pipe.write_all(stdin);
        });
        child.wait_with_output().unwrap()
    });
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}
