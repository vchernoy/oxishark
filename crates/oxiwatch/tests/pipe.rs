//! Input that arrives on a pipe.

use std::io::Write;
use std::process::{Command, Stdio};

/// `oxishark` reads the magic of plain pcap on a pipe as plain pcap, as tshark does. `oxiwatch` has
/// no tshark to follow: a Red Hat 6.1 capture gives the same log as from a file (#761).
#[test]
fn a_red_hat_capture_is_recognised_on_a_pipe() {
    let mut data = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    data.extend([0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];
    frame.extend([0x45, 0, 0, 32, 0, 1, 0, 0, 64, 17, 0, 0]);
    frame.extend([
        10, 0, 0, 1, 10, 0, 0, 2, 0x9c, 0x40, 0x27, 0x0f, 0, 12, 0, 0,
    ]);
    frame.extend(b"data");
    for sec in 1..=4 {
        data.extend([sec, 0, 0, 0, 0, 0, 0, 0, 46, 0, 0, 0, 46, 0, 0, 0]);
        data.extend([0; 8]);
        data.extend(&frame);
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxiwatch"))
        .args(["-r", "-", "--stdout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("oxiwatch starts");
    let mut input = child.stdin.take().expect("stdin");
    input.write_all(&data).expect("write");
    drop(input);
    let result = child.wait_with_output().expect("output");
    assert!(result.status.success());
    let log = String::from_utf8_lossy(&result.stdout);
    let rows: Vec<_> = log.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(rows.len(), 1, "{log}");
    assert!(
        rows[0].contains("10.0.0.1\t40000\t10.0.0.2\t9999\tudp"),
        "{log}"
    );
}
