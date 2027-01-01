//! `-T pdml`: the `value` of the `timestamp` in `geninfo` is a signed 32-bit number of seconds
//! with tshark 4.0.17, 4.2.2, 4.4.19 and 4.6.10: negative from 2038-01-19 03:14:08 UTC on (#1428).

#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::process::{Command, Stdio};

fn values(times: &[u32]) -> Vec<String> {
    let mut pcap = Vec::new();
    for word in [0xa1b2_c3d4_u32, 0x0004_0002, 0, 0, 65535, 1] {
        pcap.extend_from_slice(&word.to_le_bytes());
    }
    for &time in times {
        for word in [time, 5, 1, 1] {
            pcap.extend_from_slice(&word.to_le_bytes());
        }
        pcap.push(0);
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .env("TZ", "UTC")
        .args(["-n", "-r-", "-T", "pdml", "-e", "frame.number"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&pcap).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .filter(|line| line.contains("name=\"timestamp\""))
        .map(|line| {
            let (_, rest) = line
                .split_once("showname=\"Captured Time\" value=\"")
                .unwrap();
            rest.split('"').next().unwrap().to_owned()
        })
        .collect()
}

#[test]
fn the_seconds_are_a_signed_32_bit_number() {
    assert_eq!(
        values(&[1_700_000_000, 2_147_483_647, 2_147_483_648, 4_294_967_295]),
        [
            "1700000000.000005000",
            "2147483647.000005000",
            "-2147483648.000005000",
            "-1.000005000"
        ]
    );
}
