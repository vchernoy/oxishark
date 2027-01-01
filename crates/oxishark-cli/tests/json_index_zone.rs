//! The date in `_index` of `-T json` and `-T ek` is the date of the packet in the zone of the
//! machine, as with tshark 4.2.2 (and, by the issue, 4.0.17, 4.4.19 and 4.6.10), #1427.

#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::process::{Command, Stdio};

/// A classic pcap with a frame at each time (seconds since 1970).
fn pcap(times: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    for word in [0xa1b2_c3d4_u32, 0x0004_0002, 0, 0, 65535, 1] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    for &time in times {
        for word in [time, 0, 1, 1] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.push(0);
    }
    out
}

fn indexes(zone: &str, format: &str, extra: &[&str], times: &[u32]) -> Vec<String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .env("TZ", zone)
        .env("OXISHARK_COMPAT", "4.2")
        .args(["-n", "-r-", "-T", format, "-e", "frame.number"])
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&pcap(times)).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| line.split("packets-").nth(1))
        .map(|rest| rest[..10].to_owned())
        .collect()
}

/// 2023-11-15 04:00:00 UTC: 23:00 the day before in New York.
const NIGHT: u32 = 1_700_020_800;
/// 2023-07-01 22:30:00 UTC and 2023-12-01 22:30:00 UTC.
const SUMMER_AND_WINTER: [u32; 2] = [1_688_250_600, 1_701_469_800];

#[test]
fn the_date_is_local() {
    for format in ["json", "ek"] {
        for (zone, day) in [
            ("UTC", "2023-11-15"),
            ("America/New_York", "2023-11-14"),
            ("Asia/Tokyo", "2023-11-15"),
            ("Asia/Kolkata", "2023-11-15"),
        ] {
            assert_eq!(
                indexes(zone, format, &[], &[NIGHT]),
                [day],
                "{zone} {format}"
            );
        }
    }
}

#[test]
fn the_offset_follows_daylight_saving_time() {
    for format in ["json", "ek"] {
        assert_eq!(
            indexes("Europe/Paris", format, &[], &SUMMER_AND_WINTER),
            ["2023-07-02", "2023-12-01"],
            "{format}"
        );
        assert_eq!(
            indexes("America/New_York", format, &[], &SUMMER_AND_WINTER),
            ["2023-07-01", "2023-12-01"],
            "{format}"
        );
    }
}

#[test]
fn a_fixed_index_offset_replaces_the_zone() {
    assert_eq!(
        indexes(
            "America/New_York",
            "json",
            &["--index-offset", "+09:00"],
            &[NIGHT]
        ),
        ["2023-11-15"]
    );
    assert_eq!(
        indexes("Asia/Tokyo", "ek", &["--index-offset", "-03:30"], &[NIGHT]),
        ["2023-11-15"]
    );
    assert_eq!(
        indexes(
            "Asia/Tokyo",
            "json",
            &["--index-offset", "-05:00"],
            &[NIGHT]
        ),
        ["2023-11-14"]
    );
}
