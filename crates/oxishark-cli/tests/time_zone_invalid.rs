//! A `TZ` that names no zone is not an error: the time is UTC, as with tshark, and the letters at
//! the start are the name of the zone (observed with tshark 4.2.2, which prints the name; from
//! 4.6 the time has only the offset). `TZ=` (empty) is `Universal` with tshark 4.2.2, and `UTC`
//! here: the name does not fit in the zone type.

#![allow(clippy::unwrap_used)]

use std::io::Write as _;
use std::process::{Command, Stdio};

fn time(zone: &str, compat: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .env("TZ", zone)
        .env("OXISHARK_COMPAT", compat)
        .args(["-n", "-r"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../web/examples/small.pcap"
        ))
        .args(["-c", "1", "-T", "fields", "-e", "frame.time"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{zone}: {out:?}");
    assert_eq!(out.stderr, b"", "{zone}");
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn a_tz_that_names_no_zone_is_utc_with_the_letters_as_its_name() {
    for (zone, name) in [
        ("Foo/Bar", "Foo"),
        ("garbage", "garbage"),
        ("posix/Europe/Paris", "posix"),
        (":Foo", "Foo"),
        ("Foo 3", "Foo"),
        (":", "UTC"),
        ("/nonexistent", ""),
        ("12foo", ""),
        ("A", ""),
    ] {
        assert_eq!(
            time(zone, "4.2"),
            format!("Nov 14, 2023 22:13:20.000000000 {name}\n"),
            "{zone}"
        );
        assert_eq!(
            time(zone, "4.6"),
            "2023-11-14T22:13:20.000000000+0000\n",
            "{zone}"
        );
    }
}

#[test]
fn a_tz_that_names_no_zone_keeps_its_offset() {
    for zone in ["foo5bar", "foo5bar4"] {
        assert_eq!(
            time(zone, "4.2"),
            "Nov 14, 2023 17:13:20.000000000 foo\n".replace("foo", &zone[..3]),
            "{zone}"
        );
        assert_eq!(
            time(zone, "4.6"),
            "2023-11-14T17:13:20.000000000-0500\n",
            "{zone}"
        );
    }
}

/// The dates of summer time are those of the United States when `TZ` gives none: a zone like
/// `EST5EDT` may have no file (`foo5bar` never has one).
#[test]
fn summer_time_without_dates_is_that_of_the_united_states() {
    let time = |zone: &str, seconds: u32| {
        let mut capture = Vec::new();
        for word in [0xa1b2_c3d4_u32, 0x0004_0002, 0, 0, 65535, 101] {
            capture.extend(word.to_le_bytes());
        }
        for word in [seconds, 0, 1, 1] {
            capture.extend(word.to_le_bytes());
        }
        capture.push(0);
        let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
            .env("TZ", zone)
            .env("OXISHARK_COMPAT", "4.2")
            .args(["-nr", "-", "-T", "fields", "-e", "frame.time"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&capture).unwrap();
        let out = child.wait_with_output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    for (zone, seconds, want) in [
        (
            "foo5bar",
            1_710_053_999,
            "Mar 10, 2024 01:59:59.000000000 foo\n",
        ),
        (
            "foo5bar",
            1_710_054_000,
            "Mar 10, 2024 03:00:00.000000000 bar\n",
        ),
        (
            ":foo5bar",
            1_730_613_599,
            "Nov  3, 2024 01:59:59.000000000 bar\n",
        ),
        (
            "foo5bar",
            1_730_613_600,
            "Nov  3, 2024 01:00:00.000000000 foo\n",
        ),
        (
            "foo5bar4:30",
            1_720_000_000,
            "Jul  3, 2024 05:16:40.000000000 bar\n",
        ),
        (
            "foo-5bar",
            1_720_000_000,
            "Jul  3, 2024 15:46:40.000000000 bar\n",
        ),
    ] {
        assert_eq!(time(zone, seconds), want, "{zone} {seconds}");
    }
}
