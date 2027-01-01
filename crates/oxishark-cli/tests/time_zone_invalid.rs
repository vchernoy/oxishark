//! A `TZ` that names no zone is not an error: the time is UTC, as with tshark, and the letters at
//! the start are the name of the zone (observed with tshark 4.2.2, which prints the name; from
//! 4.6 the time has only the offset). `TZ=` (empty) is `Universal` with tshark 4.2.2, and `UTC`
//! here: the name does not fit in the zone type.

#![allow(clippy::unwrap_used)]

use std::process::Command;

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
