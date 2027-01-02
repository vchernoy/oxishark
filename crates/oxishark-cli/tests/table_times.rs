//! The times of `-z io,stat` and `-z conv` as `-t` asks for them (#1507). The tables are what
//! tshark 4.2.2 and 4.6.10 print for the same capture with `TZ=EST5EDT`; `tools/oracle/table_times.py`
//! compares many more.

#![allow(clippy::unwrap_used)]

use std::io::Write as _;
use std::process::{Command, Stdio};

/// At 22:13:20.9, 22:13:21.1 and 22:13:23.0 UTC.
const TIMES: [(u32, u32); 3] = [
    (1_700_000_000, 900_000),
    (1_700_000_001, 100_000),
    (1_700_000_003, 0),
];

/// Packets of 28 bytes at these seconds and microseconds.
fn capture(times: &[(u32, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    for word in [0xa1b2_c3d4_u32, 0x0004_0002, 0, 0, 65535, 101] {
        out.extend(word.to_le_bytes());
    }
    for &(seconds, micros) in times {
        for word in [seconds, micros, 28, 28] {
            out.extend(word.to_le_bytes());
        }
        out.extend([0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0]);
        out.extend([10, 0, 0, 1, 10, 0, 0, 2]);
        out.extend([3, 232, 3, 233, 0, 8, 0, 0]);
    }
    out
}

/// Status, output and messages of `-nqr - -t <mode> -z <table>`.
fn run(release: &str, mode: &str, table: &str) -> (Option<i32>, String, String) {
    run_at(&TIMES, release, mode, table)
}

fn run_at(
    times: &[(u32, u32)],
    release: &str,
    mode: &str,
    table: &str,
) -> (Option<i32>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .env("OXISHARK_COMPAT", release)
        .env("TZ", "EST5EDT")
        .args(["-nqr", "-", "-t", mode, "-z", table])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // (bad arguments end it before it reads)
    let _ = child.stdin.take().unwrap().write_all(&capture(times));
    let out = child.wait_with_output().unwrap();
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

/// The lines of a table from the one with the numbers of its columns on.
fn rows(release: &str, mode: &str, table: &str) -> Vec<String> {
    let (code, out, err) = run(release, mode, table);
    assert_eq!(code, Some(0), "{err}");
    let lines = out.lines().skip_while(|line| !line.contains("|1  "));
    lines.map(str::to_owned).collect()
}

#[test]
fn the_intervals_have_dates() {
    assert_eq!(
        rows("4.2.2", "ad", "io,stat,1"),
        [
            "|                     |1               |",
            "| Date and time       | Frames | Bytes |",
            "|--------------------------------------|",
            "| 2023-11-14 17:13:20 |      2 |    56 |",
            "| 2023-11-14 17:13:21 |      0 |     0 |",
            "| 2023-11-14 17:13:22 |      1 |    28 |",
            "========================================",
        ]
    );
    assert_eq!(
        rows("4.6.10", "ud", "io,stat,0.5"),
        [
            "|                        |1               |",
            "| Date and time          | Frames | Bytes |",
            "|-----------------------------------------|",
            "| 2023-11-14 22:13:20.9Z |      2 |    56 |",
            "| 2023-11-14 22:13:21.4Z |      0 |     0 |",
            "| 2023-11-14 22:13:21.9Z |      0 |     0 |",
            "| 2023-11-14 22:13:22.4Z |      0 |     0 |",
            "| 2023-11-14 22:13:22.9Z |      1 |    28 |",
            "===========================================",
        ]
    );
    let day = rows("4.6.10", "adoy", "io,stat,0");
    assert_eq!(day[3], "| 2023/318 17:13:20.900    |      3 |    84 |");
}

#[test]
fn the_intervals_have_times_of_day() {
    let local = rows("4.6.10", "a", "io,stat,0");
    assert_eq!(local[1], "| Time           | Frames | Bytes |");
    assert_eq!(local[3], "| 17:13:20.900   |      3 |    84 |");
    // (the letter goes past the column)
    let utc = rows("4.6.10", "u", "io,stat,2");
    assert_eq!(utc[0], "|          |1               |");
    assert_eq!(utc[3], "| 22:13:20Z |      2 |    56 |");
    // Releases before 4.6 forget the heading of this one.
    let old = rows("4.2.2", "u", "io,stat,2");
    assert_eq!(old[0], "|          |1               | | Frames | Bytes |");
    assert_eq!(old[2], "| 22:13:20 |      2 |    56 |");
}

/// Before 4.6 the seconds count from the first packet of a column, and from 1970 without one.
#[test]
fn a_column_without_packets_has_no_start() {
    let none = rows("4.2.2", "ud", "io,stat,2,tcp");
    assert!(none[3].starts_with("| 1970-01-01 00:00:00 |      0 |"));
    let late = rows("4.2.2", "ud", "io,stat,2,frame.number==2");
    assert!(late[3].starts_with("| 2023-11-14 22:13:21 |      1 |"));
    // (4.6 prints a time that was never set; here it is the one of the interval)
    let new = rows("4.6.10", "ud", "io,stat,2,tcp");
    assert!(new[3].starts_with("| 2023-11-14 22:13:20Z  |      0 |"));
}

#[test]
fn the_start_of_a_conversation_is_absolute() {
    let table = |mode, table| {
        let (code, out, err) = run("4.6.10", mode, table);
        assert_eq!(code, Some(0), "{err}");
        let lines: Vec<_> = out.lines().skip(3).take(3).collect();
        let end = |line: &str| line.split("| |").last().unwrap().trim_start().to_owned();
        let row = lines[2]
            .split_once("3 84 bytes        3 84 bytes ")
            .unwrap()
            .1;
        [end(lines[0]), end(lines[1]), row.to_owned()]
    };
    assert_eq!(
        table("ad", "conv,ip"),
        [
            "Total     | Absolute Date  |   Duration   |",
            "Frames  Size  |     Start      |              |",
            "  2023-11-14 17:13:20         2.1000",
        ]
    );
    assert_eq!(
        table("u", "conv,udp"),
        [
            "Total     | Absolute Time  |   Duration   |",
            "Frames  Size  |      Start     |              |",
            "  22:13:20         2.1000",
        ]
    );
    assert_eq!(
        table("e", "conv,ip"),
        [
            "Total     |       Relative       |   Duration   |",
            "Frames  Bytes |         Start        |              |",
            "  1700000000.900000095         2.1000",
        ]
    );
    for mode in ["d", "dd"] {
        assert_eq!(table(mode, "conv,ip"), table("r", "conv,ip"), "{mode}");
    }
}

#[test]
fn a_table_of_intervals_refuses_other_times() {
    for mode in ["d", "dd", "e"] {
        let (code, out, err) = run("4.6.10", mode, "io,stat,1");
        assert_eq!((code, out.as_str()), (Some(1), ""), "{mode}");
        let want = "invalid -t operand. io,stat only supports -t <r|a|ad|adoy|u|ud|udoy>\n";
        assert!(err.ends_with(want), "{err}");
    }
    // The tables without times take every one.
    let plain = run("4.6.10", "r", "endpoints,ip");
    assert_eq!(run("4.6.10", "ad", "endpoints,ip"), plain);
    assert_eq!(plain.0, Some(0));
}

/// A duration that rounds up to one more digit, with and without `-t`.
#[test]
fn the_width_follows_the_seconds_before_rounding() {
    let lines = |last, release, mode, table| {
        let (code, out, err) = run_at(&[(0, 0), last], release, mode, table);
        assert_eq!(code, Some(0), "{err}");
        let lines: Vec<_> = out.lines().skip(4).take(2).map(str::to_owned).collect();
        lines
    };
    assert_eq!(
        lines((9, 996_000), "4.4.19", "r", "io,stat,0.5"),
        [
            "| Duration: 10.0 secs           |",
            "| Interval: 0.5 secs           |",
        ]
    );
    assert_eq!(
        lines((9, 996_000), "4.4.19", "ad", "io,stat,0.5"),
        [
            "| Duration: 10.0 secs                  |",
            "| Interval: 0.5 secs                  |",
        ]
    );
    assert_eq!(
        lines((999, 950_000), "4.6.10", "r", "io,stat,0"),
        [
            "| Duration: 1000.0 secs           |",
            "| Interval: 999.9 secs            |",
        ]
    );
}
