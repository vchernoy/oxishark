//! A run that dropped analysis state says so on the standard error and, with `--ox-strict`, exits
//! with status 20; the standard output stays the same (#962, #799). `docs/samples/tcp_eviction.pcap`
//! has two TCP conversations A, B, A: with room for one, B pushes A out and A pushes B out.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::process::{Command, Output, Stdio};

const SAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/samples/tcp_eviction.pcap"
);
fn run(room: &str, extra: &[&str], fields: &[&str], input: Option<&[u8]>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_oxishark"));
    command.env("OXISHARK_MAX_FLOWS", room);
    command.env("OXISHARK_COMPAT", "4.6");
    command.args(extra);
    command.args(["-r", if input.is_some() { "-" } else { SAMPLE }]);
    command.args(["-T", "fields", "-e", "frame.number", "-e", "tcp.stream"]);
    for f in fields {
        command.args(["-e", f]);
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(bytes) = input {
        command.stdin(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let bytes = bytes.to_vec();
        let writer = std::thread::spawn(move || stdin.write_all(&bytes));
        let out = child.wait_with_output().unwrap();
        writer.join().unwrap().unwrap();
        return out;
    }
    command.output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

const HOST: [&str; 1] = ["http.host"];

#[test]
fn lost_tcp_history_is_reported_once_and_stdout_does_not_change() {
    let plain = run("1", &[], &HOST, None);
    let strict = run("1", &["--ox-strict"], &HOST, None);
    assert_eq!(plain.stdout, strict.stdout);
    assert_eq!(plain.status.code(), Some(0));
    let message = text(&plain.stderr);
    assert_eq!(message.lines().count(), 1, "{message}");
    assert!(message.contains("forgot 2 TCP conversations"), "{message}");
    assert!(message.contains("OXISHARK_MAX_FLOWS"), "{message}");
    assert!(message.contains("tcp.stream"), "{message}");
    // Frame 8 lost its host and became stream 2.
    let rows: Vec<String> = text(&plain.stdout).lines().map(str::to_owned).collect();
    assert_eq!(rows[7], "8\t2\t");
}

#[test]
fn strict_mode_exits_20_and_keeps_the_streamed_output() {
    let out = run("1", &["--ox-strict"], &HOST, None);
    assert_eq!(out.status.code(), Some(20));
    assert_eq!(text(&out.stdout).lines().count(), 10);
}

#[test]
fn it_works_the_same_through_a_pipe() {
    let bytes = std::fs::read(SAMPLE).unwrap();
    let plain = run("1", &[], &HOST, Some(&bytes));
    let strict = run("1", &["--ox-strict"], &HOST, Some(&bytes));
    assert_eq!(plain.status.code(), Some(0));
    assert_eq!(strict.status.code(), Some(20));
    assert_eq!(plain.stdout, strict.stdout);
    assert!(text(&strict.stderr).contains("forgot 2 TCP conversations"));
}

#[test]
fn with_room_the_run_is_quiet_and_has_the_right_host() {
    for room in ["2", "0"] {
        let out = run(room, &["--ox-strict"], &HOST, None);
        assert_eq!(out.status.code(), Some(0), "room {room}");
        assert_eq!(text(&out.stderr), "", "room {room}");
        let rows: Vec<String> = text(&out.stdout).lines().map(str::to_owned).collect();
        assert_eq!(rows[7], "8\t0\ta.example", "room {room}");
    }
}

#[test]
fn a_packet_local_query_loses_nothing() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_oxishark"));
    let out = command
        .env("OXISHARK_MAX_FLOWS", "1")
        .args([
            "--ox-strict",
            "-r",
            SAMPLE,
            "-T",
            "fields",
            "-e",
            "frame.number",
            "-e",
            "tcp.flags",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(text(&out.stderr), "");
}

#[test]
fn a_truncated_capture_keeps_its_own_status_next_to_the_warning() {
    let bytes = std::fs::read(SAMPLE).unwrap();
    let cut = &bytes[..bytes.len() - 5];
    let plain = run("1", &[], &HOST, Some(cut));
    let strict = run("1", &["--ox-strict"], &HOST, Some(cut));
    // 14 is the status of tshark 4.6 for a capture cut short; strict mode does not replace it.
    assert_eq!(plain.status.code(), Some(14));
    assert_eq!(strict.status.code(), Some(14));
    let message = text(&strict.stderr);
    assert!(message.contains("cut short"), "{message}");
    assert!(message.contains("forgot"), "{message}");
}

#[test]
fn quiet_mode_silences_the_warning_but_not_the_status() {
    let out = run("1", &["-Q", "--ox-strict"], &HOST, None);
    assert_eq!(text(&out.stderr), "");
    assert_eq!(out.status.code(), Some(20));
}

#[test]
fn the_summary_counts_each_kind() {
    let summary = |file: &str, room: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
            .env("OXISHARK_MAX_FLOWS", room)
            .args(["summary", file])
            .output()
            .unwrap();
        text(&out.stdout)
    };
    let tcp = summary(SAMPLE, "1");
    assert!(tcp.contains(r#""flow_evictions":2,"lost_state":{"tcp_conversations":2,"pending_pings":0,"pending_dns":0,"udp_conversations":0}"#), "{tcp}");
    let dns = format!(
        "{}/../../corpus/synthetic/dns_match.pcap",
        env!("CARGO_MANIFEST_DIR")
    );
    assert!(summary(&dns, "1").contains(r#""pending_dns":82"#));
    assert!(summary(&dns, "0").contains(r#""pending_dns":0"#));
}

#[test]
fn a_closed_pipe_keeps_its_status_in_strict_mode() {
    // Enough rows that the reader of the pipe is gone before the output ends.
    let sample = std::fs::read(SAMPLE).unwrap();
    let mut big = sample[..24].to_vec();
    for _ in 0..20_000 {
        big.extend_from_slice(&sample[24..]);
    }
    let status = |extra: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oxishark"));
        command
            .env("OXISHARK_MAX_FLOWS", "1")
            .args(extra)
            .args([
                "-r",
                "-",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "tcp.stream",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = command.spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let data = big.clone();
        let writer = std::thread::spawn(move || stdin.write_all(&data));
        // The reader goes away without reading.
        drop(child.stdout.take());
        let code = child.wait().unwrap().code();
        let _ = writer.join();
        code
    };
    assert_eq!(status(&[]), status(&["--ox-strict"]));
    assert_ne!(status(&["--ox-strict"]), Some(20));
}
