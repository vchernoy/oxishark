//! Live and streaming behaviour: line buffering, flush options, SIGUSR1 and the statistics file.
//! Split from the former `cli.rs`; the expected values are fixed by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{run, sample_pcap};
use std::io::Write;
use std::process::{Command, Stdio};

/// Sends the capture to a child that keeps stdin open, and waits for `expected` frame numbers to
/// arrive on stdout before closing it. The bound is generous: it is only there to end a hang.
fn live_frames(flags: &[&str], pcap: &[u8], expected: usize) -> Vec<String> {
    use std::io::{BufRead, BufReader};
    use std::sync::mpsc;
    use std::time::Duration;

    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .args(["-nQ", "-r", "-", "-T", "fields", "-e", "frame.number"])
        .args(flags)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let output = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(output).lines() {
            if tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    input.write_all(pcap).unwrap();
    input.flush().unwrap();
    let lines: Vec<String> = (0..expected)
        .filter_map(|_| rx.recv_timeout(Duration::from_secs(10)).ok())
        .collect();
    drop(input);
    let status = child.wait().unwrap();
    reader.join().unwrap();
    assert!(status.success());
    lines
}

/// A child reading stdin that stays open, with its stderr lines delivered on a channel.
fn live_child(flags: &[&str]) -> (std::process::Child, std::sync::mpsc::Receiver<String>) {
    use std::io::{BufRead, BufReader};
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .args(["-n", "-r", "-", "-T", "fields", "-e", "frame.number", "-l"])
        .args(flags)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let errors = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(errors).lines() {
            if tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    (child, rx)
}

#[test]
fn line_buffered_output_arrives_before_stdin_closes() {
    use std::io::{BufRead, BufReader};
    use std::sync::mpsc;
    use std::time::Duration;

    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .args(["-nlQ", "-r", "-", "-T", "fields", "-e", "frame.number"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let output = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(output).lines() {
            tx.send(line.unwrap()).unwrap();
        }
    });
    input.write_all(&sample_pcap()).unwrap();
    let lines = [1, 2].map(|_| rx.recv_timeout(Duration::from_secs(5)));
    drop(input);
    assert!(child.wait().unwrap().success());
    reader.join().unwrap();
    assert_eq!(lines, [Ok("1".to_owned()), Ok("2".to_owned())]);
}

#[test]
fn a_lone_packet_is_flushed_after_the_interval() {
    // Only the capture header and the first packet: the input then goes quiet.
    let pcap = sample_pcap();
    let first = &pcap[..24 + 16 + 42];
    for flags in [
        &["--flush-interval", "0.05"][..],
        &["--flush-interval=50ms"],
        &[],
    ] {
        assert_eq!(live_frames(flags, first, 1), ["1"], "{flags:?}");
    }
}

#[test]
fn flush_lines_writes_out_a_full_window_while_the_input_stays_open() {
    // The interval is an hour: only the line count can flush the first two packets.
    let flags = ["--flush-lines", "2", "--flush-interval", "3600"];
    assert_eq!(live_frames(&flags, &sample_pcap(), 2), ["1", "2"]);
}

#[test]
fn flush_options_reject_bad_values() {
    for args in [
        &["--flush-lines", "0"][..],
        &["--flush-lines=x"],
        &["--flush-lines"],
        &["--flush-interval", "0"],
        &["--flush-interval=-1"],
        &["--flush-interval", "fast"],
        &["--flush-interval"],
    ] {
        let mut all = vec!["-r", "-"];
        all.extend(args);
        let (code, out, err) = run(&all, &sample_pcap());
        assert_eq!(code, Some(1), "{args:?}: {err}");
        assert_eq!(out, "");
        assert!(err.contains("flush-"), "{args:?}: {err}");
    }
}

#[cfg(unix)]
#[test]
fn sigusr1_prints_a_snapshot_and_the_run_continues() {
    use std::time::Duration;
    let (mut child, errors) = live_child(&[]);
    let mut input = child.stdin.take().unwrap();
    input.write_all(&sample_pcap()).unwrap();
    input.flush().unwrap();
    // The snapshot handler is installed before the first frame is printed: wait for the frames,
    // as a SIGUSR1 sent earlier would kill the process.
    let mut frames = std::io::BufReader::new(child.stdout.take().unwrap());
    for _ in 0..2 {
        let mut line = String::new();
        std::io::BufRead::read_line(&mut frames, &mut line).unwrap();
        assert_ne!(line, "");
    }
    // Signal repeatedly until both frames are counted: the child may not have read them yet.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let line = loop {
        assert!(
            std::time::Instant::now() < deadline,
            "no snapshot with both frames"
        );
        let status = Command::new("kill")
            .args(["-USR1", &child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        let Ok(line) = errors.recv_timeout(Duration::from_secs(2)) else {
            continue;
        };
        if line.contains("2 frames read (84 bytes), 2 shown") {
            break line;
        }
    };
    assert!(line.starts_with("oxishark: statistics:"), "{line}");
    // Still running: closing the input ends it normally.
    assert!(child.try_wait().unwrap().is_none());
    drop(input);
    assert!(child.wait().unwrap().success());
}

#[test]
fn stats_file_gets_a_final_json_line() {
    let path = std::env::temp_dir().join(format!("oxishark-stats-final-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let file = path.to_str().unwrap();
    for _ in 0..2 {
        let (code, out, err) = run(&["-nQ", "-r", "-", "--stats-file", file], &sample_pcap());
        assert_eq!(code, Some(0), "{err}");
        assert_eq!((out.as_str(), err.as_str()), ("", ""));
    }
    let text = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    // The file is appended to: one final record per run.
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    for line in lines {
        assert!(line.starts_with("{\"time\":"), "{line}");
        assert!(line.contains("\"reason\":\"final\""), "{line}");
        assert!(
            line.contains("\"frames_read\":2,\"bytes_read\":84,"),
            "{line}"
        );
    }
}

#[test]
fn stats_interval_writes_snapshots_while_the_input_stays_open() {
    use std::time::Duration;
    let path = std::env::temp_dir().join(format!("oxishark-stats-tick-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let (mut child, errors) = live_child(&[
        "--stats-interval",
        "0.05",
        "--stats-file",
        path.to_str().unwrap(),
    ]);
    let mut input = child.stdin.take().unwrap();
    input.write_all(&sample_pcap()).unwrap();
    input.flush().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        if text
            .lines()
            .any(|l| l.contains("\"reason\":\"interval\"") && l.contains("\"frames_read\":2,"))
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no interval snapshot: {text}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(input);
    assert!(child.wait().unwrap().success());
    // With a file, nothing goes to stderr.
    assert!(errors.try_recv().is_err());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn stats_options_reject_bad_values() {
    for args in [
        &["--stats-interval", "0"][..],
        &["--stats-interval=soon"],
        &["--stats-interval"],
        &["--stats-file="],
        &["--stats-file"],
    ] {
        let mut all = vec!["-r", "-"];
        all.extend(args);
        let (code, out, err) = run(&all, &sample_pcap());
        assert_eq!(code, Some(1), "{args:?}: {err}");
        assert_eq!(out, "");
        assert!(err.contains("stats-"), "{args:?}: {err}");
    }
}

#[test]
fn stats_file_dash_is_refused_without_creating_a_file() {
    let dir = std::env::temp_dir().join(format!("oxishark-stats-dash-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .current_dir(&dir)
        .args(["-r", "-", "-q", "--stats-file", "-"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not supported yet"));
    assert!(!dir.join("-").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}
