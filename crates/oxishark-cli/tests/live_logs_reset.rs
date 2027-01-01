//! A live capture that did not begin leaves the logs of an earlier run alone (#979): the program
//! that plays `dumpcap` fails, so the run ends before its first frame and `--ox-log` must not
//! replace the log files that are in the directory already.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

const MESSAGE: &str = "Capturing on 'x'\noxishark: There is no device named \"x\".\n\
                       (No such device exists)\n0 packets captured\n";

fn run(extra: &[&str]) -> (Option<i32>, String, String, String) {
    static NUMBER: AtomicU32 = AtomicU32::new(0);
    let number = NUMBER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "oxishark-live-logs-{}-{number}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("logs")).unwrap();
    let script = dir.join("dumpcap");
    fs::write(
        &script,
        "#!/bin/sh\necho \"Capturing on 'x'\" >&2\n\
         printf 'dumpcap: There is no device named \"x\".\\n(No such device exists)\\n' >&2\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let logs = dir.join("logs");
    fs::write(logs.join("conn.log"), "earlier run\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .env_clear()
        .env("PATH", &dir)
        .env("OXISHARK_COMPAT", "4.2")
        .args(["-i", "x", "-q", "--ox-log", "conn", "--ox-log-dir"])
        .arg(&logs)
        .args(extra)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let kept = fs::read_to_string(logs.join("conn.log")).unwrap();
    let _ = fs::remove_dir_all(&dir);
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
        kept,
    )
}

#[test]
fn a_capture_that_did_not_begin_keeps_the_earlier_logs() {
    assert_eq!(
        run(&[]),
        (
            Some(1),
            String::new(),
            MESSAGE.to_owned(),
            "earlier run\n".to_owned()
        )
    );
}

#[test]
fn the_same_with_a_filter_and_the_summary_off() {
    assert_eq!(
        run(&["-Y", "ip", "-n"]),
        (
            Some(1),
            String::new(),
            MESSAGE.to_owned(),
            "earlier run\n".to_owned()
        )
    );
}
