//! `--ox-log`: the logs are the ones `oxiwatch` writes, whatever the packet output is, and they
//! change nothing of that output.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use oxiwatch::Logs;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const VARIED: &str = "web/examples/varied.pcap";

/// A fresh directory under the system's temporary directory.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oxishark-oxlog-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn oxishark(capture: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_oxishark"));
    command.arg("-r").arg(capture).args(args);
    command.output().unwrap()
}

fn varied() -> PathBuf {
    Path::new(ROOT).join(VARIED)
}

type Texts = BTreeMap<String, String>;

/// The logs of the first `count` frames, as JSON lines (they have no time of
/// writing), from the library behind `oxiwatch`.
fn expected(capture: &Path, count: usize) -> Texts {
    let path = capture.to_str().unwrap();
    let compat = oxishark_core::Compat::default();
    let Ok(mut reader) = oxishark_input::open_capture(path, true, compat) else {
        return Texts::new();
    };
    let mut logs = Logs::default();
    for _ in 0..count {
        match reader.next_frame() {
            Ok(Some(frame)) => logs.frame(&frame),
            _ => break,
        }
    }
    let text = |o: &oxiwatch::Output| {
        let mut out = Vec::new();
        o.write(&mut out, "", true).unwrap();
        (o.spec.path.to_owned(), String::from_utf8(out).unwrap())
    };
    logs.finish().iter().map(text).collect()
}

fn written(dir: &Path) -> Texts {
    let file = |e: std::io::Result<fs::DirEntry>| {
        let path = e.unwrap().path();
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        (name, fs::read_to_string(&path).unwrap())
    };
    fs::read_dir(dir).unwrap().map(file).collect()
}

fn captures(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            captures(&path, found);
        } else if path
            .extension()
            .is_some_and(|e| ["pcap", "pcapng", "cap"].iter().any(|x| e == *x))
            && path.metadata().unwrap().len() < 300_000
        {
            found.push(path);
        }
    }
}

#[test]
fn every_capture_gives_the_same_packets_and_the_logs_of_oxiwatch() {
    let mut found = Vec::new();
    for dir in ["corpus", "web/examples", "crates/oxiwatch/tests/data"] {
        captures(&Path::new(ROOT).join(dir), &mut found);
    }
    found.sort();
    assert!(found.len() > 100, "{}", found.len());
    let fields = ["-T", "fields", "-e", "ip.src", "-e", "tcp.stream", "-Y"];
    let fields = [&fields[..], &["tcp.port == 80 || udp"]].concat();
    for capture in &found {
        let dir = scratch("all");
        let plain = oxishark(capture, &fields);
        let logs = ["--ox-log", "all", "--ox-log-format=json", "--ox-log-dir"];
        let args = [&fields[..], &logs, &[dir.to_str().unwrap()]].concat();
        let logged = oxishark(capture, &args);
        assert_eq!(logged.status, plain.status, "{}", capture.display());
        assert!(logged.stdout == plain.stdout, "{}", capture.display());
        assert_eq!(logged.stderr, plain.stderr, "{}", capture.display());
        // A capture that cannot be read gives no logs in either program.
        if plain.status.success() {
            assert!(
                written(&dir) == expected(capture, usize::MAX),
                "{}",
                capture.display()
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn counted_filtered_and_two_pass_runs() {
    let dir = scratch("runs");
    let logs = |extra: &[&str]| {
        for entry in fs::read_dir(&dir).unwrap() {
            fs::remove_file(entry.unwrap().path()).unwrap();
        }
        let base = ["--ox-log=all", "--ox-log-format", "json", "--ox-log-dir"];
        let args = [&base[..], &[dir.to_str().unwrap()], extra].concat();
        let out = oxishark(&varied(), &args);
        assert!(out.status.success(), "{out:?}");
        written(&dir)
    };
    let all = expected(&varied(), usize::MAX);
    assert!(all.len() > 3);
    for extra in [
        &["-q"][..],
        &["-q", "-z", "conv,tcp"],
        &["-T", "fields", "-e", "ip.src", "-Y", "udp", "-2"],
        &["-T", "json", "-e", "ip.src", "-d", "udp.port==53,data"],
        &["-T", "fields", "-e", "ip.src", "-M", "10"],
    ] {
        assert!(logs(extra) == all, "{extra:?}");
    }
    assert_eq!(logs(&["-q", "-c", "40"]), expected(&varied(), 40));
    // `-R` decides which packets are read at all.
    let read = ["-2", "-R", "ip.proto == 1", "-T", "fields", "-e", "ip.src"];
    let read = logs(&read);
    assert!(read["conn"].lines().all(|l| l.contains(r#""proto":"icmp""#)));
    let icmp = |l: &&str| l.contains(r#""proto":"icmp""#);
    let (want, got) = (all["conn"].lines().filter(icmp), read["conn"].lines());
    assert_eq!(got.count(), want.count());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn chosen_logs_on_the_standard_output() {
    let args = ["-q", "--ox-log", "http,conn", "--ox-log-dir", "-"];
    let out = String::from_utf8(oxishark(&varied(), &args).stdout).unwrap();
    let paths: Vec<_> = out.lines().filter(|l| l.starts_with("#path")).collect();
    assert_eq!(paths, ["#path\tconn", "#path\thttp"]);
    // Behind the statistics.
    let args = [&args[..], &["-z", "conv,udp"]].concat();
    let out = String::from_utf8(oxishark(&varied(), &args).stdout).unwrap();
    assert!(out.find("UDP Conversations").unwrap() < out.find("#path").unwrap());
}

#[test]
fn the_logs_are_complete_when_the_output_is_closed_early() {
    let dir = scratch("closed");
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .arg("-r")
        .arg(varied())
        .args(["-l", "-T", "fields", "-e", "ip.src", "--ox-log", "all"])
        .args(["--ox-log-format", "json", "--ox-log-dir"])
        .arg(&dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    assert!(child.wait().unwrap().success());
    assert_eq!(written(&dir), expected(&varied(), usize::MAX));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn wrong_options() {
    // The names are checked before the capture is opened.
    let none = Path::new("no such file");
    for (args, code, text) in [
        (&["-q", "--ox-log", "conn,weird"][..], 1, "\"weird\""),
        (&["-q", "--ox-log"], 1, "requires an argument"),
        (&["-q", "--ox-logs", "all"], 1, "unrecognized"),
        (&["-q", "--ox-log-dir", "."], 1, "require --ox-log"),
        (
            &["-q", "--ox-log=all", "--ox-log-dir", "no/dir"],
            1,
            "no directory",
        ),
        (
            &[
                "-T",
                "fields",
                "-e",
                "ip.src",
                "--ox-log=all",
                "--ox-log-dir=-",
            ],
            1,
            "requires -q",
        ),
        (
            &["-q", "-z", "follow,tcp,ascii,0", "--ox-log=all"],
            1,
            "follow",
        ),
    ] {
        let out = oxishark(none, args);
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(code), "{args:?} {stderr}");
        assert!(stderr.contains(text), "{args:?} {stderr}");
    }
    // A log that cannot be written fails the run only when nothing else was asked for.
    let dir = scratch("blocked");
    fs::create_dir(dir.join("conn.log")).unwrap();
    let logs = ["--ox-log=all", "--ox-log-dir", dir.to_str().unwrap()];
    let alone = oxishark(&varied(), &[&logs[..], &["-q"]].concat());
    assert_eq!(alone.status.code(), Some(2));
    let packets = ["-T", "fields", "-e", "ip.src"];
    let both = oxishark(&varied(), &[&logs[..], &packets].concat());
    assert!(both.status.success());
    assert!(String::from_utf8_lossy(&both.stderr).contains("warning: cannot write logs"));
    fs::remove_dir_all(dir).unwrap();
}
