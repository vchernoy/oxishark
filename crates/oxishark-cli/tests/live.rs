//! Live capture (`-i`) with a stand-in for `dumpcap` or `tcpdump` on PATH, so that no capture
//! right is needed: arguments, messages, signals and what is left behind. The last test captures
//! on the loopback interface with the real program where that is possible.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// Everything here takes well below a second, except a program that ignores signals (3 s).
const PATIENCE: Duration = Duration::from_secs(20);

const FIELDS: [&str; 4] = ["-Tfields", "-eframe.number", "-l", "-n"];

/// A directory with a program that plays `dumpcap` or `tcpdump`, removed at the end.
struct Fake {
    dir: PathBuf,
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fake {
    /// The program writes its arguments to `args` and its process number to `pid`, then runs
    /// `body`, in which `$D` is the directory. There, `two.pcapng` and `two.pcap` hold two frames.
    fn new(name: &str, body: &str) -> Self {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("oxishark-live-{}-{number}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fake = Self { dir };
        let dir = fake.dir.display();
        fake.script(
            name,
            &format!(
                "#!/bin/sh\nD='{dir}'\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > \"$D/args\"\n\
                 echo $$ > \"$D/pid\"\n{body}\n"
            ),
        );
        std::fs::write(fake.dir.join("two.pcap"), pcap()).unwrap();
        std::fs::write(fake.dir.join("two.pcapng"), pcapng()).unwrap();
        fake
    }

    fn script(&self, name: &str, text: &str) {
        let path = self.dir.join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oxishark"));
        command
            .args(args)
            .env("PATH", &self.dir)
            .env("OXISHARK_COMPAT", "4.2")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn run(&self, args: &[&str]) -> (Option<i32>, String, String) {
        text(&self.command(args).output().unwrap())
    }

    fn spawn(&self, args: &[&str]) -> Running {
        let mut child = self.command(args).spawn().unwrap();
        let rows = BufReader::new(child.stdout.take().unwrap());
        Running {
            child,
            rows: Some(rows),
        }
    }

    fn args(&self) -> Vec<String> {
        let text = std::fs::read_to_string(self.dir.join("args")).unwrap();
        text.lines().map(str::to_owned).collect()
    }

    fn file(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_owned()
    }

    /// Whether the stand-in still runs.
    fn is_running(&self) -> bool {
        let pid = std::fs::read_to_string(self.dir.join("pid")).unwrap();
        signal("-0", pid.trim())
    }

    fn assert_gone(&self) {
        let deadline = Instant::now() + PATIENCE;
        while self.is_running() {
            assert!(
                Instant::now() < deadline,
                "the capture program was left behind"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn text(out: &Output) -> (Option<i32>, String, String) {
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
    (out.status.code(), text(&out.stdout), text(&out.stderr))
}

fn signal(name: &str, pid: &str) -> bool {
    Command::new("kill")
        .args([name, pid])
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

/// oxishark while it captures. Killed at the end, whatever happens.
struct Running {
    child: Child,
    rows: Option<BufReader<std::process::ChildStdout>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Running {
    fn row(&mut self) -> String {
        let mut line = String::new();
        self.rows.as_mut().unwrap().read_line(&mut line).unwrap();
        line
    }

    fn signal(&self, name: &str) {
        assert!(signal(name, &self.child.id().to_string()));
    }

    /// The exit code, the rest of the rows and the standard error.
    fn finish(&mut self) -> (Option<i32>, String, String) {
        let deadline = Instant::now() + PATIENCE;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "oxishark did not end");
            std::thread::sleep(Duration::from_millis(5));
        };
        let (mut rest, mut errors) = (String::new(), String::new());
        if let Some(rows) = &mut self.rows {
            rows.read_to_string(&mut rest).unwrap();
        }
        let stderr = self.child.stderr.as_mut().unwrap();
        stderr.read_to_string(&mut errors).unwrap();
        (status.code(), rest, errors)
    }
}

fn frame() -> [u8; 42] {
    let mut frame = [0; 42];
    frame[12] = 0x08;
    frame[14..34].copy_from_slice(&[
        0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ]);
    frame[34..40].copy_from_slice(&[0x04, 0xd2, 0x00, 0x35, 0, 8]);
    frame
}

fn pcap() -> Vec<u8> {
    let mut p = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    p.extend([0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    for second in 1..=2 {
        p.extend([second, 0, 0, 0, 0, 0, 0, 0, 42, 0, 0, 0, 42, 0, 0, 0]);
        p.extend(frame());
    }
    p
}

fn block(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(12 + body.len()).unwrap().to_le_bytes();
    let mut b = vec![kind, 0, 0, 0];
    b.extend(len);
    b.extend(body);
    b.extend(len);
    b
}

/// The blocks that dumpcap writes before the end.
fn pcapng() -> Vec<u8> {
    let mut p = block(
        0,
        &[
            0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255,
        ],
    );
    p.splice(..4, [0x0a, 0x0d, 0x0d, 0x0a]);
    p.extend(block(
        1,
        &[
            1, 0, 0, 0, 0, 0, 4, 0, 2, 0, 2, 0, b'l', b'o', 0, 0, 0, 0, 0, 0,
        ],
    ));
    for second in 1..=2 {
        let mut body = vec![
            0, 0, 0, 0, 0, 0, 0, 0, second, 0, 0, 0, 42, 0, 0, 0, 42, 0, 0, 0,
        ];
        body.extend(frame());
        body.extend([0, 0]);
        p.extend(block(6, &body));
    }
    p
}

/// Writes two frames, says so, and stays until it is stopped.
const STAY: &str = "echo \"Capturing on 'Loopback: lo'\" >&2; echo 'File: -' >&2\n\
                    /bin/cat \"$D/two.pcapng\"; exec /bin/sleep 1000";

#[test]
fn arguments_reach_dumpcap_as_they_are() {
    let fake = Fake::new("dumpcap", "/bin/cat \"$D/two.pcapng\"");
    let marker = fake.file("marker");
    let filter = format!("-w /etc/passwd; touch {marker} $(touch {marker}) `touch {marker}`");
    let args = [
        &FIELDS[..],
        &["-s", "100", "-i", "-Z", "-f", &filter, "-y", "EN10MB", "-p"],
        &[
            "-i",
            "eth 0;",
            "-I",
            "-B",
            "8",
            "-s0",
            "-a",
            "duration:1.5",
            "-c5",
        ],
    ]
    .concat();
    let (code, out, err) = fake.run(&args);
    assert_eq!((code, out.as_str(), err.as_str()), (Some(0), "1\n2\n", ""));
    // -s before the first -i is the default. The other options belong to the -i before them.
    let first = [
        "-q", "-i", "-Z", "-s", "100", "-y", "EN10MB", "-f", &filter, "-p",
    ];
    let second = ["-i", "eth 0;", "-s", "0", "-B", "8", "-I"];
    let rest = ["-a", "duration:1.5", "-w", "-", "-c", "5"];
    assert_eq!(fake.args(), [&first[..], &second, &rest].concat());
    assert!(!std::path::Path::new(&marker).exists());

    // The long names, and a filter at the end of the line.
    let args = [
        &FIELDS[..],
        &[
            "--interface=lo",
            "--snapshot-length",
            "64",
            "--no-promiscuous-mode",
        ],
        &[
            "--buffer-size=3",
            "--linktype",
            "RAW",
            "--autostop",
            "duration:7",
        ],
        &["udp", "port", "-c"],
    ]
    .concat();
    assert_eq!(fake.run(&args), (Some(0), "1\n2\n".into(), String::new()));
    assert_eq!(
        fake.args().join(" "),
        "-q -i lo -s 64 -y RAW -B 3 -f udp port -c -p -a duration:7 -w -"
    );
}

#[test]
fn tcpdump_stands_in_for_dumpcap() {
    let fake = Fake::new(
        "tcpdump",
        "echo 'tcpdump: listening on lo, link-type EN10MB (Ethernet), snapshot length 262144 bytes' >&2\n\
         /bin/cat \"$D/two.pcap\"\n\
         printf '2 packets captured\\n9 packets received by filter\\n1 packet dropped by kernel\\n' >&2",
    );
    let args = [&FIELDS[..], &["-i", "lo", "-B2", "-c3", "-f", "-z id"]].concat();
    let (code, out, err) = fake.run(&args);
    assert_eq!((code, out.as_str()), (Some(0), "1\n2\n"));
    assert_eq!(
        err,
        "Capturing on 'lo'\n1 packet dropped from lo\n2 packets captured\n"
    );
    assert_eq!(
        fake.args(),
        [
            "-U", "-i", "lo", "-B", "2048", "-w", "-", "-c", "3", "--", "-z id"
        ]
    );
    let file = fake.file("saved");
    let args_save = ["-i", "lo", "-F", "pcap", "-w", &file];
    assert_eq!(fake.run(&args_save).0, Some(0));
    assert_eq!(std::fs::read(&file).unwrap(), pcap());
    for (extra, what) in [
        (&["-a", "duration:1"][..], "-a duration"),
        (&["-i", "eth0"], "several interfaces"),
    ] {
        let (code, out, err) = fake.run(&[&args[..], extra].concat());
        assert_eq!((code, out.as_str()), (Some(2), ""));
        assert!(err.contains(what) && err.contains("needs dumpcap"), "{err}");
    }
    let (code, _, err) = fake.run(&["-i", "lo", "-w", "x.pcap", "-b", "packets:1"]);
    assert_eq!(code, Some(2));
    assert!(err.contains("-b needs dumpcap"), "{err}");
    let (code, _, err) = fake.run(&[&FIELDS[..], &["-i", "-"]].concat());
    assert_eq!(code, Some(2));
    assert!(err.contains("Use -r - instead"), "{err}");

    let fake = Fake::new(
        "tcpdump",
        "echo \"tcpdump: lo: You don't have permission to capture on that device\" >&2\n\
         echo '(socket: Operation not permitted)' >&2; exit 1",
    );
    let (code, out, err) = fake.run(&args);
    assert_eq!((code, out.as_str()), (Some(1), ""));
    assert!(
        err.starts_with(
            "oxishark: lo: You don't have permission to capture on that device\n(socket: Operation"
        ) && err.contains("sudo"),
        "{err}"
    );
}

#[test]
fn lists_come_from_the_program() {
    let fake = Fake::new(
        "dumpcap",
        "case $1 in -D) echo '1. lo (Loopback)';; -L) echo 'types';; esac",
    );
    for args in [&["-D"][..], &["-r", "none", "--list-interfaces", "x"]] {
        assert_eq!(
            fake.run(args),
            (Some(0), "1. lo (Loopback)\n".into(), String::new())
        );
        assert_eq!(fake.args(), ["-D"]);
    }
    assert_eq!(fake.run(&["-L", "-i", "a", "-I", "-i", "b"]).1, "types\n");
    assert_eq!(fake.args(), ["-L", "-i", "a", "-I", "-i", "b"]);
    let (code, _, err) = fake.run(&["-L", "-r", "x"]);
    assert_eq!(code, Some(1));
    assert_eq!(
        err,
        "oxishark: You can't specify -L and a capture file to be read.\n"
    );

    let fake = Fake::new("dumpcap", "echo 'dumpcap: No.' >&2; exit 2");
    assert_eq!(
        fake.run(&["-L"]),
        (Some(5), String::new(), "oxishark: No.\n".into())
    );

    let fake = Fake::new(
        "tcpdump",
        "case $1 in -D) echo '1.lo [Up, Running, Loopback]';;\n\
         -L) echo 'Data link types for lo (use option -y to set):' >&2; echo '  EN10MB (Ethernet)' >&2;; esac",
    );
    assert_eq!(fake.run(&["-D"]).1, "1. lo (Loopback)\n");
    assert_eq!(
        fake.run(&["-L", "-i", "lo"]).1,
        "Data link types of interface lo (use option -y to set):\n  EN10MB (Ethernet)\n"
    );
    assert_eq!(fake.run(&["-L"]).0, Some(5));
}

#[test]
fn a_signal_ends_the_capture_and_the_program() {
    for name in ["-INT", "-TERM", "-HUP"] {
        let fake = Fake::new("dumpcap", STAY);
        let mut run = fake.spawn(&[&FIELDS[..], &["-i", "lo"]].concat());
        // The rows come while the program still runs.
        assert_eq!((run.row(), run.row()), ("1\n".into(), "2\n".into()));
        assert!(fake.is_running());
        run.signal(name);
        let (code, rest, err) = run.finish();
        assert_eq!((code, rest.as_str()), (Some(0), ""), "{name}: {err}");
        assert_eq!(err, "Capturing on 'Loopback: lo'\n2 packets captured\n");
        fake.assert_gone();
    }
}

#[test]
fn a_signal_keeps_what_the_program_still_writes() {
    // Like dumpcap: SIGTERM makes it write what it holds, the statistics and a summary.
    let fake = Fake::new(
        "dumpcap",
        "trap '/bin/cat \"$D/two.pcapng\"; echo \"Packets received/dropped on interface '\\''Loopback: lo'\\'': 2/3 (x)\" >&2; exit 0' TERM\n\
         echo \"Capturing on 'Loopback: lo'\" >&2\n\
         while :; do /bin/sleep 0.05; done",
    );
    let mut run = fake.spawn(&[&FIELDS[..], &["-Eheader=y", "-i", "lo"]].concat());
    let mut errors = BufReader::new(run.child.stderr.take().unwrap());
    let mut line = String::new();
    errors.read_line(&mut line).unwrap();
    assert_eq!(line, "Capturing on 'Loopback: lo'\n");
    run.signal("-INT");
    assert_eq!(
        (run.row(), run.row(), run.row()),
        ("frame.number\n".into(), "1\n".into(), "2\n".into())
    );
    line.clear();
    errors.read_to_string(&mut line).unwrap();
    assert_eq!(line, "3 packets dropped from lo\n2 packets captured\n");
    assert_eq!(run.child.wait().unwrap().code(), Some(0));
}

#[test]
fn a_program_that_ignores_signals_is_killed() {
    let fake = Fake::new(
        "dumpcap",
        "trap '' TERM INT HUP; /bin/cat \"$D/two.pcapng\"; while :; do /bin/sleep 0.1; done",
    );
    let mut run = fake.spawn(&[&FIELDS[..], &["-i", "lo"]].concat());
    run.row();
    run.signal("-TERM");
    let (code, rest, err) = run.finish();
    assert_eq!((code, rest.as_str()), (Some(0), "2\n"), "{err}");
    fake.assert_gone();
}

#[test]
fn a_closed_output_ends_a_quiet_capture() {
    let fake = Fake::new("dumpcap", STAY);
    let mut run = fake.spawn(&[&FIELDS[..], &["-i", "lo"]].concat());
    run.row();
    // No packet comes that would make the next write fail.
    run.rows = None;
    assert_eq!(run.finish().0, Some(0));
    fake.assert_gone();
}

#[test]
fn enough_packets_end_the_capture() {
    // This program does not stop by itself at -c.
    let fake = Fake::new("dumpcap", STAY);
    let (code, out, err) = fake.run(&[&FIELDS[..], &["-i", "lo", "-c1"]].concat());
    assert_eq!((code, out.as_str()), (Some(0), "1\n"));
    assert_eq!(err, "Capturing on 'Loopback: lo'\n1 packet captured\n");
    fake.assert_gone();
    // -Q leaves only errors. The smaller one of -c and -a packets counts.
    let args = ["-i", "lo", "-Q", "-c2", "-apackets:1"];
    assert_eq!(
        fake.run(&[&FIELDS[..], &args].concat()),
        (Some(0), "1\n".into(), String::new())
    );
    // Packets that pass the display filter are the ones that count in the message.
    let args = [
        "-q",
        "-i",
        "lo",
        "-c2",
        "-Y",
        "frame.number > 1",
        "-ziostat",
    ];
    let args = [&args[..6], &["-z", "io,stat,0"]].concat();
    let (code, out, err) = fake.run(&args);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("IO Statistics"), "{out}");
    assert!(err.ends_with("\n1 packet captured\n"), "{err}");
    let args = ["-q", "-i", "lo", "-c2", "-z", "follow,udp,ascii,0"];
    let (code, out, err) = fake.run(&args);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("Follow: udp,ascii"), "{out}");
    fake.assert_gone();
}

#[test]
fn failures_have_the_words_of_the_program_and_an_exit_code() {
    let args = [&FIELDS[..], &["-i", "x"]].concat();
    let fake = Fake::new(
        "dumpcap",
        "echo \"Capturing on 'x'\" >&2\n\
         printf 'dumpcap: There is no device named \"x\".\\n(No such device exists)\\n' >&2; exit 1",
    );
    let message = "Capturing on 'x'\noxishark: There is no device named \"x\".\n\
                   (No such device exists)\n0 packets captured\n";
    assert_eq!(fake.run(&args), (Some(1), String::new(), message.into()));
    // No file is made for a capture that did not start.
    let file = fake.file("out.pcapng");
    let (code, _, err) = fake.run(&["-i", "x", "-w", &file]);
    assert_eq!((code, err.as_str()), (Some(1), message));
    assert!(!std::path::Path::new(&file).exists());

    let fake = Fake::new("dumpcap", "exit 7");
    let (code, _, err) = fake.run(&args);
    assert_eq!(code, Some(1));
    assert!(err.starts_with("oxishark: dumpcap failed (exit"), "{err}");

    let fake = Fake::new("dumpcap", "/bin/cat \"$D/two.pcapng\"; kill -9 $$");
    let (code, out, err) = fake.run(&args);
    assert_eq!((code, out.as_str()), (Some(255), "1\n2\n"));
    assert!(err.contains("dumpcap died"), "{err}");

    let fake = Fake::new(
        "dumpcap",
        "echo this is not a capture at all, not even close",
    );
    let (code, out, err) = fake.run(&args);
    assert_eq!((code, out.as_str()), (Some(2), ""));
    assert!(
        err.contains("The output of dumpcap isn't a capture"),
        "{err}"
    );
}

#[test]
fn no_program_is_taken_from_the_current_directory() {
    let fake = Fake::new("dumpcap", STAY);
    for path in ["", ".", ":"] {
        let out = fake
            .command(&[&FIELDS[..], &["-i", "lo", "-c1"]].concat())
            .env("PATH", path)
            .current_dir(&fake.dir)
            .output()
            .unwrap();
        // A real program in one of the usual places may have been started instead.
        assert!(!fake.dir.join("pid").exists());
        let (code, _, err) = text(&out);
        if err.contains("neither was found") {
            assert_eq!(code, Some(2));
            assert!(
                err.contains("apt install tcpdump") && err.contains("-r"),
                "{err}"
            );
        } else {
            eprintln!("skipped: a capture program is installed outside PATH ({err})");
        }
    }
}

#[test]
fn a_saved_capture_is_complete_at_any_moment() {
    // Reads a file back and returns its frame numbers and what is wrong with it.
    let read = |file: &str| {
        let args = ["-n", "-r", file, "-Tfields", "-eframe.number"];
        let mut command = Command::new(env!("CARGO_BIN_EXE_oxishark"));
        text(&command.args(args).output().unwrap())
    };
    for format in ["pcapng", "pcap"] {
        let fake = Fake::new("dumpcap", STAY);
        for (name, code) in [("-KILL", None), ("-INT", Some(0))] {
            let file = fake.file(&format!("saved{name}.{format}"));
            let save = ["-i", "lo", "-P", "-F", format, "-w", &file];
            let mut run = fake.spawn(&[&FIELDS[..], &save].concat());
            assert_eq!((run.row(), run.row()), ("1\n".into(), "2\n".into()));
            // The frames are in the file before the reader waits for more.
            let deadline = Instant::now() + PATIENCE;
            while read(&file).1 != "1\n2\n" {
                assert!(Instant::now() < deadline, "{format} {name}");
                std::thread::sleep(Duration::from_millis(10));
            }
            run.signal(name);
            assert_eq!(run.finish().0, code);
            assert_eq!(read(&file), (Some(0), "1\n2\n".into(), String::new()));
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            // SIGKILL cannot be handled: the real dumpcap ends at the next packet it writes.
            let pid = std::fs::read_to_string(fake.dir.join("pid")).unwrap();
            signal("-KILL", pid.trim());
        }
        let file = fake.file("group");
        let save = ["-i", "lo", "-c1", "-F", format, "-g", "-w", &file];
        let (code, out, err) = fake.run(&save);
        assert_eq!((code, out.as_str()), (Some(0), ""), "{err}");
        assert_eq!(err, "Capturing on 'Loopback: lo'\n1 packet captured\n");
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
        fake.assert_gone();
        // An existing file is not replaced.
        assert_eq!(fake.run(&save).0, Some(2));
        fake.assert_gone();
    }
}

#[test]
fn a_saved_capture_is_what_dumpcap_wrote() {
    // The statistics come after the packets, where a copy of a file drops them.
    let fake = Fake::new("dumpcap", "/bin/cat \"$D/all\"");
    let mut all = pcapng();
    all.extend(block(5, &[0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0]));
    std::fs::write(fake.dir.join("all"), &all).unwrap();
    for (name, extra) in [("counted", &["-c", "2"][..]), ("ended", &[])] {
        let file = fake.file(name);
        let args = [&["-i", "lo", "-w", &file][..], extra].concat();
        assert_eq!(fake.run(&args), (Some(0), String::new(), String::new()));
        assert_eq!(std::fs::read(&file).unwrap(), all, "{name}");
    }
    let out = fake.command(&["-i", "lo", "-w", "-"]).output().unwrap();
    assert_eq!(out.stdout, all);
}

#[test]
fn ring_files_are_left_to_dumpcap() {
    let body = "trap 'printf \"\\rPackets captured: 7\\n\" >&2; exit 0' TERM\n\
                echo \"Capturing on 'lo'\" >&2; echo name\n\
                while [ -e \"$D/stay\" ]; do /bin/sleep 0.05; done\n\
                printf '\\rPackets captured: 5\\n' >&2";
    let fake = Fake::new("dumpcap", body);
    let args = [
        &[
            "-i",
            "lo",
            "-w",
            "-x",
            "-b",
            "filesize:10",
            "-b",
            "printname:stdout",
        ][..],
        &[
            "-a",
            "files:3",
            "-F",
            "pcapng",
            "-g",
            "--capture-comment",
            "hi",
        ],
    ]
    .concat();
    let (code, out, err) = fake.run(&args);
    assert_eq!((code, out.as_str()), (Some(0), "name\n"));
    assert_eq!(err, "Capturing on 'lo'\n5 packets captured\n");
    let first = ["-i", "lo", "-a", "files:3", "-w", "-x", "-b", "filesize:10"];
    let rest = ["-b", "printname:stdout", "-g", "--capture-comment", "hi"];
    assert_eq!(fake.args(), [&first[..], &rest].concat());
    std::fs::write(fake.dir.join("stay"), "").unwrap();
    let mut run = fake.spawn(&["-i", "lo", "-w", "x", "-Fpcap", "-b", "packets:2"]);
    assert_eq!(run.row(), "name\n");
    run.signal("-INT");
    let (code, _, err) = run.finish();
    assert_eq!(code, Some(0));
    assert_eq!(err, "Capturing on 'lo'\n7 packets captured\n");
    fake.assert_gone();
    assert_eq!(
        fake.args(),
        ["-i", "lo", "-w", "x", "-b", "packets:2", "-P"]
    );
}

#[test]
#[allow(clippy::too_many_lines)] // a table
fn wrong_requests_start_nothing() {
    let fake = Fake::new("dumpcap", STAY);
    let table: &[(&[&str], i32, &str)] = &[
        (
            &["-s", "x"],
            1,
            "The specified snapshot length \"x\" isn't a decimal number",
        ),
        (
            &["-s", "-1"],
            1,
            "The specified snapshot length \"-1\" is a negative number",
        ),
        (&["-B", "0"], 1, "The specified buffer size is zero"),
        (
            &["-a", "bogus:1"],
            1,
            "Invalid or unknown -a flag \"bogus\"",
        ),
        (
            &["-a", "duration"],
            1,
            "Invalid or unknown -a flag \"duration\"",
        ),
        (
            &["-a", "duration:-1"],
            1,
            "The specified autostop duration \"-1\" is a negative number",
        ),
        (
            &["-a", "packets:0"],
            1,
            "The specified packet write count is zero",
        ),
        (
            &["-a", "files:0"],
            1,
            "The specified autostop files is zero",
        ),
        (
            &["-a", "filesize:1"],
            1,
            "Maximum capture file size specified, but capture isn't being saved to a file.",
        ),
        (
            &["-a", "files:2"],
            1,
            "Multiple capture files requested, but the capture isn't being saved to a file.",
        ),
        (
            &["-b", "packets:2"],
            1,
            "Multiple capture files requested, but the capture isn't being saved to a file.",
        ),
        (
            &["-b", "packets"],
            1,
            "Invalid or unknown -b arg \"packets\"",
        ),
        (
            &["-b", "files:0"],
            1,
            "The specified number of ring buffer files is zero",
        ),
        (
            &["-b", "interval:1.5"],
            1,
            "The specified ring buffer interval \"1.5\" isn't a decimal number",
        ),
        (
            &["-2"],
            1,
            "Live captures do not support two-pass analysis.",
        ),
        (
            &["-f", "udp", "tcp"],
            1,
            "A capture filter was specified both with \"-f\" and with additional command-line arguments.",
        ),
    ];
    let common = [&["-i", "lo"][..], &FIELDS].concat();
    for (extra, code, message) in table {
        let expected = (Some(*code), String::new(), format!("oxishark: {message}\n"));
        assert_eq!(
            fake.run(&[&common[..], extra].concat()),
            expected,
            "{extra:?}"
        );
    }
    let table: &[(&[&str], i32, &str)] = &[
        (
            &["-w", "-", "-b", "filesize:1"],
            1,
            "Multiple capture files requested, but the capture is being written to the standard output.",
        ),
        (
            &["-w", "x", "-b", "files:2"],
            1,
            "Multiple capture files requested, but no maximum capture file size, duration, interval or packets were specified.",
        ),
        (
            &["-w", "x", "-Y", "udp"],
            1,
            "Display filters aren't supported when capturing and saving the captured packets.",
        ),
        (
            &["-w", "x", "-F", "snoop"],
            1,
            "Live captures can only be saved in pcap or pcapng format.",
        ),
    ];
    for (extra, code, message) in table {
        let expected = (Some(*code), String::new(), format!("oxishark: {message}\n"));
        assert_eq!(
            fake.run(&[&["-i", "lo"][..], extra].concat()),
            expected,
            "{extra:?}"
        );
    }
    let ring = ["-i", "lo", "-w", "x", "-b", "packets:2", "-P"];
    assert_eq!(fake.run(&[&ring[..], &FIELDS].concat()).0, Some(2));
    // Without -i nothing is captured: tshark would take the first interface.
    let (code, _, err) = fake.run(&[&FIELDS[..], &["-f", "udp"]].concat());
    assert_eq!(code, Some(2));
    assert!(err.contains("capture with -i <interface>"), "{err}");
    assert!(!fake.dir.join("pid").exists());
}

#[test]
fn capture_options_next_to_a_file() {
    let fake = Fake::new("dumpcap", STAY);
    let file = fake.file("two.pcap");
    let common = [&["-r", &file][..], &FIELDS].concat();
    let ignored = ["-i", "lo", "-s", "9", "-p", "-I", "-B", "2", "-y", "RAW"];
    for (extra, out) in [
        (&ignored[..], "1\n2\n"),
        (&["-a", "packets:1"], "1\n"),
        (&["-a", "filesize:1"], "1\n2\n"),
    ] {
        let expected = (Some(0), out.into(), String::new());
        assert_eq!(fake.run(&[&common[..], extra].concat()), expected);
    }
    for (extra, message) in [
        (
            &["-f", ""][..],
            "Only read filters, not capture filters, can be specified when reading a capture file.",
        ),
        (
            &["-b", "packets:1"],
            "Multiple capture files requested, but a capture isn't being done.",
        ),
        (
            &["-a", "files:1"],
            "Multiple capture files requested, but a capture isn't being done.",
        ),
        (
            &["-a", "duration:1"],
            "A maximum capture time was specified, but a capture isn't being done.",
        ),
    ] {
        let expected = (Some(1), String::new(), format!("oxishark: {message}\n"));
        assert_eq!(fake.run(&[&common[..], extra].concat()), expected);
    }
    assert!(!fake.dir.join("pid").exists());
}

/// The real program on the loopback interface, with packets of this test only.
#[test]
fn loopback_with_the_installed_program() {
    let interface = if cfg!(target_os = "linux") {
        "lo"
    } else {
        "lo0"
    };
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let target = receiver.local_addr().unwrap();
    let port = target.port().to_string();
    let filter = format!("udp dst port {port}");
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .args(["-n", "-l", "-i", interface, "-f", &filter, "-c", "3"])
        .args(["-Tfields", "-eframe.number", "-eudp.dstport", "-edata.data"])
        .env("OXISHARK_COMPAT", "4.2")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let deadline = Instant::now() + PATIENCE;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the capture did not end");
        }
        sender.send_to(b"live", target).unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }
    let (code, out, err) = text(&child.wait_with_output().unwrap());
    if code != Some(0) && out.is_empty() {
        // Said aloud, not passed over: `cargo test -- --nocapture` shows it.
        eprintln!("skipped: this machine cannot capture on {interface}:\n{err}");
        return;
    }
    assert_eq!(code, Some(0), "{err}");
    let rows: Vec<_> = out
        .lines()
        .map(|l| l.split('\t').take(2).collect::<Vec<_>>())
        .collect();
    assert_eq!(rows, [["1", &port], ["2", &port], ["3", &port]], "{out}");
    assert!(err.ends_with("3 packets captured\n"), "{err}");
}
