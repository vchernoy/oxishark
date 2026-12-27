//! Live capture (`-i`) with a stand-in for `dumpcap` or `tcpdump` on PATH, so that no capture
//! right is needed: arguments, messages, signals and what is left behind. The last test captures
//! on the loopback interface with the real programs where that is possible.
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

/// Whether SIGHUP can end the programs that this test starts. Not if the test itself runs under
/// `nohup`: the signal is ignored in all of them then, and nothing can change that.
fn hangup_works() -> bool {
    let command = ["-c", "kill -HUP $$; exit 0"];
    let status = Command::new("/bin/sh").args(command).status().unwrap();
    !status.success()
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

    /// Reads the first piece of the output and then no more, until the pipe is full.
    fn stall(&mut self) {
        assert_ne!(self.rows.as_mut().unwrap().fill_buf().unwrap(), []);
        std::thread::sleep(Duration::from_secs(1));
    }

    /// The reader may be a pager, and gets its time after a signal.
    fn stays(&mut self, what: &str) {
        std::thread::sleep(Duration::from_millis(700));
        assert!(self.child.try_wait().unwrap().is_none(), "{what}");
    }

    /// The run ends although nobody reads the rest of its output.
    fn gives_up(&mut self, what: &str) {
        let deadline = Instant::now() + PATIENCE;
        while self.child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "{what}: still waiting");
            std::thread::sleep(Duration::from_millis(10));
        }
        self.rows = None;
        let (code, _, err) = self.finish();
        assert_eq!(code, Some(2), "{what}: {err}");
        assert!(err.contains("nobody reads the output"), "{what}: {err}");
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
        ) && err.contains("\nor give tcpdump the rights:\n"),
        "{err}"
    );
    // The line can be pasted: sudo has a PATH of its own, so it names the whole path (#1001).
    let command = err.lines().find(|line| line.starts_with("  sudo /"));
    let output = Command::new("/bin/sh")
        .args(["-c", "sudo() { printf '%s\\n' \"$@\"; }; eval \"$1\"", "sh"])
        .arg(command.expect(&err))
        .output()
        .unwrap();
    let words = String::from_utf8(output.stdout).unwrap();
    let expected = [&[env!("CARGO_BIN_EXE_oxishark")], &args[..]].concat();
    assert_eq!(words.lines().collect::<Vec<_>>(), expected);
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
    // The dynamic linker names the program with its path.
    fake.script(
        "dumpcap",
        "#!/bin/sh\nprintf '/bin/dumpcap: old library\\ndumpcap: No.\\n(Why)\\n' >&2; exit 2\n",
    );
    assert_eq!(
        fake.run(&["-L"]).2,
        "/bin/dumpcap: old library\noxishark: No.\n(Why)\n"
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
    let names = ["-INT", "-TERM", "-HUP"];
    for name in names.into_iter().filter(|n| *n != "-HUP" || hangup_works()) {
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

    // A socket, whose reader may also send something.
    let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut command = fake.command(&[&FIELDS[..], &["-i", "lo"]].concat());
    let theirs = std::os::fd::OwnedFd::from(theirs);
    let child = command.stdout(theirs).spawn().unwrap();
    drop(command);
    let mut run = Running { child, rows: None };
    let mut rows = [0; 4];
    ours.read_exact(&mut rows).unwrap();
    assert_eq!(&rows, b"1\n2\n");
    std::io::Write::write_all(&mut ours, b"thanks").unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert!(run.child.try_wait().unwrap().is_none());
    drop(ours);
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
    // The same when nobody reads the rows any more, and only the logs keep the capture going.
    let fake = Fake::new(
        "dumpcap",
        "/bin/cat \"$D/two.pcapng\"; while ! [ -e \"$D/closed\" ]; do /bin/sleep 0.05; done\n\
         /bin/cat \"$D/two.pcapng\"; kill -9 $$",
    );
    let log = ["-l", "--ox-log", "conn", "--ox-log-dir", &fake.file("")];
    let mut run = fake.spawn(&[&args[..], &log].concat());
    assert_eq!((run.row(), run.row()), ("1\n".into(), "2\n".into()));
    run.rows = None;
    std::fs::write(fake.dir.join("closed"), "").unwrap();
    let (code, _, err) = run.finish();
    assert_eq!(code, Some(255), "{err}");
    assert!(err.contains("dumpcap died"), "{err}");
    assert!(fake.dir.join("conn.log").exists());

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
            .command(&[&FIELDS[..], &["-i", "no-such-interface", "-c1"]].concat())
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
            &["-a", "filesize:-1"],
            1,
            "The specified autostop filesize \"-1\" isn't a decimal number",
        ),
        (
            &["-b", "files:4294967296"],
            1,
            "The specified number of ring buffer files \"4294967296\" is too large (greater than -1)",
        ),
        (
            &["-b", "nametimenum:0"],
            1,
            "The specified file name: time before num is zero",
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
        (
            &["-w", "x", "-F", "nsecpcap"],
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
    // dumpcap has the packets then, so what oxishark makes of them is refused, not left out.
    let rules = fake.file("rules");
    std::fs::write(&rules, "").unwrap();
    for (option, value) in [
        ("--ox-log", "conn"),
        ("--ox-rules", &rules),
        ("--log-file", "l"),
        ("--stats-file", "s"),
        ("--stats-interval", "1"),
    ] {
        let (code, _, err) = fake.run(&[&ring[..6], &[option, value]].concat());
        assert_eq!(code, Some(2), "{option}");
        assert!(err.contains("-b leaves the packets to dumpcap"), "{err}");
    }
    // Without -i nothing is captured: tshark would take the first interface.
    let (code, _, err) = fake.run(&[&FIELDS[..], &["-f", "udp"]].concat());
    assert_eq!(code, Some(2));
    assert!(err.contains("capture with -i <interface>"), "{err}");
    assert!(!fake.dir.join("pid").exists());
}

/// What tshark 4.4 and 4.6 do differently from 4.2.
#[test]
fn newer_releases() {
    let fake = Fake::new("dumpcap", STAY);
    let run = |compat: &str, args: &[&str]| {
        let mut command = fake.command(&[&["-i", "lo"][..], args].concat());
        text(&command.env("OXISHARK_COMPAT", compat).output().unwrap())
    };
    let zero = "oxishark: The specified autostop files is zero\n";
    let unknown = "oxishark: Invalid or unknown -a flag \"files\"\n";
    let first = "oxishark: Live captures can only be saved in pcap or pcapng format.\n";
    let formats = format!(
        "{first}oxishark: The available capture file types for the \"-F\" flag are:\n\n    \
         pcap - Wireshark/tcpdump/... - pcap\n    pcapng - Wireshark/... - pcapng\n"
    );
    let negative = "oxishark: The specified ring buffer packet count \"-1\" is a negative number\n";
    for (compat, files, packets, snoop) in [
        ("4.2", zero.to_owned(), negative.to_owned(), first),
        ("4.4", zero.to_owned(), negative.to_owned(), &formats),
        (
            "4.6.4",
            format!("{zero}{unknown}"),
            format!("{negative}oxishark: Invalid or unknown -b arg \"packets\"\n"),
            &formats,
        ),
    ] {
        let expected = |err: &str| (Some(1), String::new(), err.to_owned());
        assert_eq!(run(compat, &["-a", "files:0"]), expected(&files));
        assert_eq!(run(compat, &["-b", "packets:-1"]), expected(&packets));
        let save = ["-w", "x", "-F", "snoop"];
        assert_eq!(run(compat, &save), expected(snoop), "{compat}");
    }
    assert!(!fake.dir.join("pid").exists());
}

/// `-F pcap` asks dumpcap for pcap and saves what comes: microseconds from 4.2, nanoseconds from
/// 4.4 on, and pcapng where pcap cannot hold the capture.
#[test]
fn a_pcap_file_is_the_kind_that_dumpcap_writes() {
    let fake = Fake::new(
        "dumpcap",
        "echo \"dumpcap: '-P' is deprecated; use '-F pcap' to set the output format to pcap.\" >&2\n\
         echo \"Capturing on 'lo'\" >&2; /bin/cat \"$D/source\"",
    );
    let mut nanoseconds = pcap();
    nanoseconds[..4].copy_from_slice(&[0x4d, 0x3c, 0xb2, 0xa1]);
    nanoseconds[24 + 4..][..4].copy_from_slice(&123_456_789_u32.to_le_bytes());
    // Two interfaces, the second one with raw IP packets.
    let mut mixed = pcapng();
    let at = mixed.len() - (12 + 20 + 44);
    let raw = [101, 0, 0, 0, 0, 0, 4, 0];
    mixed.splice(at..at, block(1, &raw));
    let second = at + 12 + raw.len() + 8;
    mixed[second] = 1;
    let sources = [
        ("microseconds", pcap()),
        ("nanoseconds", nanoseconds),
        ("mixed", mixed),
    ];
    for (name, source) in &sources {
        std::fs::write(fake.dir.join("source"), source).unwrap();
        for (compat, format) in [("4.2", "pcap"), ("4.6.4", "pcap"), ("4.6.4", "nsecpcap")] {
            if format == "nsecpcap" && *name == "microseconds" {
                continue; // converted
            }
            let file = fake.file(&format!("{name}-{compat}-{format}"));
            let mut command = fake.command(&["-i", "lo", "-F", format, "-w", &file]);
            let result = text(&command.env("OXISHARK_COMPAT", compat).output().unwrap());
            let err = "Capturing on 'lo'\n2 packets captured\n";
            assert_eq!(result, (Some(0), String::new(), err.into()), "{file}");
            assert_eq!(fake.args().join(" "), "-q -i lo -w - -P");
            assert_eq!(&std::fs::read(&file).unwrap(), source, "{file}");
        }
    }
}

#[test]
fn a_stop_that_the_program_misses_is_repeated() {
    // dumpcap forgets a SIGTERM that arrives while it starts.
    let fake = Fake::new(
        "dumpcap",
        "trap 'n=x$n; [ $n != xx ] || exit 0' TERM; /bin/cat \"$D/two.pcapng\"\n\
         while :; do /bin/sleep 0.05; done",
    );
    let mut run = fake.spawn(&[&FIELDS[..], &["-i", "lo"]].concat());
    run.row();
    let start = Instant::now();
    run.signal("-TERM");
    assert_eq!(run.finish(), (Some(0), "2\n".into(), String::new()));
    // Not killed, which happens after 3 s.
    assert!(start.elapsed() < Duration::from_millis(2500));
    fake.assert_gone();
}

#[test]
fn a_program_that_dies_of_ctrl_c_before_it_can_handle_it_was_interrupted() {
    let args = [&FIELDS[..], &["-i", "lo"]].concat();
    // A header that is cut short, and warnings that are no reason for a failure.
    for output in [
        "",
        "/usr/bin/head -c 9 \"$D/two.pcapng\"; echo warning >&2;",
    ] {
        let names = ["INT", "TERM", "HUP"];
        for name in names.into_iter().filter(|n| *n != "HUP" || hangup_works()) {
            // The terminal sends it to both.
            let body = format!("{output} kill -{name} $PPID; kill -{name} $$");
            let fake = Fake::new("dumpcap", &body);
            let (code, out, err) = fake.run(&args);
            assert_eq!((code, out.as_str()), (Some(0), ""), "{name} {output} {err}");
            assert_eq!(err.replace("warning\n", ""), "", "{name}");
        }
    }
    // Nobody stopped this one.
    let fake = Fake::new("dumpcap", "kill -TERM $$");
    let (code, _, err) = fake.run(&args);
    assert_eq!(code, Some(255));
    assert!(err.contains("dumpcap died"), "{err}");
}

#[test]
fn an_ignored_hangup_stays_ignored() {
    let fake = Fake::new("dumpcap", STAY);
    let program = env!("CARGO_BIN_EXE_oxishark");
    for (input, ignored) in [("-i lo", true), ("-i lo", false), ("-r -", true)] {
        if !ignored && !hangup_works() {
            continue;
        }
        let trap = if ignored { "trap '' HUP;" } else { "" };
        let line = format!("{trap} exec {program} {input} {}", FIELDS.join(" "));
        let mut child = Command::new("/bin/sh")
            .args(["-c", &line])
            .env("PATH", &fake.dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        std::io::Write::write_all(&mut stdin, &pcap()).unwrap();
        let rows = BufReader::new(child.stdout.take().unwrap());
        let mut run = Running {
            child,
            rows: Some(rows),
        };
        assert_eq!((run.row(), run.row()), ("1\n".into(), "2\n".into()));
        run.signal("-HUP");
        if ignored {
            std::thread::sleep(Duration::from_millis(300));
            assert!(run.child.try_wait().unwrap().is_none(), "{input}");
            run.signal("-TERM");
        }
        assert_eq!(run.finish().0, Some(0));
    }
}

#[test]
fn a_second_signal_ends_a_run_whose_reader_has_stalled() {
    let fake = Fake::new(
        "dumpcap",
        "while /bin/cat \"$D/many.pcapng\"; do :; done 2>/dev/null",
    );
    let many: Vec<u8> = std::iter::repeat_with(pcapng)
        .take(2000)
        .flatten()
        .collect();
    std::fs::write(fake.dir.join("many.pcapng"), many).unwrap();
    // Long rows, for a pipe that is full soon.
    let log = fake.dir.join("conn.log");
    let logs = ["--ox-log", "conn", "--ox-log-dir", &fake.file("")];
    let rows = [&FIELDS[..], &["-eip.src"; 100], &logs].concat();
    // The names of files that dumpcap prints pass through as they are.
    let names = ["-w", "x", "-b", "packets:2", "-b", "printname:stdout"];
    for args in [&rows[..], &["-w", "-"], &names] {
        let mut command = fake.command(&[&["-i", "lo"][..], args].concat());
        let mut child = command.env("OXISHARK_COMPAT", "4.6.4").spawn().unwrap();
        let rows = BufReader::new(child.stdout.take().unwrap());
        let mut run = Running {
            child,
            rows: Some(rows),
        };
        run.stall();
        run.signal("-INT");
        run.stays(args[0]);
        run.signal("-INT");
        run.gives_up(args[0]);
        fake.assert_gone();
        // The packets do not come again: their log is written all the same.
        if args[0] == FIELDS[0] {
            assert!(std::fs::read_to_string(&log).unwrap().contains("10.0.0.1"));
        }
    }
}

/// What is written after the capture has ended: the first signal ends the capture, the second one
/// leaves the reader its time, and the third one ends the wait.
#[test]
fn a_third_signal_ends_the_wait_for_the_reader_of_logs_and_statistics() {
    // One frame per connection, for tables that are larger than a pipe.
    let fake = Fake::new(
        "dumpcap",
        "/bin/cat \"$D/flows.pcap\"; exec /bin/sleep 1000",
    );
    let mut flows = pcap()[..24].to_vec();
    let record = pcap()[24..24 + 16 + 42].to_vec();
    for flow in 0..6000_u16 {
        let mut record = record.clone();
        record[16 + 34..][..2].copy_from_slice(&(10_000 + flow).to_be_bytes());
        flows.extend(record);
    }
    std::fs::write(fake.dir.join("flows.pcap"), flows).unwrap();
    let logs = ["--ox-log", "conn", "--ox-log-dir", "-"];
    for args in [&logs[..], &["-z", "conv,udp"]] {
        let mut run = fake.spawn(&[&["-i", "lo", "-n", "-q"][..], args].concat());
        // Long enough to read them all. Nothing is written before the end.
        std::thread::sleep(Duration::from_secs(1));
        run.signal("-INT");
        run.stall();
        run.signal("-INT");
        run.stays(args[0]);
        run.signal("-TERM");
        run.gives_up(args[0]);
        fake.assert_gone();
    }
    // The files of the logs do not wait for the reader of the statistics.
    let dir = fake.file("");
    let files = ["--ox-log", "conn", "--ox-log-dir", &dir, "-z", "conv,udp"];
    let mut run = fake.spawn(&[&["-i", "lo", "-n", "-q"][..], &files].concat());
    std::thread::sleep(Duration::from_secs(1));
    run.signal("-INT");
    run.stall();
    run.signal("-INT");
    run.stays("files");
    run.signal("-INT");
    run.gives_up("files");
    let log = std::fs::read_to_string(fake.dir.join("conn.log")).unwrap();
    assert!(log.lines().count() > 6000);
}

#[test]
fn a_file_that_cannot_be_opened() {
    let fake = Fake::new("dumpcap", STAY);
    let dir = fake.dir.to_str().unwrap();
    let missing = fake.file("no/such/file");
    for format in ["pcap", "pcapng"] {
        for (path, reason) in [
            (missing.as_str(), "No such file or directory"),
            (dir, "Is a directory"),
        ] {
            let result = fake.run(&["-i", "lo", "-F", format, "-w", path]);
            let err = format!(
                "Capturing on 'Loopback: lo'\noxishark: The file to which the capture would be saved \
                 (\"{path}\") could not be opened: {reason}.\n0 packets captured\n"
            );
            assert_eq!(result, (Some(1), String::new(), err));
            fake.assert_gone();
        }
    }
    let file = fake.file("two.pcap");
    for (compat, code) in [("4.2", 2), ("4.4", 2), ("4.6.4", 9)] {
        let mut command = fake.command(&["-r", &file, "-w", &missing]);
        let result = text(&command.env("OXISHARK_COMPAT", compat).output().unwrap());
        let err = format!("oxishark: The path to the file \"{missing}\" doesn't exist.\n");
        assert_eq!(result, (Some(code), String::new(), err));
    }
}

/// A process that the program started keeps its standard error open.
#[test]
fn messages_do_not_wait_for_the_children_of_the_program() {
    let body = |end: &str| {
        format!(
            "/bin/sleep 5 >/dev/null </dev/null &\n\
             echo \"Capturing on 'lo'\" >&2; /bin/cat \"$D/two.pcapng\"\n\
             echo \"Packets received/dropped on interface 'lo': 2/3 (x)\" >&2; {end}"
        )
    };
    let args = [&FIELDS[..], &["-i", "lo"]].concat();
    let fake = Fake::new("dumpcap", &body(""));
    let start = Instant::now();
    let mut run = fake.spawn(&args);
    let status = run.child.wait().unwrap();
    // Without the end of the program the wait for its last messages would take 1 s more. Elsewhere
    // the start alone may take that long: a shell is run first, and macOS checks new programs.
    let limit = if cfg!(target_os = "linux") { 900 } else { 4500 };
    assert!(start.elapsed() < Duration::from_millis(limit));
    assert_eq!(status.code(), Some(0));
    let (_, _, err) = run.finish();
    assert_eq!(
        err,
        "Capturing on 'lo'\n3 packets dropped from lo\n2 packets captured\n"
    );
    let fake = Fake::new("dumpcap", &body("echo 'dumpcap: No.' >&2; exit 1"));
    let mut run = fake.spawn(&args);
    let (code, _, err) = run.finish();
    assert_eq!(code, Some(1));
    // Not "dumpcap failed", because it has said why.
    assert!(err.contains("\noxishark: No.\n3 packets"), "{err}");
}

#[test]
fn a_message_without_an_end_does_not_fill_the_memory() {
    let fake = Fake::new(
        "dumpcap",
        "/usr/bin/head -c 30000000 /dev/zero >&2; echo >&2; /bin/cat \"$D/two.pcapng\"",
    );
    let (code, out, err) = fake.run(&[&FIELDS[..], &["-i", "lo"]].concat());
    assert_eq!((code, out.as_str()), (Some(0), "1\n2\n"));
    assert_eq!(err.len(), 64 * 1024 + 1);
}

/// `--ox-log` with a live capture.
#[test]
fn logs_of_a_live_capture() {
    let log = ["-i", "lo", "--ox-log", "conn"];
    let fake = Fake::new("dumpcap", STAY);
    let dir = fake.dir.to_str().unwrap();
    let conn = fake.dir.join("conn.log");
    // Only logs: the packets count all the same.
    let quiet = [&log[..], &["-q", "--ox-log-dir", dir]].concat();
    for (extra, count) in [
        (&[][..], "2 packets"),
        (&["-Y", "frame.number == 2"], "1 packet"),
    ] {
        let (code, _, err) = fake.run(&[&quiet[..], &["-c2"], extra].concat());
        assert_eq!(code, Some(0), "{err}");
        assert!(err.ends_with(&format!("\n{count} captured\n")), "{err}");
        assert!(std::fs::read_to_string(&conn).unwrap().contains("10.0.0.1"));
    }
    // Without a reader of the rows the logs go on, as they do for a file.
    std::fs::remove_file(&conn).unwrap();
    let mut run = fake.spawn(&[&FIELDS[..], &log, &["--ox-log-dir", dir]].concat());
    run.row();
    run.rows = None;
    std::thread::sleep(Duration::from_millis(300));
    assert!(run.child.try_wait().unwrap().is_none());
    run.signal("-INT");
    assert_eq!(run.finish().0, Some(0));
    assert!(std::fs::read_to_string(&conn).unwrap().contains("10.0.0.1"));
    fake.assert_gone();
    // Logs on the standard output end with its reader.
    let mut run = fake.spawn(&[&log[..], &["-q", "--ox-log-dir", "-"]].concat());
    run.rows = None;
    assert_eq!(run.finish().0, Some(0));
    fake.assert_gone();

    // A capture that does not start leaves the logs of an earlier run alone.
    std::fs::write(&conn, "earlier").unwrap();
    fake.script("dumpcap", "#!/bin/sh\necho 'dumpcap: No.' >&2; exit 1\n");
    let (code, _, err) = fake.run(&quiet);
    assert_eq!((code, err.as_str()), (Some(1), "oxishark: No.\n"));
    assert_eq!(std::fs::read_to_string(&conn).unwrap(), "earlier");
    // So does one that is interrupted before it has begun.
    fake.script(
        "dumpcap",
        "#!/bin/sh\nkill -INT $PPID; exec /bin/sleep 1000\n",
    );
    let (code, _, err) = fake.run(&quiet);
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert_eq!(std::fs::read_to_string(&conn).unwrap(), "earlier");
    // Once capture begins, zero connections leave the previous file intact with a warning.
    fake.script(
        "dumpcap",
        "#!/bin/sh\necho \"Capturing on 'lo'\" >&2; kill -INT $PPID; exec /bin/sleep 1000\n",
    );
    let (code, _, err) = fake.run(&quiet);
    assert_eq!(code, Some(0), "{err}");
    assert!(err.contains("warning: conn.log has no rows"), "{err}");
    assert_eq!(std::fs::read_to_string(&conn).unwrap(), "earlier");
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
        (&["-y", "en10mb", "--linktype", "DOCSIS"], "1\n2\n"),
        // The filter of an interface goes unused with the interface.
        (&["-i", "lo", "-f", "udp"], "1\n2\n"),
        // The first record that begins at this byte (not kilobyte) or later is the last one. The
        // second one is at byte 24 + 16 + 42.
        (&["-a", "filesize:24"], "1\n"),
        (&["-a", "filesize:25"], "1\n2\n"),
        (&["-a", "filesize:83"], "1\n2\n"),
        (&["-a", "filesize:3000000000"], "1\n2\n"),
        (&["-a", "filesize:99", "-a", "filesize:1"], "1\n"),
        (&["-a", "filesize:99", "-c", "1"], "1\n"),
        (&["-2", "-a", "filesize:1"], "1\n"),
        // Of two passes only the packets that the read filter keeps count.
        (
            &["-2", "-R", "frame.time_epoch > 1", "-a", "filesize:1"],
            "1\n",
        ),
    ] {
        let expected = (Some(0), out.into(), String::new());
        assert_eq!(fake.run(&[&common[..], extra].concat()), expected);
    }
    for (extra, message) in [
        (
            &["-f", "", "-i", "lo"][..],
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
        (
            &["-i", "lo", "-y", "NOPE"],
            "The specified data link type \"NOPE\" isn't valid",
        ),
        (
            &["-y", "DLT_NULL", "-y", "NULL", "-b", "packets:1"],
            "The specified data link type \"DLT_NULL\" isn't valid",
        ),
        (&["-y", ""], "The specified data link type \"\" isn't valid"),
    ] {
        let expected = (Some(1), String::new(), format!("oxishark: {message}\n"));
        assert_eq!(fake.run(&[&common[..], extra].concat()), expected);
    }
    assert!(!fake.dir.join("pid").exists());
    // A copy ends with the same packet, and so do statistics.
    let copy = fake.file("copy");
    let args = ["-r", &file, "-a", "filesize:1", "-F", "pcap", "-w", &copy];
    assert_eq!(fake.run(&args), (Some(0), String::new(), String::new()));
    assert_eq!(std::fs::read(&copy).unwrap(), pcap()[..24 + 16 + 42]);
    let follow = ["-q", "-z", "follow,udp,hex,0"];
    let (_, whole, _) = fake.run(&[&["-r", &file][..], &follow].concat());
    let (_, first, _) = fake.run(&[&["-r", &file, "-a", "filesize:1"][..], &follow].concat());
    assert!(whole.contains("Follow: udp") && first.contains("Follow: udp"));
}

/// The installed programs on the loopback interface, with packets of this test only. A program that
/// is missing or may not capture is passed over, unless `OXISHARK_REQUIRE_CAPTURE` names it, as it
/// does in CI.
#[test]
fn loopback_with_the_installed_programs() {
    let required = std::env::var("OXISHARK_REQUIRE_CAPTURE").unwrap_or_default();
    let mut path = std::env::split_paths(&std::env::var_os("PATH").unwrap()).collect::<Vec<_>>();
    path.extend(["/usr/sbin", "/usr/local/sbin", "/sbin"].map(PathBuf::from));
    let fake = Fake::new("unused", "");
    for name in ["dumpcap", "tcpdump"] {
        let found = path.iter().map(|dir| dir.join(name)).find(|p| p.is_file());
        let result = found
            .ok_or_else(|| "not installed".to_owned())
            .and_then(|program| {
                // The only one on PATH, so that it is the one that is used.
                let dir = fake.dir.join(name);
                std::fs::create_dir_all(&dir).unwrap();
                std::os::unix::fs::symlink(program, dir.join(name)).unwrap();
                loopback(&dir)
            });
        if let Err(reason) = result {
            assert!(!required.contains(name), "{name}: {reason}");
            // Said aloud, not passed over: `cargo test -- --nocapture` shows it.
            eprintln!("skipped {name}: {reason}");
        }
    }
}

/// Captures with the program in `path`. `Err` if it cannot capture.
fn loopback(path: &std::path::Path) -> Result<(), String> {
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
        .args([
            "-Tfields",
            "-eframe.number",
            "-eudp.dstport",
            "-eudp.length",
        ])
        .env("PATH", path)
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
    // Only for what the capture program said: anything else is a failure of this test.
    let refused = ["permission", "not permitted", "no such device"];
    if code != Some(0) && refused.iter().any(|r| err.to_lowercase().contains(r)) {
        return Err(format!(
            "this machine cannot capture on {interface}:\n{err}"
        ));
    }
    assert_eq!(code, Some(0), "{err}");
    let rows: Vec<_> = out
        .lines()
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .collect();
    let row = |number| [number, port.as_str(), "12"];
    assert_eq!(rows, [row("1"), row("2"), row("3")]);
    assert!(err.ends_with("3 packets captured\n"), "{err}");
    Ok(())
}
