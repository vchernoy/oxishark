//! Live capture (`-i`) with a stand-in for `dumpcap` or `tcpdump` on PATH, and rows that are written
//! while the input is still open. The last test captures on the loopback interface with the real
//! programs where that is possible.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

const PATIENCE: Duration = Duration::from_secs(30);

/// Writes the capture and stays until it is stopped.
const STAY: &str = "/bin/cat \"$D/in.pcap\"; exec /bin/sleep 1000";

const SYN: u8 = 2;
const ACK: u8 = 16;
const FIN: u8 = 1;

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
    /// The program writes its arguments to `args`, says that it captures and runs `body`, in which
    /// `$D` is the directory. The packets are in `in.pcap` there.
    fn new(name: &str, body: &str, packets: &[u8]) -> Self {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("oxiwatch-live-{}-{number}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fake = Self { dir };
        let dir = fake.dir.display();
        fake.script(
            name,
            &format!(
                "#!/bin/sh\nD='{dir}'\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > \"$D/args\"\n\
                 echo $$ > \"$D/pid\"\necho \"Capturing on 'lo'\" >&2\n{body}\n"
            ),
        );
        std::fs::write(fake.dir.join("in.pcap"), packets).unwrap();
        fake
    }

    fn script(&self, name: &str, text: &str) {
        let path = self.dir.join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oxiwatch"));
        command
            .args(args)
            .current_dir(&self.dir)
            .env("PATH", &self.dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn run(&self, args: &[&str]) -> (Option<i32>, String, String) {
        let out = self.command(args).output().unwrap();
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    }

    fn spawn(&self, args: &[&str]) -> Running {
        Running(self.command(args).spawn().unwrap())
    }

    /// A file of the directory, empty if it is missing.
    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.join(name)).unwrap_or_default()
    }

    /// Waits until the rows of a log are as many.
    fn wait_for_rows(&self, name: &str, count: usize) {
        let deadline = Instant::now() + PATIENCE;
        while rows(&self.read(name)).len() < count {
            assert!(Instant::now() < deadline, "{name}: {}", self.read(name));
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn assert_gone(&self) {
        let pid = self.read("pid");
        let deadline = Instant::now() + PATIENCE;
        while signal("-0", pid.trim()) {
            assert!(Instant::now() < deadline, "the capture program still runs");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn signal(name: &str, pid: &str) -> bool {
    let mut kill = Command::new("kill");
    let status = kill.args([name, pid]).stderr(Stdio::null()).status();
    status.unwrap().success()
}

/// oxiwatch while it runs. Killed at the end, whatever happens.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Running {
    fn signal(&self, name: &str) {
        assert!(signal(name, &self.0.id().to_string()));
    }

    fn is_running(&mut self) -> bool {
        self.0.try_wait().unwrap().is_none()
    }

    /// Waits for the end: the exit code and the messages.
    fn finish(mut self) -> (Option<i32>, String) {
        let deadline = Instant::now() + PATIENCE;
        while self.is_running() {
            assert!(Instant::now() < deadline, "oxiwatch does not end");
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut messages = String::new();
        let mut stderr = self.0.stderr.take().unwrap();
        stderr.read_to_string(&mut messages).unwrap();
        (self.0.wait().unwrap().code(), messages)
    }
}

/// The rows of a log, sorted.
fn rows(log: &str) -> Vec<&str> {
    let mut rows: Vec<_> = log.lines().filter(|l| !l.starts_with('#')).collect();
    rows.sort_unstable();
    rows
}

/// A pcap file with these packets, each with its time in seconds.
fn pcap(packets: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    out.extend([0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    for (at, data) in packets {
        let len = u32::try_from(data.len()).unwrap();
        for field in [1_700_000_000 + at, 0, len, len] {
            out.extend(field.to_le_bytes());
        }
        out.extend(data);
    }
    out
}

/// An Ethernet frame from (`from`, port) to (`to`, port), the last bytes of 10.0.0.x.
fn frame(proto: u8, (from, sport): (u8, u16), (to, dport): (u8, u16), rest: &[u8]) -> Vec<u8> {
    let mut out = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0];
    out.extend(u16::try_from(24 + rest.len()).unwrap().to_be_bytes());
    out.extend([0, 1, 0, 0, 64, proto, 0, 0, 10, 0, 0, from, 10, 0, 0, to]);
    out.extend(sport.to_be_bytes());
    out.extend(dport.to_be_bytes());
    out.extend(rest);
    out
}

fn udp(sport: u16) -> Vec<u8> {
    frame(17, (1, sport), (2, 9999), b"\0\x0c\0\0data")
}

/// A TCP connection of the client port `sport`, opened and closed within the second `at`.
fn tcp(at: u32, sport: u16) -> Vec<(u32, Vec<u8>)> {
    let segment = |up: bool, seq: u32, ack: u32, flags: u8| {
        let mut rest = [seq.to_be_bytes(), ack.to_be_bytes()].concat();
        rest.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        let ends = ((1, sport), (2, 9999));
        let (from, to) = if up { ends } else { (ends.1, ends.0) };
        (at, frame(6, from, to, &rest))
    };
    vec![
        segment(true, 100, 0, SYN),
        segment(false, 500, 101, SYN | ACK),
        segment(true, 101, 501, ACK),
        segment(true, 101, 501, FIN | ACK),
        segment(false, 501, 102, FIN | ACK),
        segment(true, 102, 502, ACK),
    ]
}

/// Two connections; the first one is over when the packet of the second arrives.
fn two() -> Vec<u8> {
    let mut packets = tcp(0, 1001);
    packets.push((20, udp(1002)));
    pcap(&packets)
}

#[test]
fn a_row_is_written_while_the_capture_runs() {
    // Under `nohup` the signal is ignored in every program that the test starts.
    let hangup = ["-c", "kill -HUP $$; exit 0"];
    let hangup = Command::new("/bin/sh").args(hangup).status().unwrap();
    let hangup = (!hangup.success()).then_some("-HUP");
    for end in ["-INT", "-TERM"].into_iter().chain(hangup) {
        let fake = Fake::new("dumpcap", STAY, &two());
        let mut run = fake.spawn(&["-i", "lo", "-d", "out/new"]);
        fake.wait_for_rows("out/new/conn.log", 1);
        assert!(run.is_running());
        let log = fake.read("out/new/conn.log");
        assert!(log.starts_with("#separator") && !log.contains("#close"));
        assert!(log.contains("\t1001\t") && log.contains("\tSF\t"), "{log}");
        assert!(!log.contains("\t1002\t"), "{log}");
        run.signal(end);
        let (code, err) = run.finish();
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(err, "Capturing on 'lo'\n7 packets captured\n");
        fake.assert_gone();
        let log = fake.read("out/new/conn.log");
        assert!(log.lines().last().unwrap().starts_with("#close\t"), "{log}");
        assert_eq!(fake.run(&["-r", "in.pcap"]).0, Some(0));
        assert_eq!(rows(&log), rows(&fake.read("conn.log")));
        assert_eq!(rows(&log).len(), 2);
    }
}

/// Packets come faster than they are read, and no other row is finished.
#[test]
fn a_row_does_not_wait_for_a_pause() {
    let body = "/bin/cat \"$D/in.pcap\"; while /bin/cat \"$D/more\"; do :; done";
    let fake = Fake::new("dumpcap", body, &two());
    let more = pcap(&vec![(20, udp(1002)); 50_000]);
    std::fs::write(fake.dir.join("more"), &more[24..]).unwrap();
    let mut run = fake.spawn(&["-i", "lo"]);
    fake.wait_for_rows("conn.log", 1);
    assert!(run.is_running());
    run.signal("-INT");
    assert_eq!(run.finish().0, Some(0));
    fake.assert_gone();
}

/// Nothing arrives after the connection was closed: its row comes all the same.
#[test]
fn silence_ends_a_connection_too() {
    let fake = Fake::new("dumpcap", STAY, &pcap(&tcp(0, 1001)));
    let mut run = fake.spawn(&["-i", "lo", "--json"]);
    let start = Instant::now();
    fake.wait_for_rows("conn.log", 1);
    // Not before the 5 s that Zeek gives it.
    assert!(start.elapsed() > Duration::from_secs(5));
    assert!(run.is_running());
    run.signal("-INT");
    assert_eq!(run.finish().0, Some(0));
    let log = fake.read("conn.log");
    assert!(log.starts_with("{\"ts\":") && log.ends_with("}\n"), "{log}");
    assert_eq!(fake.run(&["-r", "in.pcap", "--json", "--stdout"]).1, log);
}

/// The clock is set back by an hour while a connection is busy: its silence counts from its own
/// packets, not from the latest time so far.
#[test]
fn a_clock_that_was_set_back() {
    let mut packets = vec![(3600, udp(1002))];
    packets.extend(tcp(0, 1001).into_iter().take(3));
    let start = pcap(&packets);
    let body = "/bin/cat \"$D/in.pcap\"\nfor i in 1 2 3 4 5 6 7 8 9 10 11 12; do\n\
                /bin/sleep 0.3; /bin/cat \"$D/$i\"; done";
    let fake = Fake::new("dumpcap", body, &start);
    let mut saved = start;
    for i in 1..=12_u8 {
        let (at, data) = tcp(u32::from(i), 1001).swap_remove(2);
        let record = pcap(&[(at, data)]).split_off(24);
        std::fs::write(fake.dir.join(i.to_string()), &record).unwrap();
        saved.extend(record);
    }
    let (code, _, err) = fake.run(&["-i", "lo", "-d", "live"]);
    assert_eq!(code, Some(0), "{err}");
    std::fs::write(fake.dir.join("saved"), saved).unwrap();
    assert_eq!(fake.run(&["-r", "saved"]).0, Some(0));
    let log = fake.read("live/conn.log");
    assert_eq!(rows(&log), rows(&fake.read("conn.log")));
    assert_eq!(rows(&log).len(), 2, "{log}");
}

#[test]
fn arguments_reach_the_program() {
    let args = ["-i", "-x", "-f", "-z sh", "-s", "96", "-p"];
    for (name, extra, want) in [
        (
            "dumpcap",
            &["-c", "7", "-a", "duration:5"][..],
            "-q -i -x -s 96 -f |-z sh| -p -a duration:5 -w - -c 7",
        ),
        (
            "tcpdump",
            &["-a", "packets:7"],
            "-U -i -x -s 96 -p -w - -c 7 -- |-z sh|",
        ),
    ] {
        let fake = Fake::new(name, "/bin/cat \"$D/in.pcap\"", &two());
        let (code, out, err) = fake.run(&[&args[..], extra].concat());
        assert_eq!((code, out.as_str()), (Some(0), ""), "{err}");
        let got: Vec<_> = fake.read("args").lines().map(str::to_owned).collect();
        assert_eq!(got.join(" "), want.replace('|', ""));
        assert_eq!(rows(&fake.read("conn.log")).len(), 2);
    }
    let fake = Fake::new("dumpcap", "/bin/echo '1. lo (Loopback)'", &[]);
    let (code, out, _) = fake.run(&["-D"]);
    assert_eq!((code, out.as_str()), (Some(0), "1. lo (Loopback)\n"));
}

#[test]
fn a_capture_that_fails() {
    let fake = Fake::new("dumpcap", STAY, &[]);
    fake.script(
        "dumpcap",
        "#!/bin/sh\necho 'dumpcap: No such device' >&2; exit 1\n",
    );
    std::fs::write(fake.dir.join("conn.log"), "earlier").unwrap();
    let (code, _, err) = fake.run(&["-i", "nope"]);
    assert_eq!(
        (code, err.as_str()),
        (Some(1), "oxiwatch: No such device\n")
    );
    assert_eq!(fake.read("conn.log"), "earlier");
    // It dies in the middle: what has arrived is logged.
    fake.script(
        "dumpcap",
        "#!/bin/sh\necho \"Capturing on 'lo'\" >&2; /bin/cat in.pcap; kill -KILL $$\n",
    );
    std::fs::write(fake.dir.join("in.pcap"), two()).unwrap();
    let (code, _, err) = fake.run(&["-i", "lo"]);
    assert_eq!(code, Some(255), "{err}");
    let log = fake.read("conn.log");
    assert!(rows(&log).len() == 2 && log.contains("#close"), "{log}");
}

#[test]
fn wrong_requests_start_nothing() {
    let fake = Fake::new("dumpcap", STAY, &two());
    for (args, message) in [
        (&["-i", "lo", "-r", "x"][..], "-i does not go together"),
        (&["-i", "lo", "-i", "eth0"], "only one -i"),
        (&["-i", "-"], "-r - reads the standard input"),
        (&["-r", "in.pcap", "-f", "udp"], "-f needs a live capture"),
        (&["-i", "lo", "-c", "0"], "0 packets"),
        (&["-i", "lo", "-s", "+5"], "'+5' is not a number"),
        (&["-i", "lo", "-a", "files:2"], "'files:2' is not"),
        (&["-i"], "-i needs"),
        (&["-i", "lo", "-f"], "-f needs a capture filter"),
        (&["-i", "lo", "--stdout", "--log", "nope"], "unknown log"),
        (&["--logs", ".", "--rules", "x", "-l"], "-l needs a capture"),
    ] {
        let (code, _, err) = fake.run(args);
        assert_eq!(code, Some(1), "{args:?}: {err}");
        assert!(err.contains(message), "{args:?}: {err}");
    }
    assert!(!fake.dir.join("pid").exists());
    // No program at all; what is in the directory of a relative PATH does not count.
    if !["/usr/sbin", "/usr/local/sbin", "/sbin"]
        .iter()
        .any(|d| Path::new(d).join("tcpdump").exists() || Path::new(d).join("dumpcap").exists())
        && cfg!(target_os = "linux")
    {
        let mut command = fake.command(&["-i", "lo"]);
        let out = command.env("PATH", ".").output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{err}");
        assert!(err.contains("install tcpdump"), "{err}");
    }
}

/// The reader of `--stdout` sees the rows as they come, and the capture ends with it.
#[test]
fn a_log_on_the_standard_output() {
    let fake = Fake::new("dumpcap", STAY, &two());
    let mut run = fake.spawn(&["-i", "lo", "--stdout"]);
    let mut out = BufReader::new(run.0.stdout.take().unwrap()).lines();
    let row = out.find(|l| !l.as_ref().unwrap().starts_with('#'));
    assert!(row.unwrap().unwrap().contains("\t1001\t"));
    assert!(run.is_running());
    drop(out);
    let (code, err) = run.finish();
    assert_eq!(code, Some(0), "{err}");
    fake.assert_gone();
    assert!(!fake.dir.join("conn.log").exists());
}

/// A final status can arrive while the client is still sending its request.
#[test]
fn an_early_response_waits_for_the_request() {
    let mut packets = tcp(0, 41500);
    packets.truncate(3);
    let request = b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\n\r\na";
    let interim = b"HTTP/1.1 100 Continue\r\n\r\n";
    let reply = b"HTTP/1.1 204 No Content\r\n\r\n";
    let mut client = 101u32;
    let mut server = 501u32;
    let mut send = |up: bool, data: &[u8]| {
        let (seq, ack, from, to) = if up {
            (&mut client, server, (1, 41500), (2, 9999))
        } else {
            (&mut server, client, (2, 9999), (1, 41500))
        };
        let mut rest = [seq.to_be_bytes(), ack.to_be_bytes()].concat();
        rest.extend([0x50, ACK, 0xff, 0xff, 0, 0, 0, 0]);
        rest.extend_from_slice(data);
        *seq += u32::try_from(data.len()).unwrap();
        packets.push((0, frame(6, from, to, &rest)));
    };
    send(true, request);
    send(false, interim);
    send(false, reply);
    send(true, b"b");

    let bytes = pcap(&packets);
    let mut stream = oxiwatch::Stream::new(false);
    let mut logs = oxiwatch::Logs::default();
    let mut got = Vec::new();
    for f in oxishark_core::read_capture(&bytes).unwrap().frames {
        stream.frame(&f);
        logs.frame(&f);
        got.extend(stream.finished().filter(|r| r.spec.path == "http"));
        assert_eq!(got.len(), usize::from(f.number == 7));
    }
    assert_eq!(got[0].row.get(16), Some("204"));
    assert_eq!(got[0].row.get(18), Some("100"));
    stream.end();
    got.extend(stream.finished().filter(|r| r.spec.path == "http"));
    let whole = logs.finish();
    let http = whole.iter().find(|o| o.spec.path == "http").unwrap();
    let rows: Vec<_> = got.into_iter().map(|r| r.row).collect();
    assert_eq!(rows, http.rows);
}

/// The pipe stays open after the POST response, before either FIN.
#[test]
fn http_and_its_alert_do_not_wait_for_eof() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let bytes = std::fs::read(root.join("web/examples/httppipe.pcap")).unwrap();
    let capture = oxishark_core::read_capture(&bytes).unwrap();
    let packets: Vec<_> = capture
        .frames
        .iter()
        .take(21)
        .map(|f| (0, f.data.to_vec()))
        .collect();
    let prefix = pcap(&packets);
    let fake = Fake::new("dumpcap", STAY, &prefix);
    let rule = "rule Test::Upload { log http; where status_code == 201; above 0 }";
    std::fs::write(fake.dir.join("a.rules"), rule).unwrap();
    let mut command = fake.command(&["-l", "-r", "-", "--rules", "a.rules", "-d", "live"]);
    let mut run = Running(command.stdin(Stdio::piped()).spawn().unwrap());
    let mut input = run.0.stdin.take().unwrap();
    input.write_all(&prefix).unwrap();
    fake.wait_for_rows("live/http.log", 5);
    fake.wait_for_rows("live/notice.log", 1);
    assert!(run.is_running());
    assert_eq!(rows(&fake.read("live/conn.log")).len(), 0);
    drop(input);
    let (code, err) = run.finish();
    assert_eq!(code, Some(0), "{err}");
    let batch = fake.run(&["-r", "in.pcap", "--rules", "a.rules"]);
    assert_eq!(batch.0, Some(0));
    for name in ["http.log", "notice.log", "files.log"] {
        let live = fake.read(&format!("live/{name}"));
        assert_eq!(rows(&live), rows(&fake.read(name)), "{name}");
    }
}

/// `-l` does the same for a pipe, and changes nothing but the order of the rows.
#[test]
fn rows_of_a_pipe() {
    let fake = Fake::new("dumpcap", STAY, &[]);
    let mut command = fake.command(&["-l", "-r", "-", "--stdout"]);
    let mut run = Running(command.stdin(Stdio::piped()).spawn().unwrap());
    let mut input = run.0.stdin.take().unwrap();
    input.write_all(&two()).unwrap();
    // A pcap on a pipe is recognised by its first three records, which have come.
    let mut out = BufReader::new(run.0.stdout.take().unwrap()).lines();
    let row = out.find(|l| !l.as_ref().unwrap().starts_with('#'));
    assert!(row.unwrap().unwrap().contains("\t1001\t"));
    drop(input);
    let rest: Vec<_> = out.map(Result::unwrap).collect();
    assert!(rest[0].contains("\t1002\t") && rest[1].starts_with("#close"));
    assert_eq!(run.finish().0, Some(0));
}

const MANY: &str = "rule Test::Many {\n log conn\n where proto == tcp\n group id.orig_h\n above 10\n \
                    msg \"{id.orig_p} is one of {n}\"\n}\n";

/// An alert is written with the row that makes it true, while the capture goes on, and never again.
#[test]
fn alerts_while_the_capture_runs() {
    let mut packets = Vec::new();
    for port in 0..12 {
        packets.extend(tcp(0, 2000 + port));
    }
    packets.push((20, udp(1002)));
    let fake = Fake::new("dumpcap", STAY, &pcap(&packets));
    std::fs::write(fake.dir.join("a.rules"), MANY).unwrap();
    let mut run = fake.spawn(&["-i", "lo", "--rules", "a.rules", "-d", "live"]);
    fake.wait_for_rows("live/notice.log", 1);
    assert!(run.is_running());
    let before = fake.read("live/notice.log");
    assert!(before.starts_with("#separator") && !before.contains("#close"));
    run.signal("-INT");
    let (code, err) = run.finish();
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(err, "Capturing on 'lo'\n73 packets captured\n");
    let after = fake.read("live/notice.log");
    let end = after.strip_prefix(&before).unwrap();
    assert!(end.starts_with("#close\t") && end.lines().count() == 1);
    let (code, _, err) = fake.run(&["-r", "in.pcap", "--rules", "a.rules"]);
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert_eq!(rows(&after), rows(&fake.read("notice.log")));
    // The alerts alone, on the standard output and from a file.
    for json in [&[][..], &["--json"]] {
        let args = [
            "-r", "in.pcap", "--rules", "a.rules", "--stdout", "--log", "notice",
        ];
        let file = fake.run(&[&args[..], json].concat());
        let live = fake.run(&[&args[..], json, &["-l"]].concat());
        assert_eq!(rows(&live.1), rows(&file.1));
        assert_eq!((live.0, live.2.as_str()), (Some(0), ""));
        assert_eq!(rows(&live.1).len(), 1);
    }
}

/// A port scan on the loopback interface, captured with `dumpcap` if that is possible (as in
/// [`loopback_with_the_installed_programs`]): the alert comes while the capture is open.
#[test]
fn a_port_scan_on_the_loopback_interface() {
    let required = std::env::var("OXISHARK_REQUIRE_CAPTURE").unwrap_or_default();
    let mut path = std::env::split_paths(&std::env::var_os("PATH").unwrap()).collect::<Vec<_>>();
    path.extend(["/usr/sbin", "/usr/local/sbin", "/sbin"].map(PathBuf::from));
    let Some(program) = path.iter().map(|d| d.join("dumpcap")).find(|p| p.is_file()) else {
        assert!(!required.contains("dumpcap"), "not installed");
        eprintln!("skipped: dumpcap is not installed");
        return;
    };
    // Ports that nobody listens on: they were free a moment ago.
    let free = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ports: Vec<u16> = [(); 8]
        .map(|()| free())
        .iter()
        .map(|l| l.local_addr().unwrap().port())
        .collect();
    let filter: Vec<_> = ports.iter().map(|p| format!("tcp port {p}")).collect();
    let body = format!("exec '{}' \"$@\"", program.display());
    let fake = Fake::new("dumpcap", &body, &[]);
    let rules = concat!(env!("CARGO_MANIFEST_DIR"), "/rules/builtin.rules");
    let interface = if cfg!(target_os = "linux") {
        "lo"
    } else {
        "lo0"
    };
    let filter = filter.join(" or ");
    let mut run = fake.spawn(&[
        "-i", interface, "-f", &filter, "--rules", rules, "-d", "live",
    ]);
    let deadline = Instant::now() + PATIENCE;
    while !fake.dir.join("live/conn.log").exists() {
        if !run.is_running() {
            let (_, err) = run.finish();
            assert!(!required.contains("dumpcap"), "{err}");
            eprintln!("skipped: no capture on {interface}:\n{err}");
            return;
        }
        assert!(Instant::now() < deadline, "the capture does not begin");
        std::thread::sleep(Duration::from_millis(10));
    }
    let start = Instant::now();
    for port in &ports {
        assert!(std::net::TcpStream::connect(("127.0.0.1", *port)).is_err());
    }
    fake.wait_for_rows("live/notice.log", 2);
    eprintln!("the alerts came {:?} after the scan began", start.elapsed());
    assert!(run.is_running());
    let log = fake.read("live/notice.log");
    assert!(
        log.contains("\tScan::Port_Scan\t127.0.0.1 scanned at least 6 ports in 60s\t"),
        "{log}"
    );
    run.signal("-INT");
    let (code, err) = run.finish();
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(rows(&fake.read("live/notice.log")), rows(&log));
}

/// The installed programs on the loopback interface, with a request of this test only. A program that
/// is missing or may not capture is passed over, unless `OXISHARK_REQUIRE_CAPTURE` names it, as it
/// does in CI.
#[test]
fn loopback_with_the_installed_programs() {
    let required = std::env::var("OXISHARK_REQUIRE_CAPTURE").unwrap_or_default();
    let mut path = std::env::split_paths(&std::env::var_os("PATH").unwrap()).collect::<Vec<_>>();
    path.extend(["/usr/sbin", "/usr/local/sbin", "/sbin"].map(PathBuf::from));
    for name in ["dumpcap", "tcpdump"] {
        let found = path.iter().map(|dir| dir.join(name)).find(|p| p.is_file());
        let result = found
            .ok_or_else(|| "not installed".to_owned())
            .and_then(|program| loopback(name, &program));
        if let Err(reason) = result {
            assert!(!required.contains(name), "{name}: {reason}");
            // Said aloud, not passed over: `cargo test -- --nocapture` shows it.
            eprintln!("skipped {name}: {reason}");
        }
    }
}

/// Captures one connection with `program`, whose output is saved on the way, waits for its row and
/// compares the logs with those of the saved packets. `Err` if the program cannot capture.
fn loopback(name: &str, program: &Path) -> Result<(), String> {
    let interface = if cfg!(target_os = "linux") {
        "lo"
    } else {
        "lo0"
    };
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let target = server.local_addr().unwrap();
    let filter = format!("tcp port {}", target.port());
    let program = program.display();
    // The signal goes to the script, which passes it on.
    let body = format!(
        "PATH=/usr/bin:/bin; mkfifo \"$D/pipe\"; tee \"$D/saved\" < \"$D/pipe\" & T=$!\n\
         '{program}' \"$@\" > \"$D/pipe\" & P=$!\ntrap 'kill -TERM $P' TERM INT\n\
         wait $P; S=$?\nif kill -0 $P 2>/dev/null; then wait $P; S=$?; fi\n\
         wait $T; exit $S"
    );
    let fake = Fake::new(name, &body, &[]);
    let mut run = fake.spawn(&["-i", interface, "-f", &filter, "-d", "live"]);
    let deadline = Instant::now() + PATIENCE;
    while !fake.dir.join("live/conn.log").exists() {
        if !run.is_running() {
            let (_, err) = run.finish();
            return Err(format!("no capture on {interface}:\n{err}"));
        }
        assert!(Instant::now() < deadline, "the capture does not begin");
        std::thread::sleep(Duration::from_millis(10));
    }
    let answer = std::thread::spawn(move || {
        let (mut stream, _) = server.accept().unwrap();
        let mut request = [0; 18];
        stream.read_exact(&mut request).unwrap();
        stream
            .write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nhi")
            .unwrap();
    });
    let mut client = std::net::TcpStream::connect(target).unwrap();
    client.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    client.read_to_end(&mut Vec::new()).unwrap();
    drop(client);
    answer.join().unwrap();
    fake.wait_for_rows("live/conn.log", 1);
    fake.wait_for_rows("live/http.log", 1);
    assert!(run.is_running());
    run.signal("-INT");
    let (code, err) = run.finish();
    assert_eq!(code, Some(0), "{err}");
    let (code, _, err) = fake.run(&["-r", "saved"]);
    assert_eq!(code, Some(0), "{err}");
    for log in ["conn.log", "http.log", "files.log"] {
        let live = fake.read(&format!("live/{log}"));
        assert_eq!(rows(&live), rows(&fake.read(log)), "{name} {log}");
        assert_eq!(rows(&live).len(), 1, "{live}");
    }
    Ok(())
}
