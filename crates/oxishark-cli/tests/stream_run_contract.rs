//! Pins what `stream_run` does around a frame: what is printed when, with `-c` and `-M`, on a
//! damaged or truncated capture, on a closed or full output, with `--ox-strict` after lost state,
//! with `-q`, `-z` tables at the end, the `-T json`/`ek` framing, `-2`, stdin, `--export-objects`,
//! `--ox-log`, `-w` and the preflight order of errors (#979, #1198). The expected output of each
//! case was recorded from the binary before `stream_run` was split; the split must not change
//! any of it: standard output, standard error, exit status and the files that are written.
//! Paths of the run are shown as `{IN}`, `{OUT}` and `{DIR}`.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::unreadable_literal
)]

use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Held while a child is being started, see `check`.
static SPAWN: std::sync::Mutex<()> = std::sync::Mutex::new(());

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

/// Where the capture comes from, relative to the repository root.
enum Src {
    File(&'static str),
    /// The first bytes of a file.
    Truncated(&'static str, usize),
    /// A file with bytes replaced at an offset.
    Patched(&'static str, usize, &'static [u8]),
    /// A capture that a function builds.
    Built(fn() -> Vec<u8>),
}

enum Sink {
    /// A pipe that the test reads.
    Pipe,
    /// `/dev/full`: every write fails.
    Full,
    /// A pipe whose reader is gone: every write is a broken pipe.
    Closed,
}

struct Case {
    args: &'static [&'static str],
    src: Src,
    stdin: bool,
    env: &'static [(&'static str, &'static str)],
    sink: Sink,
    /// `--ox-log-dir {DIR}`: compare names and contents (without the `#open` and `#close` lines);
    /// otherwise (`--export-objects`) names and sizes.
    logs: bool,
}

type Listed = (Vec<u8>, usize, Vec<u8>);

struct Expect {
    code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    /// `{OUT}` and its bytes, `None` if the file must not exist.
    files: Vec<(&'static str, Option<Vec<u8>>)>,
    /// Name, size and (for logs) content of each file of `{DIR}`.
    listing: Option<Vec<Listed>>,
}

fn replace(bytes: &[u8], from: &str, to: &str) -> Vec<u8> {
    let (from, to) = (from.as_bytes(), to.as_bytes());
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn source(src: &Src) -> Vec<u8> {
    let read = |name: &str| fs::read(Path::new(ROOT).join(name)).unwrap();
    match src {
        Src::File(name) => read(name),
        Src::Truncated(name, len) => read(name)[..*len].to_vec(),
        Src::Built(build) => build(),
        Src::Patched(name, at, bytes) => {
            let mut data = read(name);
            data[*at..*at + bytes.len()].copy_from_slice(bytes);
            data
        }
    }
}

/// A pcapng file with one packet (the first of `docs/samples/dns_basic.pcap`) that has `comment`
/// as its comment.
fn commented(comment: &[u8]) -> Vec<u8> {
    fn pad(mut bytes: Vec<u8>) -> Vec<u8> {
        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }
        bytes
    }
    let word = |n: u32| n.to_le_bytes();
    let half = |n: u16| n.to_le_bytes();
    let pcap = fs::read(Path::new(ROOT).join("docs/samples/dns_basic.pcap")).unwrap();
    let link = u32::from_le_bytes(pcap[20..24].try_into().unwrap());
    let length = u32::from_le_bytes(pcap[32..36].try_into().unwrap());
    let packet = &pcap[40..40 + length as usize];
    let mut out = Vec::new();
    // Section header and interface description.
    for part in [
        &word(0x0A0D_0D0A)[..],
        &word(28),
        &word(0x1A2B_3C4D),
        &half(1),
        &half(0),
        &[0xff; 8],
        &word(28),
        &word(1),
        &word(20),
        &half(u16::try_from(link).unwrap()),
        &half(0),
        &word(65535),
        &word(20),
    ] {
        out.extend_from_slice(part);
    }
    // Enhanced packet block with the option opt_comment and the end of options.
    let mut body = Vec::new();
    for part in [
        &word(0)[..],
        &word(0),
        &word(0),
        &word(length),
        &word(length),
    ] {
        body.extend_from_slice(part);
    }
    body.extend(pad(packet.to_vec()));
    body.extend_from_slice(&half(1));
    body.extend_from_slice(&half(u16::try_from(comment.len()).unwrap()));
    body.extend(pad(comment.to_vec()));
    body.extend_from_slice(&[0; 4]);
    let total = word(u32::try_from(body.len() + 12).unwrap());
    out.extend_from_slice(&word(6));
    out.extend_from_slice(&total);
    out.extend(body);
    out.extend_from_slice(&total);
    out
}

fn build_one_line() -> Vec<u8> {
    commented(b"only one")
}

fn build_two_lines() -> Vec<u8> {
    commented(b"first\nsecond")
}

/// The longest comment that a block can hold, made of line ends: one more value than is allowed.
/// `commented`, then the description of a second interface after the last packet.
fn build_late_interface() -> Vec<u8> {
    let mut out = commented(b"x");
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&20u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&20u32.to_le_bytes());
    out
}

/// `build_late_interface`, cut inside the next block.
fn build_late_interface_cut() -> Vec<u8> {
    let mut out = build_late_interface();
    out.extend_from_slice(&[6, 0, 0, 0, 0x30, 0, 0, 0, 0, 0, 0, 0]);
    out
}

fn build_over_limit() -> Vec<u8> {
    commented(&vec![b'\n'; 65535])
}

fn check(case: &Case, want: &Expect) {
    let name = std::thread::current().name().unwrap().to_owned();
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("stream_run_contract")
        .join(&name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("dir")).unwrap();
    let (input, output, listing) = (dir.join("in.cap"), dir.join("out.cap"), dir.join("dir"));
    let data = source(&case.src);
    fs::write(&input, &data).unwrap();
    let (input, output, listing) = (
        input.to_str().unwrap(),
        output.to_str().unwrap(),
        listing.to_str().unwrap(),
    );
    let mut command = Command::new(env!("CARGO_BIN_EXE_oxishark"));
    command
        .env_clear()
        .env("TZ", "UTC")
        .env("OXISHARK_COMPAT", "4.6");
    command.envs(case.env.iter().copied());
    for arg in case.args {
        let arg = arg
            .replace("{IN}", if case.stdin { "-" } else { input })
            .replace("{OUT}", output)
            .replace("{DIR}", listing);
        command.arg(arg);
    }
    command.stdin(if case.stdin {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    command.stderr(Stdio::piped());
    // Every child of this file is started under one lock: while a closed pipe exists, no other
    // thread may fork and hand a copy of its reading end to a child that has not yet exec'd it.
    let spawning = SPAWN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match case.sink {
        Sink::Pipe => {
            command.stdout(Stdio::piped());
        }
        Sink::Full => {
            command.stdout(
                fs::OpenOptions::new()
                    .write(true)
                    .open("/dev/full")
                    .unwrap(),
            );
        }
        Sink::Closed => {
            // The reader exits first, so the first write meets a pipe with nobody to read it.
            let mut gone = Command::new("true").stdin(Stdio::piped()).spawn().unwrap();
            let pipe = gone.stdin.take().unwrap();
            gone.wait().unwrap();
            command.stdout(Stdio::from(pipe));
        }
    }
    let mut child = command.spawn().unwrap();
    drop(spawning);
    let feeder = case.stdin.then(|| {
        let mut stdin = child.stdin.take().unwrap();
        std::thread::spawn(move || {
            // The program may stop reading early (a count, an error): that is not a failure here.
            let _ = stdin.write_all(&data);
        })
    });
    let out = child.wait_with_output().unwrap();
    if let Some(feeder) = feeder {
        feeder.join().unwrap();
    }
    let tidy = |bytes: &[u8]| {
        let bytes = replace(bytes, input, "{IN}");
        let bytes = replace(&bytes, output, "{OUT}");
        replace(&bytes, listing, "{DIR}")
    };
    let show = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    assert_eq!(
        show(&tidy(&out.stdout)),
        show(&want.stdout),
        "{name}: stdout"
    );
    assert_eq!(
        show(&tidy(&out.stderr)),
        show(&want.stderr),
        "{name}: stderr"
    );
    let code = out.status.code().unwrap_or(-1);
    assert_eq!(code, want.code, "{name}: exit status");
    for (path, bytes) in &want.files {
        let got = fs::read(path.replace("{OUT}", output)).ok();
        assert_eq!(got.as_deref(), bytes.as_deref(), "{name}: file {path}");
    }
    if let Some(files) = &want.listing {
        let mut got = Vec::new();
        for entry in fs::read_dir(listing).unwrap() {
            let entry = entry.unwrap();
            // A directory (a made `--export-objects` target) has no bytes to compare.
            let bytes = fs::read(entry.path()).unwrap_or_default();
            let kept = if case.logs {
                bytes
                    .split(|b| *b == b'\n')
                    .filter(|line| !line.starts_with(b"#open") && !line.starts_with(b"#close"))
                    .collect::<Vec<_>>()
                    .join(&b'\n')
            } else {
                Vec::new()
            };
            let len = if case.logs { kept.len() } else { bytes.len() };
            got.push((entry.file_name().as_bytes().to_vec(), len, kept));
        }
        got.sort();
        let want: Vec<_> = files
            .iter()
            .map(|(n, len, c)| (n.clone(), *len, c.clone()))
            .collect();
        assert_eq!(got.len(), want.len(), "{name}: files of {{DIR}}");
        for (g, w) in got.iter().zip(&want) {
            assert_eq!(
                (String::from_utf8_lossy(&g.0), g.1, show(&g.2)),
                (String::from_utf8_lossy(&w.0), w.1, show(&w.2)),
                "{name}: file of {{DIR}}"
            );
        }
    }
}

#[test]
fn text_all() {
    check(
        &Case {
            args: &["-r", "{IN}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    3   0.020000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
&b"    4   0.030000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 87 GET /report HTTP/1.1 \n"[..],
&b"    5   0.040000   192.0.2.20 \xe2\x86\x92 192.0.2.80   TCP 62 40002 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    6   0.050000   192.0.2.80 \xe2\x86\x92 192.0.2.20   TCP 62 80 \xe2\x86\x92 40002 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    7   0.060000   192.0.2.20 \xe2\x86\x92 192.0.2.80   TCP 54 40002 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
&b"    8   0.070000   192.0.2.10 \xe2\x86\x92 192.0.2.80   HTTP 62 GET /report HTTP/1.1 \n"[..],
&b"    9   0.080000   192.0.2.80 \xe2\x86\x92 192.0.2.10   HTTP 94 HTTP/1.1 200 OK \n"[..],
&b"   10   0.090000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=42 Ack=41 Win=1048576 Len=0\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_count() {
    check(
        &Case {
            args: &["-r", "{IN}", "-c", "3"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    3   0.020000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_count_exact_all() {
    check(
        &Case {
            args: &["-r", "{IN}", "-c", "10"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    3   0.020000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
&b"    4   0.030000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 87 GET /report HTTP/1.1 \n"[..],
&b"    5   0.040000   192.0.2.20 \xe2\x86\x92 192.0.2.80   TCP 62 40002 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    6   0.050000   192.0.2.80 \xe2\x86\x92 192.0.2.20   TCP 62 80 \xe2\x86\x92 40002 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    7   0.060000   192.0.2.20 \xe2\x86\x92 192.0.2.80   TCP 54 40002 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
&b"    8   0.070000   192.0.2.10 \xe2\x86\x92 192.0.2.80   HTTP 62 GET /report HTTP/1.1 \n"[..],
&b"    9   0.080000   192.0.2.80 \xe2\x86\x92 192.0.2.10   HTTP 94 HTTP/1.1 200 OK \n"[..],
&b"   10   0.090000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=42 Ack=41 Win=1048576 Len=0\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_filter() {
    check(
        &Case {
            args: &["-r", "{IN}", "-Y", "http"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    8   0.070000   192.0.2.10 \xe2\x86\x92 192.0.2.80   HTTP 62 GET /report HTTP/1.1 \n"[..],
&b"    9   0.080000   192.0.2.80 \xe2\x86\x92 192.0.2.10   HTTP 94 HTTP/1.1 200 OK \n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_filter_count() {
    check(
        &Case {
            args: &["-r", "{IN}", "-Y", "tcp.port==80", "-c", "2"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_verbose() {
    check(
        &Case {
            args: &["-r", "{IN}", "-V", "-c", "2"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: -V and -O currently require selected PDML fields\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_hex() {
    check(
        &Case {
            args: &["-r", "{IN}", "-x", "-c", "2"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"0000  02 00 00 00 00 02 02 00 00 00 00 01 08 00 45 00   ..............E.\n"[..],
                &b"0010  00 30 00 00 40 00 40 06 b6 6d c0 00 02 0a c0 00   .0..@.@..m......\n"[..],
                &b"0020  02 50 9c 41 00 50 00 00 03 e8 00 00 00 00 70 02   .P.A.P........p.\n"[..],
                &b"0030  20 00 3f 44 00 00 02 04 05 b4 01 03 03 07          .?D..........\n"[..],
                &b"\n"[..],
                &b"0000  02 00 00 00 00 02 02 00 00 00 00 01 08 00 45 00   ..............E.\n"[..],
                &b"0010  00 30 00 00 40 00 40 06 b6 6d c0 00 02 50 c0 00   .0..@.@..m...P..\n"[..],
                &b"0020  02 0a 00 50 9c 41 00 00 13 88 00 00 03 e9 70 12   ...P.A........p.\n"[..],
                &b"0030  20 00 2b ab 00 00 02 04 05 b4 01 03 03 07          .+...........\n"[..],
                &b"\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_quiet() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_reset_count() {
    check(
        &Case {
            args: &["-r", "{IN}", "-M", "4", "-c", "9"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: -M requires selected fields without statistics, capture writes or captured names\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_stdin() {
    check(
        &Case {
            args: &["-r", "{IN}", "-c", "4"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: true,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    3   0.020000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
&b"    4   0.030000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 87 GET /report HTTP/1.1 \n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_dns_v4_v6() {
    check(
        &Case {
            args: &["-r", "{IN}"],
            src: Src::File("docs/samples/dns_basic.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000    192.0.2.1 \xe2\x86\x92 192.0.2.2    DNS 73 Standard query 0x04d2 A alpha.example\n"[..],
&b"    2   1.000000    192.0.2.1 \xe2\x86\x92 192.0.2.2    UDP 60 55555 \xe2\x86\x92 60001 Len=9\n"[..],
&b"    3   2.000000  2001:db8::1 \xe2\x86\x92 2001:db8::2  DNS 92 Standard query 0x04d2 AAAA beta.example\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_pcapng() {
    check(
        &Case {
            args: &["-r", "{IN}"],
            src: Src::File("docs/samples/dns_basic.pcapng"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000    192.0.2.1 \xe2\x86\x92 192.0.2.2    DNS 73 Standard query 0x04d2 A alpha.example\n"[..],
&b"    2   1.000000    192.0.2.1 \xe2\x86\x92 192.0.2.2    UDP 60 55555 \xe2\x86\x92 60001 Len=9\n"[..],
&b"    3   2.000000  2001:db8::1 \xe2\x86\x92 2001:db8::2  DNS 92 Standard query 0x04d2 AAAA beta.example\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_arp() {
    check(
        &Case {
            args: &["-r", "{IN}"],
            src: Src::File("corpus/synthetic/arp_icmp.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000 aa:bb:cc:00:00:01 \xe2\x86\x92 Broadcast    ARP 42 Who has 10.0.0.1? Tell 10.0.0.5\n"[..],
&b"    2   0.010000 aa:bb:cc:00:00:02 \xe2\x86\x92 aa:bb:cc:00:00:01 ARP 42 10.0.0.1 is at aa:bb:cc:00:00:02\n"[..],
&b"    3   0.020000     10.0.0.5 \xe2\x86\x92 10.0.0.1     ICMP 46 Echo (ping) request  id=0x0000, seq=0/0, ttl=64\n"[..],
&b"    4   0.030000      fe80::1 \xe2\x86\x92 fe80::2      ICMPv6 62 Echo (ping) request id=0x0000, seq=0, hop limit=64\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_ip_frag() {
    check(
        &Case {
            args: &["-r", "{IN}"],
            src: Src::File("corpus/synthetic/ipv4_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000     10.0.0.5 \xe2\x86\x92 10.0.0.1     IPv4 1034 [oxishark] IP protocol 17\n"[..],
&b"    2   0.010000     10.0.0.5 \xe2\x86\x92 10.0.0.1     IPv4 1034 [oxishark] IP protocol 17\n"[..],
&b"    3   0.020000     10.0.0.5 \xe2\x86\x92 10.0.0.1     IPv4 1034 [oxishark] IP protocol 17\n"[..],
&b"    4   0.030000     10.0.0.5 \xe2\x86\x92 10.0.0.1     UDP 42 [oxishark] 5000 \xe2\x86\x92 6000\n"[..],
].concat(),
            stderr: b"oxishark: 4 of 4 packets have [oxishark] in the list: tshark may describe them differently\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_v6_frag() {
    check(
        &Case {
            args: &["-r", "{IN}", "-c", "6"],
            src: Src::File("corpus/synthetic/ip_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000     10.0.0.5 \xe2\x86\x92 10.0.0.9     IPv4 1514 [oxishark] IP protocol 17\n"[..],
&b"    2   0.000200     10.0.0.5 \xe2\x86\x92 10.0.0.9     IPv4 1514 [oxishark] IP protocol 17\n"[..],
&b"    3   0.000400     10.0.0.5 \xe2\x86\x92 10.0.0.9     ECHO 82 [oxishark] 40001 \xe2\x86\x92 7\n"[..],
&b"    4   0.000900     10.0.0.9 \xe2\x86\x92 10.0.0.5     IPv4 1514 [oxishark] IP protocol 17\n"[..],
&b"    5   0.001100     10.0.0.9 \xe2\x86\x92 10.0.0.5     IPv4 1514 [oxishark] IP protocol 17\n"[..],
&b"    6   0.001300     10.0.0.9 \xe2\x86\x92 10.0.0.5     ECHO 82 [oxishark] 7 \xe2\x86\x92 40001\n"[..],
].concat(),
            stderr: b"oxishark: 6 of 6 packets have [oxishark] in the list: tshark may describe them differently\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_compat42() {
    check(
        &Case {
            args: &["-r", "{IN}", "-c", "3"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_COMPAT", "4.2.2")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    3   0.020000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_compat40() {
    check(
        &Case {
            args: &["-r", "{IN}", "-c", "3"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_COMPAT", "4.0.0")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 [oxishark] 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 [oxishark] 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    3   0.020000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 54 [oxishark] 40001 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
].concat(),
            stderr: b"oxishark: 3 of 3 packets have [oxishark] in the list: tshark may describe them differently\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_two_pass() {
    check(
        &Case {
            args: &["-r", "{IN}", "-2", "-Y", "http"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: -2 currently requires selected fields in fields, json or ek without flow tracking\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_two_pass_count() {
    check(
        &Case {
            args: &["-r", "{IN}", "-2", "-Y", "tcp.port==40001", "-c", "3"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: -2 currently requires selected fields in fields, json or ek without flow tracking\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_two_pass_truncated() {
    check(
        &Case {
            args: &["-r", "{IN}", "-2", "-Y", "http"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: -2 currently requires selected fields in fields, json or ek without flow tracking\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_two_pass_stdin() {
    check(
        &Case {
            args: &["-r", "{IN}", "-2", "-Y", "http"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: true,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: -2 currently requires selected fields in fields, json or ek without flow tracking\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_resolve_names() {
    check(
        &Case {
            args: &["-r", "{IN}", "-N", "n", "-c", "3"],
            src: Src::File("docs/samples/dns_basic.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: -N n requires selected fields or -H with hosts or conversation/endpoint tables\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_all() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "ip.src",
                "-e",
                "tcp.stream",
                "-e",
                "tcp.dstport",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"1\t192.0.2.10\t0\t80\n"[..],
                &b"2\t192.0.2.80\t0\t40001\n"[..],
                &b"3\t192.0.2.10\t0\t80\n"[..],
                &b"4\t192.0.2.10\t0\t80\n"[..],
                &b"5\t192.0.2.20\t1\t80\n"[..],
                &b"6\t192.0.2.80\t1\t40002\n"[..],
                &b"7\t192.0.2.20\t1\t80\n"[..],
                &b"8\t192.0.2.10\t0\t80\n"[..],
                &b"9\t192.0.2.80\t0\t40001\n"[..],
                &b"10\t192.0.2.10\t0\t80\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_header() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "fields",
                "-E",
                "header=y",
                "-e",
                "frame.number",
                "-e",
                "tcp.flags",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"frame.number\ttcp.flags\n"[..],
                &b"1\t0x0002\n"[..],
                &b"2\t0x0012\n"[..],
                &b"3\t0x0010\n"[..],
                &b"4\t0x0018\n"[..],
                &b"5\t0x0002\n"[..],
                &b"6\t0x0012\n"[..],
                &b"7\t0x0010\n"[..],
                &b"8\t0x0018\n"[..],
                &b"9\t0x0018\n"[..],
                &b"10\t0x0010\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_count() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-c",
                "2",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "ip.src",
                "-e",
                "tcp.stream",
                "-e",
                "tcp.dstport",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"1\t192.0.2.10\t0\t80\n"[..],
                &b"2\t192.0.2.80\t0\t40001\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_filter() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-Y",
                "tcp.flags.syn==1",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "ip.src",
                "-e",
                "tcp.stream",
                "-e",
                "tcp.dstport",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"1\t192.0.2.10\t0\t80\n"[..],
                &b"2\t192.0.2.80\t0\t40001\n"[..],
                &b"5\t192.0.2.20\t1\t80\n"[..],
                &b"6\t192.0.2.80\t1\t40002\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_filter_none() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-Y",
                "dns",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "ip.src",
                "-e",
                "tcp.stream",
                "-e",
                "tcp.dstport",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_stdin() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "ip.src",
                "-e",
                "tcp.stream",
                "-e",
                "tcp.dstport",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: true,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"1\t192.0.2.10\t0\t80\n"[..],
                &b"2\t192.0.2.80\t0\t40001\n"[..],
                &b"3\t192.0.2.10\t0\t80\n"[..],
                &b"4\t192.0.2.10\t0\t80\n"[..],
                &b"5\t192.0.2.20\t1\t80\n"[..],
                &b"6\t192.0.2.80\t1\t40002\n"[..],
                &b"7\t192.0.2.20\t1\t80\n"[..],
                &b"8\t192.0.2.10\t0\t80\n"[..],
                &b"9\t192.0.2.80\t0\t40001\n"[..],
                &b"10\t192.0.2.10\t0\t80\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_time() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "fields",
                "-e",
                "frame.time_relative",
                "-e",
                "frame.time_delta",
                "-e",
                "frame.len",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"0.000000000\t\t62\n"[..],
                &b"0.010000000\t0.010000000\t62\n"[..],
                &b"0.020000000\t0.010000000\t54\n"[..],
                &b"0.030000000\t0.010000000\t87\n"[..],
                &b"0.040000000\t0.010000000\t62\n"[..],
                &b"0.050000000\t0.010000000\t62\n"[..],
                &b"0.060000000\t0.010000000\t54\n"[..],
                &b"0.070000000\t0.010000000\t62\n"[..],
                &b"0.080000000\t0.010000000\t94\n"[..],
                &b"0.090000000\t0.010000000\t54\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_packet_columns() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "fields",
                "-e",
                "frame.interface_id",
                "-e",
                "frame.comment",
            ],
            src: Src::File("docs/samples/dns_basic.pcapng"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [&b"0\t\n"[..], &b"0\t\n"[..], &b"0\t\n"[..]].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_protocols() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "fields", "-e", "ip", "-e", "ipv6", "-e", "udp", "-e", "dns"],
            src: Src::File("docs/samples/dns_basic.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"Internet Protocol Version 4, Src: 192.0.2.1, Dst: 192.0.2.2\t\tUser Datagram Protocol, Src Port: 55555, Dst Port: 53\tDomain Name System (query)\n"[..],
&b"Internet Protocol Version 4, Src: 192.0.2.1, Dst: 192.0.2.2\t\tUser Datagram Protocol, Src Port: 55555, Dst Port: 60001\t\n"[..],
&b"\tInternet Protocol Version 6, Src: 2001:db8::1, Dst: 2001:db8::2\tUser Datagram Protocol, Src Port: 55555, Dst Port: 53\tDomain Name System (query)\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_reset_count() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-M",
                "3",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "tcp.stream",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"1\t0\n"[..],
                &b"2\t0\n"[..],
                &b"3\t0\n"[..],
                &b"1\t0\n"[..],
                &b"2\t1\n"[..],
                &b"3\t1\n"[..],
                &b"1\t0\n"[..],
                &b"2\t1\n"[..],
                &b"3\t1\n"[..],
                &b"1\t0\n"[..],
            ]
            .concat(),
            stderr: [
                &b"resetting session.\n"[..],
                &b"resetting session.\n"[..],
                &b"resetting session.\n"[..],
            ]
            .concat(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_truncated() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "tcp.stream", "-e", "tcp.dstport"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: [
&b"1\t192.0.2.10\t0\t80\n"[..],
&b"2\t192.0.2.80\t0\t40001\n"[..],
&b"3\t192.0.2.10\t0\t80\n"[..],
&b"4\t192.0.2.10\t0\t80\n"[..],
&b"5\t192.0.2.20\t1\t80\n"[..],
&b"6\t192.0.2.80\t1\t40002\n"[..],
&b"7\t192.0.2.20\t1\t80\n"[..],
&b"8\t192.0.2.10\t0\t80\n"[..],
].concat(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 8.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_truncated_header() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "tcp.stream", "-e", "tcp.dstport"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 30),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: Vec::new(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 0.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_truncated_global() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "ip.src",
                "-e",
                "tcp.stream",
                "-e",
                "tcp.dstport",
            ],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 24),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_truncated_midrecord() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "tcp.stream", "-e", "tcp.dstport"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 50),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: Vec::new(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 0.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_damaged_length() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "tcp.stream", "-e", "tcp.dstport"],
            src: Src::Patched("docs/samples/tcp_eviction.pcap", 110, &[0xff, 0xff, 0xff, 0x7f]),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: b"1\t192.0.2.10\t0\t80\n".to_vec(),
            stderr: b"oxishark: The capture file appears to be damaged or corrupt: pcap: File has 2147483647-byte packet, bigger than maximum of 262144.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_damaged_short() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "tcp.stream", "-e", "tcp.dstport"],
            src: Src::Patched("docs/samples/tcp_eviction.pcap", 361, &[0x10, 0x00, 0x00, 0x00]),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: [
&b"1\t192.0.2.10\t0\t80\n"[..],
&b"2\t192.0.2.80\t0\t40001\n"[..],
&b"3\t192.0.2.10\t0\t80\n"[..],
&b"4\t192.0.2.10\t0\t80\n"[..],
&b"5\t\t\t\n"[..],
].concat(),
            stderr: b"oxishark: The capture file appears to be damaged or corrupt: pcap: File has 12608438-byte packet, bigger than maximum of 262144.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_damaged_with_count() {
    check(
        &Case {
            args: &["-r", "{IN}", "-c", "2", "-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "tcp.stream", "-e", "tcp.dstport"],
            src: Src::Patched("docs/samples/tcp_eviction.pcap", 110, &[0xff, 0xff, 0xff, 0x7f]),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: b"1\t192.0.2.10\t0\t80\n".to_vec(),
            stderr: b"oxishark: The capture file appears to be damaged or corrupt: pcap: File has 2147483647-byte packet, bigger than maximum of 262144.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_damaged_stdin() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "tcp.stream", "-e", "tcp.dstport"],
            src: Src::Patched("docs/samples/tcp_eviction.pcap", 110, &[0xff, 0xff, 0xff, 0x7f]),
            stdin: true,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: b"1\t192.0.2.10\t0\t80\n".to_vec(),
            stderr: b"oxishark: The capture file appears to be damaged or corrupt: pcap: File has 2147483647-byte packet, bigger than maximum of 262144.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_truncated_stdin() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "tcp.stream", "-e", "tcp.dstport"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: true,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: [
&b"1\t192.0.2.10\t0\t80\n"[..],
&b"2\t192.0.2.80\t0\t40001\n"[..],
&b"3\t192.0.2.10\t0\t80\n"[..],
&b"4\t192.0.2.10\t0\t80\n"[..],
&b"5\t192.0.2.20\t1\t80\n"[..],
&b"6\t192.0.2.80\t1\t40002\n"[..],
&b"7\t192.0.2.20\t1\t80\n"[..],
&b"8\t192.0.2.10\t0\t80\n"[..],
].concat(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 8.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_truncated_quiet() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "tcp.stream", "-e", "tcp.dstport"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: [
&b"1\t192.0.2.10\t0\t80\n"[..],
&b"2\t192.0.2.80\t0\t40001\n"[..],
&b"3\t192.0.2.10\t0\t80\n"[..],
&b"4\t192.0.2.10\t0\t80\n"[..],
&b"5\t192.0.2.20\t1\t80\n"[..],
&b"6\t192.0.2.80\t1\t40002\n"[..],
&b"7\t192.0.2.20\t1\t80\n"[..],
&b"8\t192.0.2.10\t0\t80\n"[..],
].concat(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 8.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn json_all() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "json", "-c", "4"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: JSON and EK currently require -e fields\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn json_selected() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "json",
                "-e",
                "frame.number",
                "-e",
                "ip.src",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"[\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"1\"\n"[..],
                &b"        ],\n"[..],
                &b"        \"ip.src\": [\n"[..],
                &b"          \"192.0.2.10\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"2\"\n"[..],
                &b"        ],\n"[..],
                &b"        \"ip.src\": [\n"[..],
                &b"          \"192.0.2.80\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"3\"\n"[..],
                &b"        ],\n"[..],
                &b"        \"ip.src\": [\n"[..],
                &b"          \"192.0.2.10\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"4\"\n"[..],
                &b"        ],\n"[..],
                &b"        \"ip.src\": [\n"[..],
                &b"          \"192.0.2.10\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"5\"\n"[..],
                &b"        ],\n"[..],
                &b"        \"ip.src\": [\n"[..],
                &b"          \"192.0.2.20\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"6\"\n"[..],
                &b"        ],\n"[..],
                &b"        \"ip.src\": [\n"[..],
                &b"          \"192.0.2.80\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"7\"\n"[..],
                &b"        ],\n"[..],
                &b"        \"ip.src\": [\n"[..],
                &b"          \"192.0.2.20\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"8\"\n"[..],
                &b"        ],\n"[..],
                &b"        \"ip.src\": [\n"[..],
                &b"          \"192.0.2.10\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"9\"\n"[..],
                &b"        ],\n"[..],
                &b"        \"ip.src\": [\n"[..],
                &b"          \"192.0.2.80\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"10\"\n"[..],
                &b"        ],\n"[..],
                &b"        \"ip.src\": [\n"[..],
                &b"          \"192.0.2.10\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  }\n"[..],
                &b"]\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn json_none() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "json", "-Y", "dns"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: JSON and EK currently require -e fields\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn json_count_one() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "json", "-c", "1"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: JSON and EK currently require -e fields\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn json_truncated() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "json", "-e", "frame.number"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: [
&b"[\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"frame.number\": [\n"[..],
&b"          \"1\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"frame.number\": [\n"[..],
&b"          \"2\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"frame.number\": [\n"[..],
&b"          \"3\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"frame.number\": [\n"[..],
&b"          \"4\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"frame.number\": [\n"[..],
&b"          \"5\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"frame.number\": [\n"[..],
&b"          \"6\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"frame.number\": [\n"[..],
&b"          \"7\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"frame.number\": [\n"[..],
&b"          \"8\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  }\n"[..],
&b"]\n"[..],
].concat(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 8.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn json_damaged() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "json", "-e", "frame.number"],
            src: Src::Patched("docs/samples/tcp_eviction.pcap", 110, &[0xff, 0xff, 0xff, 0x7f]),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: [
&b"[\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"frame.number\": [\n"[..],
&b"          \"1\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  }\n"[..],
&b"]\n"[..],
].concat(),
            stderr: b"oxishark: The capture file appears to be damaged or corrupt: pcap: File has 2147483647-byte packet, bigger than maximum of 262144.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn json_stdin() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "json", "-e", "frame.number"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: true,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"[\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"1\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"2\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"3\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"4\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"5\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"6\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"7\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"8\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"9\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  },\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-2023-11-14\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"10\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  }\n"[..],
                &b"]\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn jsonraw() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "jsonraw", "-c", "2"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: jsonraw currently requires -j frame\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn ek_all() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "ek", "-c", "4"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: JSON and EK currently require -e fields\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn ek_none() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "ek", "-Y", "dns"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: JSON and EK currently require -e fields\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn ek_truncated() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "ek", "-e", "frame.number"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: [
&b"{\"index\":{\"_index\":\"packets-2023-11-14\"}}\n"[..],
&b"{\"timestamp\":\"1700000000000\",\"layers\":{\"frame_number\":[\"1\"]}}\n"[..],
&b"{\"index\":{\"_index\":\"packets-2023-11-14\"}}\n"[..],
&b"{\"timestamp\":\"1700000000010\",\"layers\":{\"frame_number\":[\"2\"]}}\n"[..],
&b"{\"index\":{\"_index\":\"packets-2023-11-14\"}}\n"[..],
&b"{\"timestamp\":\"1700000000020\",\"layers\":{\"frame_number\":[\"3\"]}}\n"[..],
&b"{\"index\":{\"_index\":\"packets-2023-11-14\"}}\n"[..],
&b"{\"timestamp\":\"1700000000030\",\"layers\":{\"frame_number\":[\"4\"]}}\n"[..],
&b"{\"index\":{\"_index\":\"packets-2023-11-14\"}}\n"[..],
&b"{\"timestamp\":\"1700000000040\",\"layers\":{\"frame_number\":[\"5\"]}}\n"[..],
&b"{\"index\":{\"_index\":\"packets-2023-11-14\"}}\n"[..],
&b"{\"timestamp\":\"1700000000050\",\"layers\":{\"frame_number\":[\"6\"]}}\n"[..],
&b"{\"index\":{\"_index\":\"packets-2023-11-14\"}}\n"[..],
&b"{\"timestamp\":\"1700000000060\",\"layers\":{\"frame_number\":[\"7\"]}}\n"[..],
&b"{\"index\":{\"_index\":\"packets-2023-11-14\"}}\n"[..],
&b"{\"timestamp\":\"1700000000070\",\"layers\":{\"frame_number\":[\"8\"]}}\n"[..],
].concat(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 8.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn ek_damaged() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "ek", "-e", "frame.number"],
            src: Src::Patched("docs/samples/tcp_eviction.pcap", 110, &[0xff, 0xff, 0xff, 0x7f]),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: [
&b"{\"index\":{\"_index\":\"packets-2023-11-14\"}}\n"[..],
&b"{\"timestamp\":\"1700000000000\",\"layers\":{\"frame_number\":[\"1\"]}}\n"[..],
].concat(),
            stderr: b"oxishark: The capture file appears to be damaged or corrupt: pcap: File has 2147483647-byte packet, bigger than maximum of 262144.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn pdml_count() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "pdml", "-c", "2"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: PDML currently requires selected -e fields without statistics\n"
                .to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn pdml_truncated() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "pdml", "-c", "20"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: PDML currently requires selected -e fields without statistics\n"
                .to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn psml_count() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "psml", "-c", "3"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"[..],
concat!("<psml version=\"0\" creator=\"oxishark/", env!("CARGO_PKG_VERSION"), "\">\n").as_bytes(),
&b"<structure>\n"[..],
&b"<section>No.</section>\n"[..],
&b"<section>Time</section>\n"[..],
&b"<section>Source</section>\n"[..],
&b"<section>Destination</section>\n"[..],
&b"<section>Protocol</section>\n"[..],
&b"<section>Length</section>\n"[..],
&b"<section>Info</section>\n"[..],
&b"</structure>\n"[..],
&b"\n"[..],
&b"<packet>\n"[..],
&b"<section>1</section>\n"[..],
&b"<section>0.000000</section>\n"[..],
&b"<section>192.0.2.10</section>\n"[..],
&b"<section>192.0.2.80</section>\n"[..],
&b"<section>TCP</section>\n"[..],
&b"<section>62</section>\n"[..],
&b"<section>40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128</section>\n"[..],
&b"</packet>\n"[..],
&b"\n"[..],
&b"<packet>\n"[..],
&b"<section>2</section>\n"[..],
&b"<section>0.010000</section>\n"[..],
&b"<section>192.0.2.80</section>\n"[..],
&b"<section>192.0.2.10</section>\n"[..],
&b"<section>TCP</section>\n"[..],
&b"<section>62</section>\n"[..],
&b"<section>80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128</section>\n"[..],
&b"</packet>\n"[..],
&b"\n"[..],
&b"<packet>\n"[..],
&b"<section>3</section>\n"[..],
&b"<section>0.020000</section>\n"[..],
&b"<section>192.0.2.10</section>\n"[..],
&b"<section>192.0.2.80</section>\n"[..],
&b"<section>TCP</section>\n"[..],
&b"<section>54</section>\n"[..],
&b"<section>40001 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0</section>\n"[..],
&b"</packet>\n"[..],
&b"\n"[..],
&b"</psml>\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_truncated() {
    check(
        &Case {
            args: &["-r", "{IN}"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    3   0.020000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
&b"    4   0.030000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 87 GET /report HTTP/1.1 \n"[..],
&b"    5   0.040000   192.0.2.20 \xe2\x86\x92 192.0.2.80   TCP 62 40002 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    6   0.050000   192.0.2.80 \xe2\x86\x92 192.0.2.20   TCP 62 80 \xe2\x86\x92 40002 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    7   0.060000   192.0.2.20 \xe2\x86\x92 192.0.2.80   TCP 54 40002 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
&b"    8   0.070000   192.0.2.10 \xe2\x86\x92 192.0.2.80   HTTP 62 GET /report HTTP/1.1 \n"[..],
].concat(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 8.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_damaged() {
    check(
        &Case {
            args: &["-r", "{IN}"],
            src: Src::Patched("docs/samples/tcp_eviction.pcap", 110, &[0xff, 0xff, 0xff, 0x7f]),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n".to_vec(),
            stderr: b"oxishark: The capture file appears to be damaged or corrupt: pcap: File has 2147483647-byte packet, bigger than maximum of 262144.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_truncated_count_before() {
    check(
        &Case {
            args: &["-r", "{IN}", "-c", "3"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    3   0.020000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_truncated_count_after() {
    check(
        &Case {
            args: &["-r", "{IN}", "-c", "12"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    3   0.020000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
&b"    4   0.030000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 87 GET /report HTTP/1.1 \n"[..],
&b"    5   0.040000   192.0.2.20 \xe2\x86\x92 192.0.2.80   TCP 62 40002 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    6   0.050000   192.0.2.80 \xe2\x86\x92 192.0.2.20   TCP 62 80 \xe2\x86\x92 40002 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    7   0.060000   192.0.2.20 \xe2\x86\x92 192.0.2.80   TCP 54 40002 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
&b"    8   0.070000   192.0.2.10 \xe2\x86\x92 192.0.2.80   HTTP 62 GET /report HTTP/1.1 \n"[..],
].concat(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 8.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_truncated_global() {
    check(
        &Case {
            args: &["-r", "{IN}"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 24),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_truncated_midrecord() {
    check(
        &Case {
            args: &["-r", "{IN}"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 50),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: Vec::new(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 0.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_damaged_quiet() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q"],
            src: Src::Patched("docs/samples/tcp_eviction.pcap", 110, &[0xff, 0xff, 0xff, 0x7f]),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: Vec::new(),
            stderr: b"oxishark: The capture file appears to be damaged or corrupt: pcap: File has 2147483647-byte packet, bigger than maximum of 262144.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_quiet_conv_tcp() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "conv,tcp"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"================================================================================\n"[..],
&b"TCP Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"192.0.2.10:40001           <-> 192.0.2.80:80                    2 156 bytes       5 319 bytes       7 475 bytes     0.000000000         0.0900\n"[..],
&b"192.0.2.20:40002           <-> 192.0.2.80:80                    1 62 bytes        2 116 bytes       3 178 bytes     0.040000000         0.0200\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_quiet_conv_ip() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "conv,ip"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"================================================================================\n"[..],
&b"IPv4 Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"192.0.2.10           <-> 192.0.2.80                 2 156 bytes       5 319 bytes       7 475 bytes     0.000000000         0.0900\n"[..],
&b"192.0.2.20           <-> 192.0.2.80                 1 62 bytes        2 116 bytes       3 178 bytes     0.040000000         0.0200\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_quiet_conv_udp() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "conv,udp"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"================================================================================\n"[..],
&b"UDP Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_quiet_endpoints_ip() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "endpoints,ip"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"================================================================================\n"[..],
&b"IPv4 Endpoints\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                       | Packets | |  Bytes  | | Tx Packets | | Tx Bytes | | Rx Packets | | Rx Bytes |\n"[..],
&b"192.0.2.80                     10   653 bytes           3      218 bytes            7      435 bytes   \n"[..],
&b"192.0.2.10                      7   475 bytes           5      319 bytes            2      156 bytes   \n"[..],
&b"192.0.2.20                      3   178 bytes           2      116 bytes            1      62 bytes    \n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_quiet_endpoints_tcp() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "endpoints,tcp"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"================================================================================\n"[..],
&b"TCP Endpoints\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                       |  Port  | | Packets | |  Bytes  | | Tx Packets | | Tx Bytes | | Rx Packets | | Rx Bytes |\n"[..],
&b"192.0.2.80                   80           10   653 bytes           3      218 bytes            7      435 bytes   \n"[..],
&b"192.0.2.10                40001            7   475 bytes           5      319 bytes            2      156 bytes   \n"[..],
&b"192.0.2.20                40002            3   178 bytes           2      116 bytes            1      62 bytes    \n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_quiet_io_phs() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "io,phs"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"\n"[..],
                &b"===================================================================\n"[..],
                &b"Protocol Hierarchy Statistics\n"[..],
                &b"Filter: \n"[..],
                &b"\n"[..],
                &b"frame                                    frames:10 bytes:653\n"[..],
                &b"  eth                                    frames:10 bytes:653\n"[..],
                &b"    ip                                   frames:10 bytes:653\n"[..],
                &b"      tcp                                frames:10 bytes:653\n"[..],
                &b"        http                             frames:2 bytes:156\n"[..],
                &b"===================================================================\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_quiet_io_stat_0p05() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "io,stat,0.05"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"\n"[..],
                &b"=================================\n"[..],
                &b"| IO Statistics                 |\n"[..],
                &b"|                               |\n"[..],
                &b"| Duration: 0.09 secs           |\n"[..],
                &b"| Interval: 0.05 secs           |\n"[..],
                &b"|                               |\n"[..],
                &b"| Col  1: Frames and bytes      |\n"[..],
                &b"|-------------------------------|\n"[..],
                &b"|              |1               |\n"[..],
                &b"| Interval     | Frames | Bytes |\n"[..],
                &b"|-------------------------------|\n"[..],
                &b"| 0.00 <> 0.05 |      5 |   327 |\n"[..],
                &b"| 0.05 <> 0.10 |      5 |   326 |\n"[..],
                &b"=================================\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_quiet_io_stat_0p05_tcp_http() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "io,stat,0.05,tcp,http"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"\n"[..],
                &b"==================================================\n"[..],
                &b"| IO Statistics                                  |\n"[..],
                &b"|                                                |\n"[..],
                &b"| Duration: 0.09 secs                            |\n"[..],
                &b"| Interval: 0.05 secs                            |\n"[..],
                &b"|                                                |\n"[..],
                &b"| Col  1: tcp                                    |\n"[..],
                &b"|      2: http                                   |\n"[..],
                &b"|------------------------------------------------|\n"[..],
                &b"|              |1               |2               |\n"[..],
                &b"| Interval     | Frames | Bytes | Frames | Bytes |\n"[..],
                &b"|------------------------------------------------|\n"[..],
                &b"| 0.00 <> 0.05 |      5 |   327 |      0 |     0 |\n"[..],
                &b"| 0.05 <> 0.10 |      5 |   326 |      2 |   156 |\n"[..],
                &b"==================================================\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_quiet_hosts() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "hosts"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"# TShark hosts output\n"[..],
                &b"#\n"[..],
                &b"# Host data gathered from {IN}\n"[..],
                &b"\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_quiet_dns() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "conv,udp", "-z", "endpoints,ipv6", "-z", "io,phs"],
            src: Src::File("docs/samples/dns_basic.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"\n"[..],
&b"===================================================================\n"[..],
&b"Protocol Hierarchy Statistics\n"[..],
&b"Filter: \n"[..],
&b"\n"[..],
&b"frame                                    frames:3 bytes:225\n"[..],
&b"  eth                                    frames:3 bytes:225\n"[..],
&b"    ip                                   frames:2 bytes:133\n"[..],
&b"      udp                                frames:2 bytes:133\n"[..],
&b"        dns                              frames:1 bytes:73\n"[..],
&b"        data                             frames:1 bytes:60\n"[..],
&b"    ipv6                                 frames:1 bytes:92\n"[..],
&b"      udp                                frames:1 bytes:92\n"[..],
&b"        dns                              frames:1 bytes:92\n"[..],
&b"===================================================================\n"[..],
&b"================================================================================\n"[..],
&b"IPv6 Endpoints\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                       | Packets | |  Bytes  | | Tx Packets | | Tx Bytes | | Rx Packets | | Rx Bytes |\n"[..],
&b"2001:db8::1                     1   92 bytes            1      92 bytes             0      0 bytes     \n"[..],
&b"2001:db8::2                     1   92 bytes            0      0 bytes              1      92 bytes    \n"[..],
&b"================================================================================\n"[..],
&b"================================================================================\n"[..],
&b"UDP Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"192.0.2.1:55555            <-> 192.0.2.2:53                     0 0 bytes         1 73 bytes        1 73 bytes      0.000000000         0.0000\n"[..],
&b"192.0.2.1:55555            <-> 192.0.2.2:60001                  0 0 bytes         1 60 bytes        1 60 bytes      1.000000000         0.0000\n"[..],
&b"2001:db8::1:55555          <-> 2001:db8::2:53                   0 0 bytes         1 92 bytes        1 92 bytes      2.000000000         0.0000\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_with_packets() {
    check(
        &Case {
            args: &["-r", "{IN}", "-z", "conv,tcp", "-z", "io,phs"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    3   0.020000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
&b"    4   0.030000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 87 GET /report HTTP/1.1 \n"[..],
&b"    5   0.040000   192.0.2.20 \xe2\x86\x92 192.0.2.80   TCP 62 40002 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    6   0.050000   192.0.2.80 \xe2\x86\x92 192.0.2.20   TCP 62 80 \xe2\x86\x92 40002 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    7   0.060000   192.0.2.20 \xe2\x86\x92 192.0.2.80   TCP 54 40002 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
&b"    8   0.070000   192.0.2.10 \xe2\x86\x92 192.0.2.80   HTTP 62 GET /report HTTP/1.1 \n"[..],
&b"    9   0.080000   192.0.2.80 \xe2\x86\x92 192.0.2.10   HTTP 94 HTTP/1.1 200 OK \n"[..],
&b"   10   0.090000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=42 Ack=41 Win=1048576 Len=0\n"[..],
&b"\n"[..],
&b"===================================================================\n"[..],
&b"Protocol Hierarchy Statistics\n"[..],
&b"Filter: \n"[..],
&b"\n"[..],
&b"frame                                    frames:10 bytes:653\n"[..],
&b"  eth                                    frames:10 bytes:653\n"[..],
&b"    ip                                   frames:10 bytes:653\n"[..],
&b"      tcp                                frames:10 bytes:653\n"[..],
&b"        http                             frames:2 bytes:156\n"[..],
&b"===================================================================\n"[..],
&b"================================================================================\n"[..],
&b"TCP Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"192.0.2.10:40001           <-> 192.0.2.80:80                    2 156 bytes       5 319 bytes       7 475 bytes     0.000000000         0.0900\n"[..],
&b"192.0.2.20:40002           <-> 192.0.2.80:80                    1 62 bytes        2 116 bytes       3 178 bytes     0.040000000         0.0200\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_with_fields() {
    check(
        &Case {
            args: &["-r", "{IN}", "-z", "conv,tcp", "-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "tcp.stream", "-e", "tcp.dstport"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"1\t192.0.2.10\t0\t80\n"[..],
&b"2\t192.0.2.80\t0\t40001\n"[..],
&b"3\t192.0.2.10\t0\t80\n"[..],
&b"4\t192.0.2.10\t0\t80\n"[..],
&b"5\t192.0.2.20\t1\t80\n"[..],
&b"6\t192.0.2.80\t1\t40002\n"[..],
&b"7\t192.0.2.20\t1\t80\n"[..],
&b"8\t192.0.2.10\t0\t80\n"[..],
&b"9\t192.0.2.80\t0\t40001\n"[..],
&b"10\t192.0.2.10\t0\t80\n"[..],
&b"================================================================================\n"[..],
&b"TCP Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"192.0.2.10:40001           <-> 192.0.2.80:80                    2 156 bytes       5 319 bytes       7 475 bytes     0.000000000         0.0900\n"[..],
&b"192.0.2.20:40002           <-> 192.0.2.80:80                    1 62 bytes        2 116 bytes       3 178 bytes     0.040000000         0.0200\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_filtered() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "conv,tcp,tcp.port==40001", "-z", "io,phs,http"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"\n"[..],
&b"===================================================================\n"[..],
&b"Protocol Hierarchy Statistics\n"[..],
&b"Filter: http\n"[..],
&b"\n"[..],
&b"frame                                    frames:2 bytes:156\n"[..],
&b"  eth                                    frames:2 bytes:156\n"[..],
&b"    ip                                   frames:2 bytes:156\n"[..],
&b"      tcp                                frames:2 bytes:156\n"[..],
&b"        http                             frames:2 bytes:156\n"[..],
&b"===================================================================\n"[..],
&b"================================================================================\n"[..],
&b"TCP Conversations\n"[..],
&b"Filter:tcp.port==40001\n"[..],
&b"                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"192.0.2.10:40001           <-> 192.0.2.80:80                    2 156 bytes       5 319 bytes       7 475 bytes     0.000000000         0.0900\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_display_filter() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-Y", "http", "-z", "conv,tcp", "-z", "io,phs"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"\n"[..],
&b"===================================================================\n"[..],
&b"Protocol Hierarchy Statistics\n"[..],
&b"Filter: \n"[..],
&b"\n"[..],
&b"frame                                    frames:10 bytes:653\n"[..],
&b"  eth                                    frames:10 bytes:653\n"[..],
&b"    ip                                   frames:10 bytes:653\n"[..],
&b"      tcp                                frames:10 bytes:653\n"[..],
&b"        http                             frames:2 bytes:156\n"[..],
&b"===================================================================\n"[..],
&b"================================================================================\n"[..],
&b"TCP Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"192.0.2.10:40001           <-> 192.0.2.80:80                    2 156 bytes       5 319 bytes       7 475 bytes     0.000000000         0.0900\n"[..],
&b"192.0.2.20:40002           <-> 192.0.2.80:80                    1 62 bytes        2 116 bytes       3 178 bytes     0.040000000         0.0200\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_io_stat_filter() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-q",
                "-z",
                "io,stat,0.05,http,tcp.flags.syn==1",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"\n"[..],
                &b"==================================================\n"[..],
                &b"| IO Statistics                                  |\n"[..],
                &b"|                                                |\n"[..],
                &b"| Duration: 0.09 secs                            |\n"[..],
                &b"| Interval: 0.05 secs                            |\n"[..],
                &b"|                                                |\n"[..],
                &b"| Col  1: http                                   |\n"[..],
                &b"|      2: tcp.flags.syn==1                       |\n"[..],
                &b"|------------------------------------------------|\n"[..],
                &b"|              |1               |2               |\n"[..],
                &b"| Interval     | Frames | Bytes | Frames | Bytes |\n"[..],
                &b"|------------------------------------------------|\n"[..],
                &b"| 0.00 <> 0.05 |      0 |     0 |      3 |   186 |\n"[..],
                &b"| 0.05 <> 0.10 |      2 |   156 |      1 |    62 |\n"[..],
                &b"==================================================\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_count() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-c", "5", "-z", "conv,tcp", "-z", "io,phs"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"\n"[..],
&b"===================================================================\n"[..],
&b"Protocol Hierarchy Statistics\n"[..],
&b"Filter: \n"[..],
&b"\n"[..],
&b"frame                                    frames:5 bytes:327\n"[..],
&b"  eth                                    frames:5 bytes:327\n"[..],
&b"    ip                                   frames:5 bytes:327\n"[..],
&b"      tcp                                frames:5 bytes:327\n"[..],
&b"===================================================================\n"[..],
&b"================================================================================\n"[..],
&b"TCP Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"192.0.2.10:40001           <-> 192.0.2.80:80                    1 62 bytes        3 203 bytes       4 265 bytes     0.000000000         0.0300\n"[..],
&b"192.0.2.20:40002           <-> 192.0.2.80:80                    0 0 bytes         1 62 bytes        1 62 bytes      0.040000000         0.0000\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_truncated() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "conv,tcp", "-z", "io,phs"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: [
&b"\n"[..],
&b"===================================================================\n"[..],
&b"Protocol Hierarchy Statistics\n"[..],
&b"Filter: \n"[..],
&b"\n"[..],
&b"frame                                    frames:8 bytes:505\n"[..],
&b"  eth                                    frames:8 bytes:505\n"[..],
&b"    ip                                   frames:8 bytes:505\n"[..],
&b"      tcp                                frames:8 bytes:505\n"[..],
&b"        http                             frames:1 bytes:62\n"[..],
&b"===================================================================\n"[..],
&b"================================================================================\n"[..],
&b"TCP Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"192.0.2.10:40001           <-> 192.0.2.80:80                    1 62 bytes        4 265 bytes       5 327 bytes     0.000000000         0.0700\n"[..],
&b"192.0.2.20:40002           <-> 192.0.2.80:80                    1 62 bytes        2 116 bytes       3 178 bytes     0.040000000         0.0200\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 8.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_damaged() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "conv,tcp", "-z", "io,phs"],
            src: Src::Patched("docs/samples/tcp_eviction.pcap", 110, &[0xff, 0xff, 0xff, 0x7f]),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: [
&b"\n"[..],
&b"===================================================================\n"[..],
&b"Protocol Hierarchy Statistics\n"[..],
&b"Filter: \n"[..],
&b"\n"[..],
&b"frame                                    frames:1 bytes:62\n"[..],
&b"  eth                                    frames:1 bytes:62\n"[..],
&b"    ip                                   frames:1 bytes:62\n"[..],
&b"      tcp                                frames:1 bytes:62\n"[..],
&b"===================================================================\n"[..],
&b"================================================================================\n"[..],
&b"TCP Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"192.0.2.10:40001           <-> 192.0.2.80:80                    0 0 bytes         1 62 bytes        1 62 bytes      0.000000000         0.0000\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: b"oxishark: The capture file appears to be damaged or corrupt: pcap: File has 2147483647-byte packet, bigger than maximum of 262144.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_stdin() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "conv,tcp", "-z", "io,phs"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: true,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"\n"[..],
&b"===================================================================\n"[..],
&b"Protocol Hierarchy Statistics\n"[..],
&b"Filter: \n"[..],
&b"\n"[..],
&b"frame                                    frames:10 bytes:653\n"[..],
&b"  eth                                    frames:10 bytes:653\n"[..],
&b"    ip                                   frames:10 bytes:653\n"[..],
&b"      tcp                                frames:10 bytes:653\n"[..],
&b"        http                             frames:2 bytes:156\n"[..],
&b"===================================================================\n"[..],
&b"================================================================================\n"[..],
&b"TCP Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"192.0.2.10:40001           <-> 192.0.2.80:80                    2 156 bytes       5 319 bytes       7 475 bytes     0.000000000         0.0900\n"[..],
&b"192.0.2.20:40002           <-> 192.0.2.80:80                    1 62 bytes        2 116 bytes       3 178 bytes     0.040000000         0.0200\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_two_pass() {
    check(
        &Case {
            args: &["-r", "{IN}", "-2", "-q", "-Y", "http", "-z", "conv,tcp"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: -2 currently requires selected fields in fields, json or ek without flow tracking\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_udp_fragments() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "conv,udp"],
            src: Src::File("corpus/synthetic/ipv4_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"================================================================================\n"[..],
&b"UDP Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"10.0.0.5:5000              <-> 10.0.0.1:6000                    0 0 bytes         1 42 bytes        1 42 bytes      0.030000000         0.0000\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_v6_fragments() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "conv,udp", "-z", "endpoints,ipv6"],
            src: Src::File("corpus/synthetic/ip_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"================================================================================\n"[..],
&b"IPv6 Endpoints\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                       | Packets | |  Bytes  | | Tx Packets | | Tx Bytes | | Rx Packets | | Rx Bytes |\n"[..],
&b"================================================================================\n"[..],
&b"================================================================================\n"[..],
&b"UDP Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"10.0.0.5:40001             <-> 10.0.0.9:7                       1 1514 bytes       1 1514 bytes       2 3028 bytes     0.000000000         0.0009\n"[..],
&b"10.0.0.5:40002             <-> 10.0.0.9:7                       0 0 bytes         1 1514 bytes       1 1514 bytes     1.001600000         0.0000\n"[..],
&b"10.0.0.5:40003             <-> 10.0.0.9:7                       0 0 bytes         1 1514 bytes       1 1514 bytes     6.003800000         0.0000\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_reset_count() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-M", "5", "-z", "conv,tcp"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: -M requires selected fields without statistics, capture writes or captured names\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_bad_spec_first() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "nonsense"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: -z nonsense: only conv,eth|ip|ipv6|tcp|udp, endpoints,eth|ip|ipv6|tcp|udp, io,stat, io,phs, icmp,srt, icmpv6,srt, plen,tree, ptype,tree, ipv6_ptype,tree, ip_hosts,tree, ipv6_hosts,tree, ip_srcdst,tree, ipv6_srcdst,tree, ip_ttl,tree, ipv6_hop,tree, dests,tree, ipv6_dests,tree, dns,tree, hosts, follow,tcp and follow,udp are supported yet\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn save_all() {
    check(
        &Case {
            args: &["-r", "{IN}", "-w", "{OUT}", "-q"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe8\x00\x00\x00\x00p\x02 \x00?D\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x10g\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x88\x00\x00\x03\xe9p\x12 \x00+\xab\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00 \x8e\x1e\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x10 \x00Wv\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x000\xb5\x1e\x18W\x00\x00\x00W\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00I\x00\x00@\x00@\x06\xb6T\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x18 \x00\x1e\xb6\x00\x00GET /report HTTP/1.1\r\n"[..],
&b"Host: a.exa\x00x\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xdc\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd0\x00\x00\x00\x00p\x02 \x00;Q\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00P\x03\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02P\xc0\x00\x02\x14\x00P\x9cB\x00\x00\x1bX\x00\x00\x07\xd1p\x12 \x00\x1f\xe8\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00`*\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6k\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd1\x00\x00\x1bYP\x10 \x00K\xb3\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00pQ\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\n"[..],
&b"\x00\x00\x13\x89P\x18 \x00c[\x00\x00mple\r\n"[..],
&b"\r\n"[..],
&b"\x00\x00`\x00\x00\x00\x06\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80x\x1f\x18^\x00\x00\x00^\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00P\x00\x00@\x00@\x06\xb6M\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x89\x00\x00\x04\x12P\x18 \x008\xb1\x00\x00HTTP/1.1 200 OK\r\n"[..],
&b"Content-Length: 2\r\n"[..],
&b"\r\n"[..],
&b"ok\x00\x00\x80\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x90\x9f\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\x12\x00\x00\x13\xb1P\x10 \x00W%\x00\x00\x00\x00X\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn save_with_output() {
    check(
        &Case {
            args: &["-r", "{IN}", "-w", "{OUT}", "-T", "fields", "-e", "frame.number"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"1\n"[..],
&b"2\n"[..],
&b"3\n"[..],
&b"4\n"[..],
&b"5\n"[..],
&b"6\n"[..],
&b"7\n"[..],
&b"8\n"[..],
&b"9\n"[..],
&b"10\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe8\x00\x00\x00\x00p\x02 \x00?D\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x10g\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x88\x00\x00\x03\xe9p\x12 \x00+\xab\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00 \x8e\x1e\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x10 \x00Wv\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x000\xb5\x1e\x18W\x00\x00\x00W\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00I\x00\x00@\x00@\x06\xb6T\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x18 \x00\x1e\xb6\x00\x00GET /report HTTP/1.1\r\n"[..],
&b"Host: a.exa\x00x\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xdc\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd0\x00\x00\x00\x00p\x02 \x00;Q\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00P\x03\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02P\xc0\x00\x02\x14\x00P\x9cB\x00\x00\x1bX\x00\x00\x07\xd1p\x12 \x00\x1f\xe8\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00`*\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6k\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd1\x00\x00\x1bYP\x10 \x00K\xb3\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00pQ\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\n"[..],
&b"\x00\x00\x13\x89P\x18 \x00c[\x00\x00mple\r\n"[..],
&b"\r\n"[..],
&b"\x00\x00`\x00\x00\x00\x06\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80x\x1f\x18^\x00\x00\x00^\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00P\x00\x00@\x00@\x06\xb6M\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x89\x00\x00\x04\x12P\x18 \x008\xb1\x00\x00HTTP/1.1 200 OK\r\n"[..],
&b"Content-Length: 2\r\n"[..],
&b"\r\n"[..],
&b"ok\x00\x00\x80\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x90\x9f\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\x12\x00\x00\x13\xb1P\x10 \x00W%\x00\x00\x00\x00X\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn save_filter_count() {
    check(
        &Case {
            args: &["-r", "{IN}", "-w", "{OUT}", "-q", "-Y", "tcp.port==40001", "-c", "2"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe8\x00\x00\x00\x00p\x02 \x00?D\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x10g\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x88\x00\x00\x03\xe9p\x12 \x00+\xab\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn save_truncated() {
    check(
        &Case {
            args: &["-r", "{IN}", "-w", "{OUT}", "-q"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: Vec::new(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 8.\n".to_vec(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe8\x00\x00\x00\x00p\x02 \x00?D\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x10g\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x88\x00\x00\x03\xe9p\x12 \x00+\xab\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00 \x8e\x1e\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x10 \x00Wv\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x000\xb5\x1e\x18W\x00\x00\x00W\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00I\x00\x00@\x00@\x06\xb6T\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x18 \x00\x1e\xb6\x00\x00GET /report HTTP/1.1\r\n"[..],
&b"Host: a.exa\x00x\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xdc\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd0\x00\x00\x00\x00p\x02 \x00;Q\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00P\x03\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02P\xc0\x00\x02\x14\x00P\x9cB\x00\x00\x1bX\x00\x00\x07\xd1p\x12 \x00\x1f\xe8\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00`*\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6k\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd1\x00\x00\x1bYP\x10 \x00K\xb3\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00pQ\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\n"[..],
&b"\x00\x00\x13\x89P\x18 \x00c[\x00\x00mple\r\n"[..],
&b"\r\n"[..],
&b"\x00\x00`\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn save_damaged() {
    check(
        &Case {
            args: &["-r", "{IN}", "-w", "{OUT}", "-q"],
            src: Src::Patched("docs/samples/tcp_eviction.pcap", 110, &[0xff, 0xff, 0xff, 0x7f]),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: Vec::new(),
            stderr: b"oxishark: The capture file appears to be damaged or corrupt: pcap: File has 2147483647-byte packet, bigger than maximum of 262144.\n".to_vec(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe8\x00\x00\x00\x00p\x02 \x00?D\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn save_truncated_with_output() {
    check(
        &Case {
            args: &["-r", "{IN}", "-w", "{OUT}", "-T", "fields", "-e", "frame.number"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: [
&b"1\n"[..],
&b"2\n"[..],
&b"3\n"[..],
&b"4\n"[..],
&b"5\n"[..],
&b"6\n"[..],
&b"7\n"[..],
&b"8\n"[..],
].concat(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 8.\n".to_vec(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe8\x00\x00\x00\x00p\x02 \x00?D\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x10g\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x88\x00\x00\x03\xe9p\x12 \x00+\xab\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00 \x8e\x1e\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x10 \x00Wv\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x000\xb5\x1e\x18W\x00\x00\x00W\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00I\x00\x00@\x00@\x06\xb6T\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x18 \x00\x1e\xb6\x00\x00GET /report HTTP/1.1\r\n"[..],
&b"Host: a.exa\x00x\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xdc\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd0\x00\x00\x00\x00p\x02 \x00;Q\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00P\x03\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02P\xc0\x00\x02\x14\x00P\x9cB\x00\x00\x1bX\x00\x00\x07\xd1p\x12 \x00\x1f\xe8\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00`*\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6k\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd1\x00\x00\x1bYP\x10 \x00K\xb3\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00pQ\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\n"[..],
&b"\x00\x00\x13\x89P\x18 \x00c[\x00\x00mple\r\n"[..],
&b"\r\n"[..],
&b"\x00\x00`\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn save_stdin() {
    check(
        &Case {
            args: &["-r", "{IN}", "-w", "{OUT}", "-q"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: true,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe8\x00\x00\x00\x00p\x02 \x00?D\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x10g\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x88\x00\x00\x03\xe9p\x12 \x00+\xab\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00 \x8e\x1e\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x10 \x00Wv\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x000\xb5\x1e\x18W\x00\x00\x00W\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00I\x00\x00@\x00@\x06\xb6T\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x18 \x00\x1e\xb6\x00\x00GET /report HTTP/1.1\r\n"[..],
&b"Host: a.exa\x00x\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xdc\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd0\x00\x00\x00\x00p\x02 \x00;Q\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00P\x03\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02P\xc0\x00\x02\x14\x00P\x9cB\x00\x00\x1bX\x00\x00\x07\xd1p\x12 \x00\x1f\xe8\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00`*\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6k\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd1\x00\x00\x1bYP\x10 \x00K\xb3\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00pQ\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\n"[..],
&b"\x00\x00\x13\x89P\x18 \x00c[\x00\x00mple\r\n"[..],
&b"\r\n"[..],
&b"\x00\x00`\x00\x00\x00\x06\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80x\x1f\x18^\x00\x00\x00^\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00P\x00\x00@\x00@\x06\xb6M\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x89\x00\x00\x04\x12P\x18 \x008\xb1\x00\x00HTTP/1.1 200 OK\r\n"[..],
&b"Content-Length: 2\r\n"[..],
&b"\r\n"[..],
&b"ok\x00\x00\x80\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x90\x9f\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\x12\x00\x00\x13\xb1P\x10 \x00W%\x00\x00\x00\x00X\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn save_pcapng() {
    check(
        &Case {
            args: &["-r", "{IN}", "-w", "{OUT}", "-q"],
            src: Src::File("docs/samples/dns_basic.pcapng"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00l\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18I\x00\x00\x00I\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00;\x00\x00\x00\x00@\x11\xf6\xae\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\x005\x00'f\xc1\x04\xd2\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05alpha\x07example\x00\x00\x01\x00\x01\x00\x00\x00l\x00\x00\x00\x06\x00\x00\x00\\\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\x82-\x18<\x00\x00\x00<\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00%\x00\x00\x00\x00@\x11\xf6\xc4\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\xeaa\x00\x11\x8b\xc7unrelated\x00\x00\x00\x00\x00\x00\x00\x00\x00\\\x00\x00\x00\x06\x00\x00\x00|\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80\xc4<\x18\\\x00\x00\x00\\\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x86\xdd`\x00\x00\x00\x00&\x11@ \x01\r\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01 \x01\r\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\xd9\x03\x005\x00&]\xd4\x04\xd2\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04beta\x07example\x00\x00\x1c\x00\x01|\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn save_pcapng_format() {
    check(
        &Case {
            args: &["-r", "{IN}", "-w", "{OUT}", "-F", "pcapng", "-q"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe8\x00\x00\x00\x00p\x02 \x00?D\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x10g\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x88\x00\x00\x03\xe9p\x12 \x00+\xab\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00 \x8e\x1e\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x10 \x00Wv\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x000\xb5\x1e\x18W\x00\x00\x00W\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00I\x00\x00@\x00@\x06\xb6T\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x18 \x00\x1e\xb6\x00\x00GET /report HTTP/1.1\r\n"[..],
&b"Host: a.exa\x00x\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xdc\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd0\x00\x00\x00\x00p\x02 \x00;Q\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00P\x03\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02P\xc0\x00\x02\x14\x00P\x9cB\x00\x00\x1bX\x00\x00\x07\xd1p\x12 \x00\x1f\xe8\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00`*\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6k\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd1\x00\x00\x1bYP\x10 \x00K\xb3\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00pQ\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\n"[..],
&b"\x00\x00\x13\x89P\x18 \x00c[\x00\x00mple\r\n"[..],
&b"\r\n"[..],
&b"\x00\x00`\x00\x00\x00\x06\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80x\x1f\x18^\x00\x00\x00^\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00P\x00\x00@\x00@\x06\xb6M\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x89\x00\x00\x04\x12P\x18 \x008\xb1\x00\x00HTTP/1.1 200 OK\r\n"[..],
&b"Content-Length: 2\r\n"[..],
&b"\r\n"[..],
&b"ok\x00\x00\x80\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x90\x9f\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\x12\x00\x00\x13\xb1P\x10 \x00W%\x00\x00\x00\x00X\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn save_with_stats() {
    check(
        &Case {
            args: &["-r", "{IN}", "-w", "{OUT}", "-q", "-z", "conv,tcp"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr:
                b"oxishark: only -T fields, text, tabs or psml without -z can be combined with -w\n"
                    .to_vec(),
            files: vec![("{OUT}", None)],
            listing: None,
        },
    );
}

#[test]
fn save_bad_directory() {
    check(
        &Case {
            args: &["-r", "{IN}", "-w", "/nonexistent-dir/x.pcap", "-q"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 9,
            stdout: Vec::new(),
            stderr: b"oxishark: The path to the file \"/nonexistent-dir/x.pcap\" doesn't exist.\n"
                .to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn save_bad_directory_and_bad_stat() {
    check(
        &Case {
            args: &["-r", "{IN}", "-w", "/nonexistent-dir/x.pcap", "-z", "nonsense", "-q"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: -z nonsense: only conv,eth|ip|ipv6|tcp|udp, endpoints,eth|ip|ipv6|tcp|udp, io,stat, io,phs, icmp,srt, icmpv6,srt, plen,tree, ptype,tree, ipv6_ptype,tree, ip_hosts,tree, ipv6_hosts,tree, ip_srcdst,tree, ipv6_srcdst,tree, ip_ttl,tree, ipv6_hop,tree, dests,tree, ipv6_dests,tree, dns,tree, hosts, follow,tcp and follow,udp are supported yet\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn save_names() {
    check(
        &Case {
            args: &["-r", "{IN}", "-w", "{OUT}", "-F", "pcapng", "--capture-comment=x", "-q"],
            src: Src::File("docs/samples/dns_basic.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"(\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x01\x00\x01\x00x\x00\x00\x00\x00\x00\x00\x00(\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00l\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18I\x00\x00\x00I\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00;\x00\x00\x00\x00@\x11\xf6\xae\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\x005\x00'f\xc1\x04\xd2\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05alpha\x07example\x00\x00\x01\x00\x01\x00\x00\x00l\x00\x00\x00\x06\x00\x00\x00\\\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\x82-\x18<\x00\x00\x00<\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00%\x00\x00\x00\x00@\x11\xf6\xc4\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\xeaa\x00\x11\x8b\xc7unrelated\x00\x00\x00\x00\x00\x00\x00\x00\x00\\\x00\x00\x00\x06\x00\x00\x00|\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80\xc4<\x18\\\x00\x00\x00\\\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x86\xdd`\x00\x00\x00\x00&\x11@ \x01\r\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01 \x01\r\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\xd9\x03\x005\x00&]\xd4\x04\xd2\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04beta\x07example\x00\x00\x1c\x00\x01|\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn lost_default() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "fields", "-e", "frame.number", "-e", "tcp.stream"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"1\t0\n"[..],
&b"2\t0\n"[..],
&b"3\t0\n"[..],
&b"4\t0\n"[..],
&b"5\t1\n"[..],
&b"6\t1\n"[..],
&b"7\t1\n"[..],
&b"8\t2\n"[..],
&b"9\t2\n"[..],
&b"10\t2\n"[..],
].concat(),
            stderr: b"oxishark: warning: to stay within its memory limits oxishark forgot 2 TCP conversations; the output is complete for what each packet shows by itself, but these fields can be incomplete or different from a run with enough room: tcp.stream, tcp.seq, tcp.window_size, tcp.time_relative, tcp.time_delta, tcp.analysis.*, tcp.reassembled.* and the HTTP, DNS and TLS fields read from reassembled TCP data. Raise OXISHARK_MAX_FLOWS, OXISHARK_MAX_SEGMENTS or OXISHARK_MAX_REASM_BYTES (0 removes a limit) and run again; --ox-strict makes this exit with status 20.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn lost_strict() {
    check(
        &Case {
            args: &["-r", "{IN}", "--ox-strict", "-T", "fields", "-e", "frame.number", "-e", "tcp.stream"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 20,
            stdout: [
&b"1\t0\n"[..],
&b"2\t0\n"[..],
&b"3\t0\n"[..],
&b"4\t0\n"[..],
&b"5\t1\n"[..],
&b"6\t1\n"[..],
&b"7\t1\n"[..],
&b"8\t2\n"[..],
&b"9\t2\n"[..],
&b"10\t2\n"[..],
].concat(),
            stderr: b"oxishark: warning: to stay within its memory limits oxishark forgot 2 TCP conversations; the output is complete for what each packet shows by itself, but these fields can be incomplete or different from a run with enough room: tcp.stream, tcp.seq, tcp.window_size, tcp.time_relative, tcp.time_delta, tcp.analysis.*, tcp.reassembled.* and the HTTP, DNS and TLS fields read from reassembled TCP data. Raise OXISHARK_MAX_FLOWS, OXISHARK_MAX_SEGMENTS or OXISHARK_MAX_REASM_BYTES (0 removes a limit) and run again; --ox-strict makes this exit with status 20.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn lost_strict_stats() {
    check(
        &Case {
            args: &["-r", "{IN}", "--ox-strict", "-q", "-z", "conv,tcp"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 20,
            stdout: [
&b"================================================================================\n"[..],
&b"TCP Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"192.0.2.10:40001           <-> 192.0.2.80:80                    1 62 bytes        3 203 bytes       4 265 bytes     0.000000000         0.0300\n"[..],
&b"192.0.2.20:40002           <-> 192.0.2.80:80                    1 62 bytes        2 116 bytes       3 178 bytes     0.040000000         0.0200\n"[..],
&b"192.0.2.10:40001           <-> 192.0.2.80:80                    1 94 bytes        2 116 bytes       3 210 bytes     0.070000000         0.0200\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: b"oxishark: warning: to stay within its memory limits oxishark forgot 2 TCP conversations; the output is complete for what each packet shows by itself, but these fields can be incomplete or different from a run with enough room: tcp.stream, tcp.seq, tcp.window_size, tcp.time_relative, tcp.time_delta, tcp.analysis.*, tcp.reassembled.* and the HTTP, DNS and TLS fields read from reassembled TCP data. Raise OXISHARK_MAX_FLOWS, OXISHARK_MAX_SEGMENTS or OXISHARK_MAX_REASM_BYTES (0 removes a limit) and run again; --ox-strict makes this exit with status 20.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn lost_strict_count() {
    check(
        &Case {
            args: &["-r", "{IN}", "--ox-strict", "-c", "6", "-T", "fields", "-e", "tcp.stream"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 20,
            stdout: [
&b"0\n"[..],
&b"0\n"[..],
&b"0\n"[..],
&b"0\n"[..],
&b"1\n"[..],
&b"1\n"[..],
].concat(),
            stderr: b"oxishark: warning: to stay within its memory limits oxishark forgot 1 TCP conversation; the output is complete for what each packet shows by itself, but these fields can be incomplete or different from a run with enough room: tcp.stream, tcp.seq, tcp.window_size, tcp.time_relative, tcp.time_delta, tcp.analysis.*, tcp.reassembled.* and the HTTP, DNS and TLS fields read from reassembled TCP data. Raise OXISHARK_MAX_FLOWS, OXISHARK_MAX_SEGMENTS or OXISHARK_MAX_REASM_BYTES (0 removes a limit) and run again; --ox-strict makes this exit with status 20.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn lost_strict_truncated() {
    check(
        &Case {
            args: &["-r", "{IN}", "--ox-strict", "-T", "fields", "-e", "tcp.stream"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: [
&b"0\n"[..],
&b"0\n"[..],
&b"0\n"[..],
&b"0\n"[..],
&b"1\n"[..],
&b"1\n"[..],
&b"1\n"[..],
&b"2\n"[..],
].concat(),
            stderr: [
&b"oxishark: The capture file appears to have been cut short: truncated record after frame 8.\n"[..],
&b"oxishark: warning: to stay within its memory limits oxishark forgot 2 TCP conversations; the output is complete for what each packet shows by itself, but these fields can be incomplete or different from a run with enough room: tcp.stream, tcp.seq, tcp.window_size, tcp.time_relative, tcp.time_delta, tcp.analysis.*, tcp.reassembled.* and the HTTP, DNS and TLS fields read from reassembled TCP data. Raise OXISHARK_MAX_FLOWS, OXISHARK_MAX_SEGMENTS or OXISHARK_MAX_REASM_BYTES (0 removes a limit) and run again; --ox-strict makes this exit with status 20.\n"[..],
].concat(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn lost_strict_quiet() {
    check(
        &Case {
            args: &["-r", "{IN}", "--ox-strict", "-q"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn lost_strict_json() {
    check(
        &Case {
            args: &["-r", "{IN}", "--ox-strict", "-T", "json", "-e", "tcp.stream"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 20,
            stdout: [
&b"[\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"tcp.stream\": [\n"[..],
&b"          \"0\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"tcp.stream\": [\n"[..],
&b"          \"0\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"tcp.stream\": [\n"[..],
&b"          \"0\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"tcp.stream\": [\n"[..],
&b"          \"0\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"tcp.stream\": [\n"[..],
&b"          \"1\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"tcp.stream\": [\n"[..],
&b"          \"1\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"tcp.stream\": [\n"[..],
&b"          \"1\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"tcp.stream\": [\n"[..],
&b"          \"2\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"tcp.stream\": [\n"[..],
&b"          \"2\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"tcp.stream\": [\n"[..],
&b"          \"2\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  }\n"[..],
&b"]\n"[..],
].concat(),
            stderr: b"oxishark: warning: to stay within its memory limits oxishark forgot 2 TCP conversations; the output is complete for what each packet shows by itself, but these fields can be incomplete or different from a run with enough room: tcp.stream, tcp.seq, tcp.window_size, tcp.time_relative, tcp.time_delta, tcp.analysis.*, tcp.reassembled.* and the HTTP, DNS and TLS fields read from reassembled TCP data. Raise OXISHARK_MAX_FLOWS, OXISHARK_MAX_SEGMENTS or OXISHARK_MAX_REASM_BYTES (0 removes a limit) and run again; --ox-strict makes this exit with status 20.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn lost_strict_reset() {
    check(
        &Case {
            args: &["-r", "{IN}", "--ox-strict", "-M", "4", "-T", "fields", "-e", "tcp.stream"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 20,
            stdout: [
&b"0\n"[..],
&b"0\n"[..],
&b"0\n"[..],
&b"0\n"[..],
&b"0\n"[..],
&b"0\n"[..],
&b"0\n"[..],
&b"1\n"[..],
&b"0\n"[..],
&b"0\n"[..],
].concat(),
            stderr: [
&b"resetting session.\n"[..],
&b"resetting session.\n"[..],
&b"oxishark: warning: to stay within its memory limits oxishark forgot 1 TCP conversation; the output is complete for what each packet shows by itself, but these fields can be incomplete or different from a run with enough room: tcp.stream, tcp.seq, tcp.window_size, tcp.time_relative, tcp.time_delta, tcp.analysis.*, tcp.reassembled.* and the HTTP, DNS and TLS fields read from reassembled TCP data. Raise OXISHARK_MAX_FLOWS, OXISHARK_MAX_SEGMENTS or OXISHARK_MAX_REASM_BYTES (0 removes a limit) and run again; --ox-strict makes this exit with status 20.\n"[..],
].concat(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn lost_strict_stdin() {
    check(
        &Case {
            args: &["-r", "{IN}", "--ox-strict", "-T", "fields", "-e", "tcp.stream"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: true,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 20,
            stdout: [
&b"0\n"[..],
&b"0\n"[..],
&b"0\n"[..],
&b"0\n"[..],
&b"1\n"[..],
&b"1\n"[..],
&b"1\n"[..],
&b"2\n"[..],
&b"2\n"[..],
&b"2\n"[..],
].concat(),
            stderr: b"oxishark: warning: to stay within its memory limits oxishark forgot 2 TCP conversations; the output is complete for what each packet shows by itself, but these fields can be incomplete or different from a run with enough room: tcp.stream, tcp.seq, tcp.window_size, tcp.time_relative, tcp.time_delta, tcp.analysis.*, tcp.reassembled.* and the HTTP, DNS and TLS fields read from reassembled TCP data. Raise OXISHARK_MAX_FLOWS, OXISHARK_MAX_SEGMENTS or OXISHARK_MAX_REASM_BYTES (0 removes a limit) and run again; --ox-strict makes this exit with status 20.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn lost_strict_save() {
    check(
        &Case {
            args: &["-r", "{IN}", "--ox-strict", "-q", "-w", "{OUT}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe8\x00\x00\x00\x00p\x02 \x00?D\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x10g\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x88\x00\x00\x03\xe9p\x12 \x00+\xab\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00 \x8e\x1e\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x10 \x00Wv\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x000\xb5\x1e\x18W\x00\x00\x00W\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00I\x00\x00@\x00@\x06\xb6T\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x18 \x00\x1e\xb6\x00\x00GET /report HTTP/1.1\r\n"[..],
&b"Host: a.exa\x00x\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xdc\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd0\x00\x00\x00\x00p\x02 \x00;Q\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00P\x03\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02P\xc0\x00\x02\x14\x00P\x9cB\x00\x00\x1bX\x00\x00\x07\xd1p\x12 \x00\x1f\xe8\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00`*\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6k\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd1\x00\x00\x1bYP\x10 \x00K\xb3\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00pQ\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\n"[..],
&b"\x00\x00\x13\x89P\x18 \x00c[\x00\x00mple\r\n"[..],
&b"\r\n"[..],
&b"\x00\x00`\x00\x00\x00\x06\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80x\x1f\x18^\x00\x00\x00^\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00P\x00\x00@\x00@\x06\xb6M\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x89\x00\x00\x04\x12P\x18 \x008\xb1\x00\x00HTTP/1.1 200 OK\r\n"[..],
&b"Content-Length: 2\r\n"[..],
&b"\r\n"[..],
&b"ok\x00\x00\x80\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x90\x9f\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\x12\x00\x00\x13\xb1P\x10 \x00W%\x00\x00\x00\x00X\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn lost_strict_enough_room() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "--ox-strict",
                "-T",
                "fields",
                "-e",
                "tcp.stream",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "10")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"0\n"[..],
                &b"0\n"[..],
                &b"0\n"[..],
                &b"0\n"[..],
                &b"1\n"[..],
                &b"1\n"[..],
                &b"1\n"[..],
                &b"0\n"[..],
                &b"0\n"[..],
                &b"0\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn export_objects() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "--export-objects", "http,{DIR}"],
            src: Src::File("crates/oxishark-cli/tests/data/http_objects.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: Some(vec![(b"%2a".to_vec(), 6, Vec::new()), (b"%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2.txt".to_vec(), 6, Vec::new()), (b"%2f".to_vec(), 5, Vec::new()), (b"%3fx".to_vec(), 5, Vec::new()), (b"(1).".to_vec(), 6, Vec::new()), (b"(1).hidden".to_vec(), 6, Vec::new()), (b"(1).txt".to_vec(), 6, Vec::new()), (b".(1).".to_vec(), 6, Vec::new()), (b".(2).".to_vec(), 6, Vec::new()), (b".hidden".to_vec(), 5, Vec::new()), (b"01234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890.txt".to_vec(), 6, Vec::new()), (b"GZIPUP.txt".to_vec(), 30, Vec::new()), (b"a%20b.txt".to_vec(), 6, Vec::new()), (b"a2".to_vec(), 2, Vec::new()), (b"a;b=c".to_vec(), 6, Vec::new()), (b"a_bin".to_vec(), 3, Vec::new()), (b"abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabc.verylongextensionhere".to_vec(), 6, Vec::new()), (b"abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcde".to_vec(), 6, Vec::new()), (b"after-blank".to_vec(), 6, Vec::new()), (b"around".to_vec(), 27, Vec::new()), (b"around(1)".to_vec(), 59, Vec::new()), (b"b".to_vec(), 5, Vec::new()), (b"b2".to_vec(), 2, Vec::new()), (b"badchunk".to_vec(), 0, Vec::new()), (b"badcl".to_vec(), 5, Vec::new()), (b"barelf".to_vec(), 4, Vec::new()), (b"blank".to_vec(), 6, Vec::new()), (b"both".to_vec(), 4, Vec::new()), (b"br.txt".to_vec(), 30, Vec::new()), (b"c%01d.txt".to_vec(), 6, Vec::new()), (b"c.txt".to_vec(), 5, Vec::new()), (b"c.txt#frag".to_vec(), 5, Vec::new()), (b"c1".to_vec(), 2, Vec::new()), (b"c3".to_vec(), 2, Vec::new()), (b"c_cont".to_vec(), 2, Vec::new()), (b"chgz.txt".to_vec(), 30, Vec::new()), (b"chx".to_vec(), 3, Vec::new()), (b"cont".to_vec(), 4, Vec::new()), (b"cont(1)".to_vec(), 2, Vec::new()), (b"crlf".to_vec(), 5, Vec::new()), (b"cut-line".to_vec(), 2, Vec::new()), (b"c\x7fd.txt".to_vec(), 6, Vec::new()), (b"c\xef\xbf\xbdd(1).txt".to_vec(), 6, Vec::new()), (b"c\xef\xbf\xbdd.txt".to_vec(), 6, Vec::new()), (b"deflate.txt".to_vec(), 30, Vec::new()), (b"deny.example%3a443".to_vec(), 6, Vec::new()), (b"dot.".to_vec(), 6, Vec::new()), (b"e!x".to_vec(), 3, Vec::new()), (b"e#x".to_vec(), 3, Vec::new()), (b"e$x".to_vec(), 3, Vec::new()), (b"e%01x".to_vec(), 3, Vec::new()), (b"e%02x".to_vec(), 3, Vec::new()), (b"e%03x".to_vec(), 3, Vec::new()), (b"e%04x".to_vec(), 3, Vec::new()), (b"e%05x".to_vec(), 3, Vec::new()), (b"e%06x".to_vec(), 3, Vec::new()), (b"e%07x".to_vec(), 3, Vec::new()), (b"e%08x".to_vec(), 3, Vec::new()), (b"e%09x".to_vec(), 3, Vec::new()), (b"e%0bx".to_vec(), 3, Vec::new()), (b"e%0cx".to_vec(), 3, Vec::new()), (b"e%0ex".to_vec(), 3, Vec::new()), (b"e%0fx".to_vec(), 3, Vec::new()), (b"e%10x".to_vec(), 3, Vec::new()), (b"e%11x".to_vec(), 3, Vec::new()), (b"e%12x".to_vec(), 3, Vec::new()), (b"e%13x".to_vec(), 3, Vec::new()), (b"e%14x".to_vec(), 3, Vec::new()), (b"e%15x".to_vec(), 3, Vec::new()), (b"e%16x".to_vec(), 3, Vec::new()), (b"e%17x".to_vec(), 3, Vec::new()), (b"e%18x".to_vec(), 3, Vec::new()), (b"e%19x".to_vec(), 3, Vec::new()), (b"e%1ax".to_vec(), 3, Vec::new()), (b"e%1bx".to_vec(), 3, Vec::new()), (b"e%1cx".to_vec(), 3, Vec::new()), (b"e%1dx".to_vec(), 3, Vec::new()), (b"e%1ex".to_vec(), 3, Vec::new()), (b"e%1fx".to_vec(), 3, Vec::new()), (b"e%22x".to_vec(), 3, Vec::new()), (b"e%2ax".to_vec(), 3, Vec::new()), (b"e%3ax".to_vec(), 3, Vec::new()), (b"e%3cx".to_vec(), 3, Vec::new()), (b"e%3ex".to_vec(), 3, Vec::new()), (b"e%3fx".to_vec(), 3, Vec::new()), (b"e%5cx".to_vec(), 3, Vec::new()), (b"e%7cx".to_vec(), 3, Vec::new()), (b"e%x".to_vec(), 3, Vec::new()), (b"e&x".to_vec(), 3, Vec::new()), (b"e'x".to_vec(), 3, Vec::new()), (b"e(x".to_vec(), 3, Vec::new()), (b"e)x".to_vec(), 3, Vec::new()), (b"e+x".to_vec(), 3, Vec::new()), (b"e,x".to_vec(), 3, Vec::new()), (b"e-x".to_vec(), 3, Vec::new()), (b"e.x".to_vec(), 3, Vec::new()), (b"e0x".to_vec(), 3, Vec::new()), (b"e1x".to_vec(), 3, Vec::new()), (b"e2x".to_vec(), 3, Vec::new()), (b"e3x".to_vec(), 3, Vec::new()), (b"e4x".to_vec(), 3, Vec::new()), (b"e5x".to_vec(), 3, Vec::new()), (b"e6x".to_vec(), 3, Vec::new()), (b"e7x".to_vec(), 3, Vec::new()), (b"e8x".to_vec(), 3, Vec::new()), (b"e9x".to_vec(), 3, Vec::new()), (b"e;x".to_vec(), 3, Vec::new()), (b"e=x".to_vec(), 3, Vec::new()), (b"e@x".to_vec(), 3, Vec::new()), (b"eAx".to_vec(), 3, Vec::new()), (b"eBx".to_vec(), 3, Vec::new()), (b"eCx".to_vec(), 3, Vec::new()), (b"eDx".to_vec(), 3, Vec::new()), (b"eEx".to_vec(), 3, Vec::new()), (b"eFx".to_vec(), 3, Vec::new()), (b"eGx".to_vec(), 3, Vec::new()), (b"eHx".to_vec(), 3, Vec::new()), (b"eIx".to_vec(), 3, Vec::new()), (b"eJx".to_vec(), 3, Vec::new()), (b"eKx".to_vec(), 3, Vec::new()), (b"eLx".to_vec(), 3, Vec::new()), (b"eMx".to_vec(), 3, Vec::new()), (b"eNx".to_vec(), 3, Vec::new()), (b"eOx".to_vec(), 3, Vec::new()), (b"ePx".to_vec(), 3, Vec::new()), (b"eQx".to_vec(), 3, Vec::new()), (b"eRx".to_vec(), 3, Vec::new()), (b"eSx".to_vec(), 3, Vec::new()), (b"eTx".to_vec(), 3, Vec::new()), (b"eUx".to_vec(), 3, Vec::new()), (b"eVx".to_vec(), 3, Vec::new()), (b"eWx".to_vec(), 3, Vec::new()), (b"eXx".to_vec(), 3, Vec::new()), (b"eYx".to_vec(), 3, Vec::new()), (b"eZx".to_vec(), 3, Vec::new()), (b"e[x".to_vec(), 3, Vec::new()), (b"e]x".to_vec(), 3, Vec::new()), (b"e^x".to_vec(), 3, Vec::new()), (b"e_x".to_vec(), 3, Vec::new()), (b"e`x".to_vec(), 3, Vec::new()), (b"eax".to_vec(), 3, Vec::new()), (b"ebx".to_vec(), 3, Vec::new()), (b"ecx".to_vec(), 3, Vec::new()), (b"edx".to_vec(), 3, Vec::new()), (b"eex".to_vec(), 3, Vec::new()), (b"efx".to_vec(), 3, Vec::new()), (b"egx".to_vec(), 3, Vec::new()), (b"ehx".to_vec(), 3, Vec::new()), (b"eix".to_vec(), 3, Vec::new()), (b"ejx".to_vec(), 3, Vec::new()), (b"ekx".to_vec(), 3, Vec::new()), (b"elx".to_vec(), 3, Vec::new()), (b"emptychunk".to_vec(), 0, Vec::new()), (b"emx".to_vec(), 3, Vec::new()), (b"enx".to_vec(), 3, Vec::new()), (b"eox".to_vec(), 3, Vec::new()), (b"epx".to_vec(), 3, Vec::new()), (b"eqx".to_vec(), 3, Vec::new()), (b"erx".to_vec(), 3, Vec::new()), (b"esx".to_vec(), 3, Vec::new()), (b"etx".to_vec(), 3, Vec::new()), (b"eux".to_vec(), 3, Vec::new()), (b"evx".to_vec(), 3, Vec::new()), (b"ewx".to_vec(), 3, Vec::new()), (b"exx".to_vec(), 3, Vec::new()), (b"eyx".to_vec(), 3, Vec::new()), (b"ezx".to_vec(), 3, Vec::new()), (b"e{x".to_vec(), 3, Vec::new()), (b"e}x".to_vec(), 3, Vec::new()), (b"e~x".to_vec(), 3, Vec::new()), (b"file.tar(1).gz".to_vec(), 6, Vec::new()), (b"file.tar.gz".to_vec(), 5, Vec::new()), (b"fin".to_vec(), 9, Vec::new()), (b"fold-chunked".to_vec(), 5, Vec::new()), (b"fold-first".to_vec(), 5, Vec::new()), (b"fold-first(1)".to_vec(), 5, Vec::new()), (b"fold-gzip".to_vec(), 11, Vec::new()), (b"fold-type".to_vec(), 5, Vec::new()), (b"gap-body".to_vec(), 5, Vec::new()), (b"gap-complete".to_vec(), 2, Vec::new()), (b"gap-headers".to_vec(), 5, Vec::new()), (b"gz.txt".to_vec(), 30, Vec::new()), (b"gzcut.bin".to_vec(), 177, Vec::new()), (b"gzempty".to_vec(), 0, Vec::new()), (b"gzfname".to_vec(), 20, Vec::new()), (b"gzhdr".to_vec(), 1, Vec::new()), (b"gztrail.txt".to_vec(), 30, Vec::new()), (b"gztrunc.txt".to_vec(), 30, Vec::new()), (b"h100cl".to_vec(), 5, Vec::new()), (b"h200cl".to_vec(), 5, Vec::new()), (b"h200nocl".to_vec(), 5, Vec::new()), (b"h204cl".to_vec(), 5, Vec::new()), (b"h304cl".to_vec(), 5, Vec::new()), (b"headchunk".to_vec(), 0, Vec::new()), (b"identity.txt".to_vec(), 30, Vec::new()), (b"inside-1".to_vec(), 6, Vec::new()), (b"inside-1(1)".to_vec(), 5, Vec::new()), (b"inside-80".to_vec(), 6, Vec::new()), (b"inside-80(1)".to_vec(), 5, Vec::new()), (b"k0".to_vec(), 3, Vec::new()), (b"k1".to_vec(), 3, Vec::new()), (b"k10".to_vec(), 3, Vec::new()), (b"k11".to_vec(), 3, Vec::new()), (b"k12".to_vec(), 3, Vec::new()), (b"k13".to_vec(), 3, Vec::new()), (b"k14".to_vec(), 3, Vec::new()), (b"k2".to_vec(), 3, Vec::new()), (b"k3".to_vec(), 3, Vec::new()), (b"k5".to_vec(), 3, Vec::new()), (b"k5(1)".to_vec(), 3, Vec::new()), (b"k5(2)".to_vec(), 12, Vec::new()), (b"k6".to_vec(), 3, Vec::new()), (b"k7".to_vec(), 3, Vec::new()), (b"k8".to_vec(), 3, Vec::new()), (b"k9".to_vec(), 3, Vec::new()), (b"l1".to_vec(), 2, Vec::new()), (b"l3".to_vec(), 2, Vec::new()), (b"na\xef\xbf\xbd\xef\xbf\xbdve.txt".to_vec(), 6, Vec::new()), (b"no-size".to_vec(), 3, Vec::new()), (b"no-tunnel".to_vec(), 5, Vec::new()), (b"noext".to_vec(), 5, Vec::new()), (b"noext(1)".to_vec(), 6, Vec::new()), (b"object1718.text%2fplain".to_vec(), 2, Vec::new()), (b"object1728.text%2fplain".to_vec(), 2, Vec::new()), (b"object1743.text%2fplain".to_vec(), 2, Vec::new()), (b"object1751".to_vec(), 2, Vec::new()), (b"object1759.text%2fhtml".to_vec(), 2, Vec::new()), (b"object1767.text%2fhtml".to_vec(), 2, Vec::new()), (b"object1775.image%2fsvg+xml".to_vec(), 2, Vec::new()), (b"object1783.a%5cb%3ac%2ad".to_vec(), 2, Vec::new()), (b"object1795.text%2fplain".to_vec(), 2, Vec::new()), (b"object1843".to_vec(), 5, Vec::new()), (b"object1845.text%2fplain".to_vec(), 12, Vec::new()), (b"object1967".to_vec(), 7, Vec::new()), (b"object1979".to_vec(), 12, Vec::new()), (b"object1991".to_vec(), 7, Vec::new()), (b"object2003".to_vec(), 12, Vec::new()), (b"object2015".to_vec(), 7, Vec::new()), (b"object2027".to_vec(), 12, Vec::new()), (b"object2039".to_vec(), 7, Vec::new()), (b"object2051".to_vec(), 7, Vec::new()), (b"object2061".to_vec(), 1, Vec::new()), (b"object2071".to_vec(), 1, Vec::new()), (b"object2339".to_vec(), 8, Vec::new()), (b"object2363".to_vec(), 13, Vec::new()), (b"object2375".to_vec(), 19, Vec::new()), (b"object2391".to_vec(), 51, Vec::new()), (b"object2401".to_vec(), 37, Vec::new()), (b"object2413".to_vec(), 4, Vec::new()), (b"object2425.text%2fcss".to_vec(), 4, Vec::new()), (b"object2473".to_vec(), 16, Vec::new()), (b"object2485".to_vec(), 6, Vec::new()), (b"object2531".to_vec(), 7, Vec::new()), (b"object2531.text%2fplain".to_vec(), 2, Vec::new()), (b"object2543.text%2fplain".to_vec(), 2, Vec::new()), (b"object2576".to_vec(), 15, Vec::new()), (b"object2578.text%2fplain".to_vec(), 5, Vec::new()), (b"object2590".to_vec(), 15, Vec::new()), (b"object2604".to_vec(), 15, Vec::new()), (b"object2633".to_vec(), 80, Vec::new()), (b"object2699".to_vec(), 24, Vec::new()), (b"object2706".to_vec(), 18, Vec::new()), (b"object2708".to_vec(), 4, Vec::new()), (b"object2762".to_vec(), 3, Vec::new()), (b"object2842.text%2fplain".to_vec(), 5, Vec::new()), (b"object2844.text%2fplain".to_vec(), 4, Vec::new()), (b"ooo.bin".to_vec(), 10240, Vec::new()), (b"other.example".to_vec(), 6, Vec::new()), (b"passwd".to_vec(), 6, Vec::new()), (b"path.js".to_vec(), 6, Vec::new()), (b"pct%2fslash".to_vec(), 6, Vec::new()), (b"port5555.txt".to_vec(), 5, Vec::new()), (b"port8080.txt".to_vec(), 5, Vec::new()), (b"post".to_vec(), 7, Vec::new()), (b"post(1)".to_vec(), 4, Vec::new()), (b"postchunk0".to_vec(), 0, Vec::new()), (b"postchunk0(1)".to_vec(), 1, Vec::new()), (b"q%3fname=1".to_vec(), 5, Vec::new()), (b"q1".to_vec(), 10, Vec::new()), (b"q1(1)".to_vec(), 2, Vec::new()), (b"q3".to_vec(), 2, Vec::new()), (b"qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq(1).txt".to_vec(), 6, Vec::new()), (b"qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq.txt".to_vec(), 6, Vec::new()), (b"rawdeflate.txt".to_vec(), 30, Vec::new()), (b"re-told".to_vec(), 5, Vec::new()), (b"re-told(1)".to_vec(), 4, Vec::new()), (b"second-1".to_vec(), 6, Vec::new()), (b"second-80".to_vec(), 6, Vec::new()), (b"sl-100".to_vec(), 3, Vec::new()), (b"sl-after".to_vec(), 3, Vec::new()), (b"sl-chunked".to_vec(), 3, Vec::new()), (b"sl-host".to_vec(), 3, Vec::new()), (b"sl-last".to_vec(), 3, Vec::new()), (b"sl-notify".to_vec(), 3, Vec::new()), (b"sl-one".to_vec(), 3, Vec::new()), (b"sl-reverse".to_vec(), 3, Vec::new()), (b"still-http".to_vec(), 1, Vec::new()), (b"still-http(1)".to_vec(), 1, Vec::new()), (b"stream".to_vec(), 19, Vec::new()), (b"tab%09x.txt".to_vec(), 6, Vec::new()), (b"then-lf".to_vec(), 5, Vec::new()), (b"tiny-start".to_vec(), 3, Vec::new()), (b"tiny-start(1)".to_vec(), 4, Vec::new()), (b"told".to_vec(), 5, Vec::new()), (b"told(1)".to_vec(), 5, Vec::new()), (b"told(2)".to_vec(), 4, Vec::new()), (b"twocl".to_vec(), 3, Vec::new()), (b"twomembers".to_vec(), 8, Vec::new()), (b"x".to_vec(), 6, Vec::new()), (b"x%22y.txt".to_vec(), 6, Vec::new()), (b"x%2ay%3fz.txt".to_vec(), 6, Vec::new()), (b"x%3ay.txt".to_vec(), 6, Vec::new()), (b"x%3cy%3ez.txt".to_vec(), 6, Vec::new()), (b"x%5cy.txt".to_vec(), 6, Vec::new()), (b"x%7cy.txt".to_vec(), 6, Vec::new()), (b"x(1)".to_vec(), 6, Vec::new()), (b"x(2)".to_vec(), 6, Vec::new()), (b"x.eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee(1)".to_vec(), 6, Vec::new()), (b"x.eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_vec(), 6, Vec::new()), (b"xgzip.txt".to_vec(), 30, Vec::new()), (b"z".to_vec(), 5, Vec::new()), (b"zcut".to_vec(), 179, Vec::new()), (b"zstd.txt".to_vec(), 30, Vec::new()), (b"\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf.txt".to_vec(), 6, Vec::new())]),
        },
    );
}

#[test]
fn export_objects_count() {
    check(
        &Case {
            args: &["-r", "{IN}", "-c", "10", "--export-objects", "http,{DIR}"],
            src: Src::File("crates/oxishark-cli/tests/data/http_objects.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000     10.1.0.2 \xe2\x86\x92 10.1.0.1     TCP 54 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=65535 Len=0\n"[..],
&b"    2   0.001000     10.1.0.1 \xe2\x86\x92 10.1.0.2     TCP 54 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0\n"[..],
&b"    3   0.002000     10.1.0.2 \xe2\x86\x92 10.1.0.1     TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=65535 Len=0\n"[..],
&b"    4   0.003000     10.1.0.2 \xe2\x86\x92 10.1.0.1     HTTP 89 GET / HTTP/1.1 \n"[..],
&b"    5   0.004000     10.1.0.1 \xe2\x86\x92 10.1.0.2     TCP 54 80 \xe2\x86\x92 40001 [ACK] Seq=1 Ack=36 Win=65535 Len=0\n"[..],
&b"    6   0.005000     10.1.0.1 \xe2\x86\x92 10.1.0.2     HTTP 123 HTTP/1.1 200 OK  (text/plain)\n"[..],
&b"    7   0.005999     10.1.0.2 \xe2\x86\x92 10.1.0.1     TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=36 Ack=70 Win=65535 Len=0\n"[..],
&b"    8   0.006999     10.1.0.2 \xe2\x86\x92 10.1.0.1     TCP 54 40001 \xe2\x86\x92 80 [FIN, ACK] Seq=36 Ack=70 Win=65535 Len=0\n"[..],
&b"    9   0.007999     10.1.0.1 \xe2\x86\x92 10.1.0.2     TCP 54 80 \xe2\x86\x92 40001 [FIN, ACK] Seq=70 Ack=37 Win=65535 Len=0\n"[..],
&b"   10   0.008999     10.1.0.2 \xe2\x86\x92 10.1.0.1     TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=37 Ack=71 Win=65535 Len=0\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: Some(vec![(b"%2f".to_vec(), 5, Vec::new())]),
        },
    );
}

#[test]
fn export_objects_truncated() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "--export-objects", "http,{DIR}"],
            src: Src::Truncated("crates/oxishark-cli/tests/data/http_objects.pcap", 100000),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: Vec::new(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 1228.\n".to_vec(),
            files: vec![],
            listing: Some(vec![(b"%2a".to_vec(), 6, Vec::new()), (b"%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2a%2.txt".to_vec(), 6, Vec::new()), (b"%2f".to_vec(), 5, Vec::new()), (b"%3fx".to_vec(), 5, Vec::new()), (b"(1).".to_vec(), 6, Vec::new()), (b"(1).hidden".to_vec(), 6, Vec::new()), (b"(1).txt".to_vec(), 6, Vec::new()), (b".(1).".to_vec(), 6, Vec::new()), (b".(2).".to_vec(), 6, Vec::new()), (b".hidden".to_vec(), 5, Vec::new()), (b"01234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890.txt".to_vec(), 6, Vec::new()), (b"a%20b.txt".to_vec(), 6, Vec::new()), (b"a;b=c".to_vec(), 6, Vec::new()), (b"abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabc.verylongextensionhere".to_vec(), 6, Vec::new()), (b"abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcde".to_vec(), 6, Vec::new()), (b"b".to_vec(), 5, Vec::new()), (b"c%01d.txt".to_vec(), 6, Vec::new()), (b"c.txt".to_vec(), 5, Vec::new()), (b"c.txt#frag".to_vec(), 5, Vec::new()), (b"c\x7fd.txt".to_vec(), 6, Vec::new()), (b"c\xef\xbf\xbdd(1).txt".to_vec(), 6, Vec::new()), (b"c\xef\xbf\xbdd.txt".to_vec(), 6, Vec::new()), (b"dot.".to_vec(), 6, Vec::new()), (b"e!x".to_vec(), 3, Vec::new()), (b"e#x".to_vec(), 3, Vec::new()), (b"e$x".to_vec(), 3, Vec::new()), (b"e%01x".to_vec(), 3, Vec::new()), (b"e%02x".to_vec(), 3, Vec::new()), (b"e%03x".to_vec(), 3, Vec::new()), (b"e%04x".to_vec(), 3, Vec::new()), (b"e%05x".to_vec(), 3, Vec::new()), (b"e%06x".to_vec(), 3, Vec::new()), (b"e%07x".to_vec(), 3, Vec::new()), (b"e%08x".to_vec(), 3, Vec::new()), (b"e%09x".to_vec(), 3, Vec::new()), (b"e%0bx".to_vec(), 3, Vec::new()), (b"e%0cx".to_vec(), 3, Vec::new()), (b"e%0ex".to_vec(), 3, Vec::new()), (b"e%0fx".to_vec(), 3, Vec::new()), (b"e%10x".to_vec(), 3, Vec::new()), (b"e%11x".to_vec(), 3, Vec::new()), (b"e%12x".to_vec(), 3, Vec::new()), (b"e%13x".to_vec(), 3, Vec::new()), (b"e%14x".to_vec(), 3, Vec::new()), (b"e%15x".to_vec(), 3, Vec::new()), (b"e%16x".to_vec(), 3, Vec::new()), (b"e%17x".to_vec(), 3, Vec::new()), (b"e%18x".to_vec(), 3, Vec::new()), (b"e%19x".to_vec(), 3, Vec::new()), (b"e%1ax".to_vec(), 3, Vec::new()), (b"e%1bx".to_vec(), 3, Vec::new()), (b"e%1cx".to_vec(), 3, Vec::new()), (b"e%1dx".to_vec(), 3, Vec::new()), (b"e%1ex".to_vec(), 3, Vec::new()), (b"e%1fx".to_vec(), 3, Vec::new()), (b"e%22x".to_vec(), 3, Vec::new()), (b"e%2ax".to_vec(), 3, Vec::new()), (b"e%3ax".to_vec(), 3, Vec::new()), (b"e%3cx".to_vec(), 3, Vec::new()), (b"e%3ex".to_vec(), 3, Vec::new()), (b"e%3fx".to_vec(), 3, Vec::new()), (b"e%x".to_vec(), 3, Vec::new()), (b"e&x".to_vec(), 3, Vec::new()), (b"e'x".to_vec(), 3, Vec::new()), (b"e(x".to_vec(), 3, Vec::new()), (b"e)x".to_vec(), 3, Vec::new()), (b"e+x".to_vec(), 3, Vec::new()), (b"e,x".to_vec(), 3, Vec::new()), (b"e-x".to_vec(), 3, Vec::new()), (b"e.x".to_vec(), 3, Vec::new()), (b"e0x".to_vec(), 3, Vec::new()), (b"e1x".to_vec(), 3, Vec::new()), (b"e2x".to_vec(), 3, Vec::new()), (b"e3x".to_vec(), 3, Vec::new()), (b"e4x".to_vec(), 3, Vec::new()), (b"e5x".to_vec(), 3, Vec::new()), (b"e6x".to_vec(), 3, Vec::new()), (b"e7x".to_vec(), 3, Vec::new()), (b"e8x".to_vec(), 3, Vec::new()), (b"e9x".to_vec(), 3, Vec::new()), (b"e;x".to_vec(), 3, Vec::new()), (b"e=x".to_vec(), 3, Vec::new()), (b"e@x".to_vec(), 3, Vec::new()), (b"eAx".to_vec(), 3, Vec::new()), (b"eBx".to_vec(), 3, Vec::new()), (b"eCx".to_vec(), 3, Vec::new()), (b"eDx".to_vec(), 3, Vec::new()), (b"eEx".to_vec(), 3, Vec::new()), (b"eFx".to_vec(), 3, Vec::new()), (b"eGx".to_vec(), 3, Vec::new()), (b"eHx".to_vec(), 3, Vec::new()), (b"eIx".to_vec(), 3, Vec::new()), (b"eJx".to_vec(), 3, Vec::new()), (b"eKx".to_vec(), 3, Vec::new()), (b"eLx".to_vec(), 3, Vec::new()), (b"eMx".to_vec(), 3, Vec::new()), (b"eNx".to_vec(), 3, Vec::new()), (b"file.tar(1).gz".to_vec(), 6, Vec::new()), (b"file.tar.gz".to_vec(), 5, Vec::new()), (b"na\xef\xbf\xbd\xef\xbf\xbdve.txt".to_vec(), 6, Vec::new()), (b"noext".to_vec(), 5, Vec::new()), (b"noext(1)".to_vec(), 6, Vec::new()), (b"other.example".to_vec(), 6, Vec::new()), (b"passwd".to_vec(), 6, Vec::new()), (b"path.js".to_vec(), 6, Vec::new()), (b"pct%2fslash".to_vec(), 6, Vec::new()), (b"q%3fname=1".to_vec(), 5, Vec::new()), (b"qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq(1).txt".to_vec(), 6, Vec::new()), (b"qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq.txt".to_vec(), 6, Vec::new()), (b"tab%09x.txt".to_vec(), 6, Vec::new()), (b"x".to_vec(), 6, Vec::new()), (b"x%22y.txt".to_vec(), 6, Vec::new()), (b"x%2ay%3fz.txt".to_vec(), 6, Vec::new()), (b"x%3ay.txt".to_vec(), 6, Vec::new()), (b"x%3cy%3ez.txt".to_vec(), 6, Vec::new()), (b"x%5cy.txt".to_vec(), 6, Vec::new()), (b"x%7cy.txt".to_vec(), 6, Vec::new()), (b"x(1)".to_vec(), 6, Vec::new()), (b"x(2)".to_vec(), 6, Vec::new()), (b"x.eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee(1)".to_vec(), 6, Vec::new()), (b"x.eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_vec(), 6, Vec::new()), (b"z".to_vec(), 5, Vec::new()), (b"\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf.txt".to_vec(), 6, Vec::new())]),
        },
    );
}

#[test]
fn logs() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "--ox-log", "all", "--ox-log-dir", "{DIR}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: true,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: Some(vec![(b"conn.log".to_vec(), 687, [
&b"#separator \\x09\n"[..],
&b"#set_separator\t,\n"[..],
&b"#empty_field\t(empty)\n"[..],
&b"#unset_field\t-\n"[..],
&b"#path\tconn\n"[..],
&b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents\tip_proto\n"[..],
&b"#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]\tcount\n"[..],
&b"1700000000.000000\tCtJ16INbD8yWPocTuN\t192.0.2.10\t40001\t192.0.2.80\t80\ttcp\thttp\t0.090000\t41\t40\tS1\tT\tT\t0\tShADd\t5\t249\t2\t128\t-\t6\n"[..],
&b"1700000000.040000\tCAzka039zZFjsKatoE\t192.0.2.20\t40002\t192.0.2.80\t80\ttcp\t-\t0.020000\t0\t0\tS1\tT\tT\t0\tShA\t2\t88\t1\t48\t-\t6\n"[..],
].concat()), (b"files.log".to_vec(), 664, [
&b"#separator \\x09\n"[..],
&b"#set_separator\t,\n"[..],
&b"#empty_field\t(empty)\n"[..],
&b"#unset_field\t-\n"[..],
&b"#path\tfiles\n"[..],
&b"#fields\tts\tfuid\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tsource\tdepth\tanalyzers\tmime_type\tfilename\tduration\tlocal_orig\tis_orig\tseen_bytes\ttotal_bytes\tmissing_bytes\toverflow_bytes\ttimedout\tparent_fuid\tmd5\tsha1\tsha256\textracted\textracted_cutoff\textracted_size\n"[..],
&b"#types\ttime\tstring\tstring\taddr\tport\taddr\tport\tstring\tcount\tset[string]\tstring\tstring\tinterval\tbool\tbool\tcount\tcount\tcount\tcount\tbool\tstring\tstring\tstring\tstring\tstring\tbool\tcount\n"[..],
&b"1700000000.080000\tFNJ0raeFNG7I2WNcpK\tCtJ16INbD8yWPocTuN\t192.0.2.10\t40001\t192.0.2.80\t80\tHTTP\t0\t(empty)\t-\t-\t0.000000\tT\tF\t2\t2\t0\t0\tF\t-\t-\t-\t-\t-\t-\t-\n"[..],
].concat()), (b"http.log".to_vec(), 808, [
&b"#separator \\x09\n"[..],
&b"#set_separator\t,\n"[..],
&b"#empty_field\t(empty)\n"[..],
&b"#unset_field\t-\n"[..],
&b"#path\thttp\n"[..],
&b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\ttrans_depth\tmethod\thost\turi\treferrer\tversion\tuser_agent\torigin\trequest_body_len\tresponse_body_len\tstatus_code\tstatus_msg\tinfo_code\tinfo_msg\ttags\tusername\tpassword\tproxied\torig_fuids\torig_filenames\torig_mime_types\tresp_fuids\tresp_filenames\tresp_mime_types\n"[..],
&b"#types\ttime\tstring\taddr\tport\taddr\tport\tcount\tstring\tstring\tstring\tstring\tstring\tstring\tstring\tcount\tcount\tcount\tstring\tcount\tstring\tset[enum]\tstring\tstring\tset[string]\tvector[string]\tvector[string]\tvector[string]\tvector[string]\tvector[string]\tvector[string]\n"[..],
&b"1700000000.030000\tCtJ16INbD8yWPocTuN\t192.0.2.10\t40001\t192.0.2.80\t80\t1\tGET\ta.example\t/report\t-\t1.1\t-\t-\t0\t2\t200\tOK\t-\t-\t(empty)\t-\t-\t-\t-\t-\t-\tFNJ0raeFNG7I2WNcpK\t-\t-\n"[..],
].concat())]),
        },
    );
}

#[test]
fn logs_with_output() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "fields", "-e", "frame.number", "--ox-log", "conn", "--ox-log-dir", "{DIR}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: true,
        },
        &Expect {
            code: 0,
            stdout: [
&b"1\n"[..],
&b"2\n"[..],
&b"3\n"[..],
&b"4\n"[..],
&b"5\n"[..],
&b"6\n"[..],
&b"7\n"[..],
&b"8\n"[..],
&b"9\n"[..],
&b"10\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: Some(vec![(b"conn.log".to_vec(), 687, [
&b"#separator \\x09\n"[..],
&b"#set_separator\t,\n"[..],
&b"#empty_field\t(empty)\n"[..],
&b"#unset_field\t-\n"[..],
&b"#path\tconn\n"[..],
&b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents\tip_proto\n"[..],
&b"#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]\tcount\n"[..],
&b"1700000000.000000\tCtJ16INbD8yWPocTuN\t192.0.2.10\t40001\t192.0.2.80\t80\ttcp\thttp\t0.090000\t41\t40\tS1\tT\tT\t0\tShADd\t5\t249\t2\t128\t-\t6\n"[..],
&b"1700000000.040000\tCAzka039zZFjsKatoE\t192.0.2.20\t40002\t192.0.2.80\t80\ttcp\t-\t0.020000\t0\t0\tS1\tT\tT\t0\tShA\t2\t88\t1\t48\t-\t6\n"[..],
].concat())]),
        },
    );
}

#[test]
fn logs_truncated() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "--ox-log", "all", "--ox-log-dir", "{DIR}"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: true,
        },
        &Expect {
            code: 14,
            stdout: Vec::new(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 8.\n".to_vec(),
            files: vec![],
            listing: Some(vec![(b"conn.log".to_vec(), 684, [
&b"#separator \\x09\n"[..],
&b"#set_separator\t,\n"[..],
&b"#empty_field\t(empty)\n"[..],
&b"#unset_field\t-\n"[..],
&b"#path\tconn\n"[..],
&b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents\tip_proto\n"[..],
&b"#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]\tcount\n"[..],
&b"1700000000.000000\tCtJ16INbD8yWPocTuN\t192.0.2.10\t40001\t192.0.2.80\t80\ttcp\thttp\t0.070000\t41\t0\tS1\tT\tT\t0\tShAD\t4\t209\t1\t48\t-\t6\n"[..],
&b"1700000000.040000\tCAzka039zZFjsKatoE\t192.0.2.20\t40002\t192.0.2.80\t80\ttcp\t-\t0.020000\t0\t0\tS1\tT\tT\t0\tShA\t2\t88\t1\t48\t-\t6\n"[..],
].concat()), (b"http.log".to_vec(), 786, [
&b"#separator \\x09\n"[..],
&b"#set_separator\t,\n"[..],
&b"#empty_field\t(empty)\n"[..],
&b"#unset_field\t-\n"[..],
&b"#path\thttp\n"[..],
&b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\ttrans_depth\tmethod\thost\turi\treferrer\tversion\tuser_agent\torigin\trequest_body_len\tresponse_body_len\tstatus_code\tstatus_msg\tinfo_code\tinfo_msg\ttags\tusername\tpassword\tproxied\torig_fuids\torig_filenames\torig_mime_types\tresp_fuids\tresp_filenames\tresp_mime_types\n"[..],
&b"#types\ttime\tstring\taddr\tport\taddr\tport\tcount\tstring\tstring\tstring\tstring\tstring\tstring\tstring\tcount\tcount\tcount\tstring\tcount\tstring\tset[enum]\tstring\tstring\tset[string]\tvector[string]\tvector[string]\tvector[string]\tvector[string]\tvector[string]\tvector[string]\n"[..],
&b"1700000000.030000\tCtJ16INbD8yWPocTuN\t192.0.2.10\t40001\t192.0.2.80\t80\t1\tGET\ta.example\t/report\t-\t-\t-\t-\t0\t0\t-\t-\t-\t-\t(empty)\t-\t-\t-\t-\t-\t-\t-\t-\t-\n"[..],
].concat())]),
        },
    );
}

#[test]
fn logs_count() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-c", "4", "--ox-log", "all", "--ox-log-dir", "{DIR}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: true,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: Some(vec![(b"conn.log".to_vec(), 570, [
&b"#separator \\x09\n"[..],
&b"#set_separator\t,\n"[..],
&b"#empty_field\t(empty)\n"[..],
&b"#unset_field\t-\n"[..],
&b"#path\tconn\n"[..],
&b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents\tip_proto\n"[..],
&b"#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]\tcount\n"[..],
&b"1700000000.000000\tCtJ16INbD8yWPocTuN\t192.0.2.10\t40001\t192.0.2.80\t80\ttcp\thttp\t0.030000\t33\t0\tS1\tT\tT\t0\tShAD\t3\t161\t1\t48\t-\t6\n"[..],
].concat()), (b"http.log".to_vec(), 778, [
&b"#separator \\x09\n"[..],
&b"#set_separator\t,\n"[..],
&b"#empty_field\t(empty)\n"[..],
&b"#unset_field\t-\n"[..],
&b"#path\thttp\n"[..],
&b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\ttrans_depth\tmethod\thost\turi\treferrer\tversion\tuser_agent\torigin\trequest_body_len\tresponse_body_len\tstatus_code\tstatus_msg\tinfo_code\tinfo_msg\ttags\tusername\tpassword\tproxied\torig_fuids\torig_filenames\torig_mime_types\tresp_fuids\tresp_filenames\tresp_mime_types\n"[..],
&b"#types\ttime\tstring\taddr\tport\taddr\tport\tcount\tstring\tstring\tstring\tstring\tstring\tstring\tstring\tcount\tcount\tcount\tstring\tcount\tstring\tset[enum]\tstring\tstring\tset[string]\tvector[string]\tvector[string]\tvector[string]\tvector[string]\tvector[string]\tvector[string]\n"[..],
&b"1700000000.030000\tCtJ16INbD8yWPocTuN\t192.0.2.10\t40001\t192.0.2.80\t80\t1\tGET\t-\t/report\t-\t-\t-\t-\t0\t0\t-\t-\t-\t-\t(empty)\t-\t-\t-\t-\t-\t-\t-\t-\t-\n"[..],
].concat())]),
        },
    );
}

#[test]
fn missing_input() {
    check(
        &Case {
            args: &["-r", "/nonexistent/x.pcap"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 3,
            stdout: Vec::new(),
            stderr: b"oxishark: The file \"/nonexistent/x.pcap\" doesn't exist.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn missing_input_stats() {
    check(
        &Case {
            args: &["-r", "/nonexistent/x.pcap", "-q", "-z", "conv,tcp"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 3,
            stdout: Vec::new(),
            stderr: b"oxishark: The file \"/nonexistent/x.pcap\" doesn't exist.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn bad_filter() {
    check(
        &Case {
            args: &["-r", "{IN}", "-Y", "tcp.port =="],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 4,
            stdout: Vec::new(),
            stderr: [
                &b"oxishark: Unexpected end of filter expression.\n"[..],
                &b"    tcp.port ==\n"[..],
            ]
            .concat(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_full_text() {
    check(
        &Case {
            args: &["-r", "{IN}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Full,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: write error: No space left on device (os error 28)\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_text() {
    check(
        &Case {
            args: &["-r", "{IN}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_full_fields() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "ip.src",
                "-e",
                "tcp.stream",
                "-e",
                "tcp.dstport",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Full,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: write error: No space left on device (os error 28)\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_fields() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "ip.src",
                "-e",
                "tcp.stream",
                "-e",
                "tcp.dstport",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_full_json() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "json"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Full,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: JSON and EK currently require -e fields\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_json() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "json"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: JSON and EK currently require -e fields\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_full_ek() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "ek"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Full,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: JSON and EK currently require -e fields\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_ek() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "ek"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: JSON and EK currently require -e fields\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_full_stats() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "conv,tcp"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Full,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: write error: No space left on device (os error 28)\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_stats() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "conv,tcp"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_full_with_save() {
    check(
        &Case {
            args: &["-r", "{IN}", "-w", "{OUT}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Full,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe8\x00\x00\x00\x00p\x02 \x00?D\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x10g\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x88\x00\x00\x03\xe9p\x12 \x00+\xab\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00 \x8e\x1e\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x10 \x00Wv\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x000\xb5\x1e\x18W\x00\x00\x00W\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00I\x00\x00@\x00@\x06\xb6T\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x18 \x00\x1e\xb6\x00\x00GET /report HTTP/1.1\r\n"[..],
&b"Host: a.exa\x00x\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xdc\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd0\x00\x00\x00\x00p\x02 \x00;Q\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00P\x03\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02P\xc0\x00\x02\x14\x00P\x9cB\x00\x00\x1bX\x00\x00\x07\xd1p\x12 \x00\x1f\xe8\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00`*\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6k\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd1\x00\x00\x1bYP\x10 \x00K\xb3\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00pQ\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\n"[..],
&b"\x00\x00\x13\x89P\x18 \x00c[\x00\x00mple\r\n"[..],
&b"\r\n"[..],
&b"\x00\x00`\x00\x00\x00\x06\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80x\x1f\x18^\x00\x00\x00^\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00P\x00\x00@\x00@\x06\xb6M\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x89\x00\x00\x04\x12P\x18 \x008\xb1\x00\x00HTTP/1.1 200 OK\r\n"[..],
&b"Content-Length: 2\r\n"[..],
&b"\r\n"[..],
&b"ok\x00\x00\x80\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x90\x9f\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\x12\x00\x00\x13\xb1P\x10 \x00W%\x00\x00\x00\x00X\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_with_save() {
    check(
        &Case {
            args: &["-r", "{IN}", "-w", "{OUT}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe8\x00\x00\x00\x00p\x02 \x00?D\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x10g\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x88\x00\x00\x03\xe9p\x12 \x00+\xab\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00 \x8e\x1e\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x10 \x00Wv\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x000\xb5\x1e\x18W\x00\x00\x00W\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00I\x00\x00@\x00@\x06\xb6T\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x18 \x00\x1e\xb6\x00\x00GET /report HTTP/1.1\r\n"[..],
&b"Host: a.exa\x00x\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xdc\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd0\x00\x00\x00\x00p\x02 \x00;Q\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00P\x03\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02P\xc0\x00\x02\x14\x00P\x9cB\x00\x00\x1bX\x00\x00\x07\xd1p\x12 \x00\x1f\xe8\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00`*\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6k\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd1\x00\x00\x1bYP\x10 \x00K\xb3\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00pQ\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\n"[..],
&b"\x00\x00\x13\x89P\x18 \x00c[\x00\x00mple\r\n"[..],
&b"\r\n"[..],
&b"\x00\x00`\x00\x00\x00\x06\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80x\x1f\x18^\x00\x00\x00^\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00P\x00\x00@\x00@\x06\xb6M\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x89\x00\x00\x04\x12P\x18 \x008\xb1\x00\x00HTTP/1.1 200 OK\r\n"[..],
&b"Content-Length: 2\r\n"[..],
&b"\r\n"[..],
&b"ok\x00\x00\x80\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x90\x9f\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\x12\x00\x00\x13\xb1P\x10 \x00W%\x00\x00\x00\x00X\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_truncated() {
    check(
        &Case {
            args: &["-r", "{IN}"],
            src: Src::Truncated("docs/samples/tcp_eviction.pcap", 700),
            stdin: false,
            env: &[],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: Vec::new(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 8.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_count() {
    check(
        &Case {
            args: &["-r", "{IN}", "-c", "2"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_logs() {
    check(
        &Case {
            args: &["-r", "{IN}", "--ox-log", "conn", "--ox-log-dir", "{DIR}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Closed,
            logs: true,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: Some(vec![(b"conn.log".to_vec(), 687, [
&b"#separator \\x09\n"[..],
&b"#set_separator\t,\n"[..],
&b"#empty_field\t(empty)\n"[..],
&b"#unset_field\t-\n"[..],
&b"#path\tconn\n"[..],
&b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents\tip_proto\n"[..],
&b"#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]\tcount\n"[..],
&b"1700000000.000000\tCtJ16INbD8yWPocTuN\t192.0.2.10\t40001\t192.0.2.80\t80\ttcp\thttp\t0.090000\t41\t40\tS1\tT\tT\t0\tShADd\t5\t249\t2\t128\t-\t6\n"[..],
&b"1700000000.040000\tCAzka039zZFjsKatoE\t192.0.2.20\t40002\t192.0.2.80\t80\ttcp\t-\t0.020000\t0\t0\tS1\tT\tT\t0\tShA\t2\t88\t1\t48\t-\t6\n"[..],
].concat())]),
        },
    );
}

#[test]
fn sink_closed_lost_strict() {
    check(
        &Case {
            args: &["-r", "{IN}", "--ox-strict", "-T", "fields", "-e", "tcp.stream"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 20,
            stdout: Vec::new(),
            stderr: b"oxishark: warning: to stay within its memory limits oxishark forgot 2 TCP conversations; the output is complete for what each packet shows by itself, but these fields can be incomplete or different from a run with enough room: tcp.stream, tcp.seq, tcp.window_size, tcp.time_relative, tcp.time_delta, tcp.analysis.*, tcp.reassembled.* and the HTTP, DNS and TLS fields read from reassembled TCP data. Raise OXISHARK_MAX_FLOWS, OXISHARK_MAX_SEGMENTS or OXISHARK_MAX_REASM_BYTES (0 removes a limit) and run again; --ox-strict makes this exit with status 20.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_lost_plain() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "fields", "-e", "tcp.stream"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: b"oxishark: warning: to stay within its memory limits oxishark forgot 2 TCP conversations; the output is complete for what each packet shows by itself, but these fields can be incomplete or different from a run with enough room: tcp.stream, tcp.seq, tcp.window_size, tcp.time_relative, tcp.time_delta, tcp.analysis.*, tcp.reassembled.* and the HTTP, DNS and TLS fields read from reassembled TCP data. Raise OXISHARK_MAX_FLOWS, OXISHARK_MAX_SEGMENTS or OXISHARK_MAX_REASM_BYTES (0 removes a limit) and run again; --ox-strict makes this exit with status 20.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_ip_frag_one() {
    check(
        &Case {
            args: &["-r", "{IN}", "-c", "1"],
            src: Src::File("corpus/synthetic/ipv4_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: b"    1   0.000000     10.0.0.5 \xe2\x86\x92 10.0.0.1     IPv4 1034 [oxishark] IP protocol 17\n".to_vec(),
            stderr: b"oxishark: 1 of 1 packets has [oxishark] in the list: tshark may describe it differently\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn two_pass_ip_frag_fields() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-2",
                "-Y",
                "udp.length>0",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "ip.id",
            ],
            src: Src::File("corpus/synthetic/ipv4_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: b"4\t0x0309\n".to_vec(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn two_pass_ip_frag_reassembled() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-2",
                "-Y",
                "ip.reassembled_in",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "ip.reassembled_in",
            ],
            src: Src::File("corpus/synthetic/ipv4_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [&b"1\t4\n"[..], &b"2\t4\n"[..], &b"3\t4\n"[..]].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn export_objects_none() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "--export-objects", "http,{DIR}/new"],
            src: Src::File("docs/samples/dns_basic.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: Some(vec![(b"new".to_vec(), 0, Vec::new())]),
        },
    );
}

#[test]
fn export_objects_after_http_filter() {
    check(
        &Case {
            args: &["-r", "{IN}", "-Y", "http", "--export-objects", "http,{DIR}/x"],
            src: Src::File("corpus/synthetic/tcp_http.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    4   0.030000     10.0.0.5 \xe2\x86\x92 93.184.216.34 HTTP 119 GET /index.html HTTP/1.1 \n"[..],
&b"    5   0.040000 93.184.216.34 \xe2\x86\x92 10.0.0.5     HTTP 133 HTTP/1.1 200 OK  (text/html)\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: Some(vec![(b"x".to_vec(), 0, Vec::new())]),
        },
    );
}

#[test]
fn two_pass_ip_frag_udp() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-2",
                "-Y",
                "udp.port==6000",
                "-T",
                "fields",
                "-e",
                "frame.number",
            ],
            src: Src::File("corpus/synthetic/ipv4_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: b"4\n".to_vec(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn two_pass_ip_frag_none() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-2",
                "-Y",
                "tcp",
                "-T",
                "fields",
                "-e",
                "frame.number",
            ],
            src: Src::File("corpus/synthetic/ipv4_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn two_pass_echo() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-2",
                "-Y",
                "icmp.resp_in",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "icmp.resp_in",
            ],
            src: Src::File("corpus/synthetic/arp_icmp.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn two_pass_v6_frag() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-2",
                "-Y",
                "udp",
                "-c",
                "5",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "ip.id",
            ],
            src: Src::File("corpus/synthetic/ip_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: b"3\t0x1111\n".to_vec(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn two_pass_defrag_completed() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-2",
                "-Y",
                "frame.number==3",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "udp.length",
                "-e",
                "ip.fragment.count",
            ],
            src: Src::File("corpus/synthetic/ip_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: b"3\t3008\t3\n".to_vec(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn two_pass_defrag_completed_count() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-2",
                "-Y",
                "frame.number>=3",
                "-c",
                "2",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "udp.length",
            ],
            src: Src::File("corpus/synthetic/ip_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_line_buffered() {
    check(
        &Case {
            args: &["-r", "{IN}", "-l"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_line_buffered_fields() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-l",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "ip.src",
                "-e",
                "tcp.stream",
                "-e",
                "tcp.dstport",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_line_buffered_strict() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-l",
                "--ox-strict",
                "-T",
                "fields",
                "-e",
                "tcp.stream",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_line_buffered_save() {
    check(
        &Case {
            args: &["-r", "{IN}", "-l", "-w", "{OUT}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe8\x00\x00\x00\x00p\x02 \x00?D\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x10g\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x88\x00\x00\x03\xe9p\x12 \x00+\xab\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00 \x8e\x1e\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x10 \x00Wv\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x000\xb5\x1e\x18W\x00\x00\x00W\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00I\x00\x00@\x00@\x06\xb6T\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x18 \x00\x1e\xb6\x00\x00GET /report HTTP/1.1\r\n"[..],
&b"Host: a.exa\x00x\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xdc\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd0\x00\x00\x00\x00p\x02 \x00;Q\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00P\x03\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6c\xc0\x00\x02P\xc0\x00\x02\x14\x00P\x9cB\x00\x00\x1bX\x00\x00\x07\xd1p\x12 \x00\x1f\xe8\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00`*\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6k\xc0\x00\x02\x14\xc0\x00\x02P\x9cB\x00P\x00\x00\x07\xd1\x00\x00\x1bYP\x10 \x00K\xb3\x00\x00\x00\x00X\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00pQ\x1f\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\n"[..],
&b"\x00\x00\x13\x89P\x18 \x00c[\x00\x00mple\r\n"[..],
&b"\r\n"[..],
&b"\x00\x00`\x00\x00\x00\x06\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80x\x1f\x18^\x00\x00\x00^\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00P\x00\x00@\x00@\x06\xb6M\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x89\x00\x00\x04\x12P\x18 \x008\xb1\x00\x00HTTP/1.1 200 OK\r\n"[..],
&b"Content-Length: 2\r\n"[..],
&b"\r\n"[..],
&b"ok\x00\x00\x80\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x90\x9f\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\x12\x00\x00\x13\xb1P\x10 \x00W%\x00\x00\x00\x00X\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn comment_lines_split() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "frame.comment",
            ],
            src: Src::Built(build_two_lines),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: b"1\tfirst,first,second,first\\nsecond\n".to_vec(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn comment_lines_split_42() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "frame.comment",
            ],
            src: Src::Built(build_two_lines),
            stdin: false,
            env: &[("OXISHARK_COMPAT", "4.2.2")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: b"1\tfirst,first,second,first\\nsecond\n".to_vec(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn comment_lines_split_40() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "frame.comment",
            ],
            src: Src::Built(build_two_lines),
            stdin: false,
            env: &[("OXISHARK_COMPAT", "4.0.0")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: b"1\tfirst\\nsecond\n".to_vec(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn comment_lines_json() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "json",
                "-e",
                "frame.number",
                "-e",
                "frame.comment",
            ],
            src: Src::Built(build_two_lines),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"[\n"[..],
                &b"  {\n"[..],
                &b"    \"_index\": \"packets-1970-01-01\",\n"[..],
                &b"    \"_score\": null,\n"[..],
                &b"    \"_source\": {\n"[..],
                &b"      \"layers\": {\n"[..],
                &b"        \"frame.number\": [\n"[..],
                &b"          \"1\"\n"[..],
                &b"        ],\n"[..],
                &b"        \"frame.comment\": [\n"[..],
                &b"          \"first\",\n"[..],
                &b"          \"first\",\n"[..],
                &b"          \"second\",\n"[..],
                &b"          \"first\\nsecond\"\n"[..],
                &b"        ]\n"[..],
                &b"      }\n"[..],
                &b"    }\n"[..],
                &b"  }\n"[..],
                &b"]\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn comment_lines_ek() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "ek", "-e", "frame.number", "-e", "frame.comment"],
            src: Src::Built(build_two_lines),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"{\"index\":{\"_index\":\"packets-1970-01-01\"}}\n"[..],
&b"{\"timestamp\":\"0000\",\"layers\":{\"frame_number\":[\"1\"],\"frame_comment\":[\"first\",\"first\",\"second\",\"first\\nsecond\"]}}\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn comment_lines_with_columns() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "fields",
                "-e",
                "frame.comment",
                "-e",
                "frame.interface_id",
                "-e",
                "frame.number",
                "-e",
                "frame.comment",
            ],
            src: Src::Built(build_two_lines),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: b"\t0\t1\tfirst,first,second,first\\nsecond\n".to_vec(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn comment_lines_with_stats() {
    check(
        &Case {
            args: &["-r", "{IN}", "-z", "conv,ip", "-T", "fields", "-e", "frame.number", "-e", "frame.comment"],
            src: Src::Built(build_two_lines),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"1\tfirst,first,second,first\\nsecond\n"[..],
&b"================================================================================\n"[..],
&b"IPv4 Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"192.0.2.1            <-> 192.0.2.2                  0 0 bytes         1 73 bytes        1 73 bytes      0.000000000         0.0000\n"[..],
&b"================================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn comment_lines_filtered() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-Y",
                "frame.number==1",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "frame.comment",
            ],
            src: Src::Built(build_two_lines),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: b"1\tfirst,first,second,first\\nsecond\n".to_vec(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn comment_single() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "frame.comment",
            ],
            src: Src::Built(build_one_line),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: b"1\tonly one\n".to_vec(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn comment_single_stats_quiet() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "io,phs", "-z", "conv,ip"],
            src: Src::Built(build_one_line),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"================================================================================\n"[..],
&b"IPv4 Conversations\n"[..],
&b"Filter:<No Filter>\n"[..],
&b"                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |\n"[..],
&b"                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |\n"[..],
&b"192.0.2.1            <-> 192.0.2.2                  0 0 bytes         1 73 bytes        1 73 bytes      0.000000000         0.0000\n"[..],
&b"================================================================================\n"[..],
&b"\n"[..],
&b"===================================================================\n"[..],
&b"Protocol Hierarchy Statistics\n"[..],
&b"Filter: \n"[..],
&b"\n"[..],
&b"frame                                    frames:1 bytes:73\n"[..],
&b"  eth                                    frames:1 bytes:73\n"[..],
&b"    ip                                   frames:1 bytes:73\n"[..],
&b"      udp                                frames:1 bytes:73\n"[..],
&b"        dns                              frames:1 bytes:73\n"[..],
&b"===================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn comment_over_limit() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "frame.comment",
            ],
            src: Src::Built(build_over_limit),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: too many packet comment values\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn comment_over_limit_quiet() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-q",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "frame.comment",
            ],
            src: Src::Built(build_over_limit),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: too many packet comment values\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn comment_over_limit_not_selected() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "fields", "-e", "frame.number"],
            src: Src::Built(build_over_limit),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: b"1\n".to_vec(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_hex_summary() {
    check(
        &Case {
            args: &["-r", "{IN}", "-x", "-P", "-c", "2"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"\n"[..],
&b"0000  02 00 00 00 00 02 02 00 00 00 00 01 08 00 45 00   ..............E.\n"[..],
&b"0010  00 30 00 00 40 00 40 06 b6 6d c0 00 02 0a c0 00   .0..@.@..m......\n"[..],
&b"0020  02 50 9c 41 00 50 00 00 03 e8 00 00 00 00 70 02   .P.A.P........p.\n"[..],
&b"0030  20 00 3f 44 00 00 02 04 05 b4 01 03 03 07          .?D..........\n"[..],
&b"\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"\n"[..],
&b"0000  02 00 00 00 00 02 02 00 00 00 00 01 08 00 45 00   ..............E.\n"[..],
&b"0010  00 30 00 00 40 00 40 06 b6 6d c0 00 02 50 c0 00   .0..@.@..m...P..\n"[..],
&b"0020  02 0a 00 50 9c 41 00 00 13 88 00 00 03 e9 70 12   ...P.A........p.\n"[..],
&b"0030  20 00 2b ab 00 00 02 04 05 b4 01 03 03 07          .+...........\n"[..],
&b"\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_hex_summary_42() {
    check(
        &Case {
            args: &["-r", "{IN}", "-x", "-P", "-c", "2"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_COMPAT", "4.2.2")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"\n"[..],
&b"0000  02 00 00 00 00 02 02 00 00 00 00 01 08 00 45 00   ..............E.\n"[..],
&b"0010  00 30 00 00 40 00 40 06 b6 6d c0 00 02 0a c0 00   .0..@.@..m......\n"[..],
&b"0020  02 50 9c 41 00 50 00 00 03 e8 00 00 00 00 70 02   .P.A.P........p.\n"[..],
&b"0030  20 00 3f 44 00 00 02 04 05 b4 01 03 03 07          .?D..........\n"[..],
&b"\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"\n"[..],
&b"0000  02 00 00 00 00 02 02 00 00 00 00 01 08 00 45 00   ..............E.\n"[..],
&b"0010  00 30 00 00 40 00 40 06 b6 6d c0 00 02 50 c0 00   .0..@.@..m...P..\n"[..],
&b"0020  02 0a 00 50 9c 41 00 00 13 88 00 00 03 e9 70 12   ...P.A........p.\n"[..],
&b"0030  20 00 2b ab 00 00 02 04 05 b4 01 03 03 07          .+...........\n"[..],
&b"\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_hex_summary_40() {
    check(
        &Case {
            args: &["-r", "{IN}", "-x", "-P", "-c", "2"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_COMPAT", "4.0.0")],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 [oxishark] 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"\n"[..],
&b"0000  02 00 00 00 00 02 02 00 00 00 00 01 08 00 45 00   ..............E.\n"[..],
&b"0010  00 30 00 00 40 00 40 06 b6 6d c0 00 02 0a c0 00   .0..@.@..m......\n"[..],
&b"0020  02 50 9c 41 00 50 00 00 03 e8 00 00 00 00 70 02   .P.A.P........p.\n"[..],
&b"0030  20 00 3f 44 00 00 02 04 05 b4 01 03 03 07          .?D..........\n"[..],
&b"\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 [oxishark] 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"\n"[..],
&b"0000  02 00 00 00 00 02 02 00 00 00 00 01 08 00 45 00   ..............E.\n"[..],
&b"0010  00 30 00 00 40 00 40 06 b6 6d c0 00 02 50 c0 00   .0..@.@..m...P..\n"[..],
&b"0020  02 0a 00 50 9c 41 00 00 13 88 00 00 03 e9 70 12   ...P.A........p.\n"[..],
&b"0030  20 00 2b ab 00 00 02 04 05 b4 01 03 03 07          .+...........\n"[..],
&b"\n"[..],
].concat(),
            stderr: b"oxishark: 2 of 2 packets have [oxishark] in the list: tshark may describe them differently\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_hex_summary_quiet() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-x", "-P", "-c", "2"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"\n"[..],
&b"0000  02 00 00 00 00 02 02 00 00 00 00 01 08 00 45 00   ..............E.\n"[..],
&b"0010  00 30 00 00 40 00 40 06 b6 6d c0 00 02 0a c0 00   .0..@.@..m......\n"[..],
&b"0020  02 50 9c 41 00 50 00 00 03 e8 00 00 00 00 70 02   .P.A.P........p.\n"[..],
&b"0030  20 00 3f 44 00 00 02 04 05 b4 01 03 03 07          .?D..........\n"[..],
&b"\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"\n"[..],
&b"0000  02 00 00 00 00 02 02 00 00 00 00 01 08 00 45 00   ..............E.\n"[..],
&b"0010  00 30 00 00 40 00 40 06 b6 6d c0 00 02 50 c0 00   .0..@.@..m...P..\n"[..],
&b"0020  02 0a 00 50 9c 41 00 00 13 88 00 00 03 e9 70 12   ...P.A........p.\n"[..],
&b"0030  20 00 2b ab 00 00 02 04 05 b4 01 03 03 07          .+...........\n"[..],
&b"\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_summary_note_printed() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-P"],
            src: Src::File("corpus/synthetic/ipv4_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000     10.0.0.5 \xe2\x86\x92 10.0.0.1     IPv4 1034 [oxishark] IP protocol 17\n"[..],
&b"    2   0.010000     10.0.0.5 \xe2\x86\x92 10.0.0.1     IPv4 1034 [oxishark] IP protocol 17\n"[..],
&b"    3   0.020000     10.0.0.5 \xe2\x86\x92 10.0.0.1     IPv4 1034 [oxishark] IP protocol 17\n"[..],
&b"    4   0.030000     10.0.0.5 \xe2\x86\x92 10.0.0.1     UDP 42 [oxishark] 5000 \xe2\x86\x92 6000\n"[..],
].concat(),
            stderr: b"oxishark: 4 of 4 packets have [oxishark] in the list: tshark may describe them differently\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_summary_note_silent() {
    check(
        &Case {
            args: &["-r", "{IN}", "-Q", "-P"],
            src: Src::File("corpus/synthetic/ipv4_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000     10.0.0.5 \xe2\x86\x92 10.0.0.1     IPv4 1034 [oxishark] IP protocol 17\n"[..],
&b"    2   0.010000     10.0.0.5 \xe2\x86\x92 10.0.0.1     IPv4 1034 [oxishark] IP protocol 17\n"[..],
&b"    3   0.020000     10.0.0.5 \xe2\x86\x92 10.0.0.1     IPv4 1034 [oxishark] IP protocol 17\n"[..],
&b"    4   0.030000     10.0.0.5 \xe2\x86\x92 10.0.0.1     UDP 42 [oxishark] 5000 \xe2\x86\x92 6000\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_summary_note_plain() {
    check(
        &Case {
            args: &["-r", "{IN}"],
            src: Src::File("corpus/synthetic/ipv4_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b"    1   0.000000     10.0.0.5 \xe2\x86\x92 10.0.0.1     IPv4 1034 [oxishark] IP protocol 17\n"[..],
&b"    2   0.010000     10.0.0.5 \xe2\x86\x92 10.0.0.1     IPv4 1034 [oxishark] IP protocol 17\n"[..],
&b"    3   0.020000     10.0.0.5 \xe2\x86\x92 10.0.0.1     IPv4 1034 [oxishark] IP protocol 17\n"[..],
&b"    4   0.030000     10.0.0.5 \xe2\x86\x92 10.0.0.1     UDP 42 [oxishark] 5000 \xe2\x86\x92 6000\n"[..],
].concat(),
            stderr: b"oxishark: 4 of 4 packets have [oxishark] in the list: tshark may describe them differently\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn two_pass_read_filter_frag_v4() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-2",
                "-R",
                "udp",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "udp.length",
                "-e",
                "ip.fragment.count",
                "-e",
                "ip.reassembled_in",
                "-e",
                "udp.srcport",
                "-e",
                "udp.dstport",
            ],
            src: Src::File("corpus/synthetic/ipv4_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: b"1\t3008\t4\t\t5000\t6000\n".to_vec(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn two_pass_read_filter_frag_v4_port() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-2",
                "-R",
                "udp.dstport==6000",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "udp.length",
                "-e",
                "ip.fragment.count",
            ],
            src: Src::File("corpus/synthetic/ipv4_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: b"1\t3008\t4\n".to_vec(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn two_pass_read_filter_frag_mixed() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-2",
                "-R",
                "udp",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "udp.length",
                "-e",
                "ip.fragment.count",
                "-e",
                "udp.dstport",
            ],
            src: Src::File("corpus/synthetic/ip_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"1\t3008\t3\t7\n"[..],
                &b"2\t3008\t3\t40001\n"[..],
                &b"3\t3008\t3\t7\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn two_pass_read_filter_frag_dstport() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-2",
                "-R",
                "udp.dstport==7",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "udp.length",
                "-e",
                "ip.fragment.count",
            ],
            src: Src::File("corpus/synthetic/ip_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [&b"1\t3008\t3\n"[..], &b"2\t3008\t3\n"[..]].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn two_pass_read_filter_frag_icmp() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-2",
                "-R",
                "icmp",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "ip.fragment.count",
                "-e",
                "ip.proto",
            ],
            src: Src::File("corpus/synthetic/ip_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [&b"1\t3\t1\n"[..], &b"2\t3\t1\n"[..]].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn two_pass_read_filter_frag_count() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-2",
                "-R",
                "udp",
                "-c",
                "2",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "udp.length",
            ],
            src: Src::File("corpus/synthetic/ip_fragments.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: b"1\t3008\n".to_vec(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn two_pass_read_filter_frag_truncated() {
    check(
        &Case {
            args: &["-r", "{IN}", "-2", "-R", "udp", "-T", "fields", "-e", "frame.number", "-e", "udp.length"],
            src: Src::Truncated("corpus/synthetic/ipv4_fragments.pcap", 2400),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: Vec::new(),
            stderr: b"oxishark: The capture file appears to have been cut short: truncated record after frame 2.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_tree_display_filter() {
    check(
        &Case {
            args: &["-r", "{IN}", "-Y", "frame.number>=1865 && frame.number<=1875"],
            src: Src::File("crates/oxishark-cli/tests/data/http_objects.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b" 1865   1.863865     10.1.0.1 \xe2\x86\x92 10.1.0.2     HTTP 106 HTTP/1.1 200 OK  [Last Chunk]\n"[..],
&b" 1866   1.864865     10.1.0.2 \xe2\x86\x92 10.1.0.1     TCP 54 40186 \xe2\x86\x92 80 [ACK] Seq=46 Ack=53 Win=65535 Len=0\n"[..],
&b" 1867   1.865865     10.1.0.2 \xe2\x86\x92 10.1.0.1     TCP 54 40186 \xe2\x86\x92 80 [FIN, ACK] Seq=46 Ack=53 Win=65535 Len=0\n"[..],
&b" 1868   1.866865     10.1.0.1 \xe2\x86\x92 10.1.0.2     TCP 54 80 \xe2\x86\x92 40186 [FIN, ACK] Seq=53 Ack=47 Win=65535 Len=0\n"[..],
&b" 1869   1.867865     10.1.0.2 \xe2\x86\x92 10.1.0.1     TCP 54 40186 \xe2\x86\x92 80 [ACK] Seq=47 Ack=54 Win=65535 Len=0\n"[..],
&b" 1870   1.868864     10.1.0.2 \xe2\x86\x92 10.1.0.1     TCP 54 40187 \xe2\x86\x92 80 [SYN] Seq=0 Win=65535 Len=0\n"[..],
&b" 1871   1.869864     10.1.0.1 \xe2\x86\x92 10.1.0.2     TCP 54 80 \xe2\x86\x92 40187 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0\n"[..],
&b" 1872   1.870864     10.1.0.2 \xe2\x86\x92 10.1.0.1     TCP 54 40187 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=65535 Len=0\n"[..],
&b" 1873   1.871864     10.1.0.2 \xe2\x86\x92 10.1.0.1     HTTP 97 GET /badchunk HTTP/1.1 \n"[..],
&b" 1874   1.872864     10.1.0.1 \xe2\x86\x92 10.1.0.2     TCP 54 80 \xe2\x86\x92 40187 [ACK] Seq=1 Ack=44 Win=65535 Len=0\n"[..],
&b" 1875   1.873864     10.1.0.1 \xe2\x86\x92 10.1.0.2     HTTP 115 HTTP/1.1 200 OK  [Last Chunk]\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn text_tree_display_filter_and_stats() {
    check(
        &Case {
            args: &["-r", "{IN}", "-Y", "frame.number>=1865 && frame.number<=1875", "-z", "io,phs"],
            src: Src::File("crates/oxishark-cli/tests/data/http_objects.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
&b" 1865   1.863865     10.1.0.1 \xe2\x86\x92 10.1.0.2     HTTP 106 HTTP/1.1 200 OK  [Last Chunk]\n"[..],
&b" 1866   1.864865     10.1.0.2 \xe2\x86\x92 10.1.0.1     TCP 54 40186 \xe2\x86\x92 80 [ACK] Seq=46 Ack=53 Win=65535 Len=0\n"[..],
&b" 1867   1.865865     10.1.0.2 \xe2\x86\x92 10.1.0.1     TCP 54 40186 \xe2\x86\x92 80 [FIN, ACK] Seq=46 Ack=53 Win=65535 Len=0\n"[..],
&b" 1868   1.866865     10.1.0.1 \xe2\x86\x92 10.1.0.2     TCP 54 80 \xe2\x86\x92 40186 [FIN, ACK] Seq=53 Ack=47 Win=65535 Len=0\n"[..],
&b" 1869   1.867865     10.1.0.2 \xe2\x86\x92 10.1.0.1     TCP 54 40186 \xe2\x86\x92 80 [ACK] Seq=47 Ack=54 Win=65535 Len=0\n"[..],
&b" 1870   1.868864     10.1.0.2 \xe2\x86\x92 10.1.0.1     TCP 54 40187 \xe2\x86\x92 80 [SYN] Seq=0 Win=65535 Len=0\n"[..],
&b" 1871   1.869864     10.1.0.1 \xe2\x86\x92 10.1.0.2     TCP 54 80 \xe2\x86\x92 40187 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0\n"[..],
&b" 1872   1.870864     10.1.0.2 \xe2\x86\x92 10.1.0.1     TCP 54 40187 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=65535 Len=0\n"[..],
&b" 1873   1.871864     10.1.0.2 \xe2\x86\x92 10.1.0.1     HTTP 97 GET /badchunk HTTP/1.1 \n"[..],
&b" 1874   1.872864     10.1.0.1 \xe2\x86\x92 10.1.0.2     TCP 54 80 \xe2\x86\x92 40187 [ACK] Seq=1 Ack=44 Win=65535 Len=0\n"[..],
&b" 1875   1.873864     10.1.0.1 \xe2\x86\x92 10.1.0.2     HTTP 115 HTTP/1.1 200 OK  [Last Chunk]\n"[..],
&b"\n"[..],
&b"===================================================================\n"[..],
&b"Protocol Hierarchy Statistics\n"[..],
&b"Filter: \n"[..],
&b"\n"[..],
&b"frame                                    frames:2918 bytes:204238\n"[..],
&b"  eth                                    frames:2918 bytes:204238\n"[..],
&b"    ip                                   frames:2918 bytes:204238\n"[..],
&b"      tcp                                frames:2915 bytes:204045\n"[..],
&b"        http                             frames:601 bytes:64949\n"[..],
&b"          http                           frames:20 bytes:2902\n"[..],
&b"            http                         frames:1 bytes:193\n"[..],
&b"          data-text-lines                frames:1 bytes:54\n"[..],
&b"          data                           frames:3 bytes:712\n"[..],
&b"        _ws.malformed                    frames:1 bytes:137\n"[..],
&b"        tls                              frames:1 bytes:56\n"[..],
&b"      udp                                frames:3 bytes:193\n"[..],
&b"        ssdp                             frames:1 bytes:84\n"[..],
&b"===================================================================\n"[..],
].concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_names_by_default() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "hosts"],
            src: Src::File("corpus/synthetic/dns_records.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"# TShark hosts output\n"[..],
                &b"#\n"[..],
                &b"# Host data gathered from {IN}\n"[..],
                &b"\n"[..],
                &b"1.2.3.4\thost.example.com\n"[..],
                &b"2001:db8::1\twww.example.com\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_names_dns() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "hosts", "-N", "d"],
            src: Src::File("corpus/synthetic/dns_records.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"# TShark hosts output\n"[..],
                &b"#\n"[..],
                &b"# Host data gathered from {IN}\n"[..],
                &b"\n"[..],
                &b"1.2.3.4\thost.example.com\n"[..],
                &b"2001:db8::1\twww.example.com\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_names_dns_network() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "hosts", "-N", "dn"],
            src: Src::File("corpus/synthetic/dns_records.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"# TShark hosts output\n"[..],
                &b"#\n"[..],
                &b"# Host data gathered from {IN}\n"[..],
                &b"\n"[..],
                &b"1.2.3.4\thost.example.com\n"[..],
                &b"2001:db8::1\twww.example.com\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn stats_names_network() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-z", "hosts", "-N", "n"],
            src: Src::File("corpus/synthetic/dns_records.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: -N n requires selected fields or -H with hosts or conversation/endpoint tables\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn fields_names_dns() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-T",
                "fields",
                "-e",
                "ip.src",
                "-e",
                "dns.qry.name",
                "-N",
                "d",
            ],
            src: Src::File("corpus/synthetic/dns_records.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: [
                &b"10.0.0.2\twww.example.com\n"[..],
                &b"10.0.0.2\twww.example.com\n"[..],
                &b"10.0.0.2\twww.example.com\n"[..],
                &b"10.0.0.2\twww.example.com\n"[..],
                &b"10.0.0.2\twww.example.com\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\t\n"[..],
                &b"10.0.0.2\ta\n"[..],
                &b"10.0.0.2\tabc\n"[..],
                &b"10.0.0.2\ta.b\n"[..],
                &b"10.0.0.2\t<Root>\n"[..],
                &b"10.0.0.2\t\xef\xbf\xbd.a\n"[..],
                &b"10.0.0.2\t\xef\xbf\xbd.a\n"[..],
                &b"10.0.0.2\t/.a\n"[..],
                &b"10.0.0.2\t\\\\u0000.a\n"[..],
                &b"10.0.0.2\t\xef\xbf\xbd.a\n"[..],
                &b"10.0.0.2\ta\n"[..],
                &b"10.0.0.2\tx\n"[..],
                &b"10.0.0.2\tx\n"[..],
                &b"10.0.0.2\tx\n"[..],
                &b"10.0.0.2\tx\n"[..],
                &b"10.0.0.2\tx\n"[..],
                &b"10.0.0.2\tx\n"[..],
                &b"10.0.0.2\tx\n"[..],
                &b"10.0.0.2\tx\n"[..],
                &b"10.0.0.2\tx\n"[..],
                &b"10.0.0.2\tx\n"[..],
                &b"10.0.0.2\tx\n"[..],
                &b"10.0.0.2\tx\n"[..],
            ]
            .concat(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn save_names_dns() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-N", "d", "-W", "n", "-w", "{OUT}"],
            src: Src::File("corpus/synthetic/dns_records.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00l\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18K\x00\x00\x00K\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00=\x00\x01\x00\x00@\x11f\xad\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00)\x04\xc7\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01\x00l\x00\x00\x00\x06\x00\x00\x00P\x01\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\x82-\x18/\x01\x00\x00/\x01\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x01!\x00\x01\x00\x00@\x11e\xc9\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x01\r\xfa\x81\x00\x02\x85\x80\x00\x01\x00\x07\x00\x01\x00\x01\x03www\x07example\x03com\x00\x00\xff\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x01,\x00\x04\x01\x02\x03\x04\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00<\x00\x10 \x01\r\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x05\x00\x0f\x01a\x07example\x03com\x00\xc0\x10\x00\x0f\x00\x01\x00\x00\x00\x05\x00\t\x00\n"[..],
&b"\x04mail\xc0\x10\xc0\x10\x00\x10\x00\x01\x00\x00\x00\x05\x00\n"[..],
&b"\x05hello\x03abc\xc0\x10\x00\x02\x00\x01\x00\x00\x00\x05\x00\x06\x03ns1\xc0\x10\x014\x013\x012\x011\x07in-addr\x04arpa\x00\x00\x0c\x00\x01\x00\x00\x00\x05\x00\x07\x04host\xc0\x10\xc0\x10\x00\x06\x00\x01\x00\x00\x00\x05\x00\"\x03ns1\xc0\x10\x05admin\xc0\x10\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00\x05\x00\x00)\x10\x00\x00\x00\x80\x00\x00\x00\x00P\x01\x00\x00\x06\x00\x00\x00P\x01\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80\xc4<\x18/\x01\x00\x00/\x01\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x01!\x00\x01\x00\x00@\x11e\xc9\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x14\xe9\x9c@\x01\r\xe5\xcd\x00\x02\x85\x80\x00\x01\x00\x07\x00\x01\x00\x01\x03www\x07example\x03com\x00\x00\xff\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x01,\x00\x04\x01\x02\x03\x04\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00<\x00\x10 \x01\r\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x05\x00\x0f\x01a\x07example\x03com\x00\xc0\x10\x00\x0f\x00\x01\x00\x00\x00\x05\x00\t\x00\n"[..],
&b"\x04mail\xc0\x10\xc0\x10\x00\x10\x00\x01\x00\x00\x00\x05\x00\n"[..],
&b"\x05hello\x03abc\xc0\x10\x00\x02\x00\x01\x00\x00\x00\x05\x00\x06\x03ns1\xc0\x10\x014\x013\x012\x011\x07in-addr\x04arpa\x00\x00\x0c\x00\x01\x00\x00\x00\x05\x00\x07\x04host\xc0\x10\xc0\x10\x00\x06\x00\x01\x00\x00\x00\x05\x00\"\x03ns1\xc0\x10\x05admin\xc0\x10\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00\x05\x00\x00)\x10\x00\x00\x00\x80\x00\x00\x00\x00P\x01\x00\x00\x06\x00\x00\x00P\x01\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\xc0\x06L\x18/\x01\x00\x00/\x01\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x01!\x00\x01\x00\x00@\x11e\xc9\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x14\xeb\x9c@\x01\r\xe5\xcb\x00\x02\x85\x80\x00\x01\x00\x07\x00\x01\x00\x01\x03www\x07example\x03com\x00\x00\xff\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x01,\x00\x04\x01\x02\x03\x04\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00<\x00\x10 \x01\r\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x05\x00\x0f\x01a\x07example\x03com\x00\xc0\x10\x00\x0f\x00\x01\x00\x00\x00\x05\x00\t\x00\n"[..],
&b"\x04mail\xc0\x10\xc0\x10\x00\x10\x00\x01\x00\x00\x00\x05\x00\n"[..],
&b"\x05hello\x03abc\xc0\x10\x00\x02\x00\x01\x00\x00\x00\x05\x00\x06\x03ns1\xc0\x10\x014\x013\x012\x011\x07in-addr\x04arpa\x00\x00\x0c\x00\x01\x00\x00\x00\x05\x00\x07\x04host\xc0\x10\xc0\x10\x00\x06\x00\x01\x00\x00\x00\x05\x00\"\x03ns1\xc0\x10\x05admin\xc0\x10\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00\x05\x00\x00)\x10\x00\x00\x00\x80\x00\x00\x00\x00P\x01\x00\x00\x06\x00\x00\x00`\x01\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00I[\x18=\x01\x00\x00=\x01\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x01/\x00\x01\x00\x00@\x06e\xc6\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00\x00\x00\x01\x00\x00\x00\x00P\x18 \x00\x8am\x00\x00\x01\x05\x00\x02\x85\x80\x00\x01\x00\x07\x00\x01\x00\x01\x03www\x07example\x03com\x00\x00\xff\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x01,\x00\x04\x01\x02\x03\x04\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00<\x00\x10 \x01\r\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x05\x00\x0f\x01a\x07example\x03com\x00\xc0\x10\x00\x0f\x00\x01\x00\x00\x00\x05\x00\t\x00\n"[..],
&b"\x04mail\xc0\x10\xc0\x10\x00\x10\x00\x01\x00\x00\x00\x05\x00\n"[..],
&b"\x05hello\x03abc\xc0\x10\x00\x02\x00\x01\x00\x00\x00\x05\x00\x06\x03ns1\xc0\x10\x014\x013\x012\x011\x07in-addr\x04arpa\x00\x00\x0c\x00\x01\x00\x00\x00\x05\x00\x07\x04host\xc0\x10\xc0\x10\x00\x06\x00\x01\x00\x00\x00\x05\x00\"\x03ns1\xc0\x10\x05admin\xc0\x10\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00\x05\x00\x00)\x10\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00`\x01\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\x8bj\x18X\x00\x00\x00X\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00J\x00\x01\x00\x00@\x11f\xa0\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x006\xa9\xd8\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x00\x00!\x00\x01\x00\x00\x00\x05\x00\x15\x00\x01\x00\x02\x00\x03\x01t\x07example\x03com\x00x\x00\x00\x00\x06\x00\x00\x00|\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80\xcdy\x18Z\x00\x00\x00Z\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00L\x00\x01\x00\x00@\x11f\x9e\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x008\xa8r\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x01b\x00\x00!\x00\x01\x00\x00\x00\x05\x00\x15\x00\x01\x00\x02\x00\x03\x01t\x07example\x03com\x00\x00\x00|\x00\x00\x00\x06\x00\x00\x00|\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\xc0\x0f\x89\x18\\\x00\x00\x00\\\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00N\x00\x01\x00\x00@\x11f\x9c\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00:\xa7\x0b\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x01b\x01c\x00\x00!\x00\x01\x00\x00\x00\x05\x00\x15\x00\x01\x00\x02\x00\x03\x01t\x07example\x03com\x00|\x00\x00\x00\x06\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00R\x98\x18^\x00\x00\x00^\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00P\x00\x01\x00\x00@\x11f\x9a\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00<\xa5\xa3\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x01b\x01c\x01d\x00\x00!\x00\x01\x00\x00\x00\x05\x00\x15\x00\x01\x00\x02\x00\x03\x01t\x07example\x03com\x00\x00\x00\x80\x00\x00\x00\x06\x00\x00\x00\x8c\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\x94\xa7\x18j\x00\x00\x00j\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00\\\x00\x01\x00\x00@\x11f\x8e\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00H\xa1`\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x02_x\x04_tcp\x07example\x03com\x00\x00!\x00\x01\x00\x00\x00\x05\x00\x15\x00\x01\x00\x02\x00\x03\x01t\x07example\x03com\x00\x00\x00\x8c\x00\x00\x00\x06\x00\x00\x00\x90\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80\xd6\xb6\x18o\x00\x00\x00o\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00a\x00\x01\x00\x00@\x11f\x89\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00Mc\xd0\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x04inst\x02_x\x04_tcp\x07example\x03com\x00\x00!\x00\x01\x00\x00\x00\x05\x00\x15\x00\x01\x00\x02\x00\x03\x01t\x07example\x03com\x00\x00\x90\x00\x00\x00\x06\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\xc0\x18\xc6\x18`\x00\x00\x00`\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00R\x00\x01\x00\x00@\x11f\x98\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00>lx\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01i\x02_x\x04_tcp\x00\x00!\x00\x01\x00\x00\x00\x05\x00\x15\x00\x01\x00\x02\x00\x03\x01t\x07example\x03com\x00\x80\x00\x00\x00\x06\x00\x00\x00\x84\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00[\xd5\x18c\x00\x00\x00c\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00U\x00\x01\x00\x00@\x11f\x95\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00A\xe70\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x02_i\x02_x\x04_tcp\x01e\x00\x00!\x00\x01\x00\x00\x00\x05\x00\x15\x00\x01\x00\x02\x00\x03\x01t\x07example\x03com\x00\x00\x84\x00\x00\x00\x06\x00\x00\x00\x84\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\x9d\xe4\x18a\x00\x00\x00a\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00S\x00\x01\x00\x00@\x11f\x97\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00?\xaf-\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01i\x01x\x04_tcp\x01e\x00\x00!\x00\x01\x00\x00\x00\x05\x00\x15\x00\x01\x00\x02\x00\x03\x01t\x07example\x03com\x00\x00\x00\x00\x84\x00\x00\x00\x06\x00\x00\x00\x84\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80\xdf\xf3\x18a\x00\x00\x00a\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00S\x00\x01\x00\x00@\x11f\x97\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00?:\xa2\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01i\x02_x\x03tcp\x01e\x00\x00!\x00\x01\x00\x00\x00\x05\x00\x15\x00\x01\x00\x02\x00\x03\x01t\x07example\x03com\x00\x00\x00\x00\x84\x00\x00\x00\x06\x00\x00\x00\x84\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\xc0!\x03\x19a\x00\x00\x00a\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00S\x00\x01\x00\x00@\x11f\x97\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00?N\xac\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x04_tcp\x01c\x01d\x00\x00!\x00\x01\x00\x00\x00\x05\x00\x15\x00\x01\x00\x02\x00\x03\x01t\x07example\x03com\x00\x00\x00\x00\x84\x00\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00d\x12\x19V\x00\x00\x00V\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00H\x00\x01\x00\x00@\x11f\xa2\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x004\xab=\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00!\x00\x01\x00\x00\x00\x05\x00\x15\x00\x01\x00\x02\x00\x03\x01t\x07example\x03com\x00\x00\x00x\x00\x00\x00\x06\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xa6!\x19]\x00\x00\x00]\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00O\x00\x01\x00\x00@\x11f\x9b\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00;<M\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x01b\x00\x01\x00\x00\x01\x00\x00\x00\x05\x00\x18\x00\x01\x00\x02https://example.com/\x00\x00\x00\x80\x00\x00\x00\x06\x00\x00\x00l\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80\xe80\x19I\x00\x00\x00I\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00;\x00\x01\x00\x00@\x11f\xaf\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00'\xbea\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x01b\x00\x01\x00\x00\x01\x00\x00\x00\x05\x00\x04\x00\x01\x00\x02\x00\x00\x00l\x00\x00\x00\x06\x00\x00\x00h\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\xc0*@\x19G\x00\x00\x00G\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x009\x00\x01\x00\x00@\x11f\xb1\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00%\xbce\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x01b\x00\x01\x00\x00\x01\x00\x00\x00\x05\x00\x02\x00\x07\x00h\x00\x00\x00\x06\x00\x00\x00h\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00mO\x19E\x00\x00\x00E\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x007\x00\x01\x00\x00@\x11f\xb3\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00#\xc5i\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x01b\x00\x01\x00\x00\x01\x00\x00\x00\x05\x00\x00\x00\x00\x00h\x00\x00\x00\x06\x00\x00\x00l\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xaf^\x19L\x00\x00\x00L\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00>\x00\x01\x00\x00@\x11f\xac\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00*\xb4\xfb\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x01b\x00\x01\x00\x00\x01\x00\x00\x00\x05\x00\x07\x00\x03\x00\x04a\x01\xffl\x00\x00\x00\x06\x00\x00\x00l\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80\xf1m\x19L\x00\x00\x00L\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00>\x00\x01\x00\x00@\x11f\xac\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00*\xad\x98\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x01b\x00\x01\x00\x00\x01\x00\x00\x00\x05\x00\x07\x00\x03\x00\x04a\tbl\x00\x00\x00\x06\x00\x00\x00\x98\x01\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\xc03}\x19u\x01\x00\x00u\x01\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x01g\x00\x01\x00\x00@\x11e\x83\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x01S\xf5q\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x01b\x00\x01\x00\x00\x01\x00\x00\x00\x05\x010\x00\x03\x00\x04xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\x00\x00\x00\x98\x01\x00\x00\x06\x00\x00\x00h\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00v\x8c\x19H\x00\x00\x00H\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00:\x00\x01\x00\x00@\x11f\xb0\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00&T\x98\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x10\x00\x01\x00\x00\x00\x05\x00\x05\x04\x01\x08\\\"h\x00\x00\x00\x06\x00\x00\x00h\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xb8\x9b\x19F\x00\x00\x00F\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x008\x00\x01\x00\x00@\x11f\xb2\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00$\xf0\x1e\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x10\x00\x01\x00\x00\x00\x05\x00\x03\x02\xc3\xa9\x00\x00h\x00\x00\x00\x06\x00\x00\x00h\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80\xfa\xaa\x19H\x00\x00\x00H\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00:\x00\x01\x00\x00@\x11f\xb0\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00&(\xa2\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x10\x00\x01\x00\x00\x00\x05\x00\x05\x04\xf0\x9f\x98\x80h\x00\x00\x00\x06\x00\x00\x00h\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\xc0<\xba\x19F\x00\x00\x00F\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x008\x00\x01\x00\x00@\x11f\xb2\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00$\xb3\xc9\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x10\x00\x01\x00\x00\x00\x05\x00\x03\x02\xff\xfe\x00\x00h\x00\x00\x00\x06\x00\x00\x00h\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00\x7f\xc9\x19G\x00\x00\x00G\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x009\x00\x01\x00\x00@\x11f\xb1\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00%\xef\xc4\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x10\x00\x01\x00\x00\x00\x05\x00\x04\x03a\x00b\x00h\x00\x00\x00\x06\x00\x00\x00h\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xc1\xd8\x19G\x00\x00\x00G\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x009\x00\x01\x00\x00@\x11f\xb1\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x005\x9c@\x00%\x94D\x00\x01\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x10\x00\x01\x00\x00\x00\x05\x00\x04\x03\x7f\x80\x9f\x00h\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80\x03\xe8\x19=\x00\x00\x00=\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00/\x00\x01\x00\x00@\x11f\xbb\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00\x1bJ\xdd\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01\x00\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\xc0E\xf7\x19?\x00\x00\x00?\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x001\x00\x01\x00\x00@\x11f\xb9\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00\x1d\xe6u\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03abc\x00\x00\x01\x00\x01\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00\x88\x06\x1a?\x00\x00\x00?\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x001\x00\x01\x00\x00@\x11f\xb9\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00\x1dIw\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x01b\x00\x00\x01\x00\x01\x00`\x00\x00\x00\x06\x00\x00\x00\\\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xca\x15\x1a;\x00\x00\x00;\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00-\x00\x01\x00\x00@\x11f\xbd\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00\x19LB\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01\x00\\\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80\x0c%\x1a@\x00\x00\x00@\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x002\x00\x01\x00\x00@\x11f\xb8\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00\x1e=@\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x02\xf4\xad\x01a\x00\x00\x01\x00\x01`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\xc0N4\x1a@\x00\x00\x00@\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x002\x00\x01\x00\x00@\x11f\xb8\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00\x1ejT\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x02\xe0\x80\x01a\x00\x00\x01\x00\x01`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00\x91C\x1a@\x00\x00\x00@\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x002\x00\x01\x00\x00@\x11f\xb8\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00\x1e;t\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x02\xc0\xaf\x01a\x00\x00\x01\x00\x01`\x00\x00\x00\x06\x00\x00\x00d\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xd3R\x1aB\x00\x00\x00B\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x004\x00\x01\x00\x00@\x11f\xb6\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00 \xe7\xbf\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04\xf0\x80\x80\x80\x01a\x00\x00\x01\x00\x01\x00\x00d\x00\x00\x00\x06\x00\x00\x00d\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80\x15b\x1aA\x00\x00\x00A\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x003\x00\x01\x00\x00@\x11f\xb7\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00\x1f\xa6g\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03\xed\xa0\x80\x01a\x00\x00\x01\x00\x01\x00\x00\x00d\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\xc0Wq\x1a=\x00\x00\x00=\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00/\x00\x01\x00\x00@\x11f\xbb\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00\x1b\x1e\xd4\x00\x01(\x00\x00\x01\x00\x02\x00\x03\x00\x04\x01a\x00\x00\x06\x00\x01\x00\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00\x9a\x80\x1a=\x00\x00\x00=\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00/\x00\x01\x00\x00@\x11f\xbb\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00\x1bKV\x00\x01\x00p\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01\x00\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xdc\x8f\x1a=\x00\x00\x00=\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00/\x00\x01\x00\x00@\x11f\xbb\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x14\xeb\x00\x1b6\xa0\x00\x01\x00p\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01\x00\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80\x1e\x9f\x1a=\x00\x00\x00=\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00/\x00\x01\x00\x00@\x11f\xbb\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00\x1b\xcbU\x00\x01\x80p\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01\x00\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\xc0`\xae\x1a=\x00\x00\x00=\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00/\x00\x01\x00\x00@\x11f\xbb\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x14\xeb\x00\x1b\xb6\x9f\x00\x01\x80p\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01\x00\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00\xa3\xbd\x1a=\x00\x00\x00=\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00/\x00\x01\x00\x00@\x11f\xbb\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00\x1bK\x86\x00\x01\x00@\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01\x00\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xe5\xcc\x1a=\x00\x00\x00=\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00/\x00\x01\x00\x00@\x11f\xbb\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x14\xeb\x00\x1b6\xd0\x00\x01\x00@\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01\x00\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80'\xdc\x1a=\x00\x00\x00=\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00/\x00\x01\x00\x00@\x11f\xbb\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00\x1b\xcb\x85\x00\x01\x80@\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01\x00\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\xc0i\xeb\x1a=\x00\x00\x00=\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00/\x00\x01\x00\x00@\x11f\xbb\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x14\xeb\x00\x1b\xb6\xcf\x00\x01\x80@\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01\x00\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00\xac\xfa\x1a=\x00\x00\x00=\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00/\x00\x01\x00\x00@\x11f\xbb\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00\x1bK\xb6\x00\x01\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01\x00\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\xee\t\x1b=\x00\x00\x00=\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00/\x00\x01\x00\x00@\x11f\xbb\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x14\xeb\x00\x1b7\x00\x00\x01\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01\x00\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x800\x19\x1b=\x00\x00\x00=\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00/\x00\x01\x00\x00@\x11f\xbb\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x005\x00\x1b\xcb\xb5\x00\x01\x80\x10\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01\x00\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\xc0r(\x1b=\x00\x00\x00=\x00\x00\x00\x02\xfc\x00\x00\x00\x05\x02\xfc\x00\x00\x00\x01\x08\x00E\x00\x00/\x00\x01\x00\x00@\x11f\xbb\n"[..],
&b"\x00\x00\x02\n"[..],
&b"\x00\x00\x01\x9c@\x14\xeb\x00\x1b\xb6\xff\x00\x01\x80\x10\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01\x00\x00\x00`\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn save_truncated_pcapng() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-w", "{OUT}"],
            src: Src::Truncated("docs/samples/dns_basic.pcapng", 300),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: Vec::new(),
            stderr: b"oxishark: The capture file appears to have been cut short: bad or truncated pcapng block at byte 248.\n".to_vec(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00l\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18I\x00\x00\x00I\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00;\x00\x00\x00\x00@\x11\xf6\xae\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\x005\x00'f\xc1\x04\xd2\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05alpha\x07example\x00\x00\x01\x00\x01\x00\x00\x00l\x00\x00\x00\x06\x00\x00\x00\\\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\x82-\x18<\x00\x00\x00<\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00%\x00\x00\x00\x00@\x11\xf6\xc4\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\xeaa\x00\x11\x8b\xc7unrelated\x00\x00\x00\x00\x00\x00\x00\x00\x00\\\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn save_truncated_pcapng_fields() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "fields", "-e", "frame.number", "-w", "{OUT}"],
            src: Src::Truncated("docs/samples/dns_basic.pcapng", 300),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: [
&b"1\n"[..],
&b"2\n"[..],
].concat(),
            stderr: b"oxishark: The capture file appears to have been cut short: bad or truncated pcapng block at byte 248.\n".to_vec(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00l\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18I\x00\x00\x00I\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00;\x00\x00\x00\x00@\x11\xf6\xae\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\x005\x00'f\xc1\x04\xd2\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05alpha\x07example\x00\x00\x01\x00\x01\x00\x00\x00l\x00\x00\x00\x06\x00\x00\x00\\\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\x82-\x18<\x00\x00\x00<\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00%\x00\x00\x00\x00@\x11\xf6\xc4\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\xeaa\x00\x11\x8b\xc7unrelated\x00\x00\x00\x00\x00\x00\x00\x00\x00\\\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn save_damaged_pcapng() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-w", "{OUT}"],
            src: Src::Patched("docs/samples/dns_basic.pcapng", 200, &[0xff, 0xff, 0xff, 0x7f]),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00l\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18I\x00\x00\x00I\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00;\x00\x00\x00\x00@\x11\xf6\xae\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\x005\x00'f\xc1\x04\xd2\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05alpha\x07example\x00\x00\x01\x00\x01\x00\x00\x00l\x00\x00\x00\x06\x00\x00\x00\\\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\x82-\x18<\x00\x00\x00<\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\xff\xff\xff\x7f\x00\x00@\x11\xf6\xc4\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\xeaa\x00\x11\x8b\xc7unrelated\x00\x00\x00\x00\x00\x00\x00\x00\x00\\\x00\x00\x00\x06\x00\x00\x00|\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80\xc4<\x18\\\x00\x00\x00\\\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x86\xdd`\x00\x00\x00\x00&\x11@ \x01\r\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01 \x01\r\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\xd9\x03\x005\x00&]\xd4\x04\xd2\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04beta\x07example\x00\x00\x1c\x00\x01|\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_late_row_strict() {
    check(
        &Case {
            args: &["-r", "{IN}", "-l", "--ox-strict", "-Y", "frame.number>=9", "-T", "fields", "-e", "frame.number", "-e", "tcp.stream"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: b"oxishark: warning: to stay within its memory limits oxishark forgot 2 TCP conversations; the output is complete for what each packet shows by itself, but these fields can be incomplete or different from a run with enough room: tcp.stream, tcp.seq, tcp.window_size, tcp.time_relative, tcp.time_delta, tcp.analysis.*, tcp.reassembled.* and the HTTP, DNS and TLS fields read from reassembled TCP data. Raise OXISHARK_MAX_FLOWS, OXISHARK_MAX_SEGMENTS or OXISHARK_MAX_REASM_BYTES (0 removes a limit) and run again; --ox-strict makes this exit with status 20.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_late_row_plain() {
    check(
        &Case {
            args: &["-r", "{IN}", "-l", "-Y", "frame.number>=9", "-T", "fields", "-e", "frame.number", "-e", "tcp.stream"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: b"oxishark: warning: to stay within its memory limits oxishark forgot 2 TCP conversations; the output is complete for what each packet shows by itself, but these fields can be incomplete or different from a run with enough room: tcp.stream, tcp.seq, tcp.window_size, tcp.time_relative, tcp.time_delta, tcp.analysis.*, tcp.reassembled.* and the HTTP, DNS and TLS fields read from reassembled TCP data. Raise OXISHARK_MAX_FLOWS, OXISHARK_MAX_SEGMENTS or OXISHARK_MAX_REASM_BYTES (0 removes a limit) and run again; --ox-strict makes this exit with status 20.\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_late_row_logs() {
    check(
        &Case {
            args: &["-r", "{IN}", "-l", "-Y", "frame.number>=9", "-T", "fields", "-e", "frame.number", "--ox-log", "conn", "--ox-log-dir", "{DIR}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Closed,
            logs: true,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: Some(vec![(b"conn.log".to_vec(), 687, [
&b"#separator \\x09\n"[..],
&b"#set_separator\t,\n"[..],
&b"#empty_field\t(empty)\n"[..],
&b"#unset_field\t-\n"[..],
&b"#path\tconn\n"[..],
&b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents\tip_proto\n"[..],
&b"#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]\tcount\n"[..],
&b"1700000000.000000\tCtJ16INbD8yWPocTuN\t192.0.2.10\t40001\t192.0.2.80\t80\ttcp\thttp\t0.090000\t41\t40\tS1\tT\tT\t0\tShADd\t5\t249\t2\t128\t-\t6\n"[..],
&b"1700000000.040000\tCAzka039zZFjsKatoE\t192.0.2.20\t40002\t192.0.2.80\t80\ttcp\t-\t0.020000\t0\t0\tS1\tT\tT\t0\tShA\t2\t88\t1\t48\t-\t6\n"[..],
].concat())]),
        },
    );
}

#[test]
fn sink_closed_late_row_logs_strict() {
    check(
        &Case {
            args: &["-r", "{IN}", "-l", "--ox-strict", "-Y", "frame.number>=9", "-T", "fields", "-e", "frame.number", "--ox-log", "conn", "--ox-log-dir", "{DIR}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
            sink: Sink::Closed,
            logs: true,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: Some(vec![(b"conn.log".to_vec(), 687, [
&b"#separator \\x09\n"[..],
&b"#set_separator\t,\n"[..],
&b"#empty_field\t(empty)\n"[..],
&b"#unset_field\t-\n"[..],
&b"#path\tconn\n"[..],
&b"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents\tip_proto\n"[..],
&b"#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]\tcount\n"[..],
&b"1700000000.000000\tCtJ16INbD8yWPocTuN\t192.0.2.10\t40001\t192.0.2.80\t80\ttcp\thttp\t0.090000\t41\t40\tS1\tT\tT\t0\tShADd\t5\t249\t2\t128\t-\t6\n"[..],
&b"1700000000.040000\tCAzka039zZFjsKatoE\t192.0.2.20\t40002\t192.0.2.80\t80\ttcp\t-\t0.020000\t0\t0\tS1\tT\tT\t0\tShA\t2\t88\t1\t48\t-\t6\n"[..],
].concat())]),
        },
    );
}

#[test]
fn sink_closed_late_row_save() {
    check(
        &Case {
            args: &["-r", "{IN}", "-l", "-Y", "frame.number>=9", "-T", "fields", "-e", "frame.number", "-w", "{OUT}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x80x\x1f\x18^\x00\x00\x00^\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00P\x00\x00@\x00@\x06\xb6M\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x89\x00\x00\x04\x12P\x18 \x008\xb1\x00\x00HTTP/1.1 200 OK\r\n"[..],
&b"Content-Length: 2\r\n"[..],
&b"\r\n"[..],
&b"ok\x00\x00\x80\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x90\x9f\x1f\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x04\x12\x00\x00\x13\xb1P\x10 \x00W%\x00\x00\x00\x00X\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn sink_closed_late_row_stats() {
    check(
        &Case {
            args: &[
                "-r",
                "{IN}",
                "-l",
                "-Y",
                "frame.number>=9",
                "-z",
                "conv,tcp",
            ],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            stdin: false,
            env: &[],
            sink: Sink::Closed,
            logs: false,
        },
        &Expect {
            code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            files: vec![],
            listing: None,
        },
    );
}

/// A capture that is read from a TCP socket which the other side resets after `sent` bytes: the
/// read fails in the middle of the run (`read_failed`, exit status 2).
struct Reset {
    args: &'static [&'static str],
    src: Src,
    sent: usize,
    env: &'static [(&'static str, &'static str)],
}

/// The queues of the two ends of a loopback connection, from `/proc/net/tcp`: (bytes that the
/// receiver has not read, bytes that the sender has not seen acknowledged).
fn queues(server: u16, client: u16) -> (Option<u64>, Option<u64>) {
    let table = fs::read_to_string("/proc/net/tcp").unwrap();
    let find = |port: u16, field: usize| {
        table.lines().skip(1).find_map(|line| {
            let columns: Vec<&str> = line.split_whitespace().collect();
            let (_, local) = columns[1].split_once(':')?;
            if u16::from_str_radix(local, 16).ok()? != port {
                return None;
            }
            let (tx, rx) = columns[4].split_once(':')?;
            u64::from_str_radix(if field == 0 { tx } else { rx }, 16).ok()
        })
    };
    (find(server, 1), find(client, 0))
}

fn check_reset(case: &Reset, want: &Expect) {
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::OwnedFd;
    let name = std::thread::current().name().unwrap().to_owned();
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("stream_run_contract")
        .join(&name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("dir")).unwrap();
    let (output, listing) = (dir.join("out.cap"), dir.join("dir"));
    let (output, listing) = (output.to_str().unwrap(), listing.to_str().unwrap());
    let data = source(&case.src);
    let data = &data[..case.sent.min(data.len())];

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let ports = (
        server.local_addr().unwrap().port(),
        client.local_addr().unwrap().port(),
    );
    // A second handle to the socket of the program, to put unread bytes in front of the client.
    let mut other = server.try_clone().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_oxishark"));
    command
        .env_clear()
        .env("TZ", "UTC")
        .env("OXISHARK_COMPAT", "4.6");
    command.envs(case.env.iter().copied());
    for arg in case.args {
        command.arg(arg.replace("{OUT}", output).replace("{DIR}", listing));
    }
    command
        .stdin(Stdio::from(OwnedFd::from(server)))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let spawning = SPAWN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let child = command.spawn().unwrap();
    drop(spawning);

    client.write_all(data).unwrap();
    // The program has read everything that was sent (and the client has it acknowledged) ...
    let start = std::time::Instant::now();
    while queues(ports.0, ports.1) != (Some(0), Some(0)) {
        assert!(
            start.elapsed().as_secs() < 30,
            "{name}: the capture was not read"
        );
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    // ... so the reset meets a read that has nothing left: closing a socket with unread bytes
    // sends a reset instead of an end of file.
    other.write_all(b"x").unwrap();
    drop(client);
    let out = child.wait_with_output().unwrap();
    drop(other);

    let tidy = |bytes: &[u8]| {
        let bytes = replace(bytes, output, "{OUT}");
        replace(&bytes, listing, "{DIR}")
    };
    let show = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    assert_eq!(
        show(&tidy(&out.stdout)),
        show(&want.stdout),
        "{name}: stdout"
    );
    assert_eq!(
        show(&tidy(&out.stderr)),
        show(&want.stderr),
        "{name}: stderr"
    );
    assert_eq!(out.status.code(), Some(want.code), "{name}: exit status");
    for (path, bytes) in &want.files {
        let got = fs::read(path.replace("{OUT}", output)).ok();
        assert_eq!(got.as_deref(), bytes.as_deref(), "{name}: file {path}");
    }
    if let Some(files) = &want.listing {
        let mut got = Vec::new();
        for entry in fs::read_dir(listing).unwrap() {
            let entry = entry.unwrap();
            let bytes = fs::read(entry.path()).unwrap_or_default();
            let kept = bytes
                .split(|b| *b == b'\n')
                .filter(|line| !line.starts_with(b"#open") && !line.starts_with(b"#close"))
                .collect::<Vec<_>>()
                .join(&b'\n');
            got.push((entry.file_name().as_bytes().to_vec(), kept.len(), kept));
        }
        got.sort();
        assert_eq!(got, *files, "{name}: files of {{DIR}}");
    }
}

#[test]
fn reset_text() {
    check_reset(
        &Reset {
            args: &["-r", "-"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            sent: 250,
            env: &[],
        },
        &Expect {
            code: 2,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    3   0.020000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
].concat(),
            stderr: b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn reset_text_line_buffered() {
    check_reset(
        &Reset {
            args: &["-r", "-", "-l"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            sent: 250,
            env: &[],
        },
        &Expect {
            code: 2,
            stdout: [
&b"    1   0.000000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 62 40001 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    2   0.010000   192.0.2.80 \xe2\x86\x92 192.0.2.10   TCP 62 80 \xe2\x86\x92 40001 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0 MSS=1460 WS=128\n"[..],
&b"    3   0.020000   192.0.2.10 \xe2\x86\x92 192.0.2.80   TCP 54 40001 \xe2\x86\x92 80 [ACK] Seq=1 Ack=1 Win=1048576 Len=0\n"[..],
].concat(),
            stderr: b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn reset_fields() {
    check_reset(
        &Reset {
            args: &["-r", "-", "-T", "fields", "-e", "frame.number", "-e", "tcp.stream"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            sent: 250,
            env: &[],
        },
        &Expect {
            code: 2,
            stdout: [
&b"1\t0\n"[..],
&b"2\t0\n"[..],
&b"3\t0\n"[..],
].concat(),
            stderr: b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn reset_json() {
    check_reset(
        &Reset {
            args: &["-r", "-", "-T", "json", "-e", "frame.number"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            sent: 250,
            env: &[],
        },
        &Expect {
            code: 2,
            stdout: [
&b"[\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"frame.number\": [\n"[..],
&b"          \"1\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"frame.number\": [\n"[..],
&b"          \"2\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  },\n"[..],
&b"  {\n"[..],
&b"    \"_index\": \"packets-2023-11-14\",\n"[..],
&b"    \"_score\": null,\n"[..],
&b"    \"_source\": {\n"[..],
&b"      \"layers\": {\n"[..],
&b"        \"frame.number\": [\n"[..],
&b"          \"3\"\n"[..],
&b"        ]\n"[..],
&b"      }\n"[..],
&b"    }\n"[..],
&b"  }"[..],
].concat(),
            stderr: b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn reset_ek() {
    check_reset(
        &Reset {
            args: &["-r", "-", "-T", "ek", "-e", "frame.number"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            sent: 250,
            env: &[],
        },
        &Expect {
            code: 2,
            stdout: [
&b"{\"index\":{\"_index\":\"packets-2023-11-14\"}}\n"[..],
&b"{\"timestamp\":\"1700000000000\",\"layers\":{\"frame_number\":[\"1\"]}}\n"[..],
&b"{\"index\":{\"_index\":\"packets-2023-11-14\"}}\n"[..],
&b"{\"timestamp\":\"1700000000010\",\"layers\":{\"frame_number\":[\"2\"]}}\n"[..],
&b"{\"index\":{\"_index\":\"packets-2023-11-14\"}}\n"[..],
&b"{\"timestamp\":\"1700000000020\",\"layers\":{\"frame_number\":[\"3\"]}}\n"[..],
].concat(),
            stderr: b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn reset_lost_state() {
    check_reset(
        &Reset {
            args: &["-r", "-", "-T", "fields", "-e", "frame.number", "-e", "tcp.stream"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            sent: 657,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
        },
        &Expect {
            code: 2,
            stdout: [
&b"1\t0\n"[..],
&b"2\t0\n"[..],
&b"3\t0\n"[..],
&b"4\t0\n"[..],
&b"5\t1\n"[..],
&b"6\t1\n"[..],
&b"7\t1\n"[..],
&b"8\t2\n"[..],
].concat(),
            stderr: [
&b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n"[..],
&b"oxishark: warning: to stay within its memory limits oxishark forgot 2 TCP conversations; the output is complete for what each packet shows by itself, but these fields can be incomplete or different from a run with enough room: tcp.stream, tcp.seq, tcp.window_size, tcp.time_relative, tcp.time_delta, tcp.analysis.*, tcp.reassembled.* and the HTTP, DNS and TLS fields read from reassembled TCP data. Raise OXISHARK_MAX_FLOWS, OXISHARK_MAX_SEGMENTS or OXISHARK_MAX_REASM_BYTES (0 removes a limit) and run again; --ox-strict makes this exit with status 20.\n"[..],
].concat(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn reset_lost_state_strict() {
    check_reset(
        &Reset {
            args: &["-r", "-", "--ox-strict", "-T", "fields", "-e", "frame.number", "-e", "tcp.stream"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            sent: 657,
            env: &[("OXISHARK_MAX_FLOWS", "1")],
        },
        &Expect {
            code: 2,
            stdout: [
&b"1\t0\n"[..],
&b"2\t0\n"[..],
&b"3\t0\n"[..],
&b"4\t0\n"[..],
&b"5\t1\n"[..],
&b"6\t1\n"[..],
&b"7\t1\n"[..],
&b"8\t2\n"[..],
].concat(),
            stderr: [
&b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n"[..],
&b"oxishark: warning: to stay within its memory limits oxishark forgot 2 TCP conversations; the output is complete for what each packet shows by itself, but these fields can be incomplete or different from a run with enough room: tcp.stream, tcp.seq, tcp.window_size, tcp.time_relative, tcp.time_delta, tcp.analysis.*, tcp.reassembled.* and the HTTP, DNS and TLS fields read from reassembled TCP data. Raise OXISHARK_MAX_FLOWS, OXISHARK_MAX_SEGMENTS or OXISHARK_MAX_REASM_BYTES (0 removes a limit) and run again; --ox-strict makes this exit with status 20.\n"[..],
].concat(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn reset_quiet_save() {
    check_reset(
        &Reset {
            args: &["-r", "-", "-q", "-w", "{OUT}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            sent: 250,
            env: &[],
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n".to_vec(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\x0d\x0d\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe8\x00\x00\x00\x00p\x02 \x00?D\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x10g\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x88\x00\x00\x03\xe9p\x12 \x00+\xab\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00 \x8e\x1e\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x10 \x00Wv\x00\x00\x00\x00X\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn reset_save_with_output() {
    check_reset(
        &Reset {
            args: &["-r", "-", "-w", "{OUT}", "-T", "fields", "-e", "frame.number"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            sent: 250,
            env: &[],
        },
        &Expect {
            code: 2,
            stdout: [
&b"1\n"[..],
&b"2\n"[..],
&b"3\n"[..],
].concat(),
            stderr: b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n".to_vec(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\x0d\x0d\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe8\x00\x00\x00\x00p\x02 \x00?D\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00`\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x10g\x1e\x18>\x00\x00\x00>\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x000\x00\x00@\x00@\x06\xb6m\xc0\x00\x02P\xc0\x00\x02\n"[..],
&b"\x00P\x9cA\x00\x00\x13\x88\x00\x00\x03\xe9p\x12 \x00+\xab\x00\x00\x02\x04\x05\xb4\x01\x03\x03\x07\x00\x00`\x00\x00\x00\x06\x00\x00\x00X\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00 \x8e\x1e\x186\x00\x00\x006\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00(\x00\x00@\x00@\x06\xb6u\xc0\x00\x02\n"[..],
&b"\xc0\x00\x02P\x9cA\x00P\x00\x00\x03\xe9\x00\x00\x13\x89P\x10 \x00Wv\x00\x00\x00\x00X\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn reset_save_pcapng() {
    check_reset(
        &Reset {
            args: &["-r", "-", "-q", "-w", "{OUT}"],
            src: Src::File("docs/samples/dns_basic.pcapng"),
            sent: 250,
            env: &[],
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n".to_vec(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\x0d\x0d\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00l\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00\x00@\x1e\x18I\x00\x00\x00I\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00;\x00\x00\x00\x00@\x11\xf6\xae\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\x005\x00'f\xc1\x04\xd2\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05alpha\x07example\x00\x00\x01\x00\x01\x00\x00\x00l\x00\x00\x00\x06\x00\x00\x00\\\x00\x00\x00\x00\x00\x00\x00$\n"[..],
&b"\x06\x00@\x82-\x18<\x00\x00\x00<\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00%\x00\x00\x00\x00@\x11\xf6\xc4\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\xeaa\x00\x11\x8b\xc7unrelated\x00\x00\x00\x00\x00\x00\x00\x00\x00\\\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn reset_stats() {
    check_reset(
        &Reset {
            args: &["-r", "-", "-q", "-z", "conv,tcp", "-z", "io,phs"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            sent: 250,
            env: &[],
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn reset_logs() {
    check_reset(
        &Reset {
            args: &["-r", "-", "-q", "--ox-log", "conn", "--ox-log-dir", "{DIR}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            sent: 657,
            env: &[],
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: [
&b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n"[..],
&b"oxishark: no logs written: the run stopped early\n"[..],
].concat(),
            files: vec![],
            listing: Some(vec![]),
        },
    );
}

#[test]
fn reset_logs_with_output() {
    check_reset(
        &Reset {
            args: &["-r", "-", "-T", "fields", "-e", "frame.number", "--ox-log", "conn", "--ox-log-dir", "{DIR}"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            sent: 657,
            env: &[],
        },
        &Expect {
            code: 2,
            stdout: [
&b"1\n"[..],
&b"2\n"[..],
&b"3\n"[..],
&b"4\n"[..],
&b"5\n"[..],
&b"6\n"[..],
&b"7\n"[..],
&b"8\n"[..],
].concat(),
            stderr: [
&b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n"[..],
&b"oxishark: no logs written: the run stopped early\n"[..],
].concat(),
            files: vec![],
            listing: Some(vec![]),
        },
    );
}

#[test]
fn reset_summary_note() {
    check_reset(
        &Reset {
            args: &["-r", "-"],
            src: Src::File("corpus/synthetic/tcp_http.pcap"),
            sent: 200,
            env: &[],
        },
        &Expect {
            code: 2,
            stdout: [
&b"    1   0.000000     10.0.0.5 \xe2\x86\x92 93.184.216.34 TCP 54 40000 \xe2\x86\x92 80 [SYN] Seq=0 Win=8192 Len=0\n"[..],
&b"    2   0.010000 93.184.216.34 \xe2\x86\x92 10.0.0.5     TCP 54 80 \xe2\x86\x92 40000 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0\n"[..],
].concat(),
            stderr: b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn reset_save_late_interface() {
    check_reset(
        &Reset {
            args: &["-r", "-", "-q", "-w", "{OUT}"],
            src: Src::Built(build_late_interface),
            sent: 1000000000,
            env: &[],
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n".to_vec(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\x0d\x0d\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00I\x00\x00\x00I\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00;\x00\x00\x00\x00@\x11\xf6\xae\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\x005\x00'f\xc1\x04\xd2\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05alpha\x07example\x00\x00\x01\x00\x01\x00\x00\x00\x01\x00\x01\x00x\x00\x00\x00\x00\x00\x00\x00x\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn reset_header_only() {
    check_reset(
        &Reset {
            args: &["-r", "-"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            sent: 24,
            env: &[],
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn reset_header_only_fields() {
    check_reset(
        &Reset {
            args: &["-r", "-", "-T", "fields", "-e", "frame.number"],
            src: Src::File("docs/samples/tcp_eviction.pcap"),
            sent: 24,
            env: &[],
        },
        &Expect {
            code: 2,
            stdout: Vec::new(),
            stderr: b"oxishark: Error reading the standard input: Connection reset by peer (os error 104)\n".to_vec(),
            files: vec![],
            listing: None,
        },
    );
}

#[test]
fn save_late_interface_cut() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-w", "{OUT}"],
            src: Src::Built(build_late_interface_cut),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: Vec::new(),
            stderr: b"oxishark: The capture file appears to have been cut short: bad or truncated pcapng block at byte 188.\n".to_vec(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00I\x00\x00\x00I\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00;\x00\x00\x00\x00@\x11\xf6\xae\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\x005\x00'f\xc1\x04\xd2\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05alpha\x07example\x00\x00\x01\x00\x01\x00\x00\x00\x01\x00\x01\x00x\x00\x00\x00\x00\x00\x00\x00x\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn save_late_interface_cut_fields() {
    check(
        &Case {
            args: &["-r", "{IN}", "-T", "fields", "-e", "frame.number", "-w", "{OUT}"],
            src: Src::Built(build_late_interface_cut),
            stdin: false,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: b"1\n".to_vec(),
            stderr: b"oxishark: The capture file appears to have been cut short: bad or truncated pcapng block at byte 188.\n".to_vec(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00I\x00\x00\x00I\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00;\x00\x00\x00\x00@\x11\xf6\xae\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\x005\x00'f\xc1\x04\xd2\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05alpha\x07example\x00\x00\x01\x00\x01\x00\x00\x00\x01\x00\x01\x00x\x00\x00\x00\x00\x00\x00\x00x\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

#[test]
fn save_late_interface_cut_stdin() {
    check(
        &Case {
            args: &["-r", "{IN}", "-q", "-w", "{OUT}"],
            src: Src::Built(build_late_interface_cut),
            stdin: true,
            env: &[],
            sink: Sink::Pipe,
            logs: false,
        },
        &Expect {
            code: 14,
            stdout: Vec::new(),
            stderr: b"oxishark: The capture file appears to have been cut short: bad or truncated pcapng block at byte 188.\n".to_vec(),
            files: vec![("{OUT}", Some([
&b"\n"[..],
&b"\r\r\n"[..],
&b"\x1c\x00\x00\x00M<+\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\xff\xff\x00\x00\x14\x00\x00\x00\x06\x00\x00\x00x\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00I\x00\x00\x00I\x00\x00\x00\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00E\x00\x00;\x00\x00\x00\x00@\x11\xf6\xae\xc0\x00\x02\x01\xc0\x00\x02\x02\xd9\x03\x005\x00'f\xc1\x04\xd2\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05alpha\x07example\x00\x00\x01\x00\x01\x00\x00\x00\x01\x00\x01\x00x\x00\x00\x00\x00\x00\x00\x00x\x00\x00\x00"[..],
].concat()))],
            listing: None,
        },
    );
}

/// `--stats-file`: the last line of the file says what the run read and what it showed; its time
/// and rate differ from run to run.
fn stats_file_line(args: &[&str]) -> String {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("stream_run_contract_stats");
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join(format!("stats-{}.json", args.join("_").replace('/', "_")));
    let _ = fs::remove_file(&file);
    let sample = Path::new(ROOT).join("docs/samples/tcp_eviction.pcap");
    let mut command = Command::new(env!("CARGO_BIN_EXE_oxishark"));
    command
        .env_clear()
        .env("OXISHARK_COMPAT", "4.6")
        .args([
            "-r",
            sample.to_str().unwrap(),
            "--stats-file",
            file.to_str().unwrap(),
        ])
        .args(args);
    let spawning = SPAWN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(spawning);
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let text = fs::read_to_string(&file).unwrap();
    let line = text.lines().last().unwrap().to_owned();
    // {"time":T,"reason":"final","elapsed":E,"frames_read":..,"bytes_read":..,"frames_shown":..,"rate":R}
    let (_, rest) = line.split_once(",\"reason\"").unwrap();
    let (rest, _) = rest.split_once(",\"rate\"").unwrap();
    let (_, rest) = rest.split_once(",\"frames_read\"").unwrap();
    format!("\"frames_read\"{rest}")
}

#[test]
fn stats_file_final_line_counts_read_and_shown_frames() {
    assert_eq!(
        stats_file_line(&["-q"]),
        "\"frames_read\":10,\"bytes_read\":653,\"frames_shown\":0"
    );
    assert_eq!(
        stats_file_line(&["-T", "fields", "-e", "frame.number"]),
        "\"frames_read\":10,\"bytes_read\":653,\"frames_shown\":10"
    );
    assert_eq!(
        stats_file_line(&["-T", "fields", "-e", "frame.number", "-Y", "http"]),
        "\"frames_read\":10,\"bytes_read\":653,\"frames_shown\":2"
    );
}
