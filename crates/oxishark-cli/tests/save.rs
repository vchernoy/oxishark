//! Classic capture output keeps original bytes and cannot overwrite an input.
#![allow(clippy::expect_used)]

use std::io::Write;
use std::process::{Command, Stdio};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_oxishark"))
}

fn convert(args: &[&str]) -> (Vec<u8>, Vec<u8>) {
    let mut data = vec![0x4d, 0x3c, 0xb2, 0xa1, 2, 0, 4, 0];
    for word in [0u32, 0, 65535, 1, 20, 123_456_789, 3, 80] {
        data.extend(word.to_le_bytes());
    }
    data.extend([1, 2, 3]);
    let result = pipe(args, &data);
    assert!(result.status.success());
    (data, result.stdout)
}

fn pipe(args: &[&str], data: &[u8]) -> std::process::Output {
    let mut child = cli()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let sent = child.stdin.take().expect("pipe").write_all(data);
    // A capture that is refused is not read to its end.
    if let Err(e) = sent {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    }
    child.wait_with_output().expect("child")
}

#[test]
fn convert_ethernet_sections_to_classic() {
    let (mut expected, ng) = convert(&["-r-", "-w-"]);
    expected.splice(16..20, 262_144u32.to_le_bytes());
    let args = ["-r-", "-Fnsecpcap", "-w-"];
    let result = pipe(&args, &ng);
    assert!(result.status.success());
    assert_eq!(result.stdout, expected);
    let mut other = ng.clone();
    // The second section declares LINKTYPE_RAW instead of Ethernet.
    other.splice(36..38, 101u16.to_le_bytes());
    let result = pipe(&args, &[ng, other].concat());
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("link type changed"));
}

#[test]
fn binary_stdout_truncates_nanoseconds_and_keeps_wire_length() {
    let (mut data, output) = convert(&["-r-", "-Fpcap", "-w-", "-c1"]);
    data.splice(..2, [0xd4, 0xc3]);
    data.splice(28..32, 123_456_u32.to_le_bytes());
    assert_eq!(output, data);
}

#[test]
fn snoop_truncates_nanoseconds_and_pads_outside_packet_data() {
    let (_, output) = convert(&["-r-", "-Fsnoop", "-w-"]);
    let mut expected = b"snoop\0\0\0".to_vec();
    for word in [2u32, 4, 80, 3, 28, 0, 20, 123_456] {
        expected.extend(word.to_be_bytes());
    }
    expected.extend([1, 2, 3, 0]);
    assert_eq!(output, expected);
    let parsed = oxishark_core::read_capture(&output).expect("snoop");
    let frame = parsed.frames.first().expect("one packet");
    assert_eq!(frame.data, [1, 2, 3]);
    assert_eq!(frame.orig_len, 80);
    assert_eq!(frame.ts_nsec, 123_456_000);
}

#[test]
fn snoop_from_pcapng_checks_ethernet_and_retains_the_first_packet() {
    let args = ["-r-", "-Fsnoop", "-w-"];
    let (_, ng) = convert(&["-r-", "-w-"]);
    let (_, expected) = convert(&args);
    let result = pipe(&args, &ng);
    assert!(result.status.success());
    assert_eq!(result.stdout, expected);

    let mut raw = ng.clone();
    raw.splice(36..38, 101u16.to_le_bytes());
    let result = pipe(&args, &raw);
    assert_eq!(result.status.code(), Some(2));
    assert_eq!(result.stdout, b"");
    let result = pipe(&args, &[ng, raw].concat());
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("link type changed"));
}

#[test]
fn snoop_rejects_non_ethernet_before_writing() {
    let input =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/synthetic/ppp.pcap");
    let result = cli()
        .arg("-r")
        .arg(input)
        .args(["-Fsnoop", "-w-"])
        .output()
        .expect("run");
    assert_eq!(result.status.code(), Some(2));
    assert_eq!(result.stdout, b"");
    assert!(String::from_utf8_lossy(&result.stderr).contains("snoop requires Ethernet"));
}

#[test]
fn existing_destination_is_untouched() {
    let path = std::env::temp_dir().join(format!("oxishark-save-{}.pcap", std::process::id()));
    let header = [
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0,
    ];
    std::fs::File::create_new(&path)
        .expect("new fixture")
        .write_all(&header)
        .expect("header");
    let result = cli()
        .arg("-r")
        .arg(&path)
        .args(["-F", "pcap", "-w"])
        .arg(&path)
        .output()
        .expect("run");
    let bytes = std::fs::read(&path).expect("original");
    std::fs::remove_file(path).expect("fixture");
    assert!(!result.status.success());
    assert_eq!(bytes, header);
}

#[test]
fn default_pcapng_preserves_nanoseconds() {
    let (_, output) = convert(&["-r-", "-w-"]);
    assert!(output.starts_with(&[10, 13, 13, 10]));
    let capture = oxishark_core::read_capture(&output).expect("pcapng");
    assert!(capture.warning.is_none());
    let frame = capture.frames.first().expect("one frame");
    assert_eq!(
        (frame.ts_sec, frame.ts_nsec, frame.orig_len),
        (20, 123_456_789, 80)
    );
    assert_eq!(frame.data, &[1, 2, 3]);
}

#[test]
fn section_comments_are_ordered_and_padded() {
    let (_, output) = convert(&[
        "-r-",
        "-w-",
        "--capture-comment",
        "one",
        "--capture-comment=",
        "--capture-comment=é",
    ]);
    assert_eq!(output.get(4..8), Some(48_u32.to_le_bytes().as_slice()));
    assert_eq!(
        output.get(24..44),
        Some(b"\x01\0\x03\0one\0\x01\0\x02\0\xc3\xa9\0\0\0\0\0\0".as_slice())
    );
    let capture = oxishark_core::read_capture(&output).expect("pcapng with comments");
    assert_eq!(capture.frames.len(), 1);
    assert!(capture.warning.is_none());
}

#[test]
fn comments_require_pcapng_output() {
    for args in [
        &["-r-", "-q", "--capture-comment", "one"][..],
        &["-r-", "-w-", "-Fpcap", "--capture-comment", "one"],
    ] {
        let output = cli().args(args).output().expect("run");
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(output.stdout, b"");
    }
}

#[test]
fn reject_mixed_binary_and_text_stdout() {
    let out = cli()
        .args(["-r-", "-P", "-Tfields", "-eframe.number", "-w-"])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(out.stdout, b"");
}

fn closed_field_pipe(truncated: bool, version: &str, expected: i32) {
    let path = std::env::temp_dir().join(format!(
        "oxishark-pipe-{}-{truncated}-{version}.pcap",
        std::process::id()
    ));
    let mut child = cli()
        .env("OXISHARK_COMPAT", version)
        .stderr(Stdio::piped())
        .args([
            "-r-",
            "-Pl",
            "-Tfields",
            "-eframe.number",
            "-Fnsecpcap",
            "-w",
        ])
        .arg(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    drop(child.stdout.take());
    let (mut data, _) = convert(&["-r-", "-Fnsecpcap", "-w-"]);
    data.extend_from_within(24..);
    let mut input = data.clone();
    if truncated {
        input.extend_from_slice(&[1, 2, 3]);
    }
    child
        .stdin
        .take()
        .expect("input")
        .write_all(&input)
        .expect("send");
    let output = child.wait_with_output().expect("finish");
    let bytes = std::fs::read(&path).expect("saved");
    std::fs::remove_file(path).expect("cleanup");
    assert_eq!(bytes, data);
    assert_eq!(output.status.code(), Some(expected));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).contains("cut short"),
        truncated
    );
}

#[test]
fn closed_field_pipe_keeps_saving_and_reports_truncation() {
    closed_field_pipe(false, "4.6.10", 0);
    closed_field_pipe(true, "4.6.10", 14);
    closed_field_pipe(true, "4.2.2", 2);
}

/// A snapshot length of 0 means no limit. tshark 4.2.2, 4.4.7 and 4.6.4 write 262144 in its place
/// and keep any other value; with 0 a Red Hat 6.1 copy would not be recognised when read (#886).
#[test]
fn a_snapshot_length_of_zero_is_written_as_the_largest_one() {
    for (snap, want) in [(0u32, 262_144u32), (20, 20), (u32::MAX, u32::MAX)] {
        let mut data = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        for word in [0, 0, snap, 1] {
            data.extend(word.to_le_bytes());
        }
        for second in 1u32..=3 {
            for word in [second, 0, 60, 60] {
                data.extend(word.to_le_bytes());
            }
            data.extend([0x11; 60]);
        }
        for format in ["pcap", "nsecpcap", "modpcap", "rh6_1pcap"] {
            let saved = pipe(&["-r-", "-F", format, "-w-"], &data);
            assert!(saved.status.success());
            let header = saved.stdout.get(16..20).expect("header");
            assert_eq!(header, want.to_le_bytes(), "{format} {snap}");
            if snap != 20 {
                let path = std::env::temp_dir().join(format!(
                    "oxishark-snap-{}-{format}-{snap}.cap",
                    std::process::id()
                ));
                std::fs::write(&path, &saved.stdout).expect("write");
                let read = cli()
                    .args(["-Tfields", "-eframe.len", "-r"])
                    .arg(&path)
                    .output();
                std::fs::remove_file(&path).expect("cleanup");
                assert_eq!(
                    read.expect("run").stdout,
                    b"60\n60\n60\n",
                    "{format} {snap}"
                );
            }
        }
    }
}

fn block(kind: u32, body: &[u8]) -> Vec<u8> {
    let mut body = body.to_vec();
    body.resize(body.len().next_multiple_of(4), 0);
    let size = u32::try_from(body.len() + 12).expect("small block");
    let mut out = kind.to_le_bytes().to_vec();
    out.extend(size.to_le_bytes());
    out.extend(body);
    out.extend(size.to_le_bytes());
    out
}

fn section() -> Vec<u8> {
    let mut body = 0x1a2b_3c4d_u32.to_le_bytes().to_vec();
    body.extend([1, 0, 0, 0]);
    body.extend([0xff; 8]);
    block(0x0a0d_0d0a, &body)
}

fn interface() -> Vec<u8> {
    block(1, &[1, 0, 0, 0, 0, 0, 4, 0])
}

fn packet(interface: u8, second: u8) -> Vec<u8> {
    let mut body = [u32::from(interface), 0, u32::from(second) * 1_000_000, 3, 3]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect::<Vec<_>>();
    body.extend([second, 2, 3]);
    block(6, &body)
}

/// Statistics of interface 0 with a comment, as some versions of dumpcap write it.
fn statistics(received: u8) -> Vec<u8> {
    let mut body = vec![0; 12];
    body.extend([1, 0, 5, 0]);
    body.extend(b"count\0\0\0");
    body.extend([4, 0, 8, 0, received, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    block(5, &body)
}

fn secrets(options: &[u8]) -> Vec<u8> {
    let mut body = b"KSLT\x05\0\0\0key 1\0\0\0".to_vec();
    body.extend(options);
    block(10, &body)
}

fn names() -> Vec<u8> {
    block(4, b"\x01\0\x09\0\xc0\0\x02\x01host\0\0\0\0\0\0\0\0")
}

fn copied(extra: &[&str], input: &[Vec<u8>]) -> Vec<u8> {
    let mut args = vec!["-n", "-r-", "-w-"];
    args.extend(extra);
    let result = pipe(&args, &input.concat());
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    result.stdout
}

#[test]
fn statistics_after_the_first_packet_are_left_out_of_a_copy() {
    // The layout of an ordinary dumpcap capture, then statistics in the middle.
    let (s, i, a, b) = (section(), interface(), packet(0, 1), packet(0, 2));
    let input = [
        &s,
        &i,
        &statistics(1),
        &a,
        &statistics(2),
        &b,
        &statistics(3),
    ]
    .map(Clone::clone);
    let first = [&s[..], &i, &a, &b, &statistics(1)].concat();
    assert_eq!(copied(&[], &input), first);
    let plain = [&s[..], &i, &b].concat();
    let input = [s, i, a, b, statistics(3)];
    assert_eq!(copied(&["-Yframe.number==2"], &input), plain);
}

/// Statistics for the given interface, with the fields of `statistics`.
fn statistics_of(interface: u8, received: u8) -> Vec<u8> {
    let mut block = statistics(received);
    block.splice(8..9, [interface]);
    block
}

#[test]
fn statistics_of_a_later_interface_count_until_the_next_packet() {
    let (s, i, a) = (section(), interface(), packet(0, 1));
    let input = [
        s.clone(),
        i.clone(),
        statistics(1),
        a.clone(),
        i.clone(),
        statistics(2), // interface 0 is not new any more
        statistics_of(1, 3),
        statistics_of(2, 4), // not described yet
        packet(1, 2),
        statistics_of(1, 5),
    ];
    let want = [
        &s[..],
        &i,
        &a,
        &i,
        &packet(1, 2),
        &statistics(1),
        &statistics_of(1, 3),
    ];
    assert_eq!(copied(&[], &input), want.concat());
    let want = [&s[..], &i, &i, &statistics(1), &statistics_of(1, 3)].concat();
    assert_eq!(copied(&["-Yframe.number==0"], &input), want);
}

#[test]
fn a_capture_without_interfaces_is_copied() {
    let input = [section(), secrets(&[]), statistics(1), names()];
    let want = [section(), secrets(&[]), names()].concat();
    assert_eq!(copied(&[], &input), want);
}

#[test]
fn a_cut_capture_loses_the_interfaces_after_its_last_packet() {
    let (s, i, a, key) = (section(), interface(), packet(0, 1), secrets(&[]));
    let new = [&i[..], &statistics_of(1, 2), &key].concat();
    let start = [&s[..], &i, &statistics(1), &a, &new].concat();
    let want = [&s[..], &i, &a, &key, &statistics(1)].concat();
    for tail in [&packet(1, 2)[..30], &[6, 0, 0]] {
        let result = pipe(&["-n", "-r-", "-w-"], &[&start[..], tail].concat());
        assert!(!result.status.success());
        assert_eq!(result.stdout, want);
    }
    // The first packet is cut: no interface at all.
    let input = [&s[..], &i, &statistics(1), &key, &a[..20]].concat();
    let result = pipe(&["-n", "-r-", "-w-"], &input);
    assert!(!result.status.success());
    assert_eq!(result.stdout, [&s[..], &key].concat());
    // Not cut, but nothing read after the packet that `-c` stops at.
    let result = pipe(&["-n", "-r-", "-c1", "-w-"], &[&start[..], &[6]].concat());
    assert!(result.status.success());
    assert_eq!(result.stdout, [&s[..], &i, &a, &statistics(1)].concat());
}

#[test]
fn secrets_and_names_go_before_the_next_selected_packet() {
    let (s, i, a, b) = (section(), interface(), packet(0, 1), packet(1, 2));
    let (key, name, extra) = (secrets(&[]), names(), interface());
    let commented = secrets(&[1, 0, 2, 0, b'h', b'i', 0, 0, 0, 0, 0, 0]);
    // Unknown types are dropped and options of secrets too.
    let unknown = block(0x8000_0001, b"local");
    let input = [
        &s, &name, &commented, &i, &a, &name, &key, &unknown, &extra, &b, &key,
    ]
    .map(Clone::clone);
    let all = [&s[..], &i, &key, &name, &a, &extra, &key, &name, &b, &key].concat();
    assert_eq!(copied(&[], &input), all);
    let second = [&s[..], &i, &extra, &key, &key, &name, &name, &b, &key].concat();
    assert_eq!(copied(&["-Yframe.number==2"], &input), second);
    let none = [&s[..], &i, &extra, &key, &key, &key, &name, &name].concat();
    assert_eq!(copied(&["-Yframe.number==3"], &input), none);
    assert_eq!(
        copied(&["-c1"], &input),
        [&s[..], &i, &key, &name, &a].concat()
    );
    // Conversion to pcap ignores them, also before the first interface.
    let pcap = copied(&["-Fpcap"], &input);
    assert_eq!(pcap.len(), 24 + 2 * 19);
}

#[test]
fn errors_known_before_the_first_packet_leave_no_file() {
    let (s, i, a) = (section(), interface(), packet(0, 1));
    let mut lying = secrets(&[]);
    lying.splice(12..16, 999u32.to_le_bytes());
    let mut length = secrets(&[]);
    length.splice(28.., 7u32.to_le_bytes());
    let custom = block(0xbad, &[0xd9, 0x7e, 0, 0, 1, 2, 3, 4]);
    let simple = block(3, &[3, 0, 0, 0, 1, 2, 3]);
    let bad_name = block(4, b"\x01\0\x08\0\xc0\0\x02\x01host\0\0\0\0");
    let path = std::env::temp_dir().join(format!("oxishark-none-{}.pcapng", std::process::id()));
    let dest = path.to_str().expect("path");
    for (what, block) in [
        ("secrets longer than the block", lying),
        ("second length", length),
        ("custom block", custom),
        ("simple packet", simple),
        ("name without an end", bad_name),
        ("cut block", secrets(&[])[..20].to_vec()),
        ("stray bytes", vec![6, 0, 0]),
        ("cut block type", vec![6, 0, 0, 0, 64, 0, 0]),
    ] {
        let mut input = [&s[..], &i, &block].concat();
        if block.len() > 20 {
            input.extend(&a);
        }
        let result = pipe(&["-n", "-r-", "-w", dest], &input);
        assert_eq!(result.status.code(), Some(2), "{what}");
        assert!(!path.exists(), "{what}");
    }
    let result = pipe(&["-n", "-r-", "-w", dest], &[&s[..], &a].concat());
    assert_eq!(result.status.code(), Some(2), "packet without an interface");
    assert!(!path.exists());
    // The conversion does not start on a capture that is cut there either.
    let result = pipe(
        &["-n", "-r-", "-Fpcap", "-w", dest],
        &[&s[..], &i, &[6, 0]].concat(),
    );
    assert_eq!(result.status.code(), Some(2), "cut before a conversion");
    assert!(!path.exists());
    // An error outside the capture.
    let result = pipe(
        &["-n", "-r-", "-w", dest, "--stats-file", "/nonexistent/x"],
        &[&s[..], &i, &a].concat(),
    );
    assert_eq!(result.status.code(), Some(2));
    assert!(!path.exists());
}

#[test]
fn a_damaged_capture_leaves_a_complete_copy_of_what_was_read() {
    let (s, i, a, b) = (section(), interface(), packet(0, 1), packet(0, 2));
    let want = [&s[..], &i, &a, &names(), &statistics(1)].concat();
    let start = [&s[..], &i, &statistics(1), &a, &names()].concat();
    for (tail, message) in [
        (&b[..20], "cut short"),
        (&b[..5], "cut short"),
        (&block(5, &[0; 4])[..], "damaged or corrupt"),
        (
            &block(3, &[1, 0, 0, 0, 9])[..],
            "requires Enhanced Packet Blocks",
        ),
    ] {
        let result = pipe(&["-n", "-r-", "-w-"], &[&start[..], tail].concat());
        assert!(!result.status.success());
        assert_eq!(result.stdout, want, "{message}");
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(error.contains(message), "{error}");
    }
}

/// Statistics wait for the end of the copy, so a capture must not be able to pile them up.
#[test]
fn statistics_after_a_packet_have_a_limit() {
    let mut body = vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0xf0, 0xff];
    body.resize(16 + 0xfff0, b'x');
    body.extend([0; 4]);
    let long = block(5, &body);
    let start = [section(), interface(), packet(0, 1), interface()].concat();
    let blocks = 16 * 1024 * 1024 / long.len();
    for (n, code) in [(blocks, 0), (blocks + 1, 2)] {
        let input = [&start[..], &long.repeat(n)].concat();
        let result = pipe(&["-n", "-r-", "-w-"], &input);
        let error = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(code), "{n} blocks: {error}");
        assert_eq!(error.contains("statistics exceed 16 MiB"), code != 0);
    }
}
