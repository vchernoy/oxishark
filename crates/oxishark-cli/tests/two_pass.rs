//! `-2 -R` with IP fragments and `-c`. The expected rows are what tshark 4.2.2, 4.4.7 and 4.6.4
//! print; the wider comparison is in `tools/oracle/ip_defrag.py` and `tools/oracle/read_filter.py`.

#![allow(clippy::expect_used)]

use std::process::Command;

fn rows(file: &str, flags: &[&str], fields: &[&str]) -> Vec<String> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_oxishark"));
    command.env("OXISHARK_COMPAT", "4.2");
    command.args(["-n", "-2", "-r", file, "-T", "fields"]);
    command.args(flags);
    for field in fields {
        command.args(["-e", field]);
    }
    let out = command.output().expect("run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).expect("UTF-8");
    text.lines()
        .map(|l| l.trim_end().replace('\t', " "))
        .collect()
}

fn corpus(name: &str) -> String {
    format!(
        "{}/../../corpus/synthetic/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

#[test]
fn a_kept_last_fragment_shows_the_datagram_of_rejected_ones() {
    let fields = ["frame.number", "ip.fragment.count", "udp.srcport"];
    let file = corpus("ipv4_fragments.pcap");
    let got = rows(&file, &["-R", "ip.flags.mf==0"], &fields);
    assert_eq!(got, ["1 4 5000"]);
}

/// The first pass has the bytes of protocols for the read filter, of a datagram too.
#[test]
fn a_read_filter_searches_the_bytes_of_a_protocol() {
    let file = corpus("ipv4_fragments.pcap");
    let found = |filter: &str| rows(&file, &["-R", filter], &["frame.number", "udp.srcport"]);
    assert_eq!(found("udp contains 13:88 and len(udp) == 8"), ["1 5000"]);
    assert_eq!(found("udp[0:2] == 13:89"), [""; 0]);
}

/// The count is of packets read, but only a packet that the filter keeps ends the reading (#832).
#[test]
fn the_count_ends_the_reading_at_a_kept_packet() {
    // Packets 3, 6, 7, 12, 15 and 17 have no "more fragments"; UDP completes in 3, 6 and 9.
    let file = corpus("ip_fragments.pcap");
    let kept = |filter: &str, count: usize| {
        let count = count.to_string();
        rows(&file, &["-R", filter, "-c", &count], &["frame.number"]).len()
    };
    let last = (1..=18).map(|n| kept("ip.flags.mf==0", n));
    let last = last.collect::<Vec<_>>();
    assert_eq!(last, [1, 1, 1, 2, 2, 2, 3, 4, 4, 4, 4, 4, 5, 5, 5, 6, 6, 6]);
    let udp = (1..=8).map(|n| kept("udp", n)).collect::<Vec<_>>();
    assert_eq!(udp, [1, 1, 1, 2, 2, 2, 3, 3]);
}

/// A file that ends inside a record (#1106): the rows before it, then a message and the status of
/// that release. The second pass gets there whatever the filter kept, but not behind `-c`.
#[test]
fn a_cut_file_is_reported() {
    let whole = std::fs::read(corpus("ip_fragments.pcap")).expect("read");
    let path = std::env::temp_dir().join(format!("oxishark-cut-{}.pcap", std::process::id()));
    std::fs::write(&path, whole.get(..whole.len() - 3).expect("long")).expect("write");
    let run = |compat: &str, flags: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
            .env("OXISHARK_COMPAT", compat)
            .args(["-n", "-2", "-r", path.to_str().expect("UTF-8")])
            .args(["-T", "fields", "-e", "frame.number"])
            .args(flags)
            .output()
            .expect("run");
        let told = String::from_utf8_lossy(&out.stderr).contains("cut short");
        (
            out.stdout.split(|b| *b == b'\n').count() - 1,
            out.status.code(),
            told,
        )
    };
    assert_eq!(run("4.2", &[]), (16, Some(2), true));
    assert_eq!(run("4.6", &[]), (16, Some(14), true));
    assert_eq!(run("4.6", &["-R", "ip.id == 0xffff"]), (0, Some(14), true));
    assert_eq!(
        run("4.6", &["-Y", "frame.number == 1"]),
        (1, Some(14), true)
    );
    assert_eq!(run("4.6", &["-c", "5"]), (5, Some(0), false));
    std::fs::remove_file(&path).expect("remove");
}

/// An Ethernet frame with a UDP fragment of 16 bytes over IPv4: time to live (the filter keeps 64),
/// identification, offset and "more fragments".
fn fragment((ttl, id, offset, more): (u8, u8, u8, bool)) -> Vec<u8> {
    let mut frame = vec![2; 12];
    let word = if more { 0x20 } else { 0 };
    frame.extend([8, 0, 0x45, 0, 0, 36, 0, id, word, offset / 8, ttl, 17]);
    frame.extend([0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    frame.extend(UDP);
    frame
}

const UDP: [u8; 16] = [0x13, 0x88, 0x17, 0x70, 0, 48, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];

fn capture(name: &str, frames: &[Vec<u8>]) -> String {
    capture_of(name, 1, frames)
}

/// A pcap file with this link type.
fn capture_of(name: &str, link: u8, frames: &[Vec<u8>]) -> String {
    let mut pcap = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    pcap.extend([0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, link, 0, 0, 0]);
    for frame in frames {
        let len = u32::try_from(frame.len()).expect("length").to_le_bytes();
        pcap.extend([0; 8]);
        pcap.extend(len);
        pcap.extend(len);
        pcap.extend(frame);
    }
    let path = format!("{}/{name}.pcap", env!("CARGO_TARGET_TMPDIR"));
    std::fs::write(&path, pcap).expect("write");
    path
}

#[test]
fn a_fragment_with_the_number_of_a_rejected_last_one_shows_its_datagram() {
    let fields = ["frame.number", "ip.fragment", "udp.srcport"];
    let run = |name: &str, more: &[(u8, u8, u8, bool)]| {
        let mut fragments = vec![(64, 1, 0, true), (64, 1, 16, true), (9, 1, 32, false)];
        fragments.extend(more);
        let frames = fragments.into_iter().map(fragment).collect::<Vec<_>>();
        rows(&capture(name, &frames), &["-R", "ip.ttl == 64"], &fields)
    };
    // The third frame kept is number 3, as the rejected one that completes the datagram was.
    let first = (64, 1, 0, true);
    assert_eq!(
        run("same", &[first, first]),
        ["1", "2", "3 1,2,3 5000", "4"]
    );
    // Another pair like that, of another datagram, changes nothing.
    let more = [
        first,
        (64, 2, 0, true),
        (9, 2, 16, true),
        (9, 2, 32, false),
        (64, 1, 16, true),
    ];
    let expected = ["1", "2", "3 1,2,3 5000", "4", "5"];
    assert_eq!(run("two", &more), expected);
    // Not when it is of another datagram, or of one that completes later.
    assert_eq!(
        run("other", &[(64, 2, 0, true), first]),
        ["1", "2", "3", "4"]
    );
    let whole = [first, (64, 1, 16, true), (64, 1, 32, false)];
    assert_eq!(run("later", &whole), ["1", "2", "3", "4", "5 3,4,5 5000"]);
}

/// The layers between Ethernet and the fragment.
#[derive(Clone, Copy, Debug)]
enum Under {
    Nothing,
    /// VLAN tags with the same number.
    Tags(usize),
    Gre,
    /// Further IPv4 headers.
    Ip(usize),
    /// Extension headers: hop-by-hop, destination options (only for IPv6).
    Hop,
    Destination,
    Both,
}

/// A fragment as in [`fragment`], over IPv4 or IPv6, below other layers.
fn below(v6: bool, under: Under, (ttl, id, offset, more): (u8, u8, u8, bool)) -> Vec<u8> {
    let extensions: &[u8] = match under {
        Under::Hop => &[0],
        Under::Destination => &[60],
        Under::Both => &[0, 60],
        _ => &[],
    };
    let mut kind: [u8; 2] = [8, 0];
    let mut packet = fragment((ttl, id, offset, more)).split_off(14);
    if v6 {
        kind = [0x86, 0xdd];
        let mut next = 44;
        let mut rest = vec![17, 0, 0, offset | u8::from(more), 0, 0, 0, id];
        rest.extend(UDP);
        for header in extensions.iter().rev() {
            rest.splice(0..0, [next, 0, 1, 4, 0, 0, 0, 0]);
            next = *header;
        }
        let len = u8::try_from(rest.len()).expect("length");
        packet = vec![0x60, 0, 0, 0, 0, len, next, ttl];
        for host in [1, 2] {
            packet.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, host]);
        }
        packet.extend(rest);
    }
    let mut outer = |protocol: u8, packet: &mut Vec<u8>| {
        let len = u8::try_from(20 + packet.len()).expect("length");
        let head = [0x45, 0, 0, len, 0, 9, 0, 0, 33, protocol, 0, 0];
        packet.splice(0..0, [10, 9, 0, 1, 10, 9, 0, 2]);
        packet.splice(0..0, head);
        kind = [8, 0];
    };
    match under {
        Under::Gre => {
            packet.splice(0..0, if v6 { [0, 0, 0x86, 0xdd] } else { [0, 0, 8, 0] });
            outer(47, &mut packet);
        }
        Under::Ip(times) => {
            for n in 0..times {
                outer(if v6 && n == 0 { 41 } else { 4 }, &mut packet);
            }
        }
        _ => {}
    }
    let mut frame = vec![2; 12];
    if let Under::Tags(tags) = under {
        frame.extend([0x81, 0, 0, 5].repeat(tags));
    }
    frame.extend(kind);
    frame.extend(packet);
    frame
}

/// The accepted frame shows the datagram only when it has as many layers as the rejected one.
#[test]
fn the_frame_that_shows_the_datagram_is_as_deep_as_the_rejected_one() {
    use Under::{Both, Destination, Gre, Hop, Ip, Nothing, Tags};
    let cases = [
        (false, Nothing, Nothing, true),
        (false, Nothing, Gre, false),
        (false, Gre, Nothing, false),
        (false, Gre, Gre, true),
        (false, Gre, Ip(1), false),
        (false, Gre, Ip(2), true),
        (false, Nothing, Ip(1), false),
        (false, Tags(1), Tags(1), true),
        (false, Tags(1), Tags(2), false),
        (true, Nothing, Nothing, true),
        (true, Nothing, Destination, false),
        (true, Destination, Nothing, false),
        (true, Destination, Hop, true),
        (true, Destination, Both, false),
        (true, Destination, Ip(1), true),
        (true, Destination, Tags(1), false),
        (true, Both, Tags(1), true),
        (true, Both, Gre, true),
        (true, Gre, Tags(1), true),
        (true, Nothing, Tags(1), false),
        (true, Tags(2), Tags(1), false),
    ];
    let filter = ["-R", "ip.ttl == 64 || ipv6.hlim == 64"];
    let fields = ["frame.number", "ip.fragment", "ipv6.fragment"];
    let mut shown = Vec::new();
    for (n, &(v6, rejected, accepted, _)) in cases.iter().enumerate() {
        // One rejected frame, then the accepted one with the same number.
        let frames = [
            below(v6, rejected, (64, 1, 0, true)),
            below(v6, rejected, (9, 1, 16, false)),
            below(v6, accepted, (64, 1, 0, true)),
        ];
        let got = rows(&capture(&format!("deep{n}"), &frames), &filter, &fields);
        assert_eq!(got.len(), 2);
        shown.push((v6, rejected, accepted, got[1].contains("1,2")));
    }
    assert_eq!(format!("{shown:?}"), format!("{cases:?}"));

    // Two datagrams completed before the accepted frame: only the last one counts.
    let last = |name: &str, first: Under, second: Under, accepted: Under| {
        let frames = [
            below(false, Nothing, (9, 1, 0, true)),
            below(false, Nothing, (64, 1, 16, true)),
            below(false, first, (9, 1, 32, false)),
            below(false, Nothing, (9, 1, 0, true)),
            below(false, second, (9, 1, 16, false)),
            below(false, accepted, (64, 1, 0, true)),
        ];
        rows(&capture(name, &frames), &filter, &fields)
    };
    assert_eq!(last("deep-last", Nothing, Gre, Gre), ["1", "2 2,2"]);
    assert_eq!(last("deep-first", Gre, Nothing, Gre), ["1", "2"]);
}

/// Raw IPv4 (228) with a version 6 packet has a layer for `ip` too (tshark before 4.6), and radiotap
/// has four layers in front of IP.
#[test]
fn the_link_header_counts_as_deep_as_in_tshark() {
    use Under::{Ip, Nothing};
    let fields = ["frame.number", "ip.fragment", "ipv6.fragment"];
    let filter = ["-R", "ip.ttl == 64 || ipv6.hlim == 64"];
    let raw = |under, values| below(true, under, values).split_off(14);
    let frames = [
        raw(Nothing, (64, 1, 0, true)),
        raw(Nothing, (9, 1, 16, false)),
        raw(Ip(1), (64, 1, 0, true)),
    ];
    let got = rows(&capture_of("deep-228", 228, &frames), &filter, &fields);
    assert_eq!(got, ["1", "2  1,2"]);

    // Ethernet with two more IPv4 headers, completed there; then the same fragment over radiotap.
    let mut radio = vec![0, 0, 9, 0, 2, 0, 0, 0, 0, 8, 1, 0, 0];
    radio.extend([2; 18]);
    radio.extend([0, 0, 0xaa, 0xaa, 3, 0, 0, 0, 8, 0]);
    radio.extend(fragment((64, 1, 0, true)).split_off(14));
    let blocks = [
        (0, below(false, Ip(2), (64, 1, 0, true))),
        (0, below(false, Ip(2), (9, 1, 16, false))),
        (1, radio),
    ];
    let mut file = vec![
        10, 13, 13, 10, 28, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0,
    ];
    file.extend([0xff; 8]);
    file.extend([28, 0, 0, 0]);
    for link in [1, 127] {
        file.extend([
            1, 0, 0, 0, 20, 0, 0, 0, link, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0,
        ]);
    }
    for (interface, frame) in blocks {
        let len = u8::try_from(frame.len()).expect("length");
        let padded = frame.len().next_multiple_of(4);
        let total = u8::try_from(32 + padded).expect("length");
        file.extend([6, 0, 0, 0, total, 0, 0, 0, interface, 0, 0, 0]);
        file.extend([0; 8]);
        file.extend([len, 0, 0, 0, len, 0, 0, 0]);
        file.extend(&frame);
        file.resize(file.len() + padded - frame.len(), 0);
        file.extend([total, 0, 0, 0]);
    }
    let path = format!("{}/deep-radiotap.pcapng", env!("CARGO_TARGET_TMPDIR"));
    std::fs::write(&path, file).expect("write");
    assert_eq!(rows(&path, &filter, &fields), ["1", "2 1,2"]);
}

#[test]
fn earlier_tcp_segments_show_the_frame_that_ends_their_message() {
    let file = corpus("http_reassembly.pcap");
    let fields = ["frame.number", "tcp.reassembled_in"];
    let got = rows(&file, &[], &fields);
    assert_eq!(
        got[..16],
        [
            "1", "2", "3", "4 7", "5 7", "6", "7", "8", "9 16", "10 16", "11", "12 16", "13 16",
            "14", "15 16", "16"
        ]
    );
    // The display filter of the second pass sees it, too.
    let got = rows(&file, &["-Y", "tcp.reassembled_in == 7"], &fields);
    assert_eq!(got, ["4 7", "5 7"]);
}

#[test]
fn a_display_filter_alone_can_require_tcp_reassembly() {
    let file = corpus("http_reassembly.pcap");
    let fields = ["frame.number"];
    let filter = "tcp.reassembled_in == 7";
    assert_eq!(rows(&file, &["-Y", filter], &fields), ["4", "5"]);
    let reference = rows(&file, &["--reference", "-Y", filter], &fields);
    assert_eq!(reference, ["4", "5"]);

    // A time field also disables lazy dissection. Frames 4 and 5 are at 30 and 40 ms.
    let timed = "tcp.reassembled_in == 7 && frame.time_relative > 0.035";
    assert_eq!(rows(&file, &["-Y", timed], &fields), ["5"]);
    let reference = rows(&file, &["--reference", "-Y", timed], &fields);
    assert_eq!(reference, ["5"]);
}

#[test]
fn a_read_filter_and_tcp_reassembled_in_are_refused_together() {
    let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .env("OXISHARK_COMPAT", "4.2")
        .args(["-n", "-2", "-R", "tcp", "-r"])
        .arg(corpus("http_reassembly.pcap"))
        .args(["-T", "fields", "-e", "tcp.reassembled_in"])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn echo_requests_show_their_reply_or_that_there_is_none() {
    let file = corpus("icmp_types.pcap");
    let fields = [
        "frame.number",
        "icmp.type",
        "icmp.resp_in",
        "icmp.no_resp",
        "icmp.resp_to",
    ];
    let got = rows(&file, &[], &fields);
    // Observed with tshark 4.2.2 -2: a request has the frame of its reply, or no_resp.
    assert_eq!(
        got[..6],
        ["1 8 2", "2 0   1", "3 8  1", "4 8 5", "5 0   4", "6 0"]
    );
    let got = rows(&file, &["-Y", "icmp.no_resp"], &fields[..1]);
    assert_eq!(got, ["3", "9", "10"]);
    let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .env("OXISHARK_COMPAT", "4.2")
        .args(["-n", "-2", "-R", "icmp", "-r"])
        .arg(&file)
        .args(["-T", "fields", "-e", "icmp.resp_in"])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn a_segment_after_its_message_shows_the_frame_that_ended_it() {
    // Values of tshark 4.2.2, 4.4.19 and 4.6.10. Frame 19 repeats the middle of a response.
    let file = corpus("tcp_retransmission.pcap");
    let fields = ["frame.number", "tcp.reassembled_in"];
    let late = ["-Y", "frame.number >= 16 && frame.number <= 19"];
    assert_eq!(rows(&file, &late, &fields)[0], "16 17");
    assert_eq!(rows(&file, &late, &fields)[3], "19 17");
}

/// Accurate ECN makes a counter of three TCP flags, which needs the packets before; `-2` has them too
/// (#1546). Observed on tshark 4.0.17, 4.2.2, 4.4.19 and 4.6.10.
#[test]
fn two_passes_show_the_flags_that_accurate_ecn_counts() {
    let file = corpus("tcp_accecn.pcap");
    let fields = ["frame.number", "tcp.flags.ace", "tcp.flags.str"];
    let got = rows(&file, &["-Y", "tcp.flags.ace"], &fields);
    assert_eq!(got.len(), 3, "{got:?}");
    assert!(got.iter().all(|row| row.contains('-')), "{got:?}");
    // The flags themselves, with a read filter: as before.
    let filter = "tcp.flags.syn == 1 and tcp.flags.ece == 0";
    let plain = rows(&file, &["-R", filter], &["tcp.flags.ece", "tcp.flags.cwr"]);
    assert_eq!(plain.len(), 11, "{plain:?}");
    assert!(
        plain.iter().all(|row| row.starts_with("False")),
        "{plain:?}"
    );
}

#[test]
fn a_read_filter_on_the_layers_of_a_frame_is_refused_not_answered_wrongly() {
    let path = format!(
        "{}/../../web/examples/varied.pcap",
        env!("CARGO_MANIFEST_DIR")
    );
    let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .args([
            "-n",
            "-2",
            "-r",
            &path,
            "-R",
            r#"frame.protocols contains "dns""#,
        ])
        .args(["-T", "fields", "-e", "frame.number"])
        .output()
        .expect("run");
    assert!(!out.status.success());
    assert_eq!(out.stdout, b"");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cannot be combined with -2"), "{err}");
}
