//! RARP frames, and IGMP messages of other types than the membership ones, as tshark 4.0.17,
//! 4.2.2, 4.4.19 and 4.6.10 show them (#1452).

#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::process::{Command, Stdio};

const ETHERNET: [u8; 12] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 1, //
];

/// A classic pcap of the frames: what was captured and the length of the whole.
fn pcap(frames: &[(Vec<u8>, usize)]) -> Vec<u8> {
    let mut out = Vec::new();
    for word in [0xa1b2_c3d4_u32, 0x0004_0002, 0, 0, 65535, 1] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    for (bytes, length) in frames {
        for word in [0, 0, bytes.len(), *length] {
            out.extend_from_slice(&u32::try_from(word).unwrap().to_le_bytes());
        }
        out.extend_from_slice(bytes);
    }
    out
}

fn run(frames: &[(Vec<u8>, usize)], release: &str, args: &[&str]) -> Vec<String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .env("OXISHARK_COMPAT", release)
        .args(["-n", "-r-"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&pcap(frames))
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{args:?}");
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// A frame of an ARP message from 10.0.0.1 (`…:aa`) to 10.0.0.2 (`…:bb`), 60 bytes long.
fn arp(kind: u16, operation: u16) -> (Vec<u8>, usize) {
    let mut frame = ETHERNET.to_vec();
    frame.extend_from_slice(&kind.to_be_bytes());
    frame.extend_from_slice(&[0, 1, 8, 0, 6, 4]);
    frame.extend_from_slice(&operation.to_be_bytes());
    frame.extend_from_slice(&[2, 0, 0, 0, 0, 0xaa, 10, 0, 0, 1]);
    frame.extend_from_slice(&[2, 0, 0, 0, 0, 0xbb, 10, 0, 0, 2]);
    frame.resize(60, 0);
    (frame, 60)
}

/// An IPv4 packet of protocol 2 to `to`, of which `captured` bytes of the message are there.
fn igmp(message: &[u8], captured: usize, to: [u8; 4]) -> (Vec<u8>, usize) {
    let mut frame = ETHERNET.to_vec();
    let length = u8::try_from(20 + message.len()).unwrap();
    frame.extend_from_slice(&[
        8, 0, 0x45, 0, 0, length, 0, 1, 0, 0, 1, 2, 0, 0, 10, 0, 0, 1,
    ]);
    frame.extend_from_slice(&to);
    frame.extend_from_slice(message);
    let length = frame.len();
    frame.truncate(34 + captured);
    (frame, length)
}

const ALL: [u8; 4] = [224, 0, 0, 1];
const FIELDS: [&str; 10] = [
    "-T",
    "fields",
    "-E",
    "separator=|",
    "-e",
    "igmp.type",
    "-e",
    "igmp.version",
    "-e",
    "igmp.maddr",
];

#[test]
fn rarp_is_read_like_arp() {
    for release in ["4.0", "4.2", "4.4", "4.6"] {
        let frames = [arp(0x8035, 3), arp(0x8035, 4)];
        let fields = [
            "-Y",
            "arp",
            "-T",
            "fields",
            "-E",
            "separator=|",
            "-e",
            "arp.opcode",
            "-e",
            "arp.src.hw_mac",
            "-e",
            "arp.dst.hw_mac",
            "-e",
            "arp.dst.proto_ipv4",
            "-e",
            "eth.padding",
        ];
        let padding = "0".repeat(36);
        assert_eq!(
            run(&frames, release, &fields),
            ["3", "4"].map(|operation| format!(
                "{operation}|02:00:00:00:00:aa|02:00:00:00:00:bb|10.0.0.2|{padding}"
            )),
            "{release}"
        );
    }
}

#[test]
fn every_operation_has_its_line() {
    let lines = [
        (0, "ARP", "Reserved opcode 0"),
        (1, "ARP", "Who has 10.0.0.2? Tell 10.0.0.1"),
        (2, "ARP", "10.0.0.1 is at 02:00:00:00:00:aa"),
        (
            3,
            "RARP",
            "Who is 02:00:00:00:00:bb? Tell 02:00:00:00:00:aa",
        ),
        (4, "RARP", "02:00:00:00:00:bb is at 10.0.0.2"),
        (
            5,
            "DRARP",
            "Who is 02:00:00:00:00:bb? Tell 02:00:00:00:00:aa",
        ),
        (6, "DRARP", "02:00:00:00:00:bb is at 10.0.0.2"),
        (7, "DRARP", "DRARP Error"),
        (
            8,
            "Inverse ARP",
            "Who is 02:00:00:00:00:bb? Tell 02:00:00:00:00:aa",
        ),
        (9, "Inverse ARP", "02:00:00:00:00:aa is at 10.0.0.1"),
        (10, "ARP", "ARP NAK"),
        (
            11,
            "MARS",
            "MARS request from 02:00:00:00:00:aa at 10.0.0.1",
        ),
        (15, "MARS", "MARS LEAVE from 02:00:00:00:00:aa at 10.0.0.1"),
        (
            22,
            "MARS",
            "MARS redirect map from 02:00:00:00:00:aa at 10.0.0.1",
        ),
        (
            23,
            "MAPOS",
            "MAPOS UNARP request from 02:00:00:00:00:aa at 10.0.0.1",
        ),
        (24, "ARP", "Experimental 1 ( opcode 24 )"),
        (26, "ARP", "Unknown ARP opcode 0x001a"),
        (65535, "ARP", "Reserved opcode 65535"),
    ];
    for kind in [0x0806, 0x8035] {
        let frames: Vec<_> = lines.iter().map(|line| arp(kind, line.0)).collect();
        let found = run(&frames, "4.6", &["-T", "tabs"]);
        assert_eq!(found.len(), lines.len());
        for (found, (operation, protocol, text)) in found.iter().zip(lines) {
            let columns: Vec<_> = found.split('\t').collect();
            assert_eq!(columns[5..], [protocol, "60", text], "{operation}");
        }
    }
}

/// The error of DRARP is without the address in the last place.
#[test]
fn a_drarp_error_has_no_target() {
    let fields = [
        "-T",
        "fields",
        "-e",
        "arp.src.proto_ipv4",
        "-e",
        "arp.dst.proto_ipv4",
    ];
    assert_eq!(run(&[arp(0x0806, 7)], "4.6", &fields), ["10.0.0.1\t"]);
}

#[test]
fn a_type_that_nobody_knows_is_shown() {
    let group = [224, 1, 1, 1];
    let message = |kind: u8| [&[kind, 0, 0, 0], &group[..], &[7; 16]].concat();
    let frames: Vec<_> = [0x77, 0x05, 0x1e, 0x16, 0x13, 0x41]
        .map(|kind| igmp(&message(kind), 24, ALL))
        .into();
    for release in ["4.0", "4.2", "4.4", "4.6"] {
        assert_eq!(
            run(&frames, release, &FIELDS),
            [
                "0x77||",
                "0x05|0|7.7.7.7",
                "0x1e||224.1.1.1",
                "0x16|2|224.1.1.1",
                // (DVMRP and IGAP)
                "||",
                "||",
            ],
            "{release}"
        );
    }
}

/// The types of MSNIP and RGMP are theirs only for the address that they use.
#[test]
fn the_destination_tells_msnip_and_rgmp() {
    let frames = [
        igmp(&[0x24; 8], 8, ALL),
        igmp(&[0x24; 8], 8, [224, 0, 0, 22]),
        igmp(&[0xfd; 8], 8, ALL),
        igmp(&[0xfd; 8], 8, [224, 0, 0, 25]),
    ];
    assert_eq!(
        run(&frames, "4.6", &FIELDS),
        ["0x24||", "||", "0xfd||", "||"]
    );
}

#[test]
fn a_message_that_is_not_all_there_is_marked() {
    // (a v3 report of one record with two sources, and a v3 query with two)
    let record = [4, 0, 0, 2, 224, 1, 1, 1, 10, 0, 0, 9, 10, 0, 0, 8];
    let report = [&[0x22, 0, 0, 0, 0, 0, 0, 1], &record[..]].concat();
    let query = [
        0x11, 5, 0, 0, 224, 1, 1, 1, 2, 5, 0, 2, 10, 0, 0, 9, 10, 0, 0, 8,
    ];
    let old = [0x16, 0, 0, 0, 224, 1, 1, 1];
    let mut frames = Vec::new();
    let (mut short, mut malformed) = (Vec::new(), Vec::new());
    for message in [&report[..], &query, &old, &[0x77, 0]] {
        frames.push(igmp(message, message.len(), ALL));
        for length in 1..message.len() {
            frames.push(igmp(message, length, ALL));
            short.push(frames.len().to_string());
            // A query of eight to eleven bytes is one of version 2.
            let whole = message[0] == 0x11 && (8..12).contains(&length);
            frames.push(igmp(&message[..length], length, ALL));
            if !whole {
                malformed.push(frames.len().to_string());
            }
        }
    }
    for release in ["4.0", "4.6"] {
        for (name, want) in [("_ws.short", &short), ("_ws.malformed", &malformed)] {
            let args = ["-Y", name, "-T", "fields", "-e", "frame.number"];
            assert_eq!(&run(&frames, release, &args), want, "{release} {name}");
        }
    }
}

/// A message of version 0 has 20 bytes. One of eight that is cut is short all the same, as long as
/// the field that is not there is one of those eight bytes.
#[test]
fn the_first_field_that_is_not_there_decides() {
    let message = [5, 0, 0, 0, 1, 2, 3, 4, 5, 6];
    let mut frames: Vec<_> = (1..=8).map(|n| igmp(&message[..8], n, ALL)).collect();
    frames.push(igmp(&message, 8, ALL));
    let numbers = |name| {
        let args = ["-Y", name, "-T", "fields", "-e", "frame.number"];
        run(&frames, "4.6", &args).join(" ")
    };
    assert_eq!(numbers("_ws.short"), "1 2 3 4 5 6 7");
    assert_eq!(numbers("_ws.malformed"), "8 9");
}

#[test]
fn igmp_is_read_behind_ipv6_too() {
    let mut frame = ETHERNET.to_vec();
    frame.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0, 0, 8, 2, 1]);
    frame.extend_from_slice(&[0xfe; 32]);
    frame.extend_from_slice(&[0x16, 0, 0, 0, 224, 1, 1, 1]);
    let length = frame.len();
    assert_eq!(
        run(&[(frame, length)], "4.6", &FIELDS),
        ["0x16|2|224.1.1.1"]
    );
}
