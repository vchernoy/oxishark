//! The columns of the packet list as fields (`-e _ws.col.*`): they are those of the list, and the
//! mark `[oxishark]` stands where tshark may have another value. The expected values are those of
//! tshark 4.2.2, 4.4.19 and 4.6.10; `tools/oracle/packet_list.py` compares whole captures.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::{run, run_as};

const MARK: &str = "[oxishark] ";
const NAMES: [&str; 7] = [
    "No.",
    "Time",
    "Source",
    "Destination",
    "Protocol",
    "Length",
    "Info",
];
const CLIENT: [u8; 4] = [10, 0, 0, 1];
const SERVER: [u8; 4] = [10, 0, 0, 2];

/// A capture in the making, with this type of link.
struct Cap(Vec<u8>);

impl Cap {
    fn new(link: u16) -> Self {
        let mut head = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        head.extend([0xff, 0xff, 0, 0]);
        head.extend(u32::from(link).to_le_bytes());
        Self(head)
    }

    /// Adds a packet of which the capture has the first `kept` bytes.
    fn frame(&mut self, data: &[u8], kept: usize) {
        let kept = kept.min(data.len());
        self.0.extend([0; 8]);
        for len in [kept, data.len()] {
            self.0.extend(u32::try_from(len).unwrap().to_le_bytes());
        }
        self.0.extend(&data[..kept]);
    }

    fn ethernet(&mut self, kind: u16, packet: &[u8], kept: usize) {
        let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
        frame.extend(kind.to_be_bytes());
        frame.extend(packet);
        self.frame(&frame, kept);
    }

    /// One TCP segment, whole or in two IP fragments.
    fn tcp(&mut self, [from, to]: [u16; 2], [seq, ack]: [u32; 2], data: &[u8], pieces: bool) {
        let mut segment = [from, to].map(u16::to_be_bytes).concat();
        segment.extend([seq, ack].map(u32::to_be_bytes).concat());
        segment.extend([0x50, 0x18, 0x20, 0, 0, 0, 0, 0]);
        segment.extend(data);
        let ends = if from > to {
            [CLIENT, SERVER]
        } else {
            [SERVER, CLIENT]
        };
        if pieces {
            self.ethernet(0x800, &ip(6, 0x2000, ends, &segment[..24]), usize::MAX);
            self.ethernet(0x800, &ip(6, 3, ends, &segment[24..]), usize::MAX);
        } else {
            self.ethernet(0x800, &ip(6, 0, ends, &segment), usize::MAX);
        }
    }
}

/// An IPv4 packet; `part` is the field of the flags and the offset of a fragment.
fn ip(protocol: u8, part: u16, ends: [[u8; 4]; 2], payload: &[u8]) -> Vec<u8> {
    let len = u16::try_from(20 + payload.len()).unwrap().to_be_bytes();
    let part = part.to_be_bytes();
    let mut packet = vec![0x45, 0, len[0], len[1], 0, 7, part[0], part[1]];
    packet.extend([64, protocol, 0, 0]);
    packet.extend(ends.concat());
    packet.extend(payload);
    packet
}

/// The rows of these columns (named by their titles).
fn rows(release: &str, cap: &[u8], names: &[&str], more: &[&str]) -> Vec<Vec<String>> {
    let names: Vec<_> = names.iter().map(|name| format!("_ws.col.{name}")).collect();
    let mut args = vec!["-r", "-", "-Q", "-T", "fields"];
    args.extend(names.iter().flat_map(|name| ["-e", name]));
    args.extend(more);
    let (code, out, err) = run_as(release, &args, cap);
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let cells = |line: &str| line.split('\t').map(str::to_owned).collect();
    out.lines().map(cells).collect()
}

/// Protocol and Info of every packet.
fn texts(release: &str, cap: &[u8]) -> Vec<[String; 2]> {
    let rows = rows(release, cap, &["Protocol", "Info"], &["-n"]);
    rows.into_iter()
        .map(|row| row.try_into().unwrap())
        .collect()
}

#[test]
fn every_column_is_that_of_the_list() {
    let captures: [&[u8]; 8] = [
        include_bytes!("../../../web/examples/varied.pcap"),
        include_bytes!("../../../web/examples/retransmission.pcap"),
        include_bytes!("../../../web/examples/tls.pcap"),
        include_bytes!("../../../corpus/synthetic/arp_resolution.pcap"),
        include_bytes!("../../../corpus/synthetic/icmp_ping_traceroute.pcap"),
        include_bytes!("../../../corpus/synthetic/ipv6_neighbor_discovery.pcap"),
        include_bytes!("../../../corpus/synthetic/http_reassembly.pcap"),
        include_bytes!("../../../crates/oxiwatch/tests/data/conn_fragments.pcap"),
    ];
    for (i, cap) in captures.iter().enumerate() {
        for release in ["4.0.17", "4.2.2", "4.4.19", "4.6.10"] {
            for time in ["r", "d", "dd", "e", "ad"] {
                let list = ["-nr", "-", "-Q", "-T", "tabs", "-t", time];
                let (code, list, err) = run_as(release, &list, cap);
                assert_eq!((code, err.as_str()), (Some(0), ""));
                // (the list has an arrow between the addresses, and its only mark is at the end)
                let list: Vec<Vec<&str>> = list
                    .lines()
                    .map(|line| {
                        line.split('\t')
                            .map(str::trim)
                            .filter(|c| *c != "→")
                            .collect()
                    })
                    .collect();
                let rows = rows(release, cap, &NAMES, &["-n", "-t", time]);
                assert_eq!(rows.len(), list.len());
                for (row, line) in rows.iter().zip(&list) {
                    let mut row: Vec<_> = row.iter().map(|cell| cell.trim()).collect();
                    row[4] = row[4].trim_start_matches(MARK);
                    assert_eq!(row, *line, "capture {i}, {release}, -t {time}");
                }
            }
        }
    }
}

/// The text of ARP tells of two stations with one address.
#[test]
fn what_arp_told_before_counts() {
    let mut cap = Cap::new(1);
    for station in [1, 2] {
        let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, station];
        arp.extend(CLIENT);
        arp.extend([2, 0, 0, 0, 0, 9, 10, 0, 0, 9]);
        cap.ethernet(0x806, &arp, usize::MAX);
    }
    let text = "Who has 10.0.0.9? Tell 10.0.0.1";
    let twice = format!("{text} (duplicate use of 10.0.0.1 detected!)");
    let want = [text.to_owned(), twice].map(|text| ["ARP".to_owned(), text]);
    assert_eq!(texts("4.6.10", &cap.0), want);
}

#[test]
fn a_protocol_has_a_mark_of_its_own() {
    // A version that does not exist, but the protocol is NTP.
    let mut cap = Cap::new(1);
    let mut datagram = vec![0xc3, 0x50, 0, 123, 0, 56, 0, 0, 0x2b];
    datagram.resize(56, 0);
    let packet = ip(17, 0, [CLIENT, SERVER], &datagram);
    cap.ethernet(0x800, &packet, usize::MAX);
    let [protocol, info] = &texts("4.6.10", &cap.0)[0];
    assert!(
        protocol == "NTP" && info.starts_with(MARK),
        "{protocol} {info}"
    );
    // tshark also names BOOTP and MPTCP, and has other texts for them: a request without options,
    // and a SYN with option 30.
    let mut request = vec![0, 68, 0, 67, 1, 52, 0, 0, 1, 1, 6, 0];
    request.resize(308, 0);
    let mut syn = vec![0xc3, 0x50, 0x1f, 0x90, 0, 0, 0, 1, 0, 0, 0, 0];
    syn.extend([0x80, 2, 0x20, 0, 0, 0, 0, 0, 30, 12, 0, 0x81]);
    syn.extend([1, 2, 3, 4, 5, 6, 7, 8]);
    for (protocol, payload) in [(17, request), (6, syn)] {
        let mut cap = Cap::new(1);
        let packet = ip(protocol, 0, [CLIENT, SERVER], &payload);
        cap.ethernet(0x800, &packet, usize::MAX);
        for release in ["4.2.2", "4.6.10"] {
            let [protocol, info] = &texts(release, &cap.0)[0];
            let marked = [protocol, info].map(|text| text.starts_with(MARK));
            assert_eq!(marked, [true; 2], "{protocol} {info}");
        }
    }
    // A part of a longer message that was sent again: tshark names TCP or the protocol of that.
    let cap = include_bytes!("../../../web/examples/retransmission.pcap");
    assert!(texts("4.6.10", cap)[13][0].starts_with(MARK));
    // Nothing is known of the others but a name, which can have another form (PIMv2), or of data
    // on the port of a protocol that is not read (SNMP).
    let mut cap = Cap::new(1);
    cap.ethernet(
        0x800,
        &ip(103, 0, [CLIENT, SERVER], &[0x20; 40]),
        usize::MAX,
    );
    cap.ethernet(
        0x800,
        &ip(
            17,
            0,
            [CLIENT, SERVER],
            &[0xc3, 0x50, 0, 161, 0, 12, 0, 0, 0x30, 2, 5, 0],
        ),
        usize::MAX,
    );
    for [protocol, info] in texts("4.6.10", &cap.0) {
        assert!(protocol.starts_with(MARK), "{protocol}");
        assert!(info.starts_with(MARK), "{info}");
    }
}

/// Of a segment in IP fragments the data is not followed: what comes later in the conversation is
/// not certain, whatever protocol the segment had, and that of other conversations is.
#[test]
fn a_conversation_with_ip_fragments_is_marked() {
    let get = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n";
    let ask = b"\0\x17\0\x09\x01\0\0\x01\0\0\0\0\0\0\x03www\x01a\0\0\x01\0\x01";
    for (port, data) in [(80, &get[..]), (53, ask), (50200, &[0x99; 40])] {
        let len = u32::try_from(data.len()).unwrap();
        let mut cap = Cap::new(1);
        for (client, pieces) in [(51001, false), (51002, true), (51003, false)] {
            cap.tcp([client, port], [1, 1], data, pieces);
            cap.tcp([port, client], [1, 1 + len], &[], false);
        }
        for release in ["4.2.2", "4.4.19", "4.6.10"] {
            let marked: Vec<_> = texts(release, &cap.0)
                .iter()
                .map(|[_, info]| info.starts_with(MARK))
                .collect();
            // (the first fragment is one of the packets that always have the mark)
            let want = [false, false, true, true, true, false, false];
            assert_eq!(marked, want, "port {port}, {release}");
        }
    }
}

/// 4.6 knows SSH by its first line on every port, also when that comes in parts.
#[test]
fn ssh_on_other_ports_is_marked_from_4_6_on() {
    for (server, first) in [(50300, 21), (50300, 4), (50300, 3), (443, 3)] {
        let line = b"SSH-2.0-OpenSSH_9.6\r\n";
        let mut cap = Cap::new(1);
        let (mut seq, mut count) = (1, 0);
        for part in [&line[..first], &line[first..], &[0x99; 30]] {
            if !part.is_empty() {
                cap.tcp([server, 51000], [seq, 1], part, false);
                seq += u32::try_from(part.len()).unwrap();
                count += 1;
            }
        }
        let marks = |release| {
            let rows = texts(release, &cap.0);
            assert_eq!(rows.len(), count);
            rows.iter().filter(|row| row[1].starts_with(MARK)).count()
        };
        assert_eq!(marks("4.6.10"), count, "{first}");
        // (on the port of TLS the first bytes belong to that)
        if server != 443 {
            assert_eq!(marks("4.4.19"), 0, "{first}");
        }
    }
}

/// `-N t`. 4.2 has the name of a port after a packet whose tree showed it, as in every output but
/// the plain list, and 4.4 lacks it after one with another transport.
#[test]
fn names_of_ports_are_those_of_the_release() {
    let mut cap = Cap::new(1);
    for port in [8080, 6010, 7151] {
        cap.tcp([51000, port], [1, 1], &[], false);
    }
    let info = |release| -> Vec<String> {
        let rows = rows(release, &cap.0, &["Info"], &["-N", "t"]);
        let text = |row: &Vec<String>| row[0].split(" [PSH").next().unwrap().to_owned();
        rows.iter().map(text).collect()
    };
    let numbers = ["51000 → 8080", "51000 → 6010", "51000 → 7151"];
    let marked = format!("{MARK}{}", numbers[0]);
    assert_eq!(info("4.2.2"), [&marked, numbers[1], numbers[2]]);
    let (_, list, _) = run_as("4.2.2", &["-N", "t", "-r", "-"], &cap.0);
    assert!(!list.contains(MARK) && list.contains(numbers[0]), "{list}");
    let names = ["51000 → http-alt(8080)", "51000 → x11(6010)", numbers[2]];
    assert_eq!(info("4.6.10"), names);
    assert_eq!(info("4.6.4"), names);
    let marked = [names[0], names[1]].map(|name| format!("{MARK}{name}"));
    assert_eq!(info("4.4.19"), [&marked[0], &marked[1], numbers[2]]);
}

/// Each address is the innermost that the packet has, and links without addresses say so.
#[test]
fn addresses_of_cut_packets() {
    let ends = |release, cap: &Cap| rows(release, &cap.0, &["Source", "Destination"], &["-n"]);
    let packet = ip(17, 0, [CLIENT, SERVER], &[0; 20]);
    let hardware = ["02:00:00:00:00:01", "02:00:00:00:00:02"];
    let mut cap = Cap::new(1);
    for kept in [34, 32, 28, 11] {
        cap.ethernet(0x800, &packet, kept);
    }
    let want = [
        ["10.0.0.1", "10.0.0.2"],
        ["10.0.0.1", hardware[1]],
        hardware,
        ["", hardware[1]],
    ];
    assert_eq!(ends("4.2.2", &cap), want);
    assert_eq!(ends("4.6.10", &cap), want);
    // The inner header of a tunnel ends behind its source.
    let mut cap = Cap::new(1);
    let inner = ip(17, 0, [[192, 0, 2, 1], [192, 0, 2, 2]], &[0; 20]);
    cap.ethernet(0x800, &ip(4, 0, [CLIENT, SERVER], &inner), 50);
    assert_eq!(ends("4.6.10", &cap), [["192.0.2.1", "10.0.0.2"]]);
    for (link, old, new) in [(101, "N/A", ""), (0, "N/A", "N/A")] {
        let mut cap = Cap::new(link);
        cap.frame(&[0x99; 30], 30);
        assert_eq!(ends("4.2.2", &cap), [[old, old]]);
        assert_eq!(ends("4.6.10", &cap), [[new, new]]);
    }
    // Linux cooked frames have the sender alone; one of four bytes is taken for IPv4.
    let address = [2, 0, 0, 0, 0, 1, 0, 0];
    for (len, sender) in [(6, hardware[0]), (4, "2.0.0.0"), (8, "")] {
        let old = [&[0, 0, 0, 1, 0, len], &address[..], &[0x12, 0x34, 9]].concat();
        let new = [0x12, 0x34, 0, 0, 0, 0, 0, 3, 0, 1, 0, len];
        let new = [&new, &address[..], &[9]].concat();
        for (link, frame) in [(113, old), (276, new)] {
            let mut cap = Cap::new(link);
            cap.frame(&frame, usize::MAX);
            assert_eq!(ends("4.2.2", &cap), [[sender, ""]]);
            assert_eq!(ends("4.6.10", &cap), [[sender, ""]]);
        }
    }
}

#[test]
fn the_columns_are_listed_with_the_fields() {
    for (release, name) in [("4.0.17", "_ws.col.Info"), ("4.6.10", "_ws.col.info")] {
        let (_, all, _) = run_as(release, &["--list-output-fields"], &[]);
        assert!(all.lines().any(|line| line == name), "{release}");
        let (_, report, _) = run_as(release, &["-G", "fields"], &[]);
        assert_eq!(report.contains(&format!("\t{name}\t")), release != "4.0.17");
    }
}

#[test]
fn names_of_hosts_are_refused() {
    let columns = ["-r", "-", "-T", "fields", "-e", "_ws.col.Source"];
    let (code, out, err) = run(&[&columns[..], &["-N", "d"]].concat(), &Cap::new(1).0);
    assert!(code == Some(2) && out.is_empty(), "{err}");
    assert!(err.contains("-H, -N n or -N d"), "{err}");
}
