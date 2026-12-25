//! TCP conversations on hand-built segments: stream numbering, relative numbers, the analysis
//! flags and the bounds of the table. The oracle (`make oracle`, `--mode flows`) checks the same
//! rules against real tshark on large generated captures.

use oxishark_core::{Compat, Flows, Frame, Limits, Prefs};

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const PSH: u8 = 0x08;
const FIN: u8 = 0x01;

/// Times below are in milliseconds.
/// A TCP segment between 10.0.0.`a` and 10.0.0.`b` inside Ethernet and IPv4.
struct Seg {
    from: (u8, u16),
    to: (u8, u16),
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    data: usize,
    options: Vec<u8>,
}

impl Seg {
    fn new(from: (u8, u16), to: (u8, u16), seq: u32, ack: u32, flags: u8, data: usize) -> Self {
        Self {
            from,
            to,
            seq,
            ack,
            flags,
            window: 1000,
            data,
            options: Vec::new(),
        }
    }

    fn window(mut self, w: u16) -> Self {
        self.window = w;
        self
    }

    fn bytes(&self) -> Vec<u8> {
        let hl = 20 + self.options.len();
        let mut tcp = Vec::new();
        tcp.extend(self.from.1.to_be_bytes());
        tcp.extend(self.to.1.to_be_bytes());
        tcp.extend(self.seq.to_be_bytes());
        tcp.extend(self.ack.to_be_bytes());
        tcp.push(((hl / 4) as u8) << 4);
        tcp.push(self.flags);
        tcp.extend(self.window.to_be_bytes());
        tcp.extend([0, 0, 0, 0]);
        tcp.extend(&self.options);
        // (not text on the port of TLS, which it leaves alone)
        let fill = if self.from.1 == 443 { 0xaa } else { 0x41 };
        tcp.extend(std::iter::repeat_n(fill, self.data));
        let total = ((20 + tcp.len()) as u16).to_be_bytes();
        let mut p = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];
        p.extend([0x45, 0, total[0], total[1], 0, 1, 0, 0, 64, 6, 0, 0]);
        p.extend([10, 0, 0, self.from.0, 10, 0, 0, self.to.0]);
        p.extend(tcp);
        p
    }
}

const C: (u8, u16) = (1, 40000);
const S: (u8, u16) = (2, 5001);

/// The values of `names` for each segment, "" where the field is absent.
fn run(prefs: Prefs, compat: Compat, segs: &[(u64, Seg)], names: &[&str]) -> Vec<Vec<String>> {
    let mut flows = Flows::new(prefs, Limits::default());
    segs.iter()
        .enumerate()
        .map(|(i, (t, s))| {
            let data = s.bytes();
            let fr = Frame {
                number: i as u64 + 1,
                ts_sec: 1000 + t / 1000,
                ts_nsec: u32::try_from(t % 1000).unwrap_or(0) * 1_000_000,
                orig_len: data.len() as u32,
                linktype: 1,
                data: &data,
            };
            let f = flows.dissect(&fr, compat);
            names
                .iter()
                .map(|n| f.get_all(n).collect::<Vec<_>>().join("|"))
                .collect()
        })
        .collect()
}

fn handshake() -> Vec<(u64, Seg)> {
    vec![
        (0, Seg::new(C, S, 100, 0, SYN, 0)),
        (10, Seg::new(S, C, 500, 101, SYN | ACK, 0)),
        (20, Seg::new(C, S, 101, 501, ACK, 0)),
    ]
}

#[test]
fn streams_are_numbered_in_order_of_first_sight_in_both_directions() {
    let segs = vec![
        (0, Seg::new(C, S, 1, 0, SYN, 0)),
        (100, Seg::new((1, 40001), S, 1, 0, SYN, 0)),
        (200, Seg::new(S, C, 9, 2, SYN | ACK, 0)),
        (300, Seg::new((3, 4000), (4, 80), 1, 1, ACK, 0)),
    ];
    let r = run(Prefs::default(), Compat::V42, &segs, &["tcp.stream"]);
    let got: Vec<&str> = r.iter().map(|v| v[0].as_str()).collect();
    assert_eq!(got, ["0", "1", "0", "2"]);
}

#[test]
fn sequence_numbers_are_relative_to_the_syn() {
    let mut segs = handshake();
    segs.push((30, Seg::new(C, S, 101, 501, PSH | ACK, 50)));
    segs.push((40, Seg::new(S, C, 501, 151, ACK, 0)));
    let names = ["tcp.seq", "tcp.ack", "tcp.nxtseq"];
    let r = run(Prefs::default(), Compat::V46, &segs, &names);
    assert_eq!(r[0], ["0", "0", "1"]);
    assert_eq!(r[1], ["0", "1", "1"]);
    assert_eq!(r[3], ["1", "1", "51"]);
    assert_eq!(r[4], ["1", "51", "1"]);
}

#[test]
fn relative_numbers_can_be_turned_off() {
    let mut segs = handshake();
    segs.push((30, Seg::new(C, S, 101, 501, PSH | ACK, 50)));
    let prefs = Prefs {
        relative: false,
        ..Prefs::default()
    };
    let r = run(
        prefs,
        Compat::V46,
        &segs,
        &["tcp.seq", "tcp.ack", "tcp.nxtseq"],
    );
    assert_eq!(r[3], ["101", "501", "151"]);
}

#[test]
fn analysis_off_means_no_analysis_fields_and_raw_numbers() {
    let mut segs = handshake();
    segs.push((30, Seg::new(C, S, 101, 501, PSH | ACK, 50)));
    segs.push((40, Seg::new(C, S, 101, 501, PSH | ACK, 50)));
    let prefs = Prefs {
        analyze: false,
        ..Prefs::default()
    };
    let r = run(
        prefs,
        Compat::V46,
        &segs,
        &["tcp.seq", "tcp.analysis.retransmission", "tcp.stream"],
    );
    assert_eq!(r[4], ["101", "", "0"]);
}

#[test]
fn retransmission_and_the_unacked_data_it_repeats() {
    let mut segs = handshake();
    segs.push((30, Seg::new(C, S, 101, 501, PSH | ACK, 100)));
    segs.push((300, Seg::new(C, S, 101, 501, PSH | ACK, 100)));
    let names = [
        "tcp.analysis.retransmission",
        "tcp.analysis.rto",
        "tcp.analysis.rto_frame",
    ];
    for compat in [Compat::V42, Compat::V46] {
        let r = run(Prefs::default(), compat, &segs, &names);
        assert_eq!(r[3], ["", "", ""], "{compat:?}");
        assert_eq!(r[4], ["1", "0.270000000", "4"], "{compat:?}");
    }
}

/// 4.6 keeps a fast retransmission of data in front of what was read before from its dissector, here
/// TLS (one that completes a message is read, see `tcp_loss.rs`).
#[test]
fn a_fast_retransmission_that_joins_nothing_is_not_dissected() {
    let server = (2, 443);
    let segs = vec![
        (0, Seg::new(C, server, 100, 0, SYN, 0)),
        (10, Seg::new(server, C, 500, 101, SYN | ACK, 0)),
        (20, Seg::new(C, server, 101, 501, ACK, 0)),
        (30, Seg::new(server, C, 501, 101, PSH | ACK, 100)),
        (31, Seg::new(server, C, 701, 101, PSH | ACK, 100)),
        (32, Seg::new(C, server, 101, 601, ACK, 0)),
        (33, Seg::new(C, server, 101, 601, ACK, 0)),
        (34, Seg::new(C, server, 101, 601, ACK, 0)),
        (40, Seg::new(server, C, 601, 101, PSH | ACK, 100)),
    ];
    let names = ["tcp.analysis.fast_retransmission", "tls.stream"];
    let r = run(Prefs::default(), Compat::V46, &segs, &names);
    assert_eq!(r[3], ["", "0"]);
    assert_eq!(r[8], ["1", ""]);
}

#[test]
fn a_hole_is_a_lost_segment_and_the_ack_of_it_an_ack_lost_segment() {
    let mut segs = handshake();
    segs.push((30, Seg::new(C, S, 101, 501, PSH | ACK, 100)));
    // 201..301 never shows up
    segs.push((40, Seg::new(C, S, 301, 501, PSH | ACK, 100)));
    segs.push((50, Seg::new(S, C, 501, 401, ACK, 0)));
    // the server acknowledges bytes the client was never seen to send
    segs.push((60, Seg::new(S, C, 501, 901, ACK, 0)));
    let names = ["tcp.analysis.lost_segment", "tcp.analysis.ack_lost_segment"];
    let r = run(Prefs::default(), Compat::V42, &segs, &names);
    assert_eq!(r[4], ["1", ""]);
    assert_eq!(r[6], ["", "1"]);
}

#[test]
fn duplicate_acks_are_counted_and_point_at_the_first_ack() {
    let mut segs = handshake();
    segs.push((30, Seg::new(C, S, 101, 501, PSH | ACK, 100)));
    segs.push((40, Seg::new(S, C, 501, 201, ACK, 0)));
    segs.push((50, Seg::new(S, C, 501, 201, ACK, 0)));
    segs.push((60, Seg::new(S, C, 501, 201, ACK, 0)));
    let names = [
        "tcp.analysis.duplicate_ack_num",
        "tcp.analysis.duplicate_ack_frame",
        "tcp.analysis.acks_frame",
    ];
    let r = run(Prefs::default(), Compat::V46, &segs, &names);
    assert_eq!(r[4][2], "4");
    assert_eq!(r[5][..2], ["1", "5"]);
    assert_eq!(r[6][..2], ["2", "5"]);
}

#[test]
fn keep_alive_zero_window_and_window_update() {
    let mut segs = handshake();
    segs.push((30, Seg::new(C, S, 101, 501, PSH | ACK, 100)));
    segs.push((40, Seg::new(S, C, 501, 201, ACK, 0).window(0)));
    segs.push((50, Seg::new(S, C, 501, 201, ACK, 0).window(4000)));
    // one byte below the next sequence number
    segs.push((9000, Seg::new(C, S, 200, 501, ACK, 0)));
    let names = [
        "tcp.analysis.zero_window",
        "tcp.analysis.window_update",
        "tcp.analysis.keep_alive",
    ];
    let r = run(Prefs::default(), Compat::V42, &segs, &names);
    assert_eq!(r[4][0], "1");
    assert_eq!(r[5][1], "1");
    assert_eq!(r[6][2], "1");
}

#[test]
fn a_new_isn_on_the_same_ports_starts_a_new_stream() {
    let mut segs = handshake();
    segs.push((5000, Seg::new(C, S, 7000, 0, SYN, 0)));
    segs.push((5100, Seg::new(S, C, 9000, 7001, SYN | ACK, 0)));
    let names = ["tcp.stream", "tcp.analysis.reused_ports", "tcp.seq"];
    let r = run(Prefs::default(), Compat::V46, &segs, &names);
    assert_eq!(r[2][0], "0");
    assert_eq!(r[3], ["1", "1", "0"]);
    assert_eq!(r[4][0], "1");
}

#[test]
fn a_retransmitted_syn_stays_in_its_stream() {
    let segs = vec![
        (0, Seg::new(C, S, 100, 0, SYN, 0)),
        (1000, Seg::new(C, S, 100, 0, SYN, 0)),
    ];
    let r = run(
        Prefs::default(),
        Compat::V46,
        &segs,
        &["tcp.stream", "tcp.analysis.retransmission"],
    );
    assert_eq!(r[1], ["0", "1"]);
}

#[test]
fn partial_acks_exist_only_in_4_6() {
    let mut segs = handshake();
    segs.push((30, Seg::new(C, S, 101, 501, PSH | ACK, 100)));
    segs.push((40, Seg::new(S, C, 501, 151, ACK, 0)));
    let names = ["tcp.analysis.acks_frame", "tcp.analysis.partial_ack"];
    assert_eq!(
        run(Prefs::default(), Compat::V42, &segs, &names)[4],
        ["", ""]
    );
    assert_eq!(
        run(Prefs::default(), Compat::V46, &segs, &names)[4],
        ["4", "1"]
    );
}

#[test]
fn bytes_in_flight_and_push_bytes_are_reported_for_data() {
    let mut segs = handshake();
    segs.push((30, Seg::new(C, S, 101, 501, ACK, 100)));
    segs.push((40, Seg::new(C, S, 201, 501, PSH | ACK, 100)));
    let names = [
        "tcp.analysis.bytes_in_flight",
        "tcp.analysis.push_bytes_sent",
    ];
    let r = run(Prefs::default(), Compat::V42, &segs, &names);
    assert_eq!(r[3], ["100", "100"]);
    assert_eq!(r[4], ["200", "200"]);
}

#[test]
fn a_fin_is_one_byte_of_sequence_space() {
    let mut segs = handshake();
    segs.push((30, Seg::new(C, S, 101, 501, FIN | ACK, 0)));
    let r = run(
        Prefs::default(),
        Compat::V46,
        &segs,
        &["tcp.seq", "tcp.nxtseq"],
    );
    assert_eq!(r[3], ["1", "2"]);
}

#[test]
fn the_table_stays_within_its_limits() {
    let limits = Limits {
        max_flows: 8,
        max_segments: 50,
        ..Limits::default()
    };
    let mut flows = Flows::new(Prefs::default(), limits);
    for i in 0..500u16 {
        let data = Seg::new((1, 1000 + i), S, 1, 0, SYN | PSH, 5).bytes();
        let fr = Frame {
            number: u64::from(i) + 1,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: data.len() as u32,
            linktype: 1,
            data: &data,
        };
        let f = flows.dissect(&fr, Compat::V46);
        // Streams keep counting up even though old conversations were dropped.
        assert_eq!(f.get("tcp.stream"), Some(i.to_string().as_str()));
    }
    assert!(flows.len() <= 8, "{} conversations kept", flows.len());
    assert!(flows.segments() <= 50);
    assert!(flows.evicted() > 400);
}

#[test]
fn unacked_segments_of_one_flow_are_bounded_too() {
    let limits = Limits {
        max_flows: 100,
        max_segments: 20,
        ..Limits::default()
    };
    let mut flows = Flows::new(Prefs::default(), limits);
    for i in 0..200u32 {
        let data = Seg::new(C, S, 1 + i * 10, 0, ACK, 10).bytes();
        let fr = Frame {
            number: u64::from(i) + 1,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: data.len() as u32,
            linktype: 1,
            data: &data,
        };
        flows.dissect(&fr, Compat::V46);
    }
    assert!(flows.segments() <= 20);
}

#[test]
fn ssdp_http2_reserves_one_stream_per_udp_conversation() {
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    let mut number = 0;
    let mut stream = |data: &[u8]| {
        number += 1;
        let fr = Frame {
            number,
            ts_sec: number,
            ts_nsec: 0,
            orig_len: data.len() as u32,
            linktype: 1,
            data,
        };
        flows
            .dissect(&fr, Compat::V44)
            .get("tcp.stream")
            .map(str::to_owned)
    };
    let udp = |port: u16, payload: &[u8]| {
        let len = (8 + payload.len()) as u16;
        let mut p = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0];
        p.extend((20 + len).to_be_bytes());
        p.extend([0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        p.extend(port.to_be_bytes());
        p.extend(1900u16.to_be_bytes());
        p.extend(len.to_be_bytes());
        p.extend([0, 0]);
        p.extend(payload);
        p
    };
    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    assert_eq!(stream(&udp(50000, preface)), None);
    assert_eq!(stream(&udp(50000, preface)), None);
    assert_eq!(stream(&udp(50001, b"PRI * HTTP/2.0\r")), None);
    let tcp = Seg::new((1, 50000), (2, 1900), 1, 0, SYN, 0);
    assert_eq!(stream(&tcp.bytes()).as_deref(), Some("1"));
    assert_eq!(stream(&udp(50002, b"PRI * HTTP/2.0\r\n")), None);
    assert_eq!(
        stream(&Seg::new(C, S, 1, 0, SYN, 0).bytes()).as_deref(),
        Some("3")
    );
}
