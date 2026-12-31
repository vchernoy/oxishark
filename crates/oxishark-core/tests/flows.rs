//! TCP conversations on hand-built segments: stream numbering, relative numbers, the analysis
//! flags and the bounds of the table. The oracle (`make oracle`, `--mode flows`) checks the same
//! rules against real tshark on large generated captures.

use oxishark_core::dissect::FieldPlan;
use oxishark_core::{Compat, Fields, Flows, Frame, Limits, Prefs};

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

    /// With a window scale option.
    fn shift(mut self, shift: u8) -> Self {
        self.options = vec![3, 3, shift, 1];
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
    let frames: Vec<_> = segs.iter().map(|(t, s)| (*t, s.bytes())).collect();
    run_frames(Flows::new(prefs, Limits::default()), compat, &frames, names)
}

fn run_frames(
    mut flows: Flows,
    compat: Compat,
    frames: &[(u64, Vec<u8>)],
    names: &[&str],
) -> Vec<Vec<String>> {
    frames
        .iter()
        .enumerate()
        .map(|(i, (t, data))| {
            let fr = Frame {
                number: i as u64 + 1,
                ts_sec: 1000 + t / 1000,
                ts_nsec: u32::try_from(t % 1000).unwrap_or(0) * 1_000_000,
                orig_len: data.len() as u32,
                linktype: 1,
                data,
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

/// The windows of `segs`, each sent as 1000.
fn windows(compat: Compat, segs: Vec<Seg>) -> Vec<String> {
    let segs: Vec<_> = segs.into_iter().map(|s| (0, s)).collect();
    let rows = run(Prefs::default(), compat, &segs, &["tcp.window_size"]);
    rows.into_iter().flatten().collect()
}

#[test]
fn the_window_is_scaled_behind_a_handshake_that_offers_it_on_both_sides() {
    let syn = || Seg::new(C, S, 100, 0, SYN, 0);
    let syn_ack = || Seg::new(S, C, 500, 101, SYN | ACK, 0);
    let c = || Seg::new(C, S, 101, 501, ACK, 0);
    let s = || Seg::new(S, C, 501, 101, ACK, 0);
    for compat in [Compat::V42, Compat::V44, Compat::V46] {
        let both = vec![syn().shift(3), syn_ack().shift(7), c(), s()];
        assert_eq!(windows(compat, both), ["1000", "1000", "8000", "128000"]);
        for one in [
            vec![syn().shift(3), syn_ack(), c(), s()],
            vec![syn(), syn_ack().shift(7), c(), s()],
        ] {
            assert_eq!(windows(compat, one), ["1000"; 4]);
        }
        // RFC 7323: a shift above 14 counts as 14.
        let far = vec![syn().shift(15), syn_ack().shift(0), c(), s()];
        assert_eq!(windows(compat, far), ["1000", "1000", "16384000", "1000"]);
        // Half of the handshake is missing: only the side that is known is scaled.
        let half = vec![syn_ack().shift(7), c(), s()];
        assert_eq!(windows(compat, half), ["1000", "1000", "128000"]);
        // Anywhere else the option counts from the next segment of its direction on.
        let late = vec![c().shift(2), s(), c().shift(3), c()];
        assert_eq!(windows(compat, late), ["1000", "1000", "4000", "8000"]);
    }
}

#[test]
fn a_segment_of_unknown_length_shows_the_window_as_sent_up_to_4_4() {
    let mut segs = handshake();
    segs[0].1 = Seg::new(C, S, 100, 0, SYN, 0).shift(3);
    segs[1].1 = Seg::new(S, C, 500, 101, SYN | ACK, 0).shift(7);
    let mut frames: Vec<_> = segs.iter().map(|(t, s)| (*t, s.bytes())).collect();
    let whole = frames[2].clone();
    // A header of 36 bytes in a datagram that ends behind 20 of them.
    frames[2].1[14 + 20 + 12] = 9 << 4;
    frames.push(whole);
    for (compat, window) in [
        (Compat::V42, "1000"),
        (Compat::V44, "1000"),
        (Compat::V46Early, "8000"),
        (Compat::V46, "8000"),
    ] {
        let flows = Flows::new(Prefs::default(), Limits::default());
        let rows = run_frames(flows, compat, &frames, &["tcp.window_size", "tcp.nxtseq"]);
        assert_eq!(rows[2], [window, ""], "{compat:?}");
        assert_eq!(rows[3], ["8000", "1"], "{compat:?}");
    }
}

/// A SYN without the option turns the scaling off, unless its options throw before the end: a note
/// about bytes that are not there does so before 4.6.10.
#[test]
fn a_note_over_missing_options_ends_the_segment_before_4_6_10() {
    let syn = Seg::new(C, S, 100, 0, SYN, 0).shift(3).bytes();
    let ack = Seg::new(C, S, 101, 501, ACK, 0).bytes();
    for options in [[0x47, 69, 1, 1], [0, 1, 1, 1]] {
        let mut answer = Seg::new(S, C, 500, 101, SYN | ACK, 0);
        answer.options = options.to_vec();
        let mut answer = answer.bytes();
        answer[14 + 20 + 12] = 15 << 4;
        let frames = [(0, syn.clone()), (1, answer), (2, ack.clone())];
        for (compat, window) in [
            (Compat::V42, "8000"),
            (Compat::V44, "8000"),
            (Compat::V46Early, "8000"),
            (Compat::V46, "1000"),
        ] {
            let flows = Flows::new(Prefs::default(), Limits::default());
            let rows = run_frames(flows, compat, &frames, &["tcp.window_size"]);
            assert_eq!(rows[2], [window], "{options:?} {compat:?}");
        }
    }
}

/// Puts the IPv4 packet of `frame` into an ICMP error from 10.0.0.2 to 10.0.0.1.
fn quoted(frame: &[u8]) -> Vec<u8> {
    let (ethernet, packet) = frame.split_at(14);
    let mut error = ethernet.to_vec();
    let total = (28 + packet.len()) as u8;
    error.extend([0x45, 0, 0, total, 0, 1, 0, 0, 64, 1, 0, 0]);
    error.extend([10, 0, 0, 2, 10, 0, 0, 1, 3, 1, 0, 0, 0, 0, 0, 0]);
    error.extend(packet);
    error
}

#[test]
fn a_short_option_ends_a_segment_but_not_a_quoted_header() {
    let names = ["tcp.options.wscale.shift", "tcp.window_size"];
    for compat in [Compat::V42, Compat::V44, Compat::V46] {
        for short in [vec![30, 2], vec![5, 3, 0], vec![5, 4, 0, 0]] {
            let mut first = Seg::new(C, S, 100, 0, ACK, 0);
            first.options = [short, vec![3, 3, 5, 1, 1, 1]].concat();
            first.options.truncate(8);
            let first = first.bytes();
            let next = Seg::new(C, S, 100, 0, ACK, 0).bytes();
            for (frame, shift, window) in [(quoted(&first), "5", "32000"), (first, "", "1000")] {
                let flows = Flows::new(Prefs::default(), Limits::default());
                let frames = [(0, frame), (1, next.clone())];
                let rows = run_frames(flows, compat, &frames, &names);
                assert_eq!(rows[0], [shift, "1000"]);
                assert_eq!(rows[1], ["", window]);
            }
        }
    }
}

#[test]
fn the_times_count_from_the_first_and_the_previous_segment_of_the_conversation() {
    let mut segs = handshake();
    segs.push((5, Seg::new((1, 40001), S, 1, 0, SYN, 0))); // another conversation
    segs.push((15, Seg::new(S, C, 501, 101, ACK, 0))); // back in time
    segs.push((2015, Seg::new(S, C, 501, 101, ACK, 0)));
    segs.push((2020, Seg::new(C, S, 9000, 0, SYN, 0))); // a new one on the same ports
    segs.push((2021, Seg::new(S, C, 501, 9001, ACK, 0)));
    let names = ["tcp.stream", "tcp.time_relative", "tcp.time_delta"];
    for compat in [Compat::V42, Compat::V46] {
        let rows = run(Prefs::default(), compat, &segs, &names);
        assert_eq!(rows[0], ["0", "0.000000000", "0.000000000"]);
        assert_eq!(rows[1], ["0", "0.010000000", "0.010000000"]);
        assert_eq!(rows[2], ["0", "0.020000000", "0.010000000"]);
        assert_eq!(rows[3], ["1", "0.000000000", "0.000000000"]);
        assert_eq!(rows[4], ["0", "0.015000000", "-0.005000000"]);
        assert_eq!(rows[5], ["0", "2.015000000", "2.000000000"]);
        assert_eq!(rows[6], ["2", "0.000000000", "0.000000000"]);
        assert_eq!(rows[7], ["2", "0.001000000", "0.001000000"]);
    }
}

#[test]
fn a_segment_without_times_moves_the_clock_of_its_conversation() {
    let ack = |cut: usize, words: u8| {
        let mut data = Seg::new(C, S, 101, 501, ACK, 0).bytes();
        data[14 + 20 + 12] = words << 4;
        data.truncate(14 + 20 + cut);
        data
    };
    let names = ["tcp.window_size", "tcp.time_relative", "tcp.time_delta"];
    let none = ["", "", ""];
    // A header length below 20, a header cut behind the window, one cut in front of it.
    for (compat, first, shown, started) in [
        (Compat::V42, ack(20, 4), none, true),
        (Compat::V46, ack(20, 4), none, true),
        (Compat::V42, ack(16, 5), ["1000", "", ""], true),
        (Compat::V46, ack(19, 5), ["1000", "", ""], true),
        (Compat::V42, ack(14, 5), none, false),
        (Compat::V46, ack(14, 5), none, true),
    ] {
        let flows = Flows::new(Prefs::default(), Limits::default());
        let frames = [(10, first), (17, ack(20, 5))];
        let rows = run_frames(flows, compat, &frames, &names);
        assert_eq!(rows[0], shown);
        let since = if started {
            "0.007000000"
        } else {
            "0.000000000"
        };
        assert_eq!(rows[1], ["1000", since, since]);
    }
}

#[test]
fn a_header_quoted_in_an_icmp_error_has_a_window_and_times() {
    let mut segs = handshake();
    segs[0].1 = Seg::new(C, S, 100, 0, SYN, 0).shift(3);
    segs[1].1 = Seg::new(S, C, 500, 101, SYN | ACK, 0).shift(7);
    let mut frames: Vec<_> = segs.iter().map(|(t, s)| (*t, s.bytes())).collect();
    frames.push((25, quoted(&frames[2].1)));
    frames.push((29, frames[2].1.clone()));
    let names = ["tcp.window_size", "tcp.time_relative", "tcp.time_delta"];
    for (compat, window) in [(Compat::V42, "1000"), (Compat::V46, "8000")] {
        let flows = Flows::new(Prefs::default(), Limits::default());
        let rows = run_frames(flows, compat, &frames, &names);
        assert_eq!(rows[3], [window, "0.025000000", "0.005000000"]);
        assert_eq!(rows[4], ["8000", "0.029000000", "0.004000000"]);
    }
}

/// Statistics and the summary of a frame read any field but these, and each is a text per segment.
#[test]
fn the_window_and_the_times_are_only_rendered_for_a_reader() {
    let data = Seg::new(C, S, 1, 1, ACK, 0).bytes();
    let frame = Frame {
        number: 1,
        ts_sec: 1,
        ts_nsec: 0,
        orig_len: data.len() as u32,
        linktype: 1,
        data: &data,
    };
    let names = ["tcp.window_size", "tcp.time_relative", "tcp.time_delta"];
    let shown = |plan: FieldPlan, taps: bool| {
        let mut f = Fields::default();
        plan.extract(&frame, Compat::V46, &mut f, taps);
        let mut flows = Flows::new(Prefs::default(), Limits::default());
        let note = flows.annotate(&frame, &f);
        note.expect("a TCP segment").apply(&mut f);
        assert!(f.get("tcp.window_size_value").is_some());
        names.map(|n| f.get(n).is_some())
    };
    let reader = |name: &'static str| FieldPlan::new([name].into_iter());
    let bare = FieldPlan::with_protocols([].into_iter(), ["tcp"].into_iter());
    for taps in [false, true] {
        assert_eq!(shown(FieldPlan::default(), taps), [true; 3]);
        assert_eq!(shown(FieldPlan::for_summary(), taps), [false; 3]);
        let unread = FieldPlan::all_but_unread([FieldPlan::for_summary(), reader("tcp.len")]);
        assert_eq!(shown(unread, taps), [false; 3]);
        for asks in names.map(reader).into_iter().chain([bare.clone()]) {
            let plan = FieldPlan::all_but_unread([reader("tcp.len"), asks]);
            assert_eq!(shown(plan, taps), [true; 3]);
        }
    }
}

#[test]
fn a_forgotten_conversation_starts_a_new_clock_and_loses_the_scale() {
    let limits = Limits {
        max_flows: 1,
        ..Limits::default()
    };
    let ack = || Seg::new(C, S, 101, 501, ACK, 0).bytes();
    let frames = [
        (0, Seg::new(C, S, 100, 0, SYN, 0).shift(3).bytes()),
        (1, ack()),
        (2, Seg::new((1, 40001), S, 1, 0, SYN, 0).bytes()),
        (9, ack()),
        (10, ack()),
    ];
    let names = ["tcp.window_size", "tcp.time_relative", "tcp.time_delta"];
    let run = |limits| {
        let flows = Flows::new(Prefs::default(), limits);
        run_frames(flows, Compat::V46, &frames, &names)
    };
    let (kept, forgotten) = (run(Limits::default()), run(limits));
    assert_eq!(kept[1], ["8000", "0.001000000", "0.001000000"]);
    assert_eq!(kept[3], ["8000", "0.009000000", "0.008000000"]);
    assert_eq!(forgotten[1], kept[1]);
    assert_eq!(forgotten[3], ["1000", "0.000000000", "0.000000000"]);
    assert_eq!(forgotten[4], ["1000", "0.001000000", "0.001000000"]);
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

/// A datagram from port 50000 of 10.0.0.1 to port 1900 of 10.0.0.2, or back.
fn to_1900(back: bool, payload: &[u8]) -> Vec<u8> {
    let len = (8 + payload.len()) as u16;
    let mut ends = [([10, 0, 0, 1], 50000u16), ([10, 0, 0, 2], 1900)];
    if back {
        ends.reverse();
    }
    let mut p = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0];
    p.extend((20 + len).to_be_bytes());
    p.extend([0, 1, 0, 0, 64, 17, 0, 0]);
    p.extend(ends.iter().flat_map(|(address, _)| *address));
    p.extend(ends.iter().flat_map(|(_, port)| port.to_be_bytes()));
    p.extend(len.to_be_bytes());
    p.extend([0, 0]);
    p.extend(payload);
    p
}

/// For each frame: `S` for `ssdp`, `M` for `_ws.malformed`, `s` for `_ws.short`. A frame can be cut
/// to so many bytes of its payload.
fn ssdp_marks(compat: Compat, frames: &[(Vec<u8>, Option<usize>)]) -> Vec<String> {
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    let mut number = 0;
    let mut marks = |(data, cut): &(Vec<u8>, Option<usize>)| {
        number += 1;
        let fr = Frame {
            number,
            ts_sec: number,
            ts_nsec: 0,
            orig_len: data.len() as u32,
            linktype: 1,
            data: cut.and_then(|n| data.get(..42 + n)).unwrap_or(data),
        };
        let fields = flows.dissect(&fr, compat);
        let all = [("ssdp", 'S'), ("_ws.malformed", 'M'), ("_ws.short", 's')];
        // (a thrown exception is in the chain, an expert item is not)
        let shown = |(name, _): &&(&str, char)| {
            fields.chain().contains(name) || *name != "ssdp" && fields.fieldless_protocol(name)
        };
        all.iter().filter(shown).map(|(_, mark)| mark).collect()
    };
    frames.iter().map(&mut marks).collect()
}

const SSDP_RELEASES: [Compat; 5] = [
    Compat::V40,
    Compat::V42,
    Compat::V44,
    Compat::V46Early,
    Compat::V46,
];

#[test]
fn data_behind_an_ssdp_message_is_ssdp_in_both_directions() {
    let search = b"M-SEARCH * HTTP/1.1\r\nHost: a\r\n\r\n";
    let frames = [
        (to_1900(false, b"hello"), None),
        (to_1900(false, search), None),
        (to_1900(false, b"hello"), None),
        (to_1900(true, b"\r\nhello"), None),
        (to_1900(false, b"\r\n\x01hello"), None),
        (to_1900(false, b""), None),
        (quoted(&to_1900(false, b"\r\nhello")), None),
        // The capture ends in it.
        (to_1900(false, b"hello"), Some(0)),
        (to_1900(false, b"hello"), Some(1)),
        (to_1900(false, b"hello"), Some(2)),
        (to_1900(false, b"\r\nhello"), Some(2)),
        (to_1900(false, b"\r\nhello, somebody out there"), Some(3)),
        (to_1900(false, b"\r\nhello"), Some(3)),
        (
            to_1900(false, b"\r\n\x01hello, somebody out there"),
            Some(3),
        ),
    ];
    let want = [
        "", "S", "S", "SM", "S", "", "SM", "s", "s", "S", "s", "SMs", "SM", "S",
    ];
    for compat in SSDP_RELEASES {
        assert_eq!(ssdp_marks(compat, &frames), want, "{compat:?}");
    }
}

#[test]
fn some_messages_make_no_conversation_ssdp() {
    use Compat::{V40, V46};
    for (first, before, after) in [
        (&b"GET / HTTP/1.1\r\n\r\n"[..], "S", "S"),
        (b"M-POST / HTTP/1.1\r\n\r\n", "S", "S"),
        (b"NOTIFY * HTTP/1.1\r\n\r\n", "S", ""),
        (b"M-NOTIFY * HTTP/1.1\r\n\r\n", "S", ""),
        (b"SUBSCRIBE * HTTP/1.1\r\n\r\n", "S", ""),
        (b"HTTP/1.1 200 OK\r\n\r\n", "", "S"),
        (b"HTTP/strange\r\n\r\n", "", "S"),
        (b"ICY 200 OK\r\n\r\n", "", "S"),
        (b"Host: a\r\n\r\n", "", ""),
    ] {
        for (compat, later) in [(V40, before), (V46, after)] {
            // (also when an ICMP error quotes the message)
            for start in [to_1900(true, first), quoted(&to_1900(true, first))] {
                let frames = [(start, None), (to_1900(false, b"hello"), None)];
                let what = String::from_utf8_lossy(first);
                assert_eq!(
                    ssdp_marks(compat, &frames),
                    ["S", later],
                    "{what} {compat:?}"
                );
            }
        }
    }
}

#[test]
fn a_line_with_a_colon_is_a_header_to_4_0() {
    for (line, later) in [
        (&b"Host: a"[..], "S"),
        (b"a b: c", ""),
        (b":", ""),
        (b"\x01: a", ""),
    ] {
        let frames = [(to_1900(false, line), None)];
        let early = if line.first() == Some(&1) { "" } else { "S" };
        assert_eq!(ssdp_marks(Compat::V40, &frames), [early]);
        assert_eq!(ssdp_marks(Compat::V46, &frames), [later]);
    }
}
