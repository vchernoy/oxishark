//! Pins what the conversation table says of a TCP segment (`Flows::process`: the handshake, the
//! sequence analysis with its flags, the roles for the reassembly, the bookkeeping and the limits)
//! so that the code can move between modules without changing an answer. Scenarios of segments
//! (in order, repeated, lost, out of order, keep-alives, zero windows, window updates, duplicate
//! ACKs with SACK, handshakes with and without window scaling, FIN and RST, reused ports, times
//! that go back, sequence numbers that wrap, segments cut or quoted in an error) are generated from
//! fixed seeds and fed to a table on every compat level, with every combination of the three
//! `tcp.*` preferences, with the default limits and with limits small enough to evict. What each
//! call returns is hashed; the hashes are compared with `analysis_pin_golden.txt`, which was
//! recorded from the code before it moved. The golden is that of a 64-bit target and of the layout
//! rustc gives the state: `reasm_bytes` and the evictions depend on `size_of::<Pending>()` and on
//! how a `Vec` grows, so the test is built for 64-bit targets only.
//!
//! To record it again (only when the output is meant to change, never in a move): write `got` of
//! `flow_analysis_is_unchanged` to a file for one run, run it twice to see that the bytes are the
//! same, and take the write out; `touch` this file before the next run, as `include_str!` may not
//! see a file that was written in the same second.

use super::*;
use std::fmt::Write as _;

const GOLDEN: &str = include_str!("analysis_pin_golden.txt");
const SEED: u64 = 0xcbf2_9ce4_8422_2325;
const COMPATS: [Compat; 5] = [
    Compat::V40,
    Compat::V42,
    Compat::V44,
    Compat::V46,
    Compat::V46Early,
];

fn fnv(hash: &mut u64, text: &str) {
    for byte in text.bytes().chain([0xff]) {
        *hash = (*hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
}

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[usize::try_from(self.below(of.len() as u64)).unwrap_or(0)]
    }
}

/// One segment as the scenario says it, before it is a `TcpSeg`.
#[derive(Clone)]
struct Event {
    conv: u8,
    dir: usize,
    flags: u16,
    seq: u32,
    ack: u32,
    window: u16,
    seglen: Option<u32>,
    secs: u64,
    nanos: u32,
    wscale: Option<u8>,
    sack: Vec<(u32, u32)>,
    payload: Option<&'static [u8]>,
    odd: u8,
}

const TEXTS: [&[u8]; 5] = [
    b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n",
    b"POST /b HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
    b"\x16\x03\x03\x00\x05hello",
    b"some data that is nothing",
];

/// The state of one side of a scenario's conversation, as the generator sees it.
#[derive(Clone, Default)]
struct Side {
    next: u32,
    acked: u32,
    window: u16,
    sent: Vec<(u32, u32)>,
}

#[allow(clippy::too_many_lines, clippy::needless_range_loop)]
fn scenario(seed: u64) -> Vec<Event> {
    let mut rng = Lcg(seed ^ 0x9e37_79b9_7f4a_7c15);
    let convs = 1 + rng.below(3) as usize;
    let mut sides: Vec<[Side; 2]> = Vec::new();
    for _ in 0..convs {
        let start = rng.pick(&[0u32, 1, 1000, 0xffff_ff00, 0xffff_fffe, 0x7fff_ff00]);
        let other = rng.pick(&[0u32, 5000, 0xffff_fe00, 0x8000_0000]);
        sides.push([
            Side {
                next: start,
                window: 65535,
                ..Side::default()
            },
            Side {
                next: other,
                window: 29200,
                ..Side::default()
            },
        ]);
    }
    let mut out = Vec::new();
    let (mut secs, mut nanos) = (1_700_000_000u64, 0u32);
    let count = 40 + rng.below(140);
    let handshake = rng.below(4) != 0;
    let scale = rng.pick(&[None, Some(0u8), Some(7), Some(14)]);
    let scale2 = rng.pick(&[None, Some(7u8), Some(3)]);
    let mut event = |rng: &mut Lcg, conv: usize, dir: usize, flags: u16, seq: u32, ack: u32| {
        let gap = rng.pick(&[
            0u64,
            0,
            1_000,
            100_000,
            1_000_000,
            19_000_000,
            21_000_000,
            3_000_000,
            50_000_000,
            1_000_000_000,
            2_500_000_000,
        ]);
        nanos += u32::try_from(gap % 1_000_000_000).unwrap_or(0);
        secs += gap / 1_000_000_000;
        if nanos >= 1_000_000_000 {
            nanos -= 1_000_000_000;
            secs += 1;
        }
        // (now and then the capture goes back in time)
        let back = rng.below(40) == 0;
        Event {
            conv: u8::try_from(conv).unwrap_or(0),
            dir,
            flags,
            seq,
            ack,
            window: 0,
            seglen: Some(0),
            secs: if back { secs.saturating_sub(1) } else { secs },
            nanos: if back { 500_000_000 } else { nanos },
            wscale: None,
            sack: Vec::new(),
            payload: None,
            odd: 0,
        }
    };
    if handshake {
        for c in 0..convs {
            let (a, b) = (sides[c][0].next, sides[c][1].next);
            let mut syn = event(&mut rng, c, 0, SYN, a, 0);
            syn.window = 65535;
            syn.wscale = scale;
            out.push(syn);
            let mut synack = event(&mut rng, c, 1, SYN | ACK, b, a.wrapping_add(1));
            synack.window = 29200;
            synack.wscale = scale2;
            out.push(synack);
            let mut ack = event(&mut rng, c, 0, ACK, a.wrapping_add(1), b.wrapping_add(1));
            ack.window = 512;
            out.push(ack);
            sides[c][0].next = a.wrapping_add(1);
            sides[c][1].next = b.wrapping_add(1);
            sides[c][0].acked = b.wrapping_add(1);
            sides[c][1].acked = a.wrapping_add(1);
        }
    }
    for _ in 0..count {
        let c = rng.below(convs as u64) as usize;
        let dir = rng.below(2) as usize;
        let (me, peer) = {
            let pair = &sides[c];
            (pair[dir].clone(), pair[1 - dir].clone())
        };
        let op = rng.below(24);
        let len = rng.pick(&[1u32, 2, 10, 100, 536, 1460]);
        let mut e;
        match op {
            0..=5 => {
                // new data
                e = event(&mut rng, c, dir, ACK | PSH, me.next, peer.next);
                e.seglen = Some(len);
                e.window = rng.pick(&[65535u16, 1000, 29200]);
                if rng.below(4) == 0 {
                    e.flags &= !PSH;
                }
                let end = me.next.wrapping_add(len);
                sides[c][dir].sent.push((me.next, end));
                sides[c][dir].next = end;
                sides[c][dir].acked = peer.next;
                sides[c][dir].window = e.window;
                if rng.below(3) == 0 {
                    e.payload = Some(rng.pick(&TEXTS));
                }
            }
            6..=8 => {
                // a repeat of something sent before, or part of it
                let (lo, hi) = me
                    .sent
                    .last()
                    .copied()
                    .unwrap_or((me.next.wrapping_sub(1), me.next));
                let back = rng.below(me.sent.len() as u64 + 1) as usize;
                let (lo, hi) = me
                    .sent
                    .len()
                    .checked_sub(back + 1)
                    .and_then(|i| me.sent.get(i).copied())
                    .unwrap_or((lo, hi));
                let shift = rng.pick(&[0u32, 0, 1, 2]);
                e = event(
                    &mut rng,
                    c,
                    dir,
                    ACK | PSH,
                    lo.wrapping_add(shift),
                    peer.next,
                );
                e.seglen = Some(hi.wrapping_sub(lo).wrapping_sub(shift).max(1));
                e.window = me.window;
                if rng.below(3) == 0 {
                    e.payload = Some(rng.pick(&TEXTS));
                }
            }
            9 | 10 => {
                // a segment ahead of the others (one was lost), which later may come
                let skip = rng.pick(&[1u32, 100, 1460, 100_000]);
                let at = me.next.wrapping_add(skip);
                e = event(&mut rng, c, dir, ACK, at, peer.next);
                e.seglen = Some(len);
                e.window = me.window;
                sides[c][dir].sent.push((at, at.wrapping_add(len)));
                sides[c][dir].next = at.wrapping_add(len);
            }
            11..=13 => {
                // an ACK with nothing in it: new, repeated, or too far
                let at = match rng.below(4) {
                    0 => peer.next,
                    1 => me.acked,
                    2 => peer.next.wrapping_sub(rng.pick(&[1u32, 100, 1460])),
                    _ => peer.next.wrapping_add(rng.pick(&[1u32, 1460, 70_000])),
                };
                e = event(&mut rng, c, dir, ACK, me.next, at);
                e.window = rng.pick(&[me.window, me.window, 1, 65535, 0]);
                if rng.below(3) == 0 {
                    let l = peer.next.wrapping_sub(1460 * rng.pick(&[1u32, 2, 3]));
                    e.sack = vec![(l, l.wrapping_add(1460))];
                    e.odd |= 1;
                }
                sides[c][dir].acked = at;
                sides[c][dir].window = e.window;
            }
            14 => {
                // three of the same ACK, for the duplicate counts and the fast retransmission
                let at = peer.next.wrapping_sub(1460);
                for n in 0..3u32 {
                    let mut d = event(&mut rng, c, dir, ACK, me.next, at);
                    d.window = me.window;
                    if n > 0 {
                        d.sack = vec![(peer.next, peer.next.wrapping_add(1460 * n))];
                        d.odd |= 1;
                    }
                    out.push(d);
                }
                e = event(&mut rng, c, 1 - dir, ACK | PSH, at, me.next);
                e.seglen = Some(1460);
                e.window = peer.window;
            }
            15 => {
                // a keep-alive and its answer
                e = event(&mut rng, c, dir, ACK, me.next.wrapping_sub(1), peer.next);
                e.seglen = Some(rng.pick(&[0u32, 1]));
                e.window = me.window;
                out.push(e);
                e = event(&mut rng, c, 1 - dir, ACK, peer.next, me.next);
                e.window = peer.window;
            }
            16 => {
                // a window update, a zero window, and a probe
                e = event(&mut rng, c, dir, ACK, me.next, peer.next);
                e.window = rng.pick(&[0u16, 0, 12345, 65535]);
                sides[c][dir].window = e.window;
                out.push(e);
                e = event(&mut rng, c, 1 - dir, ACK, peer.next, me.next);
                e.seglen = Some(rng.pick(&[1u32, 0, 2]));
                e.window = peer.window;
            }
            17 => {
                // the window opens again, and the ACK of a probe
                let plus = rng.below(2) as u32;
                e = event(&mut rng, c, dir, ACK, me.next, peer.next.wrapping_add(plus));
                e.window = rng.pick(&[0u16, 100, 65535]);
            }
            18 => {
                e = event(&mut rng, c, dir, FIN | ACK, me.next, peer.next);
                e.window = me.window;
                sides[c][dir].next = me.next.wrapping_add(1);
            }
            19 => {
                e = event(&mut rng, c, dir, RST | ACK, me.next, peer.next);
                e.window = rng.pick(&[0u16, 100]);
            }
            20 => {
                // a new connection on the same ports
                let plus = rng.pick(&[0u32, 0, 77_777]);
                e = event(&mut rng, c, dir, SYN, me.next.wrapping_add(plus), 0);
                e.window = 65535;
                e.wscale = rng.pick(&[None, Some(5)]);
                sides[c][dir].next = e.seq.wrapping_add(1);
            }
            21 => {
                let plus = rng.pick(&[0u32, 13]);
                e = event(
                    &mut rng,
                    c,
                    dir,
                    SYN | ACK,
                    me.next.wrapping_add(plus),
                    peer.next,
                );
                e.window = 8192;
                e.wscale = rng.pick(&[None, Some(2)]);
            }
            22 => {
                // a segment the capture cut, one of unknown length, one quoted in an error, one
                // with a bogus header, one whose options were not read
                e = event(&mut rng, c, dir, ACK | PSH, me.next, peer.next);
                e.seglen = rng.pick(&[None, Some(0), Some(50)]);
                e.window = me.window;
                e.odd = rng.pick(&[2u8, 4, 8, 16, 32, 64]);
            }
            _ => {
                let flags = rng.pick(&[ACK | PSH | FIN, PSH, 0, ACK | RST, SYN | FIN, 0x100 | ACK]);
                e = event(&mut rng, c, dir, flags, me.next, peer.next);
                e.seglen = Some(rng.pick(&[0u32, 1, 3]));
                e.window = me.window;
            }
        }
        out.push(e);
    }
    out
}

fn table(compat: Compat, event: &Event, flows: &mut Flows, frame: u64, state: bool) -> String {
    let addr = |n: u8| Addr::new(&[10, 0, 0, n]).unwrap_or_default();
    let (a, b) = (addr(1 + event.conv), addr(100 + event.conv));
    let (src, dst, sport, dport) = if event.dir == 0 {
        (a, b, 40000 + u16::from(event.conv), 80)
    } else {
        (b, a, 80, 40000 + u16::from(event.conv))
    };
    let mut seg = TcpSeg::new(
        src,
        dst,
        (sport, dport),
        (event.seq, event.ack),
        event.flags,
        Some(event.window),
        false,
    );
    seg.compat = compat;
    seg.seglen = event.seglen;
    seg.has_window = event.odd & 64 == 0;
    seg.options_ok = event.odd & 32 == 0;
    seg.bogus_header = event.odd & 16 != 0;
    seg.in_error = event.odd & 8 != 0;
    seg.cut = event.odd & 4 != 0;
    seg.sack_option = event.odd & 1 != 0;
    seg.sack.clone_from(&event.sack);
    seg.wscale = event.wscale;
    seg.timed = true;
    seg.app = event.flags & RST == 0 && event.odd & 2 == 0;
    seg.seq_shown = event.odd & 2 != 0;
    let len = event.payload.map_or(0, <[u8]>::len);
    seg.payload_len = len;
    seg.http_candidate = event.payload.is_some() && event.payload != Some(TEXTS[3]);
    let ann = flows.process(
        frame,
        event.secs,
        event.nanos,
        &seg,
        (event.payload, event.payload),
    );
    let conv = flows
        .map
        .get(&Key::of(&seg).0)
        .filter(|_| state)
        .map_or_else(String::new, |c| format!("{c:?}"));
    format!(
        "{ann:?}|{conv}|{}|{}|{}|{}",
        flows.len(),
        flows.segments(),
        flows.reasm_bytes(),
        flows.evicted()
    )
}

/// A segment of a hand-built scenario: direction, flags, sequence and ack numbers, window, length,
/// and the milliseconds since the one before.
type Hand = (usize, u16, u32, u32, u16, u32, u64);

fn hand_events(list: &[Hand], sack: &[(usize, (u32, u32))]) -> Vec<Event> {
    let (mut ms, mut out) = (0u64, Vec::new());
    for (n, &(dir, flags, seq, ack, window, len, dt)) in list.iter().enumerate() {
        ms += dt;
        let mut e = Event {
            conv: 0,
            dir,
            flags,
            seq,
            ack,
            window,
            seglen: Some(len),
            secs: 1_700_000_000 + ms / 1000,
            nanos: u32::try_from(ms % 1000 * 1_000_000).unwrap_or(0),
            wscale: None,
            sack: Vec::new(),
            payload: None,
            odd: 0,
        };
        for &(at, block) in sack.iter().filter(|&&(at, _)| at == n) {
            let _ = at;
            e.sack.push(block);
            e.odd |= 1;
        }
        out.push(e);
    }
    out
}

/// What the random scenarios rarely reach: a gap that is then acknowledged (runs of segments), a
/// SACK block that ends exactly where a repeated segment does, data up to the edge of a scaled
/// window, and more segments than the table keeps for a direction.
#[allow(clippy::too_many_lines)]
fn hand() -> Vec<(&'static str, Vec<Event>)> {
    let mut out = Vec::new();
    // gap, then an ACK for the gap: the segments behind it are one run
    let mut lost = vec![
        (0, SYN, 1000, 0, 65535, 0, 0),
        (1, SYN | ACK, 9000, 1001, 29200, 0, 10),
        (0, ACK, 1001, 9001, 512, 0, 10),
        (0, ACK | PSH, 1001, 9001, 512, 100, 10),
        (0, ACK | PSH, 1201, 9001, 512, 100, 10),
        (0, ACK | PSH, 1301, 9001, 512, 100, 10),
        (0, ACK | PSH, 1401, 9001, 512, 100, 10),
        (1, ACK, 9001, 1201, 29200, 0, 10),
        (1, ACK, 9001, 1301, 29200, 0, 10),
        (1, ACK, 9001, 1501, 29200, 0, 10),
        (0, ACK | PSH, 1501, 9001, 512, 100, 10),
        (1, ACK, 9001, 1601, 29200, 0, 10),
    ];
    out.push(("lost_run", hand_events(&lost, &[])));
    // an ACK inside the gap, and one that starts where a run of several starts
    lost.insert(7, (1, ACK, 9001, 1251, 29200, 0, 10));
    out.push(("lost_inside", hand_events(&lost, &[])));
    // three duplicate ACKs with a SACK block that ends where the repeated segment does
    for (name, block) in [
        ("sack_exact", (1201, 1301)),
        ("sack_over", (1201, 1400)),
        ("sack_short", (1201, 1300)),
        ("sack_other", (1301, 1401)),
    ] {
        let sequence = [
            (0, SYN, 1000, 0, 65535, 0, 0),
            (1, SYN | ACK, 9000, 1001, 29200, 0, 10),
            (0, ACK, 1001, 9001, 512, 0, 10),
            (0, ACK | PSH, 1001, 9001, 512, 100, 10),
            (0, ACK | PSH, 1101, 9001, 512, 100, 10),
            (0, ACK | PSH, 1201, 9001, 512, 100, 10),
            (0, ACK | PSH, 1301, 9001, 512, 100, 10),
            (1, ACK, 9001, 1101, 29200, 0, 10),
            (1, ACK, 9001, 1101, 29200, 0, 1),
            (1, ACK, 9001, 1101, 29200, 0, 1),
            (1, ACK, 9001, 1101, 29200, 0, 1),
            (0, ACK | PSH, 1201, 9001, 512, 100, 2),
            (0, ACK | PSH, 1201, 9001, 512, 100, 30),
            (0, ACK | PSH, 1101, 9001, 512, 100, 2),
        ];
        let sack: Vec<(usize, (u32, u32))> = (8..=10).map(|n| (n, block)).collect();
        out.push((name, hand_events(&sequence, &sack)));
    }
    // data up to the edge of the window, with and without the scale of the handshake
    for (name, scale, shift) in [
        ("edge_plain", None, 0u32),
        ("edge_scaled", Some(7u8), 7),
        ("edge_first", Some(3), 3),
    ] {
        let mut events = hand_events(
            &[
                (0, SYN, 1000, 0, 65535, 0, 0),
                (1, SYN | ACK, 9000, 1001, 512, 0, 10),
                (0, ACK, 1001, 9001, 512, 0, 10),
                (1, ACK, 9001, 1001, 512, 0, 10),
                (0, ACK | PSH, 1001, 9001, 512, 512 << shift, 10),
                (0, ACK | PSH, 1001 + (512 << shift), 9001, 512, 10, 10),
                (1, ACK, 9001, 1001 + (512 << shift), 512, 0, 10),
                (
                    0,
                    ACK | PSH,
                    1001 + (512 << shift),
                    9001,
                    512,
                    512 << shift,
                    10,
                ),
                (0, ACK | PSH, 1001, 9001, 512, 512, 10),
            ],
            &[],
        );
        events[0].wscale = scale;
        events[1].wscale = scale;
        out.push((name, events));
        let mut first = hand_events(
            &[
                (0, SYN, 1000, 0, 65535, 0, 0),
                (1, SYN | ACK, 9000, 1001, 512, 0, 10),
                (0, ACK | PSH, 1001, 9001, 512, 512 << shift, 10),
                (0, ACK | PSH, 1001, 9001, 512, 512, 10),
            ],
            &[],
        );
        first[0].wscale = scale;
        first[1].wscale = scale;
        out.push((
            if scale.is_some() {
                "edge_early"
            } else {
                "edge_early_plain"
            },
            first,
        ));
    }
    // more unacknowledged segments than a direction keeps
    let mut burst = vec![
        (0, SYN, 1000, 0, 65535, 0, 0),
        (1, SYN | ACK, 9000, 1001, 29200, 0, 1),
    ];
    for n in 0..MAX_UNACKED as u32 + 20 {
        burst.push((0, ACK, 1001 + n, 9001, 512, 1, 0));
    }
    out.push(("burst", hand_events(&burst, &[])));
    out
}

/// Moves an event to `ms` milliseconds after the start of a hand-built scenario.
fn at_ms(event: &mut Event, ms: u64) {
    event.secs = 1_700_000_000 + ms / 1000;
    event.nanos = u32::try_from(ms % 1000 * 1_000_000).unwrap_or(0);
}

/// Three segments, three duplicate ACKs (each at a millisecond after the one before, with a SACK
/// block when `sack` says) and the first segment again `gap` milliseconds after the last ACK.
fn again_after(gap: u64, sack: bool) -> Vec<Event> {
    let sequence = [
        (0, SYN, 1000, 0, 65535, 0, 0),
        (1, SYN | ACK, 9000, 1001, 29200, 0, 10),
        (0, ACK, 1001, 9001, 512, 0, 10),
        (0, ACK | PSH, 1001, 9001, 512, 100, 10),
        (0, ACK | PSH, 1101, 9001, 512, 100, 10),
        (0, ACK | PSH, 1201, 9001, 512, 100, 10),
        (1, ACK, 9001, 1101, 29200, 0, 10),
        (1, ACK, 9001, 1101, 29200, 0, 1),
        (1, ACK, 9001, 1101, 29200, 0, 1),
        (1, ACK, 9001, 1101, 29200, 0, 1),
        (0, ACK | PSH, 1101, 9001, 512, 100, gap),
    ];
    let blocks: Vec<(usize, (u32, u32))> = if sack {
        (7..=9).map(|n| (n, (1201, 1301))).collect()
    } else {
        Vec::new()
    };
    hand_events(&sequence, &blocks)
}

/// More of what the random scenarios rarely reach: the edges of the window of a fast
/// retransmission, a flight that the SACK blocks of the peer cover whole, and a time that goes
/// back between the peer's segment and the repeated one.
fn hand_more() -> Vec<(String, Vec<Event>)> {
    let mut out = Vec::new();
    for gap in [1, 19, 20, 21, 40] {
        out.push((format!("fast_{gap}ms"), again_after(gap, false)));
        out.push((format!("fast_{gap}ms_sack"), again_after(gap, true)));
    }
    // accurate ECN: the offer of the SYN and what the SYN-ACK answers
    for (offer, answer) in [
        (7u16, 2u16),
        (7, 3),
        (7, 4),
        (7, 6),
        (7, 1),
        (7, 5),
        (7, 7),
        (3, 6),
        (0, 6),
        (6, 6),
        (5, 2),
    ] {
        let events = hand_events(
            &[
                (0, SYN | offer << 6, 1000, 0, 65535, 0, 0),
                (1, SYN | ACK | answer << 6, 9000, 1001, 29200, 0, 10),
                (0, ACK, 1001, 9001, 512, 0, 10),
                (0, ACK | PSH, 1001, 9001, 512, 100, 10),
                (1, ACK, 9001, 1101, 29200, 0, 10),
            ],
            &[],
        );
        out.push((format!("ecn_{offer}_{answer}"), events));
    }
    // the segment sent again, with a FIN, when the blocks of the peer cover all that is in flight
    let mut covered = hand_events(
        &[
            (0, SYN, 1000, 0, 65535, 0, 0),
            (1, SYN | ACK, 9000, 1001, 29200, 0, 10),
            (0, ACK, 1001, 9001, 512, 0, 10),
            (0, ACK | PSH, 1001, 9001, 512, 100, 10),
            (0, ACK | PSH, 1101, 9001, 512, 100, 10),
            (1, ACK, 9001, 1001, 29200, 0, 10),
            (0, ACK | PSH | FIN, 1001, 9001, 512, 100, 10),
            (1, ACK, 9001, 1001, 29200, 0, 10),
            (0, ACK | PSH | FIN, 1101, 9001, 512, 100, 10),
            (0, ACK | PSH, 1001, 9001, 512, 100, 10),
        ],
        &[(5, (1001, 1201)), (7, (1001, 1201))],
    );
    out.push(("flight_covered".to_owned(), covered.clone()));
    covered[5].sack = vec![(1001, 1101)];
    covered[7].sack = vec![(1101, 1201)];
    out.push(("flight_half".to_owned(), covered));
    // the time goes back: the segment sent again is stamped before the peer's last one
    for back in [5, 15, 25] {
        let mut events = again_after(10, false);
        let last = events.len() - 1;
        at_ms(&mut events[last], 70 - back);
        out.push((format!("back_{back}ms"), events));
        let mut events = again_after(10, true);
        let last = events.len() - 1;
        at_ms(&mut events[last], 70 - back);
        out.push((format!("back_{back}ms_sack"), events));
    }
    // many conversations, each with a few segments unacknowledged
    let mut many = Vec::new();
    for round in 0..4u32 {
        for conv in 0..30u8 {
            let mut e = hand_events(
                &[if round == 0 {
                    (0, SYN, 1000, 0, 65535, 0, 0)
                } else {
                    (0, ACK | PSH, 1001 + (round - 1) * 50, 9001, 512, 50, 0)
                }],
                &[],
            );
            e[0].conv = conv;
            e[0].secs += u64::from(round) * 30 + u64::from(conv);
            if round == 1 {
                e[0].payload = Some(TEXTS[2]);
            }
            many.append(&mut e);
        }
    }
    out.push(("many".to_owned(), many));
    out
}

/// The most conversations, unacknowledged segments and reassembly bytes the table holds at once
/// while it runs `events` with no limit.
fn peaks(compat: Compat, prefs: Prefs, events: &[Event]) -> (usize, usize, usize) {
    let mut flows = Flows::new(prefs, Limits::default());
    let mut peak = (0, 0, 0);
    for (n, event) in events.iter().enumerate() {
        let _ = table(compat, event, &mut flows, n as u64 + 1, false);
        peak = (
            peak.0.max(flows.len()),
            peak.1.max(flows.segments()),
            peak.2.max(flows.reasm_bytes()),
        );
    }
    peak
}

fn limits_of(kind: usize) -> Limits {
    match kind {
        0 => Limits::default(),
        _ => Limits {
            max_flows: 2,
            max_segments: 24,
            max_reasm_bytes: 600,
        },
    }
}

/// What else is asked of the table: nothing, the plan of the packet list, or the copy of what the
/// HTTP reassembly is fed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Plain,
    Lines,
    Tap,
}

fn run(compat: Compat, prefs: Prefs, limits: Limits, events: &[Event]) -> (u64, String) {
    run_as(compat, (prefs, limits), View::Plain, events)
}

fn run_as(
    compat: Compat,
    (prefs, limits): (Prefs, Limits),
    view: View,
    events: &[Event],
) -> (u64, String) {
    let mut hash = SEED;
    let mut flows = Flows::new(prefs, limits);
    match view {
        View::Plain => {}
        View::Lines => flows.set_plan(crate::dissect::FieldPlan::default().with_lines()),
        View::Tap => flows.tap_http(),
    }
    let mut last = String::new();
    for (n, event) in events.iter().enumerate() {
        last = table(compat, event, &mut flows, n as u64 + 1, events.len() < 1000);
        fnv(&mut hash, &last);
    }
    (hash, last)
}

fn all_prefs() -> Vec<Prefs> {
    let mut out = Vec::new();
    for bits in 0..8u8 {
        out.push(Prefs {
            analyze: bits & 1 != 0,
            relative: bits & 2 != 0,
            desegment: bits & 4 != 0,
        });
    }
    out
}

fn report() -> String {
    let mut out = String::new();
    for seed in 0..80u64 {
        let events = scenario(seed);
        for compat in COMPATS {
            let mut line = format!("seed{seed} {compat:?} n={}", events.len());
            for (i, prefs) in all_prefs().into_iter().enumerate() {
                let (hash, _) = run(compat, prefs, Limits::default(), &events);
                let _ = write!(line, " {i}={hash:016x}");
            }
            let (hash, _) = run(compat, Prefs::default(), limits_of(1), &events);
            let _ = write!(line, " small={hash:016x}");
            let _ = writeln!(out, "{line}");
        }
    }
    for (name, events) in hand() {
        let big = name == "burst";
        for compat in COMPATS {
            if big && !matches!(compat, Compat::V42 | Compat::V46) {
                continue;
            }
            let mut line = format!("hand {name} {compat:?} n={}", events.len());
            let all = if big {
                vec![Prefs::default()]
            } else {
                all_prefs()
            };
            for (i, prefs) in all.into_iter().enumerate() {
                let (hash, _) = run(compat, prefs, Limits::default(), &events);
                let _ = write!(line, " {i}={hash:016x}");
            }
            let _ = writeln!(out, "{line}");
        }
    }
    // (what follows was added after the lines above were recorded)
    report_more(&mut out);
    out
}

fn report_more(out: &mut String) {
    for (name, events) in hand_more() {
        for compat in COMPATS {
            let mut line = format!("more {name} {compat:?} n={}", events.len());
            for (i, prefs) in all_prefs().into_iter().enumerate() {
                let (hash, _) = run(compat, prefs, Limits::default(), &events);
                let _ = write!(line, " {i}={hash:016x}");
            }
            let wide = Limits {
                max_flows: 19,
                ..Limits::default()
            };
            let (hash, _) = run(compat, Prefs::default(), wide, &events);
            let _ = write!(line, " wide={hash:016x}");
            let _ = writeln!(out, "{line}");
        }
    }
    // the limits exactly where the table is, and one below, in every combination
    let mut lists: Vec<(String, Vec<Event>)> = (0..6u64)
        .map(|n| (format!("seed{n}"), scenario(n)))
        .collect();
    lists.extend(
        hand_more()
            .into_iter()
            .filter(|(name, _)| name == "many" || name == "fast_20ms")
            .map(|(n, e)| (n, e)),
    );
    for (name, events) in lists {
        for compat in [Compat::V42, Compat::V44, Compat::V46] {
            let (flows, segments, reasm) = peaks(compat, Prefs::default(), &events);
            let mut line = format!("exact {name} {compat:?} peak={flows}/{segments}/{reasm}");
            for bits in 0..8u8 {
                let less = |peak: usize, on: bool| {
                    if on {
                        peak.saturating_sub(1).max(1)
                    } else {
                        peak
                    }
                };
                let limits = Limits {
                    max_flows: less(flows, bits & 1 != 0),
                    max_segments: less(segments, bits & 2 != 0),
                    max_reasm_bytes: less(reasm, bits & 4 != 0),
                };
                let (hash, _) = run(compat, Prefs::default(), limits, &events);
                let _ = write!(line, " {bits}={hash:016x}");
            }
            let _ = writeln!(out, "{line}");
        }
    }
    // the plan of the packet list, and the copy for the object export
    let mut lists: Vec<(String, Vec<Event>)> = (0..12u64)
        .map(|n| (format!("seed{n}"), scenario(n)))
        .collect();
    lists.extend(
        hand()
            .into_iter()
            .filter(|(name, _)| *name != "burst")
            .map(|(n, e)| (n.to_owned(), e)),
    );
    lists.extend(
        hand_more()
            .into_iter()
            .filter(|(name, _)| {
                name.ends_with("20ms")
                    || name.starts_with("ecn")
                    || name.ends_with("_sack")
                    || name == "many"
            })
            .map(|(n, e)| (n, e)),
    );
    for (name, events) in lists {
        for compat in COMPATS {
            let mut line = format!("view {name} {compat:?}");
            for view in [View::Lines, View::Tap] {
                for prefs in [
                    Prefs::default(),
                    Prefs {
                        desegment: false,
                        ..Prefs::default()
                    },
                    Prefs {
                        analyze: false,
                        ..Prefs::default()
                    },
                ] {
                    let (hash, _) = run_as(compat, (prefs, Limits::default()), view, &events);
                    let _ = write!(line, " {hash:016x}");
                }
            }
            let _ = writeln!(out, "{line}");
        }
    }
}

#[test]
fn flow_analysis_is_unchanged() {
    let got = report();
    for (got, want) in got.lines().zip(GOLDEN.lines()) {
        assert_eq!(got, want);
    }
    assert_eq!(got.lines().count(), GOLDEN.lines().count());
}
