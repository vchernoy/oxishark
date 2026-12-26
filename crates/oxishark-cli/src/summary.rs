//! A bounded JSON overview. No payload, hostname or application strings are included.
use oxishark_core::stats::{Endpoint, udp_endpoints};
use oxishark_core::{Fields, Flows, Frame, Prefs};
use std::collections::BTreeMap;
use std::io::Write as _;
use std::process::ExitCode;

const LIMIT: usize = 100;
const FLAGS: [&str; 7] = [
    "tcp.analysis.retransmission",
    "tcp.analysis.fast_retransmission",
    "tcp.analysis.spurious_retransmission",
    "tcp.analysis.out_of_order",
    "tcp.analysis.lost_segment",
    "tcp.analysis.duplicate_ack",
    "tcp.analysis.zero_window",
];

#[derive(Default)]
struct Summary {
    frames: u64,
    wire: u128,
    captured: u128,
    range: Option<(u128, u128)>,
    streams: BTreeMap<u64, Connection>,
    omitted_frames: u64,
    udp: BTreeMap<(Endpoint, Endpoint), Connection>,
    omitted_udp: u64,
    events: Vec<(u64, u64, &'static str)>,
    event_count: u64,
}

struct Connection {
    first: u64,
    last: u64,
    src: String,
    dst: String,
    frames: u64,
    wire: u128,
}

fn endpoint(fields: &Fields, v4: &str, v6: &str, port: &str) -> String {
    let Some((_, ip)) = fields.0.iter().rev().find(|(n, _)| *n == v4 || *n == v6) else {
        return String::new();
    };
    let Some(p) = fields.get_all(port).last() else {
        return String::new();
    };
    if ip.contains(':') {
        format!("[{ip}]:{p}")
    } else {
        format!("{ip}:{p}")
    }
}

impl Connection {
    fn count(&mut self, fr: &Frame<'_>) {
        self.frames += 1;
        self.last = fr.number;
        self.wire += u128::from(fr.orig_len);
    }

    fn write_body(&self, out: &mut Vec<u8>) {
        let _ = write!(
            out,
            r#""first_frame":{},"last_frame":{},"frames":{},"wire_bytes":{},"src":"#,
            self.first, self.last, self.frames, self.wire
        );
        super::json::string(out, &self.src);
        out.extend(br#","dst":"#);
        super::json::string(out, &self.dst);
        out.push(b'}');
    }
}

fn udp_address((addr, port): Endpoint) -> String {
    let ip = addr.text();
    if addr.is_v4() {
        format!("{ip}:{port}")
    } else {
        format!("[{ip}]:{port}")
    }
}

impl Summary {
    fn add_udp(&mut self, fr: &Frame<'_>, src: Endpoint, dst: Endpoint) {
        let key = (src.min(dst), src.max(dst));
        if self.udp.len() >= LIMIT && !self.udp.contains_key(&key) {
            self.omitted_udp += 1;
            return;
        }
        self.udp
            .entry(key)
            .or_insert_with(|| Connection {
                first: fr.number,
                last: fr.number,
                src: udp_address(src),
                dst: udp_address(dst),
                frames: 0,
                wire: 0,
            })
            .count(fr);
    }

    fn add(&mut self, fr: &Frame<'_>, fields: &Fields) {
        self.frames += 1;
        self.wire += u128::from(fr.orig_len);
        self.captured += fr.data.len() as u128;
        let t = u128::from(fr.ts_sec) * 1_000_000_000 + u128::from(fr.ts_nsec);
        let (lo, hi) = self.range.get_or_insert((t, t));
        *lo = (*lo).min(t);
        *hi = (*hi).max(t);
        for (src, dst) in udp_endpoints(fields) {
            self.add_udp(fr, src, dst);
        }
        let Some(id) = fields.get("tcp.stream").and_then(|v| v.parse().ok()) else {
            return;
        };
        if self.streams.len() < LIMIT || self.streams.contains_key(&id) {
            let c = self.streams.entry(id).or_insert_with(|| Connection {
                first: fr.number,
                last: fr.number,
                src: endpoint(fields, "ip.src", "ipv6.src", "tcp.srcport"),
                dst: endpoint(fields, "ip.dst", "ipv6.dst", "tcp.dstport"),
                frames: 0,
                wire: 0,
            });
            c.count(fr);
        } else {
            self.omitted_frames += 1;
        }
        for flag in FLAGS {
            if fields.get(flag).is_some() {
                self.event_count += 1;
                if self.events.len() < LIMIT {
                    self.events.push((fr.number, id, flag));
                }
            }
        }
    }

    fn render(&self, lost: &oxishark_core::LostState) -> Vec<u8> {
        let evicted = lost.tcp_conversations;
        let mut out = Vec::new();
        let truncated = self.omitted_udp != 0
            || self.omitted_frames != 0
            || self.event_count > self.events.len() as u64;
        let _ = write!(
            out,
            r#"{{"schema_version":"1","truncated":{truncated},"flow_evictions":{evicted},"lost_state":{{"tcp_conversations":{evicted},"pending_pings":{},"pending_dns":{},"udp_conversations":{}}},"capture":{{"frames":{},"wire_bytes":{},"captured_bytes":{},"#,
            lost.pending_pings,
            lost.pending_dns,
            lost.udp_conversations,
            self.frames,
            self.wire,
            self.captured
        );
        if let Some((lo, hi)) = self.range {
            let _ = write!(
                out,
                r#""min_epoch_ns":"{lo}","max_epoch_ns":"{hi}","duration_ns":"{}""#,
                hi - lo
            );
        } else {
            out.extend(br#""min_epoch_ns":null,"max_epoch_ns":null,"duration_ns":null"#);
        }
        let _ = write!(
            out,
            r#"}},"omitted_tcp_frames":{},"tcp_streams":["#,
            self.omitted_frames
        );
        for (i, (id, c)) in self.streams.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            let _ = write!(out, r#"{{"stream":{id},"#);
            c.write_body(&mut out);
        }
        let _ = write!(
            out,
            r#"],"omitted_udp_datagrams":{},"udp_conversations":["#,
            self.omitted_udp
        );
        let mut udp: Vec<_> = self.udp.values().collect();
        udp.sort_by_key(|c| c.first);
        for (i, c) in udp.into_iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            out.push(b'{');
            c.write_body(&mut out);
        }
        let _ = write!(out, r#"],"event_count":{},"events":["#, self.event_count);
        for (i, (frame, id, flag)) in self.events.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            let _ = write!(out, r#"{{"frame":{frame},"stream":{id},"field":"{flag}"}}"#);
        }
        out.extend(b"]}\n");
        out
    }
}

pub(crate) fn run(path: &str) -> ExitCode {
    let mut reader = match super::cli_reader(path, false) {
        Ok(r) => r,
        Err(code) => return code,
    };
    let compat = super::compat();
    let mut flows = Flows::new(Prefs::default(), super::limits());
    let mut summary = Summary::default();
    loop {
        match reader.next_frame() {
            Ok(Some(fr)) => summary.add(&fr, &flows.dissect(&fr, compat)),
            Ok(None) => break,
            Err(e) => {
                eprintln!("oxishark: {}", super::read_error(path, &e));
                return ExitCode::from(compat.truncated_exit_code());
            }
        }
    }
    let report = reader.report();
    match super::sink(
        std::io::stdout()
            .lock()
            .write_all(&summary.render(&flows.lost())),
    ) {
        super::Sink::Failed(code) => code,
        // The same message and status as `-T fields` for a capture that stops early (#798, #915).
        _ => super::capture_status(compat, report),
    }
}

#[test]
fn independent_limits_preserve_totals_and_existing_streams() {
    let mut summary = Summary::default();
    let mut f = Fields::default();
    f.0.push(("tcp.analysis.lost_segment", "1".to_owned()));
    for i in 0..102 {
        let stream = if i == 101 { 0 } else { i };
        f.0.push(("tcp.stream", stream.to_string()));
        let frame = Frame {
            number: i + 1,
            ts_sec: 101 - i,
            ts_nsec: 0,
            orig_len: 100,
            linktype: 1,
            data: &[0; 10],
        };
        summary.add(&frame, &f);
        f.0.pop();
    }
    assert_eq!(summary.event_count, 102);
    assert_eq!(summary.events.len(), LIMIT);
    assert_eq!(summary.streams.len(), LIMIT);
    assert_eq!(summary.omitted_frames, 1);
    assert_eq!(summary.streams.get(&0).map(|c| c.last), Some(102));
    assert_eq!(summary.range, Some((0, 101_000_000_000)));
    assert_eq!((summary.wire, summary.captured), (10200, 1020));
    assert!(
        String::from_utf8_lossy(&summary.render(&oxishark_core::LostState::default()))
            .contains("\"truncated\":true")
    );
}

#[test]
fn udp_limit_preserves_reverse_direction() {
    let mut summary = Summary::default();
    let addr = oxishark_core::flow::Addr::new(&[127, 0, 0, 1]).unwrap_or_default();
    let mut frame = Frame {
        number: 1,
        ts_sec: 0,
        ts_nsec: 0,
        orig_len: 60,
        linktype: 1,
        data: &[],
    };
    for port in 1..=101 {
        summary.add_udp(&frame, (addr, port), (addr, 9000));
        frame.number += 1;
    }
    summary.add_udp(&frame, (addr, 9000), (addr, 1));
    assert_eq!(summary.omitted_udp, 1);
    assert_eq!(summary.udp.len(), LIMIT);
    assert_eq!(
        summary
            .udp
            .values()
            .next()
            .map(|c| (c.last, c.frames, c.wire)),
        Some((102, 2, 120))
    );
    assert!(
        String::from_utf8_lossy(&summary.render(&oxishark_core::LostState::default()))
            .contains("\"truncated\":true")
    );
}
