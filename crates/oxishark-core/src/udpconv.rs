//! UDP conversations: `udp.stream`, `udp.time_relative` and `udp.time_delta`.
//!
//! tshark numbers the UDP conversations (an address pair and a port pair, either direction) in the
//! order it first meets them, apart from the TCP ones. A UDP header quoted in an ICMP error looks
//! the conversation up (and creates it when it is new, with its own time as the start), but neither
//! shows the times nor moves the clock of the conversation.
//!
//! The table also knows which conversations are SSDP: their later datagrams are `ssdp` too, whatever
//! they carry (#1327).

use crate::dissect::{Fields, Ssdp, SsdpData};
use crate::flow::Addr;
use std::collections::HashMap;

/// The most conversations kept; the oldest numbers are not reused when one is dropped.
const MAX_CONVERSATIONS: usize = 1 << 20;

/// What the dissector learned about a UDP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) src: (Addr, u16),
    pub(crate) dst: (Addr, u16),
    /// The header is the one quoted in an ICMP error.
    pub(crate) quoted: bool,
    /// The datagram carries data: only then the times are shown.
    pub(crate) timed: bool,
    pub(crate) ssdp: Ssdp,
}

#[derive(Debug, Clone, Copy)]
struct Conv {
    index: u32,
    /// A message in it made it SSDP.
    ssdp: bool,
    first: i64,
    last: i64,
}

type Endpoint = (Addr, u16);

/// The table of UDP conversations.
#[derive(Debug, Default)]
pub(crate) struct UdpConvs {
    map: HashMap<(Endpoint, Endpoint), Conv>,
    next: u32,
    /// Conversations forgotten because the table was full.
    dropped: u64,
}

/// The fields a UDP header gets from its conversation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Note {
    stream: u32,
    /// The times are shown: not for a quoted header, nor for a datagram without data.
    timed: bool,
    /// The datagram is SSDP because its conversation is.
    ssdp: Option<SsdpData>,
    /// Relative and delta time in nanoseconds.
    relative: i64,
    delta: i64,
}

impl UdpConvs {
    /// Conversations forgotten so far because the table was full.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Takes the UDP header of the frame at `ts` (nanoseconds).
    pub(crate) fn observe(&mut self, h: &Header, ts: i64) -> Note {
        let key = if h.src <= h.dst {
            (h.src, h.dst)
        } else {
            (h.dst, h.src)
        };
        if self.map.len() >= MAX_CONVERSATIONS && !self.map.contains_key(&key) {
            self.dropped += self.map.len() as u64;
            self.map.clear();
        }
        let next = &mut self.next;
        let conv = self.map.entry(key).or_insert_with(|| {
            let index = *next;
            *next = next.wrapping_add(1);
            Conv {
                index,
                ssdp: false,
                first: ts,
                last: ts,
            }
        });
        conv.ssdp |= h.ssdp == Ssdp::Starts;
        let ssdp = match h.ssdp {
            Ssdp::Data(data) if conv.ssdp => Some(data),
            _ => None,
        };
        if h.quoted {
            return Note {
                stream: conv.index,
                ssdp,
                ..Note::default()
            };
        }
        let relative = ts.saturating_sub(conv.first);
        let delta = ts.saturating_sub(conv.last);
        // A datagram whose times are not shown does not move the clock either.
        if h.timed {
            conv.last = ts;
        }
        Note {
            stream: conv.index,
            timed: h.timed,
            ssdp,
            relative,
            delta,
        }
    }
}

fn time(ns: i64) -> String {
    let sign = if ns < 0 { "-" } else { "" };
    let a = ns.unsigned_abs();
    format!("{sign}{}.{:09}", a / 1_000_000_000, a % 1_000_000_000)
}

impl Note {
    /// Adds the fields after the last field of the UDP header (before `udp.payload`).
    pub(crate) fn apply(&self, f: &mut Fields) {
        let at =
            f.0.iter()
                .rposition(|(name, _)| name.starts_with("udp.") && *name != "udp.payload")
                .map_or(f.0.len(), |i| i + 1);
        let mut out: Vec<(&'static str, String)> = vec![("udp.stream", self.stream.to_string())];
        if self.timed {
            out.push(("udp.time_relative", time(self.relative)));
            out.push(("udp.time_delta", time(self.delta)));
        }
        let kept: Vec<_> = out
            .into_iter()
            .filter(|(name, _)| f.wants_field(name))
            .collect();
        f.0.splice(at..at, kept);
        if let Some(data) = self.ssdp {
            data.apply(f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_table_that_is_cleared_counts_the_conversations_it_forgot() {
        let mut table = UdpConvs::default();
        let a = Addr::new(&[10, 0, 0, 1]).unwrap_or_default();
        let b = Addr::new(&[10, 0, 0, 2]).unwrap_or_default();
        let header = |port: u16| Header {
            src: (a, port),
            dst: (b, 53),
            quoted: false,
            timed: true,
            ssdp: Ssdp::No,
        };
        let total = u32::try_from(MAX_CONVERSATIONS).unwrap_or(u32::MAX);
        for n in 0..total {
            let (hi, lo) = (n >> 16, n & 0xffff);
            let mut h = header(u16::try_from(lo).unwrap_or(0));
            h.dst.1 = u16::try_from(hi).unwrap_or(0);
            table.observe(&h, 1);
        }
        assert_eq!(table.dropped(), 0);
        let mut h = header(1);
        h.dst.1 = 0xffff;
        table.observe(&h, 2);
        assert_eq!(table.dropped(), u64::from(total));
    }
}
