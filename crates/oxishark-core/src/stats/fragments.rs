//! Track the IPv4 byte ranges required for a UDP statistics hit, without
//! retaining packet data. Standalone UDP follow additionally keeps payload bytes.
use super::{Addr, Fields, HashMap};
use crate::dissect::TapUdp;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Identification {
    V4(u16),
    V6(u32),
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Fragment {
    pub(crate) cut: bool,
    pub(crate) at: usize,
    pub(crate) id: Identification,
    pub(crate) offset: u16,
    pub(crate) len: u16,
    pub(crate) more: bool,
}

#[derive(Default)]
struct Pending {
    // One bit per eight bytes, enough for a maximum-size IPv4 datagram.
    covered: Vec<u64>,
    blocks: usize,
    high: usize,
    end: Option<usize>,
    header: Option<TapUdp>,
    udp_fields: Vec<(&'static str, String)>,
}

impl Pending {
    fn insert(&mut self, frag: Fragment, header: Option<TapUdp>) -> bool {
        let start = usize::from(frag.offset);
        let end = start + usize::from(frag.len).div_ceil(8);
        if start == 0 && self.header.is_none() {
            self.header = header;
        }
        if !frag.more {
            self.end = Some(end);
        }
        if self.covered.is_empty() {
            self.covered.resize(128, 0);
        }
        self.high = self.high.max(end);
        for block in start..end {
            if let Some(word) = self.covered.get_mut(block / 64) {
                let mask = 1u64 << (block % 64);
                if *word & mask == 0 {
                    self.blocks += 1;
                    *word |= mask;
                }
            }
        }
        self.end == Some(self.blocks) && self.blocks == self.high
    }
}

/// Per-capture IPv4 fragment coverage for UDP statistics.
/// Move UDP header fields to the completing frame for table filters.
/// No payload dissection or changes to the IP taps.
#[derive(Default)]
pub struct UdpFragments {
    pending: HashMap<(Addr, Addr, u16), Pending>,
}

impl UdpFragments {
    /// Call once per frame before feeding any statistics. Return false if
    /// 4096 simultaneous incomplete datagrams exhaust the tracking budget.
    #[must_use]
    pub fn observe(&mut self, fields: &mut Fields) -> bool {
        let (Some(frag), Some((src, dst))) = (fields.5.fragment.take(), fields.3) else {
            return true;
        };
        let Identification::V4(id) = frag.id else {
            return true;
        };
        let header = fields.5.udp.pop();
        let end = u32::from(frag.offset) * 8 + u32::from(frag.len);
        if frag.len == 0 || end > 65535 || (frag.more && frag.len % 8 != 0) {
            return true;
        }
        let key = (src, dst, id);
        if self.pending.len() >= 4096 && !self.pending.contains_key(&key) {
            return false;
        }
        let state = self.pending.entry(key).or_default();
        if frag.offset == 0 && state.header.is_none() && header.is_some() {
            state.udp_fields = fields
                .0
                .iter()
                .filter(|(key, _)| key.starts_with("udp."))
                .cloned()
                .collect();
        }
        fields.0.retain(|(key, _)| !key.starts_with("udp."));
        if state.insert(frag, header) {
            if let Some(hit) = state.header {
                fields.5.udp.push(hit);
                fields.0.append(&mut state.udp_fields);
            }
            self.pending.remove(&key);
        }
        true
    }
}

// A fixed ceiling for incomplete datagrams: at most 16 MiB of packet
// data plus coverage bitmaps. No allocation for unfragmented streams.
const MAX_PENDING: usize = 256;

#[derive(Default)]
struct Payload {
    coverage: Pending,
    bytes: Vec<u8>,
    end: Option<usize>,
}

impl Payload {
    fn insert(
        &mut self,
        fragment: Fragment,
        data: &[u8],
        header: Option<TapUdp>,
    ) -> Result<bool, &'static str> {
        let start = usize::from(fragment.offset) * 8;
        let end = start + data.len();
        if self
            .end
            .is_some_and(|last| end > last || (!fragment.more && end != last))
            || (!fragment.more && self.bytes.len() > end)
        {
            return Err("conflicting IP fragment lengths");
        }
        if !fragment.more {
            self.end = Some(end);
        }
        if self.bytes.is_empty() {
            self.bytes.reserve_exact(usize::from(u16::MAX));
        }
        for (index, chunk) in data.chunks(8).enumerate() {
            let block = usize::from(fragment.offset) + index;
            if self
                .coverage
                .covered
                .get(block / 64)
                .is_some_and(|word| word & (1 << (block % 64)) != 0)
                && self.bytes.get(block * 8..block * 8 + chunk.len()) != Some(chunk)
            {
                return Err("conflicting IP fragment bytes");
            }
        }
        self.bytes.resize(self.bytes.len().max(end), 0);
        self.bytes
            .get_mut(start..end)
            .ok_or("invalid IP fragment range")?
            .copy_from_slice(data);
        Ok(self.coverage.insert(fragment, header))
    }
}

/// Bounded IPv4 and IPv6 fragment payloads for standalone UDP follow.
#[derive(Default)]
pub struct UdpPayloads {
    pending: HashMap<(Addr, Addr, Identification), Payload>,
    skip_v4: bool,
    skip_v6: bool,
    complete: Vec<u8>,
}

type Datagram<'a> = (super::Endpoint, super::Endpoint, &'a [u8]);

impl UdpPayloads {
    /// Ignore IPv4 fragments when the caller disables `ip.defragment`.
    #[must_use]
    pub fn ipv6_only() -> Self {
        Self {
            skip_v4: true,
            ..Self::default()
        }
    }

    /// Emit captured UDP bytes from each initial IPv6 fragment on arrival.
    #[must_use]
    pub fn first_ipv6_fragments(mut self) -> Self {
        self.skip_v6 = true;
        self
    }

    /// Consume a fragment before iterating ordinary UDP taps. Return a
    /// complete payload on the frame that fills the final hole, or
    /// an initial fragment when the corresponding preference is off.
    ///
    /// # Errors
    ///
    /// Conflicting fragments or too many pending datagrams.
    pub fn observe(
        &mut self,
        frame: &crate::Frame<'_>,
        fields: &mut Fields,
    ) -> Result<Option<Datagram<'_>>, &'static str> {
        let (Some(fragment), Some((src, dst))) = (fields.5.fragment.take(), fields.3) else {
            return Ok(None);
        };
        let bytes = || {
            frame
                .data
                .get(fragment.at..)
                .and_then(|b| b.get(..usize::from(fragment.len)))
                .ok_or("invalid IP fragment range")
        };
        // IPv4 has an existing tap on its first piece. IPv6 supplies
        // only a byte range, including any captured prefix on a cut.
        let header = match fragment.id {
            Identification::V4(_) if self.skip_v4 => return Ok(None),
            Identification::V4(_) => fields.5.udp.pop(),
            Identification::V6(_) if self.skip_v6 => {
                if fragment.offset != 0 {
                    return Ok(None);
                }
                let data = bytes()?;
                self.complete.clear();
                self.complete.extend_from_slice(data);
                return Ok(self.datagram(src, dst));
            }
            Identification::V6(_) if fragment.cut => return Ok(None),
            Identification::V6(_) => None,
        };
        let len = usize::from(fragment.len);
        if len == 0
            || usize::from(fragment.offset) * 8 + len > 65535
            || (fragment.more && len % 8 != 0)
        {
            return Ok(None);
        }
        let data = bytes()?;
        let key = (src, dst, fragment.id);
        if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&key) {
            return Err("too many incomplete UDP datagrams");
        }
        let state = self.pending.entry(key).or_insert_with(|| {
            self.complete.clear();
            Payload {
                bytes: std::mem::take(&mut self.complete),
                ..Payload::default()
            }
        });
        if !state.insert(fragment, data, header)? {
            return Ok(None);
        }
        let Some(payload) = self.pending.remove(&key) else {
            return Ok(None);
        };
        if matches!(fragment.id, Identification::V4(_)) && payload.coverage.header.is_none() {
            return Ok(None);
        }
        self.complete = payload.bytes;
        Ok(self.datagram(src, dst))
    }

    fn datagram(&self, src: Addr, dst: Addr) -> Option<Datagram<'_>> {
        let [a, b, c, d, hi, lo, _, _, ..] = self.complete.as_slice() else {
            return None;
        };
        let sport = u16::from_be_bytes([*a, *b]);
        let dport = u16::from_be_bytes([*c, *d]);
        let size = usize::from(u16::from_be_bytes([*hi, *lo]));
        self.complete
            .get(8..size.min(self.complete.len()))
            .map(|bytes| ((src, sport), (dst, dport), bytes))
    }
}

#[test]
fn holes_duplicates_and_reordered_tail() {
    let mut state = Pending::default();
    let first = Fragment {
        cut: false,
        at: 0,
        id: Identification::V4(1),
        offset: 0,
        len: 8,
        more: true,
    };
    let last = Fragment {
        offset: 2,
        more: false,
        len: 1,
        ..first
    };
    assert!(!state.insert(last, None));
    assert!(!state.insert(first, None));
    assert!(!state.insert(first, None));
    assert!(state.insert(Fragment { offset: 1, ..first }, None));
}

#[test]
fn pending_budget_allows_completion() {
    let mut t = UdpFragments::default();
    let mut fields = Fields::default();
    fields.3 = Some((Addr::default(), Addr::default()));
    let mut feed = |id, offset| {
        fields.5.fragment = Some(Fragment {
            cut: false,
            at: 0,
            id: Identification::V4(id),
            offset,
            len: 8,
            more: offset == 0,
        });
        t.observe(&mut fields)
    };
    for id in 0..4096 {
        assert!(feed(id, 0));
    }
    assert!(!feed(4096, 0));
    assert!(feed(0, 1));
    assert!(feed(4096, 0));
}

#[test]
fn payload_conflicts_and_budget() {
    let mut tracker = UdpPayloads::default();
    let frame = crate::Frame {
        number: 1,
        ts_sec: 0,
        ts_nsec: 0,
        orig_len: 16,
        linktype: 1,
        data: b"abcdefghABCDEFGH",
    };
    let mut fields = Fields::default();
    fields.3 = Some((Addr::default(), Addr::default()));
    let mut feed = |id, offset, more, at| {
        fields.5.fragment = Some(Fragment {
            cut: false,
            id,
            offset,
            len: 8,
            more,
            at,
        });
        tracker
            .observe(&frame, &mut fields)
            .map(|payload| payload.is_some())
    };
    for id in 0..256 {
        assert_eq!(feed(Identification::V4(id), 0, true, 0), Ok(false));
    }
    // Both families share the budget, but never share an identification key.
    assert!(feed(Identification::V6(1), 0, true, 0).is_err());
    assert!(feed(Identification::V4(256), 0, true, 0).is_err());
    assert_eq!(feed(Identification::V4(1), 0, true, 0), Ok(false));
    assert!(feed(Identification::V4(1), 0, true, 8).is_err());
    assert_eq!(feed(Identification::V4(2), 1, false, 8), Ok(false));
    assert_eq!(feed(Identification::V6(1), 0, true, 0), Ok(false));
    assert!(feed(Identification::V6(1), 0, true, 8).is_err());
    assert!(feed(Identification::V4(256), 0, true, 0).is_err());
}

#[test]
fn first_ipv6_fragments_do_not_queue_or_consume_an_ipv4_slot() {
    let mut tracker = UdpPayloads::default().first_ipv6_fragments();
    let frame = crate::Frame {
        number: 1,
        ts_sec: 0,
        ts_nsec: 0,
        orig_len: 16,
        linktype: 1,
        data: b"\x00\x01\x00\x02\x00\x20\0\0payload",
    };
    let mut fields = Fields::default();
    fields.3 = Some((Addr::default(), Addr::default()));
    for id in 0..=256 {
        fields.5.fragment = Some(Fragment {
            id: Identification::V6(id),
            at: 0,
            offset: 0,
            len: 15,
            more: true,
            cut: true,
        });
        let (_, _, bytes) = tracker.observe(&frame, &mut fields).unwrap().unwrap();
        assert_eq!(bytes, b"payload");
    }
    assert!(tracker.pending.is_empty());
}
