//! Track the IPv4 byte ranges required for a UDP statistics hit, without
//! retaining packet data. Standalone UDP follow additionally keeps payload bytes.
use super::{Addr, Fields, HashMap};
use crate::dissect::TapUdp;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Fragment {
    pub(crate) at: usize,
    pub(crate) id: u16,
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
        let header = fields.5.udp.pop();
        let end = u32::from(frag.offset) * 8 + u32::from(frag.len);
        if frag.len == 0 || end > 65535 || (frag.more && frag.len % 8 != 0) {
            return true;
        }
        let key = (src, dst, frag.id);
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
            return Err("conflicting IPv4 fragment lengths");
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
                return Err("conflicting IPv4 fragment bytes");
            }
        }
        self.bytes.resize(self.bytes.len().max(end), 0);
        self.bytes
            .get_mut(start..end)
            .ok_or("invalid IPv4 fragment range")?
            .copy_from_slice(data);
        Ok(self.coverage.insert(fragment, header))
    }
}

/// Bounded IPv4 fragment payloads for standalone UDP follow.
#[derive(Default)]
pub struct UdpPayloads {
    pending: HashMap<(Addr, Addr, u16), Payload>,
    complete: Vec<u8>,
}

type Datagram<'a> = (super::Endpoint, super::Endpoint, &'a [u8]);

impl UdpPayloads {
    /// Consume a fragment before iterating ordinary UDP taps. Return a
    /// complete payload only on the frame that fills the final hole.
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
        let header = fields.5.udp.pop();
        let len = usize::from(fragment.len);
        if len == 0
            || usize::from(fragment.offset) * 8 + len > 65535
            || (fragment.more && len % 8 != 0)
        {
            return Ok(None);
        }
        let data = frame
            .data
            .get(fragment.at..)
            .and_then(|bytes| bytes.get(..len))
            .ok_or("invalid IPv4 fragment range")?;
        let key = (src, dst, fragment.id);
        if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&key) {
            return Err("too many incomplete IPv4 UDP datagrams");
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
        let Some(udp) = payload.coverage.header else {
            return Ok(None);
        };
        self.complete = payload.bytes;
        let size = crate::dissect::be16(&self.complete, 4).map_or(0, usize::from);
        Ok(self
            .complete
            .get(8..size.min(self.complete.len()))
            .map(|bytes| ((src, udp.sport), (dst, udp.dport), bytes)))
    }
}

#[test]
fn holes_duplicates_and_reordered_tail() {
    let mut state = Pending::default();
    let first = Fragment {
        at: 0,
        id: 1,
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
            at: 0,
            id,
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
        assert_eq!(feed(id, 0, true, 0), Ok(false));
    }
    assert!(feed(256, 0, true, 0).is_err());
    assert_eq!(feed(1, 0, true, 0), Ok(false));
    assert!(feed(1, 0, true, 8).is_err());
    assert_eq!(feed(2, 1, false, 8), Ok(false));
    assert_eq!(feed(256, 0, true, 0), Ok(false));
}
