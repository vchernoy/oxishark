//! Track the IPv4 byte ranges required for a UDP statistics hit, without
//! retaining packet data. Only the first fragment supplies the UDP ports.
use super::{Addr, Fields, HashMap};
use crate::dissect::TapUdp;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Fragment {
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

#[test]
fn holes_duplicates_and_reordered_tail() {
    let mut state = Pending::default();
    let first = Fragment {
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
