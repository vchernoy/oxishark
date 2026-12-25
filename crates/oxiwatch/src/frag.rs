//! IP fragment reassembly. Zeek counts a fragmented datagram once, when the fragment that
//! completes it arrives (observed with Zeek 9.0.2 on `corpus/synthetic/ipv4_fragments.pcap` and
//! the captures of `tools/corpus/gen_conn_gaps.py`): the time is that fragment's, the IP size is
//! the size of the whole datagram, and a datagram that never completes is not counted at all.
//!
//! How overlapping, repeated or inconsistent fragments are combined (the first data received
//! wins; the datagram's size comes from the last fragment and grows when data goes past it; an
//! IPv6 fragment header with offset 0 and no "more fragments" still goes through reassembly) was
//! taken from reading Zeek's `src/Frag.cc` where its documentation is silent, and checked against
//! its output on `corpus/synthetic/edge_seed100.pcap`.
use crate::packet::{Packet, reassembled};
use std::collections::HashMap;
use std::net::IpAddr;

/// Fragments kept per datagram before it is given up.
const MAX_PIECES: usize = 1024;
/// Datagrams being reassembled at once; the oldest is dropped beyond this.
const MAX_DATAGRAMS: usize = 4096;
/// Zeek's `frag_timeout`: a datagram not completed within 5 minutes is forgotten.
const FRAG_TIMEOUT: u64 = 300_000_000_000;

/// Zeek keys fragments on the addresses and the identification only.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    src: IpAddr,
    dst: IpAddr,
    id: u32,
}

#[derive(Debug, Clone, Default)]
struct Datagram {
    /// Data received, as non-overlapping pieces sorted by offset.
    pieces: Vec<(usize, Vec<u8>)>,
    /// Size of the payload, once a last fragment has been seen (0: not known yet).
    size: usize,
    /// The protocol of the payload (from the latest fragment at offset 0).
    proto: u8,
    /// Unfragmented header length, from the first fragment received.
    header: u64,
    /// Time of the first fragment, for the timeout.
    created: u64,
    /// The frame of the first fragment.
    frame: u64,
    /// Order of arrival, to drop the oldest when there are too many.
    order: u64,
}

impl Datagram {
    /// Adds `data` at `offset`, keeping the bytes already received where they overlap.
    fn insert(&mut self, offset: usize, data: &[u8]) {
        let end = offset + data.len();
        let mut at = offset;
        let mut new = Vec::new();
        for (s, d) in &self.pieces {
            let e = s + d.len();
            if e <= at || *s >= end {
                continue;
            }
            if *s > at {
                new.push((at, *s));
            }
            at = at.max(e);
        }
        if at < end {
            new.push((at, end));
        }
        for (s, e) in new {
            if let Some(part) = data.get(s - offset..e - offset) {
                self.pieces.push((s, part.to_vec()));
            }
        }
        self.pieces.sort_by_key(|(s, _)| *s);
    }

    /// The payload, if the datagram is complete.
    fn whole(&mut self) -> Option<Vec<u8>> {
        let first = self.pieces.first()?;
        if first.0 > 0 || self.size == 0 {
            return None;
        }
        // The end of the run of pieces that starts at 0.
        let mut reach = 0;
        let mut gap = false;
        for (s, d) in &self.pieces {
            if *s > reach {
                gap = true;
                break;
            }
            reach = reach.max(s + d.len());
        }
        let last = self.pieces.last().map_or(0, |(s, d)| s + d.len());
        if gap {
            if reach < self.size {
                return None;
            }
            self.size = reach;
        } else if last > self.size {
            self.size = last;
        } else if last < self.size {
            return None;
        }
        let mut out = vec![0u8; self.size];
        for (s, d) in &self.pieces {
            if *s >= self.size {
                break;
            }
            let end = (s + d.len()).min(self.size);
            out.get_mut(*s..end)?.copy_from_slice(d.get(..end - s)?);
        }
        Some(out)
    }
}

/// Datagrams being reassembled.
#[derive(Debug, Default)]
pub(crate) struct Defrag {
    open: HashMap<Key, Datagram>,
    count: u64,
}

impl Defrag {
    /// Returns `p` when it is not a fragment, the reassembled datagram when `p` completes one,
    /// and `None` otherwise.
    pub(crate) fn add(&mut self, mut p: Packet) -> Option<Packet> {
        let Some(frag) = p.frag.take() else {
            return Some(p);
        };
        let key = Key {
            src: p.src,
            dst: p.dst,
            id: frag.id,
        };
        if self
            .open
            .get(&key)
            .is_some_and(|d| p.ts.saturating_sub(d.created) > FRAG_TIMEOUT)
        {
            self.open.remove(&key);
        }
        if !self.open.contains_key(&key) && self.open.len() >= MAX_DATAGRAMS {
            let oldest = self
                .open
                .iter()
                .min_by_key(|(_, d)| d.order)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                self.open.remove(&k);
            }
        }
        self.count += 1;
        let order = self.count;
        let d = self.open.entry(key.clone()).or_insert_with(|| Datagram {
            proto: frag.proto,
            header: frag.header,
            created: p.ts,
            frame: p.frame,
            order,
            ..Datagram::default()
        });
        let upper = frag.offset + frag.data.len();
        if frag.offset == 0 {
            d.proto = frag.proto;
        }
        if !frag.more && d.size == 0 {
            d.size = upper;
        }
        if d.size != 0 && upper > d.size {
            d.size = upper;
        }
        d.insert(frag.offset, &frag.data);
        if d.pieces.len() > MAX_PIECES {
            self.open.remove(&key);
            return None;
        }
        let payload = d.whole()?;
        let (header, proto) = (d.header, d.proto);
        p.first_frame = d.frame;
        self.open.remove(&key);
        p.ip_bytes = header + u64::try_from(payload.len()).unwrap_or(0);
        reassembled(p, proto, frag.v6, payload)
    }
}
