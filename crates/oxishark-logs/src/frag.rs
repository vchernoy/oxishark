//! IP fragment reassembly. Zeek counts a fragmented datagram once, when its last missing
//! fragment arrives (observed with Zeek 9.0.2 on `corpus/synthetic/ipv4_fragments.pcap` and
//! `tools/corpus/gen_conn_gaps.py`): the time is that fragment's, the IP size is the size of
//! the whole datagram, and a datagram that never completes is not counted at all.
use crate::packet::{Packet, reassembled};
use std::collections::HashMap;
use std::net::IpAddr;

/// Fragments kept per datagram before it is given up.
const MAX_PIECES: usize = 1024;
/// Datagrams being reassembled at once; the oldest is dropped beyond this.
const MAX_DATAGRAMS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    id: u32,
}

#[derive(Debug, Clone, Default)]
struct Datagram {
    /// Fragment data by offset.
    pieces: Vec<(usize, Vec<u8>)>,
    /// End of the datagram, once the last fragment is seen.
    total: Option<usize>,
    /// Unfragmented header length, from the first fragment.
    header: Option<u64>,
    /// Order of arrival, to drop the oldest when there are too many.
    order: u64,
    /// A fragment was cut by the snap length: the datagram can be counted but not read.
    cut: bool,
}

impl Datagram {
    /// The payload, if every byte from 0 to the end has arrived.
    fn whole(&self) -> Option<Vec<u8>> {
        let total = self.total?;
        let mut sorted: Vec<&(usize, Vec<u8>)> = self.pieces.iter().collect();
        sorted.sort_by_key(|(o, _)| *o);
        let mut out = vec![0u8; total];
        let mut covered = 0;
        for (offset, data) in sorted {
            if *offset > covered {
                return None;
            }
            let end = (offset + data.len()).min(total);
            if end > covered {
                let from = covered - offset;
                let part = data.get(from..end - offset)?;
                out.get_mut(covered..end)?.copy_from_slice(part);
                covered = end;
            }
        }
        (covered >= total).then_some(out)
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
            proto: frag.proto,
            id: frag.id,
        };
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
            order,
            ..Datagram::default()
        });
        // The declared length of this fragment's data counts even when it was not captured.
        let declared = if frag.complete {
            frag.data.len()
        } else {
            d.cut = true;
            frag.data.len()
        };
        if !frag.more {
            d.total = Some(frag.offset + declared);
        }
        if frag.offset == 0 {
            d.header = Some(frag.header);
        }
        d.pieces.push((frag.offset, frag.data));
        if d.pieces.len() > MAX_PIECES {
            self.open.remove(&key);
            return None;
        }
        let payload = d.whole()?;
        let header = d.header.unwrap_or(if frag.v6 { 40 } else { 20 });
        self.open.remove(&key);
        p.ip_bytes = header + u64::try_from(payload.len()).unwrap_or(0);
        reassembled(p, frag.proto, frag.v6, payload)
    }
}
