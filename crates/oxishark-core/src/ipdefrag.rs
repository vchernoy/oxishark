//! IPv4 and IPv6 defragmentation (`ip.defragment`, `ipv6.defragment`): the state that goes with
//! the dissector.
//!
//! The dissector in [`crate::dissect`] notes the header of every IPv4 fragment (a [`Header`]).
//! [`IpDefrag::observe`] keeps the fragments of the datagrams not finished yet and returns a
//! [`Note`] for the frame: the fragments (and the length) of a finished datagram, with the fields of
//! the protocols it carries, dissected from the reassembled bytes; for every other fragment only the
//! fact that it is plain data. [`Note::apply`] puts that into the frame's fields.
//!
//! Memory is bounded: a datagram is at most 64 KiB, and the table drops the datagrams started
//! longest ago when it holds too many of them or too many bytes. That is the one place where the
//! result can differ from tshark, which keeps everything.

use crate::dissect::{Compat, Fields};
use std::collections::HashMap;

/// The most datagrams kept while they wait for fragments.
const MAX_DATAGRAMS: usize = 4096;
/// The most fragment bytes kept over all datagrams.
const MAX_BYTES: usize = 32 << 20;

/// What the IPv4 layer of a fragment tells the defragmentation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Header {
    /// The addresses, an IPv4 one in the first four bytes.
    pub(crate) src: [u8; 16],
    pub(crate) dst: [u8; 16],
    pub(crate) v6: bool,
    pub(crate) id: u32,
    /// The protocol above the IPv4 header, or the next header of the fragment header.
    pub(crate) proto: u8,
    /// Fragment offset in bytes.
    pub(crate) offset: usize,
    pub(crate) more: bool,
    /// Where the payload starts in the frame (an address while dissecting, then the offset).
    pub(crate) data_at: usize,
    /// Captured and reported payload bytes of this fragment.
    pub(crate) cap: usize,
    pub(crate) rep: usize,
    /// Length of the field list and of the protocol chain where the IP header ends.
    pub(crate) fields_len: usize,
    pub(crate) chain_len: usize,
    pub(crate) labels_len: usize,
}

/// IPv6 fragments of a datagram may differ in the next header: it is not part of the key.
type Key = (bool, [u8; 16], [u8; 16], u32, u8);

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
struct Piece {
    frame: u32,
    start: usize,
    more: bool,
    data: Vec<u8>,
    overlap: bool,
    conflict: bool,
    /// A second tail, ending elsewhere than the first one.
    tails: bool,
}

#[derive(Debug, Default)]
struct Datagram {
    pieces: Vec<Piece>,
    /// Frame that started the datagram, for the eviction order.
    first: u32,
    bytes: usize,
}

/// The state of the datagrams being reassembled.
#[derive(Debug, Default)]
pub(crate) struct IpDefrag {
    map: HashMap<Key, Datagram>,
    bytes: usize,
}

/// What a fragment frame shows once the defragmentation has seen it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Note {
    /// The captured and reported bytes after the IP header (what the `data` layer shows).
    data: (usize, usize),
    /// The fragment fields of the IP header, and those of the protocols above it.
    ip: Vec<(&'static str, String)>,
    upper: Vec<(&'static str, String)>,
    chain: Vec<&'static str>,
    labels: Option<Box<crate::dissect::IpLabels>>,
    /// Which of the frame's fragment headers this is about.
    v6: bool,
    done: bool,
    /// The UDP header of the reassembled datagram.
    pub(crate) udp: Option<crate::udpconv::Header>,
}

impl Note {
    /// For a fragment found inside a reassembled datagram: it shows as plain data.
    pub(crate) fn inner(f: &Fields, on: [bool; 2]) -> Option<Self> {
        let h = outermost(f, on)?;
        Some(Self {
            data: (h.cap, h.rep),
            v6: h.v6,
            ..Self::default()
        })
    }

    pub(crate) fn is_done(&self) -> bool {
        self.done
    }

    /// Replaces what the dissector made of the fragment: no upper layer unless the datagram is
    /// complete here.
    pub(crate) fn apply(&self, f: &mut Fields) {
        // The lengths are those of this dissection: a plan that keeps fewer fields has fewer.
        let [v4, v6] = &f.5.defrag;
        let Some(h) = (if self.v6 { v6 } else { v4 }).as_deref().copied() else {
            return;
        };
        f.0.truncate(h.fields_len);
        f.truncate_chain(h.chain_len);
        f.splice_labels(h.labels_len, self.labels.as_deref());
        f.clear_upper_layers();
        if !self.done {
            f.unclaimed(self.data.0, self.data.1);
            return;
        }
        for (name, value) in self.ip.iter().chain(&self.upper) {
            f.set(name, value);
        }
        f.extend_chain(&self.chain);
    }
}

impl IpDefrag {
    /// Takes the fragment `h` of frame number `frame` (its payload is at `data[h.data_at..]`).
    pub(crate) fn observe(
        &mut self,
        frame: u32,
        data: &[u8],
        h: &Header,
        f: &Fields,
        compat: Compat,
        on: [bool; 2],
    ) -> Note {
        let mut note = Note {
            data: (h.cap, h.rep),
            v6: h.v6,
            ..Note::default()
        };
        let Some(payload) = h
            .data_at
            .checked_add(h.cap)
            .and_then(|end| data.get(h.data_at..end))
            // An IPv6 fragment the capture cut short is plain data and takes no part.
            .filter(|_| h.cap == h.rep && h.rep != 0)
        else {
            return note;
        };
        let key = (h.v6, h.src, h.dst, h.id, if h.v6 { 0 } else { h.proto });
        let start = h.offset;
        let entry = self.map.entry(key).or_insert_with(|| Datagram {
            first: frame,
            ..Datagram::default()
        });
        let mut piece = Piece {
            frame,
            start,
            more: h.more,
            data: payload.to_vec(),
            overlap: false,
            conflict: false,
            tails: false,
        };
        if !piece.more {
            let first = entry
                .pieces
                .iter()
                .find(|p| !p.more)
                .map(|p| p.start + p.data.len());
            piece.tails = first.is_some_and(|end| end != piece.start + piece.data.len());
        }
        self.bytes += piece.data.len();
        entry.bytes += piece.data.len();
        entry.pieces.push(piece);
        if let Some(bytes) = complete(&entry.pieces) {
            if let Some(done) = self.map.remove(&key) {
                self.bytes = self.bytes.saturating_sub(done.bytes);
                let mut pieces = done.pieces;
                // The fragment that completes the datagram names its protocol.
                note.finish(&mut pieces, &bytes, f, compat, h, on);
            }
        } else if self.map.len() > MAX_DATAGRAMS || self.bytes > MAX_BYTES {
            self.evict(key);
        }
        note
    }

    fn evict(&mut self, keep: Key) {
        while self.map.len() > MAX_DATAGRAMS || self.bytes > MAX_BYTES {
            let Some(oldest) = self
                .map
                .iter()
                .filter(|(k, _)| **k != keep)
                .min_by_key(|(_, d)| d.first)
                .map(|(k, _)| *k)
            else {
                break;
            };
            if let Some(gone) = self.map.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(gone.bytes);
            }
        }
    }
}

/// The fragment of the frame to reassemble: the outermost one whose IP version is switched `on`.
pub(crate) fn outermost(f: &Fields, on: [bool; 2]) -> Option<Header> {
    let enabled = f.5.defrag.iter().zip(on).filter(|(_, on)| *on);
    enabled
        .filter_map(|(h, _)| h.as_deref().copied())
        .min_by_key(|h| h.data_at)
}

/// The reassembled bytes when the pieces cover everything up to the tail.
fn complete(pieces: &[Piece]) -> Option<Vec<u8>> {
    let end = pieces
        .iter()
        .find(|p| !p.more)
        .map(|p| p.start + p.data.len())?;
    let mut sorted: Vec<&Piece> = pieces.iter().collect();
    sorted.sort_by_key(|p| p.start);
    // Cheap test first: the pieces by offset leave no gap before the end.
    let mut reach = 0;
    for p in &sorted {
        if p.start > reach {
            break;
        }
        reach = reach.max(p.start + p.data.len());
    }
    if reach < end {
        return None;
    }
    let mut data = vec![0u8; end];
    let mut covered = vec![false; end];
    for p in sorted {
        for (i, b) in p.data.iter().enumerate().take(end.saturating_sub(p.start)) {
            let at = p.start + i;
            // The bytes that came first stay.
            if let (Some(slot), Some(seen)) = (data.get_mut(at), covered.get_mut(at)) {
                if !*seen {
                    *slot = *b;
                    *seen = true;
                }
            }
        }
    }
    covered.iter().all(|c| *c).then_some(data)
}

/// The name of an IP defragmentation field: `ip.*` for IPv4, `ipv6.*` for IPv6.
fn name(v6: bool, tail: &'static str) -> &'static str {
    macro_rules! pick {
        ($($t:literal),*) => {
            match (v6, tail) {
                $((false, $t) => concat!("ip.", $t), (true, $t) => concat!("ipv6.", $t),)*
                _ => "",
            }
        };
    }
    pick!(
        "fragments",
        "fragment",
        "fragment.error",
        "fragment.overlap",
        "fragment.overlap.conflict",
        "fragment.multipletails",
        "fragment.toolongfragment",
        "fragment.count",
        "reassembled.length",
        "reassembled.data"
    )
}

fn hex(bytes: &[u8]) -> String {
    crate::dissect::hex_text(bytes)
}

impl Note {
    fn finish(
        &mut self,
        pieces: &mut [Piece],
        bytes: &[u8],
        f: &Fields,
        compat: Compat,
        h: &Header,
        on: [bool; 2],
    ) {
        let v6 = h.v6;
        // Walk the fragments by offset (equal offsets in arrival order): one that starts before
        // the furthest end seen so far overlaps, and conflicts if its bytes differ from the ones
        // that came first.
        pieces.sort_by_key(|p| p.start);
        let mut seen = 0usize;
        for p in pieces.iter_mut() {
            if p.start >= bytes.len() {
                // Entirely past the end: only reported as too long.
                continue;
            }
            p.overlap = p.start < seen;
            let take = p.data.len().min(bytes.len().saturating_sub(p.start));
            let cut = seen.saturating_sub(p.start).min(take);
            p.conflict = cut > 0 && p.data.get(..cut) != bytes.get(p.start..p.start + cut);
            seen = seen.max(p.start + p.data.len());
        }
        let order: Vec<&Piece> = pieces.iter().collect();
        self.done = true;
        // IPv4 shows the bytes here; the IPv6 field has no value of its own.
        let whole = if v6 { "1".to_owned() } else { hex(bytes) };
        self.ip.push((name(v6, "fragments"), whole));
        let end = bytes.len();
        for p in &order {
            let long = p.start + p.data.len() > end;
            if p.conflict || p.tails || long {
                self.ip
                    .push((name(v6, "fragment.error"), p.frame.to_string()));
            } else {
                self.ip.push((name(v6, "fragment"), p.frame.to_string()));
            }
            let yes = if compat == Compat::V40 { "1" } else { "True" };
            for (on, name) in [
                (p.overlap, name(v6, "fragment.overlap")),
                (p.conflict, name(v6, "fragment.overlap.conflict")),
                (p.tails, name(v6, "fragment.multipletails")),
                (long, name(v6, "fragment.toolongfragment")),
            ] {
                if on {
                    self.ip.push((name, yes.to_owned()));
                }
            }
        }
        self.ip
            .push((name(v6, "fragment.count"), pieces.len().to_string()));
        self.ip
            .push((name(v6, "reassembled.length"), bytes.len().to_string()));
        self.ip.push((name(v6, "reassembled.data"), hex(bytes)));
        let upper = crate::dissect::dissect_reassembled(f, (h.proto, v6), on, bytes);
        self.upper = upper.fields;
        self.chain = upper.chain;
        self.udp = upper.udp;
        self.labels = upper.labels;
    }
}
