//! IPv4 and IPv6 defragmentation (`ip.defragment`, `ipv6.defragment`): the state that goes with
//! the dissector.
//!
//! The dissector in [`crate::dissect`] notes the header of every IPv4 fragment (a [`Header`]).
//! [`IpDefrag::observe`] keeps the fragments of the datagrams not finished yet and returns a
//! [`Note`] for the frame: the fragments (and the length) of a finished datagram, with the fields of
//! the protocols it carries, dissected from the reassembled bytes; for every other fragment only the
//! fact that it is plain data. [`Note::apply`] puts that into the frame's fields.
//!
//! Memory is bounded, also for one datagram that never completes: when the table holds too many
//! datagrams, bytes or fragments, it drops the ones started longest ago, or the one being filled if
//! that has grown far beyond what a datagram can carry. That is the one place where the result can
//! differ from tshark, which keeps everything.
//!
//! The time is close to linear in the number of fragments, whatever their order (#830): a datagram
//! keeps the byte ranges it covers, so a fragment only has to look up its place among them, and the
//! fragments are walked once, when the datagram is complete.

use crate::dissect::{Compat, Fields, HeaderPresence};
use std::collections::{BTreeMap, HashMap};

/// The most datagrams kept while they wait for fragments.
const MAX_DATAGRAMS: usize = 4096;
/// The most fragment bytes kept over all datagrams.
const MAX_BYTES: usize = 32 << 20;
/// The most fragments kept over all datagrams: tiny ones cost more than their bytes (a [`Piece`]
/// and a range, 24 bytes).
const MAX_PIECES: usize = 512 << 10;

/// The most room a chunk gets for further fragments.
const MAX_CHUNK: usize = 64 << 10;

/// The most datagrams of rejected frames remembered for one accepted frame.
const MAX_REJECTED: usize = 64 << 10;

/// What a table keeps at most, over all its datagrams.
#[derive(Debug, Clone, Copy)]
struct Limits {
    datagrams: usize,
    bytes: usize,
    pieces: usize,
}

impl Limits {
    /// A datagram beyond this share of a limit is not an ordinary one that would complete if it
    /// were kept: 1 MiB is over eight times what the offsets can address, and 64 Ki fragments are
    /// eight times the most a datagram needs.
    const SHARE_BYTES: usize = 32;
    const SHARE_PIECES: usize = 8;
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            datagrams: MAX_DATAGRAMS,
            bytes: MAX_BYTES,
            pieces: MAX_PIECES,
        }
    }
}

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
    /// The protocols without fields that were found so far.
    pub(crate) presence: HeaderPresence,
    /// How many layers there are up to the IP header or the fragment header.
    pub(crate) depth: usize,
}

/// The identification of an IPv4 fragment is mixed with its protocol and the outermost VLAN ID, as
/// tshark does; IPv6 fragments of a datagram may differ in the next header.
type Key = (bool, [u8; 16], [u8; 16], u32);

/// A fragment received; its bytes are in [`Datagram::chunks`].
#[derive(Debug, Clone, Copy)]
struct Piece {
    frame: u32,
    /// The bytes of the datagram it holds, `start..end`.
    start: u32,
    end: u32,
    more: bool,
}

#[derive(Debug, Default)]
struct Datagram {
    /// The fragments as they arrived.
    pieces: Vec<Piece>,
    /// Their bytes in the same order. Each fragment is in one chunk; tiny ones share chunks.
    chunks: Vec<Vec<u8>>,
    bytes: usize,
    /// The byte ranges covered so far, by offset; they neither overlap nor touch. Each starts
    /// at an offset that a header can hold, so there are at most 8192.
    ranges: Vec<(u32, u32)>,
    /// Where the datagram ends, from the first fragment without "more fragments".
    tail: Option<u32>,
    /// Its place in [`IpDefrag::order`].
    serial: u64,
    /// See [`IpDefrag::verdict`].
    stands_for: Option<u64>,
}

impl Datagram {
    /// Adds a fragment, and says whether the fragments cover everything up to the tail.
    fn push(&mut self, piece: Piece, payload: &[u8]) -> bool {
        match self.chunks.last_mut() {
            Some(last) if last.capacity() - last.len() >= payload.len() => {
                last.extend_from_slice(payload);
            }
            _ => {
                let more = (self.bytes / 2).min(MAX_CHUNK) / payload.len().max(1);
                let mut chunk = Vec::with_capacity(payload.len() * more.max(1));
                chunk.extend_from_slice(payload);
                self.chunks.push(chunk);
            }
        }
        self.bytes += payload.len();
        self.pieces.push(piece);
        if !piece.more && self.tail.is_none() {
            self.tail = Some(piece.end);
        }
        self.cover(piece.start, piece.end);
        match (self.tail, self.ranges.first()) {
            (Some(tail), Some((0, reach))) => *reach >= tail,
            _ => false,
        }
    }

    /// Adds `start..end` to the ranges and merges it with those it overlaps or touches.
    fn cover(&mut self, start: u32, end: u32) {
        // Fragments mostly come in order.
        if let Some(last) = self.ranges.last_mut() {
            if last.0 <= start && start <= last.1 {
                last.1 = last.1.max(end);
                return;
            }
        }
        let from = self.ranges.partition_point(|r| r.1 < start);
        let to = self.ranges.partition_point(|r| r.0 <= end);
        let merged = self
            .ranges
            .get(from..to)
            .and_then(|hit| Some((hit.first()?.0.min(start), hit.last()?.1.max(end))));
        self.ranges
            .splice(from..to, [merged.unwrap_or((start, end))]);
    }

    /// The reassembled bytes of a complete datagram and its fragments by offset (equal offsets in
    /// arrival order). A fragment that starts before the furthest end seen so far overlaps, and
    /// conflicts if its bytes differ from the ones that came first in that order, which stay.
    fn assemble(&self) -> (Vec<u8>, Vec<Shown>) {
        let end = self.tail.unwrap_or(0);
        let mut order: Vec<(Piece, &[u8])> = Vec::with_capacity(self.pieces.len());
        let mut chunks = self.chunks.iter();
        let mut chunk: &[u8] = &[];
        for piece in &self.pieces {
            if chunk.is_empty() {
                chunk = chunks.next().map_or(&[], Vec::as_slice);
            }
            let len = (piece.end - piece.start) as usize;
            let (data, rest) = chunk.split_at_checked(len).unwrap_or((chunk, &[]));
            order.push((*piece, data));
            chunk = rest;
        }
        order.sort_by_key(|(p, _)| p.start);
        let mut bytes: Vec<u8> = Vec::with_capacity(end as usize);
        let mut seen = 0u32;
        let mut shown = Vec::with_capacity(order.len());
        for (p, data) in order {
            let mut s = Shown {
                frame: p.frame,
                overlap: false,
                conflict: false,
                tails: !p.more && p.end != end,
                long: p.end > end,
            };
            // One entirely past the end is only reported as too long.
            if p.start < end {
                s.overlap = p.start < seen;
                let data = data
                    .get(..(end.min(p.end) - p.start) as usize)
                    .unwrap_or(data);
                let known = data.len().min(seen.saturating_sub(p.start) as usize);
                let (old, new) = data.split_at_checked(known).unwrap_or((data, &[]));
                let start = p.start as usize;
                s.conflict = !old.is_empty() && bytes.get(start..start + known) != Some(old);
                bytes.extend_from_slice(new);
                seen = seen.max(p.end);
            }
            shown.push(s);
        }
        (bytes, shown)
    }
}

/// How a fragment of a finished datagram is listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
struct Shown {
    frame: u32,
    overlap: bool,
    conflict: bool,
    /// A second tail, ending elsewhere than the first one.
    tails: bool,
    /// It goes past the end.
    long: bool,
}

/// The state of the datagrams being reassembled.
#[derive(Debug, Default)]
pub(crate) struct IpDefrag {
    map: HashMap<Key, Datagram>,
    /// The datagrams in the order they were started, for the eviction.
    order: BTreeMap<u64, Key>,
    started: u64,
    /// Fragments and their bytes over all datagrams.
    pieces: usize,
    bytes: usize,
    limits: Limits,
    /// Unfinished datagrams dropped to stay within the limits.
    dropped: u64,
    /// The datagram of the last fragment, how deep the fragment was, and whether it completed it.
    last: Option<(Key, usize, bool)>,
    /// First pass: the datagrams completed by rejected frames since the last accepted one, with
    /// the last record that completed them and how deep its fragment was.
    rejected: HashMap<Key, (u64, usize)>,
    /// Second pass: a datagram that the frame with this number shows (see [`IpDefrag::reject`]).
    passed: Option<(u32, Key, Datagram)>,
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
    /// An echo message in the reassembled datagram.
    pub(crate) echo: Option<crate::stats::icmp::Echo>,
    /// A whole first fragment quoted in an ICMP error: its upper layers (recorded in the fields) go.
    quoted: bool,
    /// Two passes: the frame that completes the datagram of this fragment (0 when unknown).
    reassembled_in: u32,
    /// Of a whole datagram: the protocol above IP and which defragmentation is on.
    above: (u8, [bool; 2]),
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

    /// For a whole first fragment quoted in an ICMP error: nothing of it above IP.
    pub(crate) fn quoted() -> Self {
        Self {
            quoted: true,
            ..Self::default()
        }
    }

    /// The note only cuts a quoted whole first fragment: its frame is not a fragment.
    pub(crate) fn is_quoted_only(&self) -> bool {
        self.quoted
    }

    pub(crate) fn is_done(&self) -> bool {
        self.done
    }

    pub(crate) fn set_reassembled_in(&mut self, frame: u32) {
        self.reassembled_in = frame;
    }

    /// The frames of the fragments of the datagram this note completes (the last one included).
    pub(crate) fn pieces(&self) -> Vec<u32> {
        self.ip
            .iter()
            .filter(|(name, _)| name.ends_with(".fragment") || name.ends_with(".fragment.error"))
            .filter_map(|(_, frame)| frame.parse().ok())
            .collect()
    }

    /// Replaces what the dissector made of the fragment: no upper layer unless the datagram is
    /// complete here.
    pub(crate) fn apply(&self, f: &mut Fields) {
        if self.quoted {
            if let Some((start, end)) = f.5.quoted_fragment {
                f.cut_span(start, end);
            }
            self.correct_layer(f);
            return;
        }
        // The lengths are those of this dissection: a plan that keeps fewer fields has fewer.
        let [v4, v6] = &f.5.defrag;
        let Some(h) = (if self.v6 { v6 } else { v4 }).as_deref().copied() else {
            return;
        };
        f.0.truncate(h.fields_len);
        f.truncate_chain(h.chain_len);
        f.splice_labels(h.labels_len, self.labels.as_deref());
        f.restore_presence(h.presence);
        f.clear_upper_layers();
        self.correct_layer(f);
        if !self.done {
            // A fragment with no byte after its header shows nothing, not even a short frame
            // (observed on 4.2.2 and 4.6.4 for IPv6, `ipv6_extensions.py`, and on 4.2.2 for IPv4).
            if self.data.0 > 0 {
                f.unclaimed(self.data.0, self.data.1);
            }
            if self.reassembled_in != 0 {
                let name = if self.v6 {
                    "ipv6.reassembled.in"
                } else {
                    "ip.reassembled_in"
                };
                f.set(name, self.reassembled_in);
            }
            return;
        }
        let read = self.with_layers(f);
        for (name, value) in self.ip.iter().chain(read.as_ref().unwrap_or(&self.upper)) {
            // Not a field that a caller can ask for, so `set` would leave it out.
            if *name == crate::http::MALFORMED {
                f.malformed_item();
            } else {
                f.set(name, value);
            }
        }
        f.extend_chain(&self.chain);
    }

    /// For a filter that reads the bytes of protocols: the fields above IP with these bytes. The
    /// note does not hold them, but the whole datagram.
    fn with_layers(&self, f: &Fields) -> Option<Vec<(&'static str, String)>> {
        if !f.reads_layers() {
            return None;
        }
        let bytes = self.datagram()?;
        let (proto, on) = self.above;
        Some(crate::dissect::dissect_reassembled(f, (proto, self.v6), on, &bytes).fields)
    }

    /// The bytes of the whole datagram.
    fn datagram(&self) -> Option<Vec<u8>> {
        let wanted = name(self.v6, "reassembled.data");
        let (_, hex) = self.ip.iter().find(|(name, _)| *name == wanted)?;
        crate::layers::bytes(hex)
    }

    /// For a filter that reads the bytes of protocols: the length of the IPv6 headers counts those
    /// in the whole datagram.
    fn correct_layer(&self, f: &mut Fields) {
        if self.v6 && f.reads_layers() {
            let whole = self.datagram();
            f.fragment_layer(whole.as_deref().map(|bytes| (self.above.0, bytes)));
        }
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
        let Some((key, complete)) = self.add(frame, data, h) else {
            return note;
        };
        let done = if complete {
            self.take(&key)
        } else {
            self.passed
                .take_if(|(to, of, _)| (*to, *of) == (frame, key))
                .map(|(_, _, d)| d)
        };
        // The fragment shown with the datagram names its protocol.
        if let Some(done) = done {
            note.finish(&done, f, compat, h, on);
        }
        note
    }

    /// First pass of a two-pass run: whether the read filter accepts the capture record `record`.
    /// To be called for every record, after [`IpDefrag::observe`] if it is a fragment.
    ///
    /// A rejected frame has the number that the next accepted one gets. Observed (#774): when it
    /// completed a datagram and the frame that gets its number is a fragment of the same addresses,
    /// identification and protocol, as many layers deep, the second pass shows the datagram on that
    /// frame, unless the frame belongs to another datagram that completes later.
    pub(crate) fn verdict(&mut self, record: u64, accepted: bool) {
        let last = self.last.take();
        if !accepted {
            if let Some((key, depth, true)) = last {
                if self.rejected.len() >= MAX_REJECTED {
                    self.rejected.clear();
                }
                self.rejected.insert(key, (record, depth));
            }
            return;
        }
        if self.rejected.is_empty() {
            return;
        }
        if let Some((key, depth, false)) = last {
            let completed = self
                .rejected
                .get(&key)
                .filter(|(_, as_deep)| *as_deep == depth);
            if let (Some(d), Some((record, _))) = (self.map.get_mut(&key), completed) {
                d.stands_for = Some(*record);
            }
        }
        self.rejected.clear();
    }

    /// After the first pass: the rejected records whose datagram an accepted frame shows.
    pub(crate) fn shown_later(&self) -> impl Iterator<Item = u64> {
        self.map.values().filter_map(|d| d.stands_for)
    }

    /// Second pass: takes a fragment that the read filter rejects, with the number `frame` of the
    /// next accepted frame. `shown`: that one shows the datagram completed here.
    pub(crate) fn reject(&mut self, frame: u32, data: &[u8], h: &Header, shown: bool) {
        if let Some((key, true)) = self.add(frame, data, h) {
            let done = self.take(&key);
            if shown {
                self.passed = done.map(|d| (frame, key, d));
            }
        }
    }

    /// Keeps the fragment, unless it takes no part. Returns its datagram and whether that is
    /// complete now.
    fn add(&mut self, frame: u32, data: &[u8], h: &Header) -> Option<(Key, bool)> {
        let payload = h
            .data_at
            .checked_add(h.cap)
            .and_then(|end| data.get(h.data_at..end))
            // An IPv6 fragment the capture cut short is plain data and takes no part.
            .filter(|_| h.cap == h.rep && h.rep != 0)?;
        let key = (h.v6, h.src, h.dst, h.id);
        // Offsets stay below 64 KiB and frames below 4 GiB.
        let start = u32::try_from(h.offset).ok()?;
        let end = start.checked_add(u32::try_from(payload.len()).ok()?)?;
        let entry = self.map.entry(key).or_insert_with(|| {
            self.started += 1;
            self.order.insert(self.started, key);
            Datagram {
                serial: self.started,
                ..Datagram::default()
            }
        });
        self.pieces += 1;
        self.bytes += payload.len();
        let piece = Piece {
            frame,
            start,
            end,
            more: h.more,
        };
        let complete = entry.push(piece, payload);
        if !complete {
            self.evict(&key);
        }
        self.last = Some((key, h.depth, complete));
        Some((key, complete))
    }

    /// Unfinished datagrams dropped so far to stay within the limits.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped
    }

    fn take(&mut self, key: &Key) -> Option<Datagram> {
        let gone = self.map.remove(key)?;
        self.order.remove(&gone.serial);
        self.pieces = self.pieces.saturating_sub(gone.pieces.len());
        self.bytes = self.bytes.saturating_sub(gone.bytes);
        Some(gone)
    }

    /// Drops datagrams until the rest fits. `filled` got the last fragment.
    fn evict(&mut self, filled: &Key) {
        loop {
            let full = self.bytes > self.limits.bytes || self.pieces > self.limits.pieces;
            if !full && self.map.len() <= self.limits.datagrams {
                break;
            }
            // Fragments repeated without end under one identification must not cost the others.
            let flood = full
                && self.map.get(filled).is_some_and(|d| {
                    d.bytes > self.limits.bytes / Limits::SHARE_BYTES
                        || d.pieces.len() > self.limits.pieces / Limits::SHARE_PIECES
                });
            let gone = if flood {
                Some(*filled)
            } else {
                self.order.values().find(|k| *k != filled).copied()
            };
            if gone.and_then(|k| self.take(&k)).is_none() {
                break;
            }
            self.dropped += 1;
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
    fn finish(&mut self, done: &Datagram, f: &Fields, compat: Compat, h: &Header, on: [bool; 2]) {
        let v6 = h.v6;
        let (bytes, order) = done.assemble();
        let bytes = bytes.as_slice();
        self.done = true;
        self.above = (h.proto, on);
        // IPv4 shows the bytes here; the IPv6 field has no value of its own.
        let whole = if v6 { "1".to_owned() } else { hex(bytes) };
        self.ip.push((name(v6, "fragments"), whole));
        for p in &order {
            if p.conflict || p.tails || p.long {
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
                (p.long, name(v6, "fragment.toolongfragment")),
            ] {
                if on {
                    self.ip.push((name, yes.to_owned()));
                }
            }
        }
        self.ip
            .push((name(v6, "fragment.count"), order.len().to_string()));
        self.ip
            .push((name(v6, "reassembled.length"), bytes.len().to_string()));
        self.ip.push((name(v6, "reassembled.data"), hex(bytes)));
        let upper = crate::dissect::dissect_reassembled(f, (h.proto, v6), on, bytes);
        self.upper = upper.fields;
        self.chain = upper.chain;
        self.udp = upper.udp;
        self.echo = upper.echo;
        self.labels = upper.labels;
    }
}

/// IPv6 fragments for the statistics taps (#100). tshark queues an IPv6 packet for its taps only
/// once the datagram is whole: a fragment that does not complete one is not counted, and the frame
/// that completes it is, with the UDP header of the reassembled datagram.
#[derive(Debug, Default)]
pub struct StatsFragments {
    table: IpDefrag,
}

impl StatsFragments {
    /// Unfinished datagrams dropped so far to stay within the limits.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.table.dropped()
    }

    /// Takes the next frame (in file order), dissected into `f`, and sets its IPv6 and UDP taps.
    pub fn observe(&mut self, fr: &crate::Frame<'_>, f: &mut Fields) {
        let on = [false, true];
        let Some(h) = outermost(f, on).filter(|h| h.v6) else {
            return;
        };
        let number = u32::try_from(fr.number).unwrap_or(u32::MAX);
        let note = self.table.observe(number, fr.data, &h, f, f.compat(), on);
        if !note.is_done() {
            return;
        }
        let taps = &mut f.5;
        if let Some((src, dst)) = f.3 {
            taps.ip.push(crate::dissect::TapIp {
                ttl: 0,
                src,
                dst,
                error: false,
                cut: false,
            });
        }
        if let Some(u) = note.udp {
            taps.udp.push(crate::dissect::TapUdp {
                payload_at: 0,
                payload_len: 0,
                src: u.src.0,
                dst: u.dst.0,
                sport: u.src.1,
                dport: u.dst.1,
                error: false,
                ssdp: u.ssdp,
            });
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn a_quoted_note_cuts_the_recorded_span_and_is_no_fragment() {
        let mut f = Fields::default();
        f.set("ip.src", 1);
        f.set("udp.srcport", 2);
        f.set("icmp.checksum", 3);
        f.5.quoted_fragment = Some(((1, 0, 0), (2, 0, 0)));
        let note = Note::quoted();
        assert!(note.is_quoted_only());
        note.apply(&mut f);
        let names: Vec<_> = f.0.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, ["ip.src", "icmp.checksum"]);
        // Without a recorded span there is nothing to cut.
        f.5.quoted_fragment = None;
        note.apply(&mut f);
        assert_eq!(f.0.len(), 2);
    }

    /// The rules as they were first written down: everything is walked again for each fragment.
    fn reference(pieces: &[(Piece, Vec<u8>)]) -> Option<(Vec<u8>, Vec<Shown>)> {
        let tail = pieces.iter().find(|(p, _)| !p.more)?.0.end as usize;
        let mut sorted: Vec<_> = pieces.iter().collect();
        sorted.sort_by_key(|(p, _)| p.start);
        let mut bytes: Vec<Option<u8>> = vec![None; tail];
        for (p, data) in &sorted {
            for (slot, b) in bytes.iter_mut().skip(p.start as usize).zip(data) {
                slot.get_or_insert(*b);
            }
        }
        let bytes = bytes.into_iter().collect::<Option<Vec<u8>>>()?;
        let mut seen = 0;
        let mut shown = Vec::new();
        for (p, data) in sorted {
            let (start, end) = (p.start as usize, p.end as usize);
            let inside = start < tail;
            let known = start..seen.min(end).min(tail).max(start);
            shown.push(Shown {
                frame: p.frame,
                overlap: inside && start < seen,
                conflict: inside && data[..known.len()] != bytes[known],
                tails: !p.more && end != tail,
                long: end > tail,
            });
            if inside {
                seen = seen.max(end);
            }
        }
        Some((bytes, shown))
    }

    struct Random(u64);

    impl Random {
        fn below(&mut self, n: u32) -> u32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            u32::try_from((self.0 >> 20) % u64::from(n)).expect("below n")
        }
    }

    #[test]
    fn any_fragments_give_what_the_plain_rules_give() {
        let mut rnd = Random(0x9e37_79b9_7f4a_7c15);
        let (mut finished, mut flagged) = (0, 0);
        for _ in 0..20_000 {
            let mut datagram = Datagram::default();
            let mut kept: Vec<(Piece, Vec<u8>)> = Vec::new();
            let blocks = 2 + rnd.below(12);
            for frame in 1..40 {
                let start = rnd.below(blocks);
                // Lengths that are no multiple of the offset unit occur in broken packets.
                let most = if rnd.below(4) == 0 { 9 } else { 4 };
                let len = 1 + rnd.below(most);
                let piece = Piece {
                    frame,
                    start: start * 2,
                    end: start * 2 + len,
                    more: rnd.below(5) != 0,
                };
                let noise = u8::from(rnd.below(12) == 0);
                let data: Vec<u8> = (piece.start..piece.end)
                    .map(|at| u8::try_from(at).expect("small") ^ noise)
                    .collect();
                let done = datagram.push(piece, &data);
                kept.push((piece, data));
                let expected = reference(&kept);
                assert_eq!(done, expected.is_some(), "{kept:?}");
                if let Some(expected) = expected {
                    assert_eq!(datagram.assemble(), expected, "{kept:?}");
                    finished += 1;
                    flagged += u32::from(expected.1.iter().any(|s| s.conflict && s.long));
                    break;
                }
            }
        }
        assert!(finished > 5_000 && flagged > 100, "{finished} {flagged}");
    }

    fn header(id: u32, offset: usize, more: bool, len: usize) -> Header {
        Header {
            src: [1; 16],
            dst: [2; 16],
            v6: false,
            id,
            proto: 253,
            offset,
            more,
            data_at: 0,
            cap: len,
            rep: len,
            fields_len: 0,
            chain_len: 0,
            labels_len: 0,
            presence: HeaderPresence::default(),
            depth: 0,
        }
    }

    /// Feeds one fragment and says whether it completed its datagram.
    fn feed(table: &mut IpDefrag, h: &Header) -> bool {
        let data = vec![7; h.cap];
        let done = table
            .observe(1, &data, h, &Fields::default(), Compat::V42, [true; 2])
            .is_done();
        let (pieces, bytes) = table
            .map
            .values()
            .fold((0, 0), |(n, b), d| (n + d.pieces.len(), b + d.bytes));
        assert_eq!((table.pieces, table.bytes), (pieces, bytes));
        assert_eq!(table.order.len(), table.map.len());
        assert!(table.pieces <= table.limits.pieces && table.bytes <= table.limits.bytes);
        assert!(table.map.len() <= table.limits.datagrams);
        done
    }

    fn small() -> IpDefrag {
        IpDefrag {
            limits: Limits {
                datagrams: 8,
                bytes: 64 << 10,
                pieces: 1024,
            },
            ..IpDefrag::default()
        }
    }

    /// An Ethernet frame with one IPv6 fragment of a UDP datagram.
    fn v6_frame(id: u32, offset: usize, more: bool, data: &[u8]) -> Vec<u8> {
        let mut f = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x86, 0xdd];
        f.extend([0x60, 0, 0, 0]);
        f.extend(u16::try_from(8 + data.len()).expect("len").to_be_bytes());
        f.extend([44, 64]);
        f.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        f.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let field = u16::try_from(offset).expect("offset") | u16::from(more);
        f.extend([17, 0]);
        f.extend(field.to_be_bytes());
        f.extend(id.to_be_bytes());
        f.extend(data);
        f
    }

    fn stats_observe(table: &mut StatsFragments, number: u64, data: &[u8]) -> Fields {
        let fr = crate::Frame {
            number,
            ts_sec: 0,
            ts_nsec: 0,
            orig_len: u32::try_from(data.len()).expect("len"),
            linktype: 1,
            data,
        };
        let mut f = Fields::scratch(Compat::V42);
        crate::dissect::dissect_into(&fr, Compat::V42, &mut f, true);
        table.observe(&fr, &mut f);
        f
    }

    #[test]
    fn stats_fragments_count_the_datagram_once_and_report_what_they_drop() {
        let udp = [0x13, 0x88, 0x17, 0x70, 0, 16, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        let mut table = StatsFragments::default();
        let first = stats_observe(&mut table, 1, &v6_frame(7, 0, true, &udp[..8]));
        assert!(first.5.ip.is_empty() && first.5.udp.is_empty());
        let last = stats_observe(&mut table, 2, &v6_frame(7, 8, false, &udp[8..]));
        assert_eq!(last.5.ip.len(), 1);
        assert_eq!(last.5.udp.len(), 1);
        assert_eq!((last.5.udp[0].sport, last.5.udp[0].dport), (5000, 6000));
        assert_eq!(table.dropped(), 0);
        // More first fragments than the table keeps: the oldest ones are reported as dropped.
        let mut table = StatsFragments { table: small() };
        for id in 0..20 {
            let _ = stats_observe(&mut table, 1, &v6_frame(id, 0, true, &udp[..8]));
        }
        assert_eq!(table.dropped(), 12);
    }

    #[test]
    fn a_datagram_repeated_without_end_costs_no_other_one() {
        for len in [8, 4000] {
            let mut table = small();
            assert!(!feed(&mut table, &header(1, 0, true, 1000)));
            for _ in 0..3000 {
                assert!(!feed(&mut table, &header(2, 8, true, len)));
            }
            assert!(feed(&mut table, &header(1, 1000, false, 1000)), "{len}");
        }
    }

    #[test]
    fn the_datagrams_started_first_make_room() {
        // None is a flood: the oldest ones are dropped, never the one that
        // the last fragment belongs to.
        let mut table = small();
        for id in 1..200 {
            assert!(!feed(&mut table, &header(id, 0, true, 2000)));
            assert!(table.map.len() <= 8);
        }
        assert!(!feed(&mut table, &header(1, 2000, false, 8)), "dropped");
        assert!(feed(&mut table, &header(199, 2000, false, 8)));
        assert!(feed(&mut table, &header(198, 2000, false, 8)));
    }

    #[test]
    fn half_a_million_fragments_of_one_datagram_take_no_time() {
        // Every second block, so that nothing merges, and in an order that jumps around.
        let mut datagram = Datagram::default();
        for n in 0..500_000u32 {
            let start = (n * 1237 % 4096) * 16;
            let piece = Piece {
                frame: n,
                start,
                end: start + 8,
                more: true,
            };
            assert!(!datagram.push(piece, &[0; 8]));
        }
        assert_eq!(datagram.ranges.len(), 4096);
        // Tiny fragments fill the holes, the last one completes it.
        for n in 0..4096u32 {
            let piece = Piece {
                frame: n,
                start: n * 16 + 8,
                end: n * 16 + 16,
                more: n < 4095,
            };
            assert_eq!(datagram.push(piece, &[0; 8]), n == 4095);
        }
        assert_eq!(datagram.ranges, [(0, 65536)]);
        assert_eq!(datagram.assemble().0.len(), 65536);
    }
}
