//! What the index keeps per frame, stored so that a long capture costs little more than its
//! entries: [`Blocks`], and the conversation notes in two sizes ([`Notes`]).

use oxishark_core::{Annotation, Fields, LightNote, Note};

/// Entries of a block. A full block is never copied again, so a growing index needs neither the
/// spare half of a `Vec` nor the old and the new copy at the same time.
const BLOCK: usize = if cfg!(test) { 8 } else { 1024 };

/// A list that only grows, in blocks of [`BLOCK`] entries.
pub(super) struct Blocks<T>(Vec<Vec<T>>);

impl<T> Default for Blocks<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> Blocks<T> {
    pub(super) fn push(&mut self, value: T) {
        if let Some(last) = self.0.last_mut().filter(|b| b.len() < BLOCK) {
            last.push(value);
            return;
        }
        // The first block grows by itself: a small capture needs less than one.
        let room = if self.0.is_empty() { 0 } else { BLOCK };
        let mut block = Vec::with_capacity(room);
        block.push(value);
        self.0.push(block);
    }

    pub(super) fn get(&self, i: usize) -> Option<&T> {
        self.0.get(i / BLOCK)?.get(i % BLOCK)
    }

    pub(super) fn len(&self) -> usize {
        self.0
            .last()
            .map_or(0, |last| (self.0.len() - 1) * BLOCK + last.len())
    }

    /// The entries from `start` on.
    pub(super) fn iter_from(&self, start: usize) -> impl Iterator<Item = &T> {
        let rest = self.0.get(start / BLOCK..).unwrap_or_default();
        rest.iter().flatten().skip(start % BLOCK)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &T> {
        self.0.iter().flatten()
    }

    /// Bytes of memory held.
    pub(super) fn bytes(&self) -> usize {
        self.0.capacity() * size_of::<Vec<T>>()
            + self.0.iter().map(Vec::capacity).sum::<usize>() * size_of::<T>()
    }
}

/// Where the note of a frame is: the index in one of the two lists of [`Notes`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct NoteRef(u32);

impl NoteRef {
    /// The frame has no note.
    pub(super) const NONE: Self = Self(u32::MAX);
    /// The index is one of `Notes::light`.
    const LIGHT: u32 = 1 << 31;
    /// The light note after it is the frame's too.
    const TWO: u32 = 1 << 30;

    /// The index with its marks; [`NoteRef::NONE`] past the billion notes that no Wasm memory can hold.
    fn new(index: usize, marks: u32) -> Self {
        u32::try_from(index)
            .ok()
            .filter(|i| *i < Self::TWO - 1)
            .map_or(Self::NONE, |i| Self(i | marks))
    }
}

/// The conversation notes of the frames, worked out once when the frame arrived (the conversation
/// state cannot be replayed for a single frame). Most frames that are not TCP need a few numbers
/// only and get [`LightNote`]s, a fifth of the size of a segment's note.
#[derive(Default)]
pub(super) struct Notes {
    wide: Blocks<Note>,
    light: Blocks<LightNote>,
}

/// The note of one frame, as [`Notes`] keeps it.
#[derive(Clone, Copy)]
pub(super) enum Stored<'a> {
    Wide(&'a Note),
    Light(&'a LightNote, Option<&'a LightNote>),
}

impl Notes {
    pub(super) fn push(&mut self, note: Option<Note>) -> NoteRef {
        let Some(note) = note else {
            return NoteRef::NONE;
        };
        if let Some((one, two)) = note.light() {
            let marks = NoteRef::LIGHT | if two.is_some() { NoteRef::TWO } else { 0 };
            let at = NoteRef::new(self.light.len(), marks);
            self.light.push(one);
            if let Some(two) = two {
                self.light.push(two);
            }
            return at;
        }
        let at = NoteRef::new(self.wide.len(), 0);
        self.wide.push(note);
        at
    }

    pub(super) fn get(&self, at: NoteRef) -> Option<Stored<'_>> {
        if at == NoteRef::NONE {
            return None;
        }
        let i = (at.0 & (NoteRef::TWO - 1)) as usize;
        if at.0 & NoteRef::LIGHT == 0 {
            return self.wide.get(i).map(Stored::Wide);
        }
        let two = (at.0 & NoteRef::TWO != 0).then(|| self.light.get(i + 1));
        Some(Stored::Light(self.light.get(i)?, two.flatten()))
    }

    /// Bytes of memory held by the two lists (what a wide note allocates itself is not counted).
    pub(super) fn bytes(&self) -> usize {
        self.wide.bytes() + self.light.bytes()
    }
}

impl<'a> Stored<'a> {
    /// See [`Note::apply`].
    pub(super) fn apply(self, f: &mut Fields) {
        match self {
            Self::Wide(note) => note.apply(f),
            Self::Light(one, two) => {
                one.apply(f);
                if let Some(two) = two {
                    two.apply(f);
                }
            }
        }
    }

    /// See [`Note::is_datagram`].
    pub(super) fn is_datagram(self) -> bool {
        match self {
            Self::Wide(note) => note.is_datagram(),
            Self::Light(one, _) => one.is_datagram(),
        }
    }

    /// See [`Note::is_fragment`].
    pub(super) fn is_fragment(self) -> bool {
        matches!(self, Self::Wide(note) if note.is_fragment())
    }

    /// See [`Note::segment`].
    pub(super) fn segment(self) -> Option<&'a Annotation> {
        match self {
            Self::Wide(note) => note.segment(),
            Self::Light(..) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Meta, Session, Summary};

    #[test]
    fn blocks_keep_every_entry_in_order() {
        let mut list = Blocks::default();
        assert_eq!(
            (list.len(), list.get(0), list.iter_from(3).next()),
            (0, None, None)
        );
        let all: Vec<usize> = (0..=BLOCK * 3).collect();
        for (n, &i) in all.iter().enumerate() {
            assert_eq!(list.len(), n);
            list.push(i);
        }
        assert_eq!(list.iter().copied().collect::<Vec<_>>(), all);
        for i in 0..all.len() + 2 {
            assert_eq!(list.get(i), all.get(i));
            let rest: Vec<usize> = list.iter_from(i).copied().collect();
            assert_eq!(rest, all.get(i..).unwrap_or_default());
        }
    }

    /// `frames` UDP datagrams with data between ports 1234 and 9, in the format of `capture()`.
    fn udp(frames: usize) -> Vec<u8> {
        let mut v = crate::session::tests::capture();
        v.truncate(24);
        for _ in 0..frames {
            v.extend([0; 8]);
            v.extend([46, 0, 0, 0, 46, 0, 0, 0]);
            v.extend([0; 12]);
            v.extend([8, 0, 0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0]);
            v.extend([
                10, 0, 0, 1, 10, 0, 0, 2, 4, 210, 0, 9, 0, 12, 0, 0, 1, 2, 3, 4,
            ]);
        }
        v
    }

    /// Issue #804: a UDP datagram took a TCP-sized note (128 bytes, and a box beside it).
    #[test]
    fn a_udp_frame_takes_little_index() {
        // Just past a power of two, where a doubling `Vec` holds nearly twice what it needs.
        const FRAMES: usize = 4200;
        // Raise a bound only on purpose: each byte is there for every frame of an open capture.
        assert!(size_of::<Meta>() <= 48);
        assert!(size_of::<Summary>() <= 40);
        assert_eq!(size_of::<Note>(), size_of::<Annotation>());
        let s = Session::from_bytes(&udp(FRAMES)).expect("a capture");
        assert_eq!(s.store.len(), FRAMES);
        assert_eq!(
            (s.store.notes.wide.len(), s.store.notes.light.len()),
            (0, FRAMES)
        );
        let limit = FRAMES * (size_of::<Meta>() + size_of::<Summary>() + 24);
        // The lists of blocks: small next to the entries, though the blocks of a test are tiny.
        let limit = limit + 3 * 2 * size_of::<Vec<u8>>() * FRAMES / BLOCK;
        let held = s.store.index_bytes();
        assert!(
            held <= limit,
            "{held} bytes of index, at most {limit} expected"
        );
    }

    /// Only TCP segments and fragments take a wide note, and a light one shows the same fields as
    /// the note it was made of.
    #[test]
    fn light_notes_show_what_the_conversations_add() {
        use oxishark_core::dissect::FieldPlan;
        use oxishark_core::{Compat, Flows, Limits, Prefs, read_capture};
        let mut two = 0;
        for name in [
            "dns_match",
            "dns_basic",
            "icmp_ping_traceroute",
            "icmpv6_types",
            "ipv4_fragments",
            "tcp_http",
        ] {
            let path = format!(
                "{}/../../corpus/synthetic/{name}.pcap",
                env!("CARGO_MANIFEST_DIR")
            );
            let bytes = std::fs::read(path).expect("corpus");
            let s = Session::from_bytes(&bytes).expect("a capture");
            let mut flows = Flows::new(Prefs::default(), Limits::default());
            flows.set_ip_defrag(true);
            // (as the session does)
            flows.set_plan(FieldPlan::certificates_later());
            for (i, fr) in read_capture(&bytes)
                .expect("a capture")
                .frames
                .iter()
                .enumerate()
            {
                let mut plain = oxishark_core::dissect_as(fr, Compat::default());
                let note = flows.annotate(fr, &plain);
                let stored = s.store.metas.get(i).and_then(|m| s.store.notes.get(m.note));
                assert_eq!(note.is_some(), stored.is_some(), "{name} frame {}", i + 1);
                let (Some(note), Some(stored)) = (note, stored) else {
                    continue;
                };
                let wide = note.segment().is_some() || note.is_fragment();
                assert_eq!(
                    matches!(stored, Stored::Wide(_)),
                    wide,
                    "{name} frame {}",
                    i + 1
                );
                assert_eq!(stored.is_datagram(), note.is_datagram());
                assert_eq!(stored.is_fragment(), note.is_fragment());
                assert_eq!(stored.segment(), note.segment());
                two += usize::from(matches!(stored, Stored::Light(_, Some(_))));
                let mut shown = plain.clone();
                stored.apply(&mut shown);
                note.apply(&mut plain);
                assert_eq!(shown.0, plain.0, "{name} frame {}", i + 1);
            }
        }
        assert!(two > 0, "no frame has both a UDP and a DNS note");
    }
}
