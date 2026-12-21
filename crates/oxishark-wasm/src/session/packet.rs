//! Sparse per-packet options. Store the same bytes in memory and on disk.
//! The low bits indicate flags, queue, packet ID and drop count, in order.
use super::PacketMetadata;

#[derive(Default)]
pub(super) struct Index {
    offsets: Vec<(usize, usize)>,
    data: Vec<u8>,
}

impl Index {
    pub(super) fn push(&mut self, index: usize, m: PacketMetadata) -> &[u8] {
        if m == PacketMetadata::default() {
            return &[];
        }
        let at = self.data.len();
        self.offsets.push((index, at));
        self.data.push(
            u8::from(m.flags.is_some())
                | u8::from(m.queue.is_some()) << 1
                | u8::from(m.id.is_some()) << 2
                | u8::from(m.drops.is_some()) << 3,
        );
        for n in [m.flags, m.queue].into_iter().flatten() {
            self.data.extend_from_slice(&n.to_le_bytes());
        }
        for n in [m.id, m.drops].into_iter().flatten() {
            self.data.extend_from_slice(&n.to_le_bytes());
        }
        self.data.get(at..).unwrap_or_default()
    }

    pub(super) fn add_fields(&self, index: usize, fields: &mut oxishark_core::Fields) {
        let Ok(slot) = self.offsets.binary_search_by_key(&index, |&(i, _)| i) else {
            return;
        };
        if let Some(&(_, at)) = self.offsets.get(slot) {
            if let Some((m, _)) = read(&self.data, at) {
                m.add_fields(fields);
            }
        }
    }
}

fn take<const N: usize>(bytes: &[u8], at: &mut usize) -> Option<[u8; N]> {
    let end = at.checked_add(N)?;
    let value = bytes.get(*at..end)?.try_into().ok()?;
    *at = end;
    Some(value)
}

/// Decode one block. The caller checks the mask before waiting for more bytes.
pub(super) fn read(bytes: &[u8], mut at: usize) -> Option<(PacketMetadata, usize)> {
    let mask = *bytes.get(at)?;
    at += 1;
    let mut m = PacketMetadata::default();
    if mask & 1 != 0 {
        m.flags = Some(u32::from_le_bytes(take(bytes, &mut at)?));
    }
    if mask & 2 != 0 {
        m.queue = Some(u32::from_le_bytes(take(bytes, &mut at)?));
    }
    if mask & 4 != 0 {
        m.id = Some(u64::from_le_bytes(take(bytes, &mut at)?));
    }
    if mask & 8 != 0 {
        m.drops = Some(u64::from_le_bytes(take(bytes, &mut at)?));
    }
    Some((m, at))
}
