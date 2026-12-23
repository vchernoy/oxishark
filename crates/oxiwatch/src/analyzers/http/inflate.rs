//! Compressed bodies (`Content-Encoding: gzip` or `deflate`), decoded as they come: what a piece
//! of the body gives is handed on at once, so that it counts at that piece's time.
//!
//! As in Zeek 9.0.2 (read in its `src/analyzer/protocol/zip/ZIP.cc`, for the behaviour only) the
//! format is told by the data and not by the header's word: gzip, zlib, or raw deflate when it is
//! neither. A piece decodes in blocks of 4096 bytes, and the block in which the data turns out to
//! be damaged is dropped. What follows the end of the compressed data is ignored.
use flate2::{Crc, Decompress, FlushDecompress, Status};

/// Zeek's buffer for decoded data.
const BLOCK: usize = 4096;

/// Zeek's `HTTP::max_uncompressed_size`: what a body decodes to beyond it is not read.
const MAX_SIZE: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    /// The first two bytes tell; the first one may have come alone.
    Unknown(Option<u8>),
    /// In the gzip header.
    Header(Header),
    Gzip,
    Other,
    /// In the checksum and length behind the data.
    Trailer(Trailer),
    /// The data has ended, or is damaged.
    Over,
}

/// Where in the gzip header (RFC 1952, section 2.3): the parts that the flags still announce
/// follow each other in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Header {
    /// The bytes read of the current part.
    at: usize,
    part: Part,
    flags: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// The ten fixed bytes.
    Fixed,
    ExtraLength(u8),
    Extra(usize),
    Name,
    Comment,
    Checksum,
}

/// The part read of the checksum and length after gzip data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Trailer {
    at: usize,
    wrong: bool,
}

struct Damaged;

pub(super) struct Inflate {
    format: Format,
    state: Decompress,
    /// The checksum of the gzip header, then of the decoded data.
    crc: Crc,
    size: u64,
    failed: bool,
    block: Vec<u8>,
}

impl std::fmt::Debug for Inflate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Inflate")
    }
}

impl Inflate {
    pub(super) fn new() -> Self {
        Self {
            format: Format::Unknown(None),
            state: Decompress::new(true),
            crc: Crc::new(),
            size: 0,
            failed: false,
            block: Vec::new(),
        }
    }

    /// Whether the decoded data is good, as far as it came.
    pub(super) fn whole(&self) -> bool {
        !self.failed
    }

    /// Whether more of the body can still be decoded.
    fn open(&self) -> bool {
        self.format != Format::Over
    }

    /// Bytes are missing here and the decoder will find the data damaged: what comes next is taken
    /// for raw deflate data.
    pub(super) fn damaged(&mut self) {
        if self.open() {
            self.raw();
        }
    }

    fn raw(&mut self) {
        self.state = Decompress::new(false);
        self.format = Format::Other;
    }

    /// The next bytes of the body; `give` gets what they decode to.
    pub(super) fn push(&mut self, data: &[u8], mut give: impl FnMut(&[u8])) {
        if !self.open() || data.is_empty() {
            return;
        }
        let mut blocks = 0;
        let mut pushed = self.decode(data, &mut blocks, &mut give);
        if pushed.is_err() && blocks == 0 {
            // Some servers send no zlib header.
            self.raw();
            pushed = self.decode(data, &mut blocks, &mut give);
        }
        if pushed.is_err() {
            self.format = Format::Over;
            self.failed = true;
        }
    }

    fn decode(
        &mut self,
        data: &[u8],
        blocks: &mut usize,
        give: &mut impl FnMut(&[u8]),
    ) -> Result<(), Damaged> {
        let mut data = data;
        if let Format::Unknown(first) = self.format {
            let gzip = match (first, data) {
                (None, &[only]) => {
                    self.format = Format::Unknown(Some(only));
                    return Ok(());
                }
                (None, _) => data.starts_with(&[0x1f, 0x8b]),
                (Some(first), _) => first == 0x1f && data.starts_with(&[0x8b]),
            };
            self.format = Format::Other;
            if gzip {
                self.state = Decompress::new(false);
                self.format = Format::Header(Header {
                    at: 0,
                    part: Part::Fixed,
                    flags: 0,
                });
            }
            if let Some(first) = first {
                // It came before.
                let mut none = 0;
                self.decode(&[first], &mut none, give)?;
            }
        }
        if let Format::Header(_) = self.format {
            data = self.header(data)?;
        }
        if matches!(self.format, Format::Gzip | Format::Other) {
            data = self.inflate(data, blocks, give)?;
        }
        if let Format::Trailer(at) = self.format {
            self.format = self.trailer(at, data)?;
        }
        Ok(())
    }

    /// Decodes up to the end of `data` or of the compressed data; gives what follows that.
    fn inflate<'a>(
        &mut self,
        mut data: &'a [u8],
        blocks: &mut usize,
        give: &mut impl FnMut(&[u8]),
    ) -> Result<&'a [u8], Damaged> {
        self.block.resize(BLOCK, 0);
        let gzip = self.format == Format::Gzip;
        let mut filled = 0;
        loop {
            let (used, made) = (self.state.total_in(), self.state.total_out());
            let room = self.block.get_mut(filled..).unwrap_or_default();
            let status = self.state.decompress(data, room, FlushDecompress::None);
            let size = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
            let used = size(self.state.total_in() - used);
            let made = size(self.state.total_out() - made);
            data = data.get(used..).unwrap_or_default();
            filled += made;
            let Ok(status) = status else {
                // The decoder is ahead of its output: a full block comes from before the damage.
                if filled == BLOCK {
                    *blocks += 1;
                    self.size += BLOCK as u64;
                    give(&self.block);
                }
                return Err(Damaged);
            };
            let ended = status == Status::StreamEnd;
            let idle = used == 0 && made == 0;
            if ended && gzip {
                // The last block counts only if the checksum behind it is right.
                self.crc
                    .update(self.block.get(..filled).unwrap_or_default());
                self.format = Format::Trailer(Trailer::default());
                self.trailer(Trailer::default(), data)?;
            }
            if filled == BLOCK || ended || data.is_empty() || idle {
                let block = self.block.get(..filled).unwrap_or_default();
                if gzip && !ended {
                    self.crc.update(block);
                }
                *blocks += 1;
                let left = usize::try_from(MAX_SIZE - self.size).unwrap_or(usize::MAX);
                self.size += filled.min(left) as u64;
                give(block.get(..left).unwrap_or(block));
                if filled > left {
                    self.format = Format::Over;
                    return Ok(&[]);
                }
                let full = filled == BLOCK;
                filled = 0;
                if ended {
                    if !gzip {
                        self.format = Format::Over;
                    }
                    return Ok(data);
                }
                if !full {
                    return Ok(&[]);
                }
            }
        }
    }

    /// Compares the checksum and length of what was decoded with `data`. A wrong one is found with
    /// its fourth byte.
    fn trailer(&self, mut t: Trailer, data: &[u8]) -> Result<Format, Damaged> {
        let sum = self.crc.sum().to_le_bytes();
        let len = self.crc.amount().to_le_bytes();
        for (want, got) in sum.iter().chain(&len).skip(t.at).zip(data) {
            t.at += 1;
            t.wrong |= want != got;
            if t.wrong && t.at % 4 == 0 {
                return Err(Damaged);
            }
        }
        Ok(if t.at < 8 {
            Format::Trailer(t)
        } else {
            Format::Over
        })
    }

    /// Reads the gzip header; gives what follows it.
    fn header<'a>(&mut self, data: &'a [u8]) -> Result<&'a [u8], Damaged> {
        const CHECKSUM: u8 = 2;
        const EXTRA: u8 = 4;
        const NAME: u8 = 8;
        const COMMENT: u8 = 16;
        let Format::Header(mut h) = self.format else {
            return Ok(data);
        };
        for (i, &c) in data.iter().enumerate() {
            if !matches!(h.part, Part::Checksum) {
                self.crc.update(&[c]);
            }
            let next = match h.part {
                Part::Fixed => {
                    let good = match h.at {
                        0 => c == 0x1f,
                        1 => c == 0x8b,
                        2 => c == 8,
                        3 => c & 0xe0 == 0,
                        _ => true,
                    };
                    if !good {
                        return Err(Damaged);
                    }
                    if h.at == 3 {
                        h.flags = c;
                    }
                    (h.at < 9).then_some(Part::Fixed)
                }
                Part::ExtraLength(_) if h.at == 0 => Some(Part::ExtraLength(c)),
                Part::ExtraLength(low) => {
                    let n = usize::from(u16::from_le_bytes([low, c]));
                    (n > 0).then(|| {
                        h.at = usize::MAX;
                        Part::Extra(n)
                    })
                }
                Part::Extra(n) => (h.at + 1 < n).then_some(Part::Extra(n)),
                Part::Name => (c != 0).then_some(Part::Name),
                Part::Comment => (c != 0).then_some(Part::Comment),
                Part::Checksum => {
                    let sum = self.crc.sum().to_le_bytes();
                    if sum.get(h.at) != Some(&c) {
                        return Err(Damaged);
                    }
                    (h.at == 0).then_some(Part::Checksum)
                }
            };
            if let Some(part) = next {
                h.part = part;
                h.at = h.at.wrapping_add(1);
                continue;
            }
            h.at = 0;
            let mut announced = |flag: u8, part: Part| {
                let set = h.flags & flag != 0;
                h.flags &= !flag;
                set.then_some(part)
            };
            let part = announced(EXTRA, Part::ExtraLength(0))
                .or_else(|| announced(NAME, Part::Name))
                .or_else(|| announced(COMMENT, Part::Comment))
                .or_else(|| announced(CHECKSUM, Part::Checksum));
            let Some(part) = part else {
                self.crc.reset();
                self.format = Format::Gzip;
                return Ok(data.get(i + 1..).unwrap_or_default());
            };
            h.part = part;
        }
        self.format = Format::Header(h);
        Ok(&[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut z = flate2::GzBuilder::new()
            .extra(vec![7; 300])
            .filename("a")
            .comment("b")
            .write(Vec::new(), flate2::Compression::default());
        z.write_all(data).unwrap();
        z.finish().unwrap()
    }

    /// What `data` decodes to, in pieces of `size`, and whether it was good.
    fn decoded(data: &[u8], size: usize) -> (Vec<u8>, bool) {
        let mut d = Inflate::new();
        let mut out = Vec::new();
        for piece in data.chunks(size) {
            d.push(piece, |b| out.extend_from_slice(b));
        }
        (out, d.whole())
    }

    #[test]
    fn formats_are_told_from_the_data() {
        let text: Vec<u8> = (0..20_000_u32).flat_map(u32::to_le_bytes).collect();
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        zlib.write_all(&text).unwrap();
        let zlib = zlib.finish().unwrap();
        let raw = zlib.get(2..zlib.len() - 4).unwrap().to_vec();
        let raw_len = raw.len();
        for data in [gzip(&text), zlib, raw] {
            for size in [1, 7, 1400, data.len()] {
                // As in Zeek, raw data is recognised only with its first two bytes together.
                if size > 1 || data.len() != raw_len {
                    let (out, whole) = decoded(&data, size);
                    assert!(whole && out == text, "{size}");
                }
            }
            // What follows the end does not matter.
            let more = [data.as_slice(), b"\r\n"].concat();
            let (out, whole) = decoded(&more, more.len());
            assert!(whole && out == text);
        }
    }

    #[test]
    fn a_wrong_checksum_costs_the_last_block() {
        let text: Vec<u8> = (0..2500_u32).flat_map(u32::to_le_bytes).collect();
        let mut data = gzip(&text);
        let sum = data.len() - 8;
        *data.get_mut(sum).unwrap() ^= 1;
        let (out, whole) = decoded(&data, data.len());
        assert_eq!((out.len(), whole), (2 * BLOCK, false));
        // Only two bytes of it came: not known to be wrong.
        let (out, whole) = decoded(data.get(..sum + 2).unwrap(), data.len());
        assert_eq!((out.len(), whole), (text.len(), true));
    }
}
