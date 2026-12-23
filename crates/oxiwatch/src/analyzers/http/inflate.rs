//! Compressed bodies (`Content-Encoding: gzip` or `deflate`), decoded as they come: what a piece
//! of the body gives is handed on at once, so that it counts at that piece's time.
use flate2::{Decompress, FlushDecompress, Status};

/// The data is damaged, or goes on after its end.
#[derive(Debug)]
pub(super) struct Damaged;

/// The most bytes of a gzip header that are looked at (it holds a file name and a comment).
const MAX_HEADER: usize = 64 * 1024;

pub(super) struct Inflate {
    state: Decompress,
    /// The gzip header so far, until it is complete.
    header: Option<Vec<u8>>,
    /// The bytes that may follow the compressed data (gzip's checksum and length).
    trailer: usize,
    ended: bool,
    out: Vec<u8>,
}

impl std::fmt::Debug for Inflate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Inflate")
    }
}

impl Inflate {
    pub(super) fn gzip() -> Self {
        Self {
            header: Some(Vec::new()),
            trailer: 8,
            ..Self::raw()
        }
    }

    pub(super) fn zlib() -> Self {
        Self {
            state: Decompress::new(true),
            ..Self::raw()
        }
    }

    pub(super) fn raw() -> Self {
        Self {
            state: Decompress::new(false),
            header: None,
            trailer: 0,
            ended: false,
            out: vec![0; 8 * 1024],
        }
    }

    /// Whether nothing was decoded yet.
    pub(super) fn fresh(&self) -> bool {
        self.state.total_in() == 0
    }

    /// The next bytes; `give` gets what they decode to, also before a damaged place.
    pub(super) fn push(&mut self, data: &[u8], mut give: impl FnMut(&[u8])) -> Result<(), Damaged> {
        let begun;
        let mut data = data;
        if let Some(mut header) = self.header.take() {
            header.extend_from_slice(data);
            match header_len(&header) {
                Header::Partial if header.len() <= MAX_HEADER => {
                    self.header = Some(header);
                    return Ok(());
                }
                Header::Partial | Header::Bad => return Err(Damaged),
                Header::Full(n) => {
                    begun = header.split_off(n.min(header.len()));
                    data = &begun;
                }
            }
        }
        while !self.ended {
            let (used, made) = (self.state.total_in(), self.state.total_out());
            let status = self
                .state
                .decompress(data, &mut self.out, FlushDecompress::None);
            let size = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
            let used = size(self.state.total_in() - used);
            let made = size(self.state.total_out() - made);
            give(self.out.get(..made).unwrap_or_default());
            data = data.get(used..).unwrap_or_default();
            match status {
                Err(_) => return Err(Damaged),
                Ok(Status::StreamEnd) => self.ended = true,
                Ok(_) if data.is_empty() && made < self.out.len() => return Ok(()),
                Ok(_) if used == 0 && made == 0 => return Ok(()),
                Ok(_) => {}
            }
        }
        self.trailer = self.trailer.checked_sub(data.len()).ok_or(Damaged)?;
        Ok(())
    }
}

enum Header {
    Partial,
    Bad,
    /// Complete, with its length.
    Full(usize),
}

/// The gzip header (RFC 1952, section 2.3) at the start of `b`.
fn header_len(b: &[u8]) -> Header {
    const CHECKSUM: u8 = 2;
    const EXTRA: u8 = 4;
    const NAME: u8 = 8;
    const COMMENT: u8 = 16;
    let magic = b"\x1f\x8b\x08";
    if !magic.starts_with(b.get(..3).unwrap_or(b)) {
        return Header::Bad;
    }
    let Some(flags) = b.get(3).copied() else {
        return Header::Partial;
    };
    if flags & 0xe0 != 0 {
        return Header::Bad;
    }
    let mut at = 10;
    if flags & EXTRA != 0 {
        let Some(&[low, high]) = b.get(at..at + 2) else {
            return Header::Partial;
        };
        at += 2 + usize::from(u16::from_le_bytes([low, high]));
    }
    for text in [NAME, COMMENT] {
        if flags & text != 0 {
            let Some(end) = b.get(at..).and_then(|b| b.iter().position(|c| *c == 0)) else {
                return Header::Partial;
            };
            at += end + 1;
        }
    }
    if flags & CHECKSUM != 0 {
        at += 2;
    }
    if b.len() < at {
        Header::Partial
    } else {
        Header::Full(at)
    }
}
