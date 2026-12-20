//! Transparent reading of compressed capture files: gzip (RFC 1952) and Zstandard (RFC 8878).
//!
//! The compression is recognised by the first bytes of the input, not by the file name, so a
//! compressed capture read from the standard input works as well. Decompression is streaming: the
//! memory used is the decoder's window (32 KiB for gzip, the frame's window size for zstd), never
//! the size of the file.
//!
//! ```
//! # use std::io::Read;
//! use oxishark_core::compress::{self, Compression};
//! let (kind, mut r) = compress::reader(&b"\xd4\xc3\xb2\xa1"[..]).unwrap();
//! assert_eq!(kind, Compression::None); // not compressed: the bytes pass through unchanged
//! let mut out = Vec::new();
//! r.read_to_end(&mut out).unwrap();
//! assert_eq!(out, b"\xd4\xc3\xb2\xa1");
//! ```

use flate2::read::MultiGzDecoder;
use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};
use std::fmt;
use std::io::{self, Read};

/// The compression of an input, as recognised by its first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// Not compressed (or a compression this module does not know): the bytes are used as they are.
    None,
    /// gzip, magic `1f 8b`. Concatenated members are read one after another, like `zcat`.
    Gzip,
    /// Zstandard, magic `28 b5 2f fd` (or a skippable frame first). Concatenated frames are read one
    /// after another, like `zstdcat`.
    Zstd,
}

impl fmt::Display for Compression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "uncompressed",
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
        })
    }
}

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const ZSTD_MAGIC: u32 = 0xFD2F_B528;

/// Recognises the compression from the first bytes of an input (4 bytes are enough).
#[must_use]
pub fn detect(prefix: &[u8]) -> Compression {
    if prefix.starts_with(&GZIP_MAGIC) {
        return Compression::Gzip;
    }
    match prefix.get(0..4).and_then(|m| <[u8; 4]>::try_from(m).ok()) {
        Some(m) => {
            let m = u32::from_le_bytes(m);
            // Skippable frames: 0x184D2A50..=0x184D2A5F (RFC 8878, 3.1.2).
            if m == ZSTD_MAGIC || m & 0xFFFF_FFF0 == 0x184D_2A50 {
                Compression::Zstd
            } else {
                Compression::None
            }
        }
        None => Compression::None,
    }
}

/// Wraps `src` in a decompressor if its first bytes say it is compressed; otherwise returns a
/// reader that gives the bytes of `src` unchanged. Only the first 4 bytes are read here.
///
/// Errors of the returned reader: [`io::ErrorKind::UnexpectedEof`] if the compressed data ends
/// before the end of its stream (a truncated file), [`io::ErrorKind::InvalidData`] if it is corrupt
/// (bad data, failed checksum), and the I/O errors of `src`.
///
/// # Errors
///
/// Only the I/O errors of reading the first bytes of `src`.
pub fn reader<'a, R: Read + 'a>(mut src: R) -> io::Result<(Compression, Box<dyn Read + 'a>)> {
    let mut head = [0u8; 4];
    let mut got = 0usize;
    while let Some(room) = head.get_mut(got..).filter(|r| !r.is_empty()) {
        match src.read(room) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let head = head.get(..got).unwrap_or(&[]);
    let kind = detect(head);
    let src = Source::new(io::Cursor::new(head.to_vec()).chain(src));
    let r: Box<dyn Read + 'a> = match kind {
        Compression::None => Box::new(src),
        Compression::Gzip => Box::new(Gzip(MultiGzDecoder::new(src))),
        Compression::Zstd => Box::new(Zstd {
            src,
            dec: FrameDecoder::new(),
            in_frame: false,
        }),
    };
    Ok((kind, r))
}

/// The compressed input: remembers whether its end was reached (to tell a truncated stream from a
/// corrupt one) and can look one byte ahead (to tell the end of the input from another frame).
struct Source<R> {
    inner: R,
    ahead: Option<u8>,
    eof: bool,
}

impl<R: Read> Source<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            ahead: None,
            eof: false,
        }
    }

    /// True if no byte is left.
    fn at_end(&mut self) -> io::Result<bool> {
        if self.ahead.is_some() {
            return Ok(false);
        }
        let mut b = [0u8; 1];
        if self.read(&mut b)? == 0 {
            return Ok(true);
        }
        self.ahead = Some(b[0]);
        Ok(false)
    }
}

impl<R: Read> Read for Source<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let (Some(b), Some(first)) = (self.ahead, buf.first_mut()) {
            *first = b;
            self.ahead = None;
            return Ok(1);
        }
        loop {
            match self.inner.read(buf) {
                Ok(0) if !buf.is_empty() => {
                    self.eof = true;
                    return Ok(0);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                r => return r,
            }
        }
    }
}

fn truncated(kind: Compression) -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        format!("the {kind} compressed data ends before the end of its stream"),
    )
}

fn corrupt(kind: Compression, detail: impl fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("the {kind} compressed data is corrupt ({detail})"),
    )
}

struct Gzip<R: Read>(MultiGzDecoder<Source<R>>);

impl<R: Read> Read for Gzip<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf).map_err(|e| {
            if self.0.get_ref().eof || e.kind() == io::ErrorKind::UnexpectedEof {
                truncated(Compression::Gzip)
            } else if matches!(
                e.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput
            ) {
                corrupt(Compression::Gzip, e)
            } else {
                e
            }
        })
    }
}

/// Streaming zstd decoder over every frame of the input (the `ruzstd` streaming decoder reads only
/// one frame).
struct Zstd<R: Read> {
    src: Source<R>,
    dec: FrameDecoder,
    in_frame: bool,
}

impl<R: Read> Zstd<R> {
    fn error(&self, e: FrameDecoderError) -> io::Error {
        if self.src.eof {
            truncated(Compression::Zstd)
        } else {
            corrupt(Compression::Zstd, e)
        }
    }

    /// Starts the next frame; `Ok(false)` at the end of the input.
    fn next_frame(&mut self) -> io::Result<bool> {
        loop {
            if self.src.at_end()? {
                return Ok(false);
            }
            match self.dec.reset(&mut self.src) {
                Ok(()) => return Ok(true),
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => {
                    let skipped = io::copy(
                        &mut (&mut self.src).take(u64::from(length)),
                        &mut io::sink(),
                    )?;
                    if skipped < u64::from(length) {
                        return Err(truncated(Compression::Zstd));
                    }
                }
                Err(e) => return Err(self.error(e)),
            }
        }
    }
}

impl<R: Read> Read for Zstd<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.in_frame {
                if !self.next_frame()? {
                    return Ok(0);
                }
                self.in_frame = true;
            }
            if self.dec.can_collect() == 0 && !self.dec.is_finished() {
                if let Err(e) = self
                    .dec
                    .decode_blocks(&mut self.src, BlockDecodingStrategy::UptoBytes(buf.len()))
                {
                    return Err(self.error(e));
                }
            }
            let n = self.dec.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            if self.dec.is_finished() && self.dec.can_collect() == 0 {
                // The content checksum, when the frame has one, covers the decoded bytes, which
                // have all been handed out by now.
                if let (Some(want), Some(got)) = (
                    self.dec.get_checksum_from_data(),
                    self.dec.get_calculated_checksum(),
                ) {
                    if want != got {
                        return Err(corrupt(Compression::Zstd, "content checksum mismatch"));
                    }
                }
                self.in_frame = false;
            }
        }
    }
}
