//! Transparent reading of compressed capture files: gzip (RFC 1952) and Zstandard (RFC 8878).
//!
//! The compression is recognised by the first bytes of the input, not by the file name, so a
//! compressed capture read from the standard input works as well. Decompression is streaming: the
//! memory used is the decoder's window (32 KiB for gzip; for zstd the frame's window, at most 128 MiB, 8 MiB at the `zstd` tool's default level), never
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
use std::fmt;
use std::io::{self, BufReader, Read};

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
        Compression::Zstd => Box::new(Zstd(zstd::stream::read::Decoder::with_buffer(
            BufReader::new(src),
        )?)),
    };
    Ok((kind, r))
}

/// The compressed input: remembers whether its end was reached, to tell a truncated stream from a
/// corrupt one.
struct Source<R> {
    inner: R,
    eof: bool,
}

impl<R: Read> Source<R> {
    fn new(inner: R) -> Self {
        Self { inner, eof: false }
    }
}

impl<R: Read> Read for Source<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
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

/// Streaming zstd decoder (libzstd): every frame in order, skippable frames skipped, content
/// checksums checked.
struct Zstd<R: Read>(zstd::stream::read::Decoder<'static, BufReader<Source<R>>>);

impl<R: Read> Read for Zstd<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf).map_err(|e| {
            if self.0.get_ref().get_ref().eof || e.kind() == io::ErrorKind::UnexpectedEof {
                truncated(Compression::Zstd)
            } else if e.kind() == io::ErrorKind::Interrupted {
                e
            } else {
                corrupt(Compression::Zstd, e)
            }
        })
    }
}
