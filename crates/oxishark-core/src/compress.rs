//! Transparent reading of compressed capture files: gzip (RFC 1952), LZ4 frames and Zstandard (RFC 8878).
//!
//! The compression is recognised by the first bytes of the input, not by the file name, so a
//! compressed capture read from the standard input works as well. Decompression is streaming: the
//! memory used is the decoder's window (32 KiB for gzip, blocks up to 4 MiB for LZ4; for zstd the frame's window, at most 128 MiB, 8 MiB at the `zstd` tool's default level), never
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
use flate2::write::GzEncoder;
use lz4_flex::frame::{FrameDecoder, FrameEncoder};
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use zstd::stream::raw::{Decoder as ZstdDecoder, InBuffer, Operation, OutBuffer};

/// The compression of an input, as recognised by its first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// Not compressed (or a compression this module does not know): the bytes are used as they are.
    None,
    /// gzip, magic `1f 8b`. Concatenated members are read one after another, like `zcat`.
    Gzip,
    /// LZ4 frame format. Consecutive frames form a single capture.
    Lz4,
    /// Zstandard, magic `28 b5 2f fd` (or a skippable frame first). Concatenated frames are read one
    /// after another, like `zstdcat`.
    Zstd,
}

impl fmt::Display for Compression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "uncompressed",
            Self::Gzip => "gzip",
            Self::Lz4 => "lz4",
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
            if m == 0x184D_2204 {
                Compression::Lz4
            } else if m == ZSTD_MAGIC || m & 0xFFFF_FFF0 == 0x184D_2A50 {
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
        Compression::Lz4 => Box::new(Lz4::new(src)),
        Compression::Zstd => Box::new(Zstd::new(src)?),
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

// The decoder returns zero at a frame boundary and also on a short
// block header. Only an actual source EOF inside a frame means truncation.
// Peek between frames so a split capture continues across that boundary.
/// Streaming decoder for standard LZ4 frames, including consecutive frames.
pub struct Lz4<R: Read> {
    decoder: FrameDecoder<BufReader<Source<R>>>,
    finished: bool,
}

impl<R: Read> Lz4<R> {
    fn new(src: Source<R>) -> Self {
        Self {
            decoder: FrameDecoder::new(BufReader::new(src)),
            finished: false,
        }
    }

    /// Access the source to supply more input between complete blocks.
    pub fn source_mut(&mut self) -> &mut R {
        &mut self.decoder.get_mut().get_mut().inner
    }

    /// Open input already identified as LZ4 without linking other codecs.
    pub fn from_reader(input: R) -> Self {
        Self::new(Source::new(input))
    }
}

impl<R: Read> Read for Lz4<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.finished || buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.decoder.read(buf) {
                Ok(0) if self.decoder.get_ref().get_ref().eof => {
                    return Err(truncated(Compression::Lz4));
                }
                Ok(0) => {
                    if self.decoder.get_mut().fill_buf()?.is_empty() {
                        self.finished = true;
                        return Ok(0);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    return Err(truncated(Compression::Lz4));
                }
                Err(e) if matches!(e.get_ref(), Some(cause) if cause.is::<lz4_flex::frame::Error>()) =>
                {
                    return Err(corrupt(Compression::Lz4, e));
                }
                other => return other,
            }
        }
    }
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

/// Size of each zstd input read and of each decoded chunk (libzstd's recommended stream sizes are
/// about 128 KiB, one block).
const ZSTD_CHUNK: usize = 128 * 1024;

/// Streaming zstd decoder (libzstd): every frame in order, skippable frames skipped, content
/// checksums checked.
///
/// Each libzstd call gets all buffered input and a fresh 128 KiB output chunk, and its output is
/// handed out only if the call succeeds. So when a frame's checksum fails, the bytes decoded in
/// the same call (its last block) are dropped, which is what tshark 4.6.4 shows: a two-frame `.zst`
/// with a flipped bit in the second frame's checksum prints only the frames of the first frame.
pub struct Zstd<R: Read> {
    src: Source<R>,
    dec: ZstdDecoder<'static>,
    input: Vec<u8>,
    in_pos: usize,
    in_end: usize,
    out: Vec<u8>,
    out_pos: usize,
    out_end: usize,
    /// A frame has started and not finished.
    in_frame: bool,
}

impl<R: Read> Zstd<R> {
    /// Decode a stream known to be Zstandard. A nonblocking source may
    /// return `WouldBlock` while waiting for the next compressed chunk.
    ///
    /// # Errors
    /// Failure to initialise the decoder.
    pub fn from_reader(reader: R) -> io::Result<Self> {
        Self::new(Source::new(reader))
    }

    /// Access the input, for example to provide the next compressed chunk.
    pub fn source_mut(&mut self) -> &mut R {
        &mut self.src.inner
    }

    fn new(src: Source<R>) -> io::Result<Self> {
        Ok(Self {
            src,
            dec: ZstdDecoder::new()?,
            input: vec![0; ZSTD_CHUNK],
            in_pos: 0,
            in_end: 0,
            out: vec![0; ZSTD_CHUNK],
            out_pos: 0,
            out_end: 0,
            in_frame: false,
        })
    }
}

impl<R: Read> Read for Zstd<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(ready) = self
                .out
                .get(self.out_pos..self.out_end)
                .filter(|r| !r.is_empty())
            {
                let n = ready.len().min(buf.len());
                buf.get_mut(..n)
                    .unwrap_or_default()
                    .copy_from_slice(ready.get(..n).unwrap_or_default());
                self.out_pos += n;
                return Ok(n);
            }
            if self.in_pos == self.in_end {
                let n = self.src.read(&mut self.input)?;
                (self.in_pos, self.in_end) = (0, n);
                if n == 0 {
                    return if self.in_frame {
                        Err(truncated(Compression::Zstd))
                    } else {
                        Ok(0)
                    };
                }
            }
            let mut input =
                InBuffer::around(self.input.get(self.in_pos..self.in_end).unwrap_or(&[]));
            let mut output = OutBuffer::around(self.out.as_mut_slice());
            let hint = self
                .dec
                .run(&mut input, &mut output)
                .map_err(|e| corrupt(Compression::Zstd, e))?;
            let (used, made) = (input.pos(), output.pos());
            self.in_pos += used;
            (self.out_pos, self.out_end) = (0, made);
            if hint == 0 {
                // The frame is complete; the next bytes, if any, start a new one.
                self.in_frame = false;
                self.dec.reinit()?;
            } else {
                self.in_frame = true;
                if used == 0 && made == 0 && self.in_pos < self.in_end {
                    return Err(corrupt(Compression::Zstd, "the decoder made no progress"));
                }
            }
        }
    }
}

/// Streaming writer that optionally compresses bytes as gzip or an LZ4 frame.
pub enum Encoder<W: Write> {
    /// Writes bytes directly without compression.
    Plain(W),
    /// Writes a gzip stream with the default compression level.
    Gzip(Box<GzEncoder<W>>),
    /// Writes an LZ4 frame stream.
    Lz4(Box<FrameEncoder<W>>),
}

impl<W: Write> Encoder<W> {
    /// Wraps `out` without compression.
    #[must_use]
    pub const fn plain(out: W) -> Self {
        Self::Plain(out)
    }

    /// Wraps `out` in a gzip encoder using the default compression level.
    #[must_use]
    pub fn gzip(out: W) -> Self {
        Self::Gzip(Box::new(GzEncoder::new(
            out,
            flate2::Compression::default(),
        )))
    }

    /// Wraps `out` in an LZ4 frame encoder.
    #[must_use]
    pub fn lz4(out: W) -> Self {
        Self::Lz4(Box::new(FrameEncoder::new(out)))
    }

    fn stream(&mut self) -> &mut dyn Write {
        match self {
            Self::Plain(out) => out,
            Self::Gzip(out) => out.as_mut(),
            Self::Lz4(out) => out.as_mut(),
        }
    }

    /// Finishes the compressed stream, propagating errors from the final block and trailer.
    ///
    /// # Errors
    /// Returns any I/O or codec error raised while finalizing or flushing `out`.
    pub fn finish(self) -> io::Result<W> {
        let mut out = match self {
            Self::Plain(out) => out,
            Self::Gzip(out) => out.finish()?,
            Self::Lz4(out) => out.finish().map_err(io::Error::other)?,
        };
        out.flush()?;
        Ok(out)
    }
}

impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream().write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream().flush()
    }
}
