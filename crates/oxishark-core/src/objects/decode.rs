//! `Content-Encoding` of an exported body, as tshark undoes it before it writes the object
//! (observed on tshark 4.2.2, 4.4.7, 4.6.4 and 4.6.10, see "Export objects" in
//! `docs/tshark-behaviour.md`).
//!
//! `gzip` and `x-gzip` (the first member only; what follows it is ignored), `deflate` (with or
//! without the zlib wrapper), `br` and `identity` are known, in any case of letters, compared with
//! the value as it is (`gzip ` with a trailing space is not `gzip`). A complete stream gives what
//! it holds, even nothing (an empty file); a stream that ends early gives the bytes decoded up to
//! there, if there are any. An error, no data at all, an unknown coding (`compress`, a list such
//! as `gzip, br`) or an empty value gives nothing, and then no object is written.
//!
//! `zstd` is known from tshark 4.6 on (4.2 and 4.4 write nothing for it), and all or nothing: the
//! body must be whole Zstandard frames (skippable ones are skipped, checksums are checked), zero
//! of them included, so an empty body is an empty file. A cut frame, an error or bytes after the
//! last frame give nothing.
//!
//! What a body decodes to is capped at [`MAX_DECODED`] bytes (a guard against a small body that
//! expands without end); a body that would decode to more gives no object.

/// The most bytes one body may decode to.
#[cfg_attr(not(feature = "compression"), allow(dead_code))]
pub(crate) const MAX_DECODED: usize = 256 << 20;

/// The body after its content coding is undone, or `None` when tshark writes no object for it.
///
/// `zstd` says whether `zstd` is a known coding (tshark 4.6 and newer).
pub(crate) fn decode(encoding: Option<&[u8]>, body: &[u8], zstd: bool) -> Option<Vec<u8>> {
    let Some(coding) = encoding else {
        return Some(body.to_vec());
    };
    let coding = coding.to_ascii_lowercase();
    match coding.as_slice() {
        b"identity" => Some(body.to_vec()),
        b"zstd" if zstd => unzstd(body),
        _ if body.is_empty() => None,
        b"gzip" | b"x-gzip" => gunzip(body),
        b"deflate" => inflate(body, zlib_header(body)),
        b"br" => brotli(body),
        _ => None,
    }
}

/// What a decoder gives for a stream that ended early: the bytes decoded so far, if any.
#[cfg(feature = "compression")]
fn partial(out: Vec<u8>) -> Option<Vec<u8>> {
    (!out.is_empty()).then_some(out)
}

/// Whether `d` starts with a zlib header (RFC 1950): method 8, a window of at most 32 KiB and a
/// check value that makes the first two bytes a multiple of 31.
fn zlib_header(d: &[u8]) -> bool {
    match (d.first(), d.get(1)) {
        (Some(&cmf), Some(&flg)) => {
            cmf & 0x0f == 8 && cmf >> 4 <= 7 && (u16::from(cmf) << 8 | u16::from(flg)) % 31 == 0
        }
        _ => false,
    }
}

/// The deflate data of the first gzip member (RFC 1952), decoded.
fn gunzip(d: &[u8]) -> Option<Vec<u8>> {
    const FHCRC: u8 = 2;
    const FEXTRA: u8 = 4;
    const FNAME: u8 = 8;
    const FCOMMENT: u8 = 16;
    if d.get(..3)? != [0x1f, 0x8b, 8] {
        return None;
    }
    let flags = *d.get(3)?;
    let mut at = 10usize;
    if flags & FEXTRA != 0 {
        let len = usize::from(u16::from_le_bytes([*d.get(at)?, *d.get(at + 1)?]));
        at = at.checked_add(2 + len)?;
    }
    for flag in [FNAME, FCOMMENT] {
        if flags & flag != 0 {
            let rest = d.get(at..)?;
            at += rest.iter().position(|&c| c == 0)? + 1;
        }
    }
    if flags & FHCRC != 0 {
        at += 2;
    }
    inflate(d.get(at..)?, false)
}

#[cfg(feature = "compression")]
fn inflate(d: &[u8], zlib: bool) -> Option<Vec<u8>> {
    use flate2::{Decompress, FlushDecompress, Status};
    let mut z = Decompress::new(zlib);
    let mut out = Vec::with_capacity(d.len().saturating_mul(4).min(1 << 20));
    loop {
        let consumed = usize::try_from(z.total_in()).ok()?;
        let input = d.get(consumed..)?;
        if out.capacity() - out.len() < 32 * 1024 {
            out.reserve(out.capacity().max(64 * 1024));
        }
        let before = (z.total_in(), z.total_out());
        let status = z.decompress_vec(input, &mut out, FlushDecompress::None);
        if out.len() > MAX_DECODED {
            return None;
        }
        match status {
            Ok(Status::StreamEnd) => return Some(out),
            Ok(_) => {
                // No progress with room to write: the input ran out before the end of the stream.
                if (z.total_in(), z.total_out()) == before {
                    return partial(out);
                }
            }
            Err(_) => return None,
        }
    }
}

#[cfg(feature = "compression")]
fn brotli(d: &[u8]) -> Option<Vec<u8>> {
    use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};
    let mut state = BrotliState::new_strict(
        StandardAlloc::default(),
        StandardAlloc::default(),
        StandardAlloc::default(),
    );
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let (mut avail_in, mut in_off, mut total) = (d.len(), 0usize, 0usize);
    loop {
        let (mut avail_out, mut out_off) = (buf.len(), 0usize);
        let result = BrotliDecompressStream(
            &mut avail_in,
            &mut in_off,
            d,
            &mut avail_out,
            &mut out_off,
            &mut buf,
            &mut total,
            &mut state,
        );
        out.extend_from_slice(buf.get(..out_off)?);
        if out.len() > MAX_DECODED {
            return None;
        }
        match result {
            BrotliResult::NeedsMoreOutput => {}
            BrotliResult::ResultSuccess => return Some(out),
            BrotliResult::NeedsMoreInput => return partial(out),
            BrotliResult::ResultFailure => return None,
        }
    }
}

/// Whole Zstandard frames, one after another, decoded (libzstd, which skips skippable frames and
/// checks content checksums); `None` unless the input ends exactly where a frame ends.
#[cfg(feature = "compression")]
fn unzstd(d: &[u8]) -> Option<Vec<u8>> {
    use zstd::stream::raw::{Decoder, InBuffer, Operation, OutBuffer};
    if d.is_empty() {
        return Some(Vec::new());
    }
    let mut dec = Decoder::new().ok()?;
    let mut input = InBuffer::around(d);
    let mut out = Vec::new();
    let mut buf = vec![0u8; 128 * 1024];
    // Whether the last call that did anything ended a frame and handed all of it out (a call
    // after that, with no input left, asks for the next frame's header).
    let mut ended = false;
    loop {
        let before = input.pos();
        let mut chunk = OutBuffer::around(buf.as_mut_slice());
        let hint = dec.run(&mut input, &mut chunk).ok()?;
        let (written, full) = (chunk.pos(), chunk.pos() == chunk.capacity());
        out.extend_from_slice(buf.get(..written)?);
        if out.len() > MAX_DECODED {
            return None;
        }
        let progress = written > 0 || input.pos() != before;
        if progress {
            ended = hint == 0;
        }
        if input.pos() == d.len() && !full {
            return ended.then_some(out);
        }
        if !progress {
            return None;
        }
    }
}

#[cfg(not(feature = "compression"))]
#[allow(clippy::unnecessary_wraps)]
fn unzstd(d: &[u8]) -> Option<Vec<u8>> {
    d.is_empty().then(Vec::new)
}

#[cfg(not(feature = "compression"))]
#[allow(clippy::unnecessary_wraps)]
fn inflate(_: &[u8], _: bool) -> Option<Vec<u8>> {
    None
}

#[cfg(not(feature = "compression"))]
fn brotli(_: &[u8]) -> Option<Vec<u8>> {
    None
}

#[cfg(all(test, feature = "compression"))]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[allow(clippy::unwrap_used)]
    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn codings() {
        let plain = b"PLAIN-".repeat(5);
        let gz = gzip(&plain);
        assert_eq!(decode(None, &plain, false), Some(plain.clone()));
        assert_eq!(
            decode(Some(b"identity"), &plain, false),
            Some(plain.clone())
        );
        for name in [&b"gzip"[..], b"x-gzip", b"GZIP"] {
            assert_eq!(decode(Some(name), &gz, false).as_deref(), Some(&plain[..]));
        }
        // Only the first member; bytes after it are ignored.
        let two = [gzip(b"one"), gzip(b"two")].concat();
        assert_eq!(
            decode(Some(b"gzip"), &two, false).as_deref(),
            Some(&b"one"[..])
        );
        let junk = [gz.clone(), b"JUNK".to_vec()].concat();
        assert_eq!(
            decode(Some(b"gzip"), &junk, false).as_deref(),
            Some(&plain[..])
        );
        // A missing trailer is no error.
        assert_eq!(
            decode(Some(b"gzip"), gz.get(..gz.len() - 6).unwrap(), false).as_deref(),
            Some(&plain[..])
        );
        for bad in [
            &b"zstd"[..],
            b"compress",
            b"gzip, br",
            b"",
            b"gzip ",
            b"x-foo",
        ] {
            assert_eq!(
                decode(Some(bad), &gz, false),
                None,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        assert_eq!(decode(Some(b"gzip"), b"NOTGZ!", false), None);
    }

    #[test]
    fn deflate_with_and_without_wrapper() {
        let plain = b"DEFLATE-BODY".repeat(10);
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(&plain).unwrap();
        let wrapped = z.finish().unwrap();
        let mut r = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        r.write_all(&plain).unwrap();
        let raw = r.finish().unwrap();
        assert_eq!(
            decode(Some(b"deflate"), &wrapped, false).as_deref(),
            Some(&plain[..])
        );
        assert_eq!(
            decode(Some(b"deflate"), &raw, false).as_deref(),
            Some(&plain[..])
        );
    }

    #[test]
    fn cut_and_corrupt_streams() {
        let plain: Vec<u8> = (0..=255u8).cycle().take(256 * 40).collect();
        let gz = gzip(&plain);
        let cut = gz.get(..gz.len() / 2).unwrap();
        let part = decode(Some(b"gzip"), cut, false).unwrap();
        assert!(!part.is_empty() && part.len() < plain.len());
        assert_eq!(part.as_slice(), plain.get(..part.len()).unwrap());
        // A block of the reserved type 3 is an error.
        let bad = [&gz[..10], &[0x07, 0, 0, 0]].concat();
        assert!(decode(Some(b"gzip"), &bad, false).is_none());
        let raw_bad = [0x07u8, 0, 0];
        assert!(decode(Some(b"deflate"), &raw_bad, false).is_none());
    }

    #[test]
    fn brotli_bodies() {
        // `PLAIN-` five times, compressed by the reference brotli encoder (quality 11).
        let br = [
            0x1b, 0x1d, 0x00, 0xf8, 0x8d, 0x94, 0xab, 0xb3, 0x4b, 0x9d, 0xc4, 0xe4, 0x04, 0xa5,
            0x5a, 0x82, 0x82, 0x9e, 0x38, 0x80, 0x36, 0x01,
        ];
        let out = decode(Some(b"br"), &br, false);
        assert_eq!(out.as_deref(), Some(&b"PLAIN-".repeat(5)[..]));
        assert_eq!(decode(Some(b"br"), b"BRBR", false), None);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn zstd_from_4_6() {
        let plain = b"PLAIN-".repeat(5);
        let z = |d: &[u8]| zstd::bulk::compress(d, 3).unwrap();
        let one = z(&plain);
        // Not a coding before 4.6.
        assert_eq!(decode(Some(b"zstd"), &one, false), None);
        assert_eq!(
            decode(Some(b"ZSTD"), &one, true).as_deref(),
            Some(&plain[..])
        );
        // Frames one after another; skippable frames skipped; no frame at all is an empty file.
        let two = [z(b"one"), z(b"two")].concat();
        assert_eq!(
            decode(Some(b"zstd"), &two, true).as_deref(),
            Some(&b"onetwo"[..])
        );
        let skip = [
            &[0x50, 0x2a, 0x4d, 0x18, 4, 0, 0, 0, 1, 2, 3, 4][..],
            &z(b"after"),
        ]
        .concat();
        assert_eq!(
            decode(Some(b"zstd"), &skip, true).as_deref(),
            Some(&b"after"[..])
        );
        assert_eq!(decode(Some(b"zstd"), b"", true).as_deref(), Some(&b""[..]));
        assert_eq!(
            decode(Some(b"zstd"), &z(b""), true).as_deref(),
            Some(&b""[..])
        );
        // All or nothing: a cut frame, bytes after the last frame, garbage.
        assert_eq!(
            decode(Some(b"zstd"), two.get(..two.len() - 2).unwrap(), true),
            None
        );
        assert_eq!(
            decode(Some(b"zstd"), &[one, b"JUNK".to_vec()].concat(), true),
            None
        );
        assert_eq!(decode(Some(b"zstd"), b"NOTZSTD!", true), None);
        assert_eq!(decode(Some(b"zstd"), b"\0", true), None);
        // A body larger than one output chunk.
        let big: Vec<u8> = (0..600_000u32).map(|i| (i * 7 % 251) as u8).collect();
        assert_eq!(decode(Some(b"zstd"), &z(&big), true), Some(big));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn bodies_that_expand_without_end_give_nothing() {
        let huge = vec![0u8; MAX_DECODED + 1];
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(&huge).unwrap();
        let gz = e.finish().unwrap();
        assert!(gz.len() < 4 << 20);
        assert!(decode(Some(b"gzip"), &gz, false).is_none());
        let z = zstd::bulk::compress(&huge, 1).unwrap();
        assert!(decode(Some(b"zstd"), &z, true).is_none());
        let fits = vec![0u8; 1 << 20];
        let z = zstd::bulk::compress(&fits, 1).unwrap();
        let got = decode(Some(b"zstd"), &z, true).unwrap();
        assert!(got.len() == fits.len() && got.iter().all(|&b| b == 0));
    }
}
