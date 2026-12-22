//! `Content-Encoding` of an exported body, as tshark undoes it before it writes the object
//! (observed on tshark 4.2.2, see "Export objects" in `docs/tshark-behaviour.md`).
//!
//! `gzip` and `x-gzip` (the first member only; what follows it is ignored), `deflate` (with or
//! without the zlib wrapper), `br` and `identity` are known, in any case of letters, compared with
//! the value as it is (`gzip ` with a trailing space is not `gzip`). A complete stream gives what
//! it holds, even nothing (an empty file); a stream that ends early gives the bytes decoded up to
//! there, if there are any. An error, no data at all, an unknown coding (`zstd`, `compress`, a
//! list such as `gzip, br`) or an empty value gives nothing, and then no object is written.

/// The body after its content coding is undone, or `None` when tshark writes no object for it.
pub(crate) fn decode(encoding: Option<&[u8]>, body: &[u8]) -> Option<Vec<u8>> {
    let Some(coding) = encoding else {
        return Some(body.to_vec());
    };
    let coding = coding.to_ascii_lowercase();
    match coding.as_slice() {
        b"identity" => Some(body.to_vec()),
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
        match z.decompress_vec(input, &mut out, FlushDecompress::None) {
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
        match result {
            BrotliResult::NeedsMoreOutput => {}
            BrotliResult::ResultSuccess => return Some(out),
            BrotliResult::NeedsMoreInput => return partial(out),
            BrotliResult::ResultFailure => return None,
        }
    }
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
        assert_eq!(decode(None, &plain), Some(plain.clone()));
        assert_eq!(decode(Some(b"identity"), &plain), Some(plain.clone()));
        for name in [&b"gzip"[..], b"x-gzip", b"GZIP"] {
            assert_eq!(decode(Some(name), &gz).as_deref(), Some(&plain[..]));
        }
        // Only the first member; bytes after it are ignored.
        let two = [gzip(b"one"), gzip(b"two")].concat();
        assert_eq!(decode(Some(b"gzip"), &two).as_deref(), Some(&b"one"[..]));
        let junk = [gz.clone(), b"JUNK".to_vec()].concat();
        assert_eq!(decode(Some(b"gzip"), &junk).as_deref(), Some(&plain[..]));
        // A missing trailer is no error.
        assert_eq!(
            decode(Some(b"gzip"), gz.get(..gz.len() - 6).unwrap()).as_deref(),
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
                decode(Some(bad), &gz),
                None,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        assert_eq!(decode(Some(b"gzip"), b"NOTGZ!"), None);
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
            decode(Some(b"deflate"), &wrapped).as_deref(),
            Some(&plain[..])
        );
        assert_eq!(decode(Some(b"deflate"), &raw).as_deref(), Some(&plain[..]));
    }

    #[test]
    fn cut_and_corrupt_streams() {
        let plain: Vec<u8> = (0..=255u8).cycle().take(256 * 40).collect();
        let gz = gzip(&plain);
        let cut = gz.get(..gz.len() / 2).unwrap();
        let part = decode(Some(b"gzip"), cut).unwrap();
        assert!(!part.is_empty() && part.len() < plain.len());
        assert_eq!(part.as_slice(), plain.get(..part.len()).unwrap());
        // A block of the reserved type 3 is an error.
        let bad = [&gz[..10], &[0x07, 0, 0, 0]].concat();
        assert!(decode(Some(b"gzip"), &bad).is_none());
        let raw_bad = [0x07u8, 0, 0];
        assert!(decode(Some(b"deflate"), &raw_bad).is_none());
    }

    #[test]
    fn brotli_bodies() {
        // `PLAIN-` five times, compressed by the reference brotli encoder (quality 11).
        let br = [
            0x1b, 0x1d, 0x00, 0xf8, 0x8d, 0x94, 0xab, 0xb3, 0x4b, 0x9d, 0xc4, 0xe4, 0x04, 0xa5,
            0x5a, 0x82, 0x82, 0x9e, 0x38, 0x80, 0x36, 0x01,
        ];
        let out = decode(Some(b"br"), &br);
        assert_eq!(out.as_deref(), Some(&b"PLAIN-".repeat(5)[..]));
        assert_eq!(decode(Some(b"br"), b"BRBR"), None);
    }
}
