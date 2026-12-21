//! Compressed captures (`compress` module): gzip and zstd inputs decompress to exactly the bytes of
//! the uncompressed file, however the source splits its reads, and a truncated or corrupt archive
//! gives a clear error of the right kind.
//!
//! Fixtures in `tests/data`: `edge_seed100.pcap` from `corpus/synthetic`, split in two halves, each
//! compressed separately (`gzip -n -9`, `zstd -19` with a content checksum), so both files hold two
//! members or frames.
#![cfg(feature = "compression")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use flate2::Compression as Level;
use flate2::write::GzEncoder;
use oxishark_core::compress::{self, Compression};
use oxishark_core::{CaptureReader, read_capture};
use std::io::{self, Read, Write};
use std::path::Path;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

fn corpus(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(ROOT).join("corpus").join(name)).unwrap()
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(name),
    )
    .unwrap()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Level::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// A source that hands out at most `n` bytes per read.
struct Dribble<'a>(&'a [u8], usize);

impl Read for Dribble<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.1.min(buf.len()).min(self.0.len());
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

fn decompress(src: impl Read) -> (Compression, io::Result<Vec<u8>>) {
    let (kind, mut r) = compress::reader(src).unwrap();
    let mut out = Vec::new();
    let res = r.read_to_end(&mut out).map(|_| out);
    (kind, res)
}

/// Every frame of a capture, as (number, timestamp, length, data).
fn frames(src: impl Read) -> Vec<(u64, u64, u32, u32, Vec<u8>)> {
    let (_, r) = compress::reader(src).unwrap();
    let mut r = CaptureReader::new(r).unwrap();
    let mut v = Vec::new();
    while let Some(f) = r.next_frame().unwrap() {
        v.push((f.number, f.ts_sec, f.ts_nsec, f.orig_len, f.data.to_vec()));
    }
    v
}

#[test]
fn detects_by_magic() {
    assert_eq!(compress::detect(&[0x1f, 0x8b, 8, 0]), Compression::Gzip);
    assert_eq!(compress::detect(&[0x1f, 0x8b]), Compression::Gzip);
    assert_eq!(
        compress::detect(&[0x28, 0xb5, 0x2f, 0xfd]),
        Compression::Zstd
    );
    assert_eq!(
        compress::detect(&[0x5a, 0x2a, 0x4d, 0x18]),
        Compression::Zstd
    ); // skippable
    assert_eq!(
        compress::detect(&[0xd4, 0xc3, 0xb2, 0xa1]),
        Compression::None
    ); // pcap
    assert_eq!(
        compress::detect(&[0x0a, 0x0d, 0x0d, 0x0a]),
        Compression::None
    ); // pcapng
    assert_eq!(compress::detect(&[0x28, 0xb5, 0x2f]), Compression::None);
    assert_eq!(compress::detect(&[]), Compression::None);
}

#[test]
fn plain_input_passes_through() {
    for data in [corpus("synthetic/tcp_http.pcap"), Vec::new(), vec![0xd4]] {
        let (kind, out) = decompress(Dribble(&data, 1));
        assert_eq!(kind, Compression::None);
        assert_eq!(out.unwrap(), data);
    }
}

#[test]
fn gzip_matches_the_uncompressed_file() {
    for name in [
        "synthetic/tcp_http.pcap",
        "synthetic/edge_seed100.pcap",
        "synthetic/rawip_mixed.pcapng",
        "loopback/http_small.pcapng",
    ] {
        let plain = corpus(name);
        let gz = gzip(&plain);
        for step in [1, 7, 4096, usize::MAX] {
            let (kind, out) = decompress(Dribble(&gz, step));
            assert_eq!(kind, Compression::Gzip);
            assert_eq!(out.unwrap(), plain, "{name}, reads of {step}");
        }
        let want: Vec<_> = read_capture(&plain)
            .unwrap()
            .frames
            .iter()
            .map(|f| (f.number, f.ts_sec, f.ts_nsec, f.orig_len, f.data.to_vec()))
            .collect();
        assert_eq!(frames(Dribble(&gz, 3)), want, "{name}");
    }
}

#[test]
fn several_members_and_frames_are_read_in_order() {
    let plain = corpus("synthetic/edge_seed100.pcap");
    for (name, kind) in [
        ("edge_seed100.pcap.gz", Compression::Gzip),
        ("edge_seed100.pcap.zst", Compression::Zstd),
    ] {
        let data = fixture(name);
        for step in [1, 13, usize::MAX] {
            let (k, out) = decompress(Dribble(&data, step));
            assert_eq!(k, kind);
            assert_eq!(out.unwrap(), plain, "{name}, reads of {step}");
        }
    }
}

#[test]
fn zstd_skippable_frames_are_skipped() {
    let plain = corpus("synthetic/edge_seed100.pcap");
    let mut data = vec![0x50, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, b'a', b'b', b'c'];
    data.extend(fixture("edge_seed100.pcap.zst"));
    data.extend([0x5f, 0x2a, 0x4d, 0x18, 0, 0, 0, 0]); // an empty skippable frame at the end
    assert_eq!(decompress(&data[..]).1.unwrap(), plain);
}

fn error_kind(data: &[u8]) -> (Vec<u8>, io::ErrorKind, String) {
    let (_, mut r) = compress::reader(data).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 1000];
    loop {
        match r.read(&mut buf) {
            Ok(0) => panic!("no error, {} bytes", out.len()),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) => return (out, e.kind(), e.to_string()),
        }
    }
}

#[test]
fn truncated_archives_end_with_unexpected_eof() {
    let plain = corpus("synthetic/edge_seed100.pcap");
    for (name, first) in [("edge_seed100.pcap.gz", 2), ("edge_seed100.pcap.zst", 4)] {
        let data = fixture(name);
        // Two bytes are enough to recognise gzip; zstd needs its 4-byte magic (shorter is plain).
        for cut in [first, 5, 20, data.len() / 3, data.len() / 2, data.len() - 1] {
            let (out, kind, msg) = error_kind(&data[..cut]);
            assert_eq!(
                kind,
                io::ErrorKind::UnexpectedEof,
                "{name} cut at {cut}: {msg}"
            );
            assert!(msg.contains("ends before the end"), "{msg}");
            // Whatever came out before the cut is a prefix of the real data.
            assert!(plain.starts_with(&out), "{name} cut at {cut}");
        }
    }
}

#[test]
fn corrupt_archives_are_invalid_data() {
    let plain = corpus("synthetic/edge_seed100.pcap");
    let gz = gzip(&plain);
    let zst = fixture("edge_seed100.pcap.zst");
    // A flipped bit in the gzip CRC-32 trailer, in the deflate data, and in the zstd checksum.
    let mut cases = Vec::new();
    let mut c = gz.clone();
    let n = c.len();
    c[n - 6] ^= 0x01;
    cases.push(("gzip CRC", c));
    let mut c = gz.clone();
    c[gz.len() / 2] ^= 0x55;
    cases.push(("gzip data", c));
    let mut c = zst.clone();
    let n = c.len();
    c[n - 1] ^= 0x01;
    cases.push(("zstd checksum", c));
    let mut c = zst;
    c[4] = 0xff; // reserved bits of the frame header descriptor
    cases.push(("zstd header", c));
    for (what, data) in cases {
        let (_, kind, msg) = error_kind(&data);
        assert_eq!(kind, io::ErrorKind::InvalidData, "{what}: {msg}");
        assert!(msg.contains("is corrupt"), "{what}: {msg}");
    }
}

#[test]
fn garbage_after_the_magic_is_an_error_not_a_panic() {
    for head in [&[0x1f, 0x8b][..], &[0x28, 0xb5, 0x2f, 0xfd][..]] {
        for len in 0..64usize {
            let mut data = head.to_vec();
            data.extend((0..len).map(|i| (i * 37 + 11) as u8));
            let (_, res) = decompress(&data[..]);
            if let Err(e) = res {
                assert!(matches!(
                    e.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                ));
            }
        }
    }
}

fn lz4(data: &[u8]) -> Vec<u8> {
    use lz4_flex::frame::{BlockMode, BlockSize, FrameEncoder, FrameInfo};
    let info = FrameInfo::new()
        .block_mode(BlockMode::Linked)
        .block_size(BlockSize::Max64KB)
        .content_checksum(true)
        .block_checksums(true);
    let mut encoder = FrameEncoder::with_frame_info(info, Vec::new());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn lz4_members_cross_record_and_block_boundaries() {
    let plain = corpus("synthetic/dns_basic.pcap");
    let stream = [lz4(&plain[..57]), lz4(&[]), lz4(&plain[57..])].concat();
    for n in [1, 3, 64, 65536] {
        assert_eq!(frames(Dribble(&stream, n)), frames(plain.as_slice()));
    }
    let large = plain.repeat(2000);
    let (kind, decoded) = decompress(Dribble(&lz4(&large), 11));
    assert_eq!(kind, Compression::Lz4);
    assert_eq!(decoded.unwrap(), large);
    let (_, mut r) = compress::reader(stream.as_slice()).unwrap();
    assert_eq!(r.read(&mut []).unwrap(), 0);
    let mut out = Vec::new();
    r.read_to_end(&mut out).unwrap();
    assert_eq!(out, plain);
    assert_eq!(r.read(&mut [0]).unwrap(), 0);
}

#[test]
fn lz4_truncation_and_checksums() {
    let mut encoded = lz4(&corpus("synthetic/dns_basic.pcap"));
    for end in 4..encoded.len() {
        let (_, result) = decompress(&encoded[..end]);
        assert_eq!(
            result.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof,
            "cut {end}"
        );
    }
    for i in [6, encoded.len() - 1] {
        encoded[i] ^= 1;
        let (_, result) = decompress(encoded.as_slice());
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        encoded[i] ^= 1;
    }
}
