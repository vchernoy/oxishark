//! `CaptureReader` against `read_capture`: the same frames, warning and errors for the same bytes,
//! whatever the source does with them (1-byte reads, odd chunk sizes, interrupted reads), and for
//! every truncation point of the corpus files.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use oxishark_core::capture::CopyBlocks;
use oxishark_core::{CaptureReader, ChunkParser, Frame, OpenError, Poll, read_capture};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

type Row = (u64, u64, u32, u32, u32, Vec<u8>);

fn row(f: &Frame<'_>) -> Row {
    (
        f.number,
        f.ts_sec,
        f.ts_nsec,
        f.orig_len,
        f.linktype,
        f.data.to_vec(),
    )
}

/// What a read of `bytes` produced: frames, warning, or the open error.
type Outcome = Result<(Vec<Row>, Option<String>), String>;

fn whole(bytes: &[u8]) -> Outcome {
    match read_capture(bytes) {
        Ok(cap) => Ok((cap.frames.iter().map(row).collect(), cap.warning)),
        Err(e) => Err(e.0),
    }
}

/// Hands out `bytes` in pieces of the sizes in `sizes` (cycled), failing with `Interrupted` now
/// and then when `interrupt` is set.
struct Pieces<'a> {
    bytes: &'a [u8],
    sizes: &'a [usize],
    n: usize,
    interrupt: bool,
}

impl Read for Pieces<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.n += 1;
        if self.interrupt && self.n % 3 == 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let want = self.sizes[self.n % self.sizes.len()].min(buf.len());
        let take = want.min(self.bytes.len());
        let (head, tail) = self.bytes.split_at(take);
        buf[..take].copy_from_slice(head);
        self.bytes = tail;
        Ok(take)
    }
}

fn streamed(bytes: &[u8], sizes: &[usize], interrupt: bool) -> Outcome {
    let src = Pieces {
        bytes,
        sizes,
        n: 0,
        interrupt,
    };
    let mut r = match CaptureReader::new(src) {
        Ok(r) => r,
        Err(OpenError::Format(e)) => return Err(e.0),
        Err(OpenError::Io(e)) => panic!("io error: {e}"),
    };
    let mut frames = Vec::new();
    while let Some(f) = r.next_frame().unwrap() {
        frames.push(row(&f));
    }
    // After the end it stays at the end.
    assert!(r.next_frame().unwrap().is_none());
    Ok((frames, r.warning().map(str::to_owned)))
}

/// Same outcome as `read_capture`, except that an empty source is a capture without frames there.
fn expect_same(bytes: &[u8], sizes: &[usize], interrupt: bool, what: &str) {
    let want = if bytes.is_empty() {
        Ok((Vec::new(), None))
    } else {
        whole(bytes)
    };
    assert_eq!(
        streamed(bytes, sizes, interrupt),
        want,
        "{what}: sizes {sizes:?}"
    );
}

fn corpus_files() -> Vec<(PathBuf, Vec<u8>)> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if matches!(
                p.extension().and_then(|e| e.to_str()),
                Some("pcap" | "pcapng")
            ) {
                out.push(p);
            }
        }
    }
    let mut paths = Vec::new();
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus"),
        &mut paths,
    );
    paths.sort();
    let files: Vec<_> = paths
        .into_iter()
        .map(|p| {
            let b = std::fs::read(&p).unwrap();
            (p, b)
        })
        .collect();
    assert!(!files.is_empty(), "no corpus files");
    files
}

const PATTERNS: &[&[usize]] = &[
    &[1],
    &[2],
    &[3],
    &[7],
    &[16],
    &[1, 5, 2, 1000],
    &[4096],
    &[usize::MAX],
];

#[test]
fn corpus_files_read_the_same_in_any_chunking() {
    for (p, bytes) in corpus_files() {
        for sizes in PATTERNS {
            // 1-byte reads of the biggest files would take minutes for nothing new.
            if bytes.len() > 20_000 && sizes[0] < 7
                || bytes.len() > 300_000 && sizes.len() > 1 && sizes[0] == 1
            {
                continue;
            }
            expect_same(&bytes, sizes, false, &p.display().to_string());
            if bytes.len() < 100_000 {
                expect_same(&bytes, sizes, true, &p.display().to_string());
            }
        }
    }
}

#[test]
fn every_cut_point_gives_the_same_result() {
    for (p, bytes) in corpus_files() {
        // Every offset for small files; a prime stride, without 1-byte reads (and the last bytes) for the big ones.
        let big = bytes.len() > 8000;
        // About 20 cuts (at a prime stride) for the big ones: corpus/generated has multi-MB files.
        let stride = if big { (bytes.len() / 20) | 1 } else { 1 };
        let mut cuts: Vec<usize> = (0..=bytes.len()).step_by(stride).collect();
        cuts.extend(bytes.len().saturating_sub(if big { 3 } else { 40 })..=bytes.len());
        for cut in cuts {
            let part = &bytes[..cut];
            let name = format!("{} cut at {cut}", p.display());
            if !big {
                expect_same(part, &[1], false, &name);
            }
            expect_same(part, &[usize::MAX], false, &name);
            expect_same(part, &[5, 3], true, &name);
        }
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn damaged_files_read_the_same() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for (p, bytes) in corpus_files().into_iter().filter(|(_, b)| b.len() < 8000) {
        for round in 0..300 {
            let mut d = bytes.clone();
            for _ in 0..=(rng.next() % 4) {
                let i = (rng.next() as usize) % d.len();
                d[i] = rng.next() as u8;
            }
            let sizes = [1 + (rng.next() as usize) % 40];
            expect_same(&d, &sizes, false, &format!("{} round {round}", p.display()));
        }
    }
}

#[test]
fn garbage_and_tiny_inputs() {
    let mut rng = Rng(7);
    for len in 0..64 {
        for _ in 0..50 {
            let d: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            expect_same(&d, &[3], false, "random");
        }
    }
    for magic in [
        &[0xd4u8, 0xc3, 0xb2, 0xa1][..],
        &[0xa1, 0xb2, 0xc3, 0xd4],
        &[0x4d, 0x3c, 0xb2, 0xa1],
        &[0xa1, 0xb2, 0x3c, 0x4d],
        &[0x0a, 0x0d, 0x0d, 0x0a],
    ] {
        for extra in 0..40 {
            let mut d = magic.to_vec();
            d.extend((0..extra).map(|_| rng.next() as u8));
            expect_same(&d, &[1], false, "magic and noise");
            expect_same(&d, &[usize::MAX], false, "magic and noise");
        }
    }
}

#[test]
fn empty_source_is_an_empty_capture() {
    let mut r = CaptureReader::new(&[][..]).unwrap();
    assert!(r.is_empty());
    assert!(r.next_frame().unwrap().is_none());
    assert!(r.warning().is_none());
    assert!(read_capture(&[]).is_err());
}

#[test]
fn huge_record_length_does_not_allocate_it() {
    // A pcap whose first record claims 4 GiB: the reader must give up at the end of the 40 bytes
    // it has, with the same warning as for the whole buffer, not allocate what the field says.
    let mut d = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
    ];
    d.extend([
        0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ]);
    d.extend([1, 2, 3, 4]);
    expect_same(&d, &[usize::MAX], false, "4 GiB record");
}

#[test]
fn io_error_is_reported() {
    struct Bad(usize);
    impl Read for Bad {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0 == 0 {
                return Err(io::Error::other("boom"));
            }
            self.0 -= 1;
            let magic = [
                0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0,
                0, 0,
            ];
            buf[..magic.len()].copy_from_slice(&magic);
            Ok(magic.len())
        }
    }
    let mut r = CaptureReader::new(Bad(1)).unwrap();
    assert!(r.next_frame().is_err());
}

#[test]
fn damaged_source_after_the_first_record_still_returns_it() {
    // A classic capture whose first record is followed by a byte of the next one and then a
    // read error: the lookahead that tells Red Hat 6.1 from plain pcap must not hide frame 1.
    struct Cut(Vec<u8>, bool);
    impl Read for Cut {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                return if self.1 {
                    Ok(0)
                } else {
                    Err(io::Error::other("damaged"))
                };
            }
            let n = self.0.len().min(buf.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0.drain(..n);
            Ok(n)
        }
    }
    let mut data = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    data.extend([0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    data.extend([1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 3, 0, 0, 0, 9, 8, 7, 7]);
    let mut r = CaptureReader::new(Cut(data, false)).unwrap();
    assert_eq!(r.next_frame().unwrap().unwrap().data, [9, 8, 7]);
    assert!(r.next_frame().is_err());
}

/// The push interface: `feed` pieces, `poll` after each, `finish` at the end.
fn pushed(bytes: &[u8], piece: usize) -> Outcome {
    let mut p = ChunkParser::new();
    let mut frames = Vec::new();
    let drain = |p: &mut ChunkParser, frames: &mut Vec<Row>| -> Result<(), String> {
        loop {
            match p.poll().map_err(|e| e.0)? {
                Poll::Frame => frames.push(row(&p.frame().unwrap())),
                Poll::NeedInput | Poll::End => return Ok(()),
            }
        }
    };
    for part in bytes.chunks(piece) {
        p.feed(part);
        drain(&mut p, &mut frames)?;
    }
    p.finish();
    drain(&mut p, &mut frames)?;
    assert!(p.frame().is_none());
    Ok((frames, p.warning().map(str::to_owned)))
}

#[test]
fn push_parser_agrees_with_read_capture() {
    for (p, bytes) in corpus_files()
        .into_iter()
        .filter(|(_, b)| b.len() < 100_000)
    {
        for piece in [1, 2, 5, 64, 1000, 1 << 20] {
            if bytes.len() > 8000 && piece < 5 {
                continue;
            }
            let want = whole(&bytes);
            assert_eq!(pushed(&bytes, piece), want, "{} piece {piece}", p.display());
            // Cut anywhere (not for the big ones).
            if bytes.len() <= 8000 {
                for cut in (0..bytes.len()).step_by(7) {
                    let part = &bytes[..cut];
                    let want = if part.is_empty() {
                        Ok((Vec::new(), None))
                    } else {
                        whole(part)
                    };
                    assert_eq!(
                        pushed(part, piece),
                        want,
                        "{} cut {cut} piece {piece}",
                        p.display()
                    );
                }
            }
        }
    }
}

/// Everything a reader can be handed in two pieces: a pushed and a pulled read, cut at `at`.
fn in_two(bytes: &[u8], at: usize) -> [Outcome; 2] {
    let (head, tail) = bytes.split_at(at);
    let mut p = ChunkParser::new();
    let mut frames = Vec::new();
    let mut end = Ok(());
    for part in [Some(head), Some(tail), None] {
        match part {
            Some(part) => p.feed(part),
            None => p.finish(),
        }
        while end.is_ok() {
            match p.poll() {
                Ok(Poll::Frame) => frames.push(row(&p.frame().unwrap())),
                Ok(Poll::NeedInput | Poll::End) => break,
                Err(e) => end = Err(e.0),
            }
        }
    }
    let pushed = end.map(|()| (frames, p.warning().map(str::to_owned)));
    [pushed, streamed(bytes, &[at.max(1), usize::MAX], false)]
}

/// The outcome of `read_capture`, checked for every way to cut the input in two and for 1-byte
/// pieces.
fn same_however_split(bytes: &[u8], what: &str) -> Outcome {
    let want = whole(bytes);
    for at in 0..=bytes.len() {
        for got in in_two(bytes, at) {
            assert_eq!(got, want, "{what}: split at {at}");
        }
    }
    assert_eq!(pushed(bytes, 1), want, "{what}: 1-byte pieces");
    want
}

/// Captured lengths of the frames read.
fn lengths(outcome: &Outcome) -> Vec<usize> {
    let (frames, _) = outcome.as_ref().unwrap();
    frames.iter().map(|f| f.5.len()).collect()
}

/// The captures inside the inputs of the nightly fuzz run of 2026-12-23 (#761): the first record
/// is sound, the second is not, and with eight more bytes per record the damage starts later.
const FUZZ_CHUNK_PARSER: &[u8] = &[
    0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd4, 0xc3, 0xb2, 0xa1,
    0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00,
    0x01, 0x00, 0x00, 0x00, 0xc4, 0x3e, 0x27, 0x6b, 0xb8, 0xc0, 0x02, 0x00, 0x46, 0x00, 0x00, 0x00,
    0x46, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0xc4, 0x3e, 0x27,
    0x6b, 0xb8, 0xc0, 0x02, 0x00, 0x46, 0x00, 0x00, 0xfe, 0x38, 0xbe, 0xef, 0x01, 0x00, 0x04, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
    0xc4, 0x3e, 0x27, 0x6b, 0xb8, 0xc0, 0x02, 0x00, 0x46, 0x00, 0x00, 0x00, 0x46, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0xc4, 0x3e, 0x27, 0x6b, 0xb8, 0xc0, 0x02,
    0x00, 0x46, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x0c, 0x02, 0x2f,
];
const FUZZ_PCAP_STRUCT: &[u8] = &[
    0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x83, 0x0d, 0x00,
    0x61, 0x00, 0x00, 0x00, 0x61, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x00, 0x23, 0xb4, 0x64, 0x37,
    0x13, 0xf1, 0x61, 0x1b, 0x5b, 0xff, 0xff, 0x06, 0x00, 0x00, 0x00, 0x69, 0x61, 0xd0, 0x41, 0x21,
    0x5b, 0x82, 0x17, 0x4a, 0x24, 0x17, 0xb7, 0xdb, 0x1e, 0x6e, 0x59, 0xa7, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x69, 0x61, 0xd0, 0x41, 0x21, 0x5b, 0x82, 0x17, 0x4a,
    0x24, 0x17, 0xb7, 0xdb, 0x1e, 0x6e, 0x59, 0xa7, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0x63, 0x63, 0x63, 0x63, 0x63, 0x00, 0x00, 0x0d, 0x6e, 0x28, 0x57, 0x76, 0xdd, 0x5b,
    0x95, 0x66, 0x00, 0x00, 0x00, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// A little-endian classic pcap header with the plain magic, then `records` with `ext` zero
/// bytes after each record header.
fn classic(ext: usize, records: &[(u32, &[u8])]) -> Vec<u8> {
    let mut d = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    d.extend([0; 8]);
    d.extend([0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    for (sec, data) in records {
        let len = u32::try_from(data.len()).unwrap();
        for v in [*sec, 0, len, len] {
            d.extend(v.to_le_bytes());
        }
        d.extend(vec![0; ext]);
        d.extend_from_slice(data);
    }
    d
}

#[test]
fn fuzz_inputs_read_the_same_however_they_are_split() {
    // tshark 4.2.2 reads both as plain pcap: 1 and 0 captured bytes, 97 and 102 captured bytes.
    let got = same_however_split(FUZZ_CHUNK_PARSER, "chunk_parser");
    assert_eq!(lengths(&got), [1, 0]);
    assert!(got.unwrap().1.unwrap().starts_with("truncated record"));
    let got = same_however_split(FUZZ_PCAP_STRUCT, "pcap_struct");
    assert_eq!(lengths(&got), [97, 102]);
    assert!(got.unwrap().1.unwrap().starts_with("truncated record"));
}

#[test]
fn red_hat_records_read_the_same_however_they_are_split() {
    // The third fuzz failure: 44 bytes from `30 40 50 60`, shifted by the eight extra bytes when
    // the first piece ends inside or right after the first record. Zeros at the end of a frame,
    // as in padded Ethernet, look like the start of a plain record.
    let ramp: Vec<u8> = (0..44u8).map(|i| 0x30 + i % 4 * 0x10).collect();
    let padded = [&[0x02; 14][..], &[0; 30]].concat();
    for data in [ramp, padded] {
        let records = [
            (1, &data[..]),
            (2, &data[..]),
            (3, &data[..]),
            (4, &data[..]),
        ];
        for n in 1..=4 {
            for ext in [0, 8] {
                let file = classic(ext, &records[..n]);
                let got = same_however_split(&file, "red hat");
                let (frames, warning) = got.unwrap();
                assert_eq!(warning, None);
                assert_eq!(frames.len(), n);
                assert!(frames.iter().all(|f| f.5 == data), "{n} records, {ext}");
                // Cut in the last record: the frames before it stay.
                for cut in 1..60 {
                    let _ = same_however_split(&file[..file.len() - cut], "cut red hat");
                }
            }
        }
    }
}

#[test]
fn hostile_classic_records_read_the_same_however_they_are_split() {
    // Small records whose words are sound or not under either record layout, so that the layouts
    // compete: a plain stand-in for the `pcap_struct` fuzz target.
    const WORDS: [u32; 16] = [
        0,
        0,
        1,
        2,
        8,
        24,
        44,
        999_999,
        1_000_000,
        65_536,
        262_144,
        262_145,
        1 << 27,
        1 << 28,
        u32::MAX,
        1_700_000_000,
    ];
    let mut rng = Rng(0x0761_0761_0761_0761);
    let mut pick = |n: usize| usize::try_from(rng.next() % n as u64).unwrap();
    for round in 0..2000 {
        let mut file = classic(0, &[]);
        if pick(8) == 0 {
            file[16..20].copy_from_slice(&WORDS[pick(16)].to_le_bytes());
        }
        let ext = [0, 8][pick(2)];
        for sec in 0..=u32::try_from(pick(4)).unwrap() {
            let data: Vec<u8> = (0..12)
                .flat_map(|_| WORDS[pick(16)].to_le_bytes())
                .collect();
            let data = &data[..[0, 1, 8, 16, 20, 24, 28, 44][pick(8)]];
            let len = u32::try_from(data.len()).unwrap();
            let mut head = [sec, 5, len, len];
            if pick(5) == 0 {
                head[pick(4)] = WORDS[pick(16)];
            }
            file.extend(head.iter().flat_map(|v| v.to_le_bytes()));
            file.extend(vec![0; ext]);
            file.extend_from_slice(data);
        }
        if pick(4) == 0 {
            file.truncate(24 + pick(file.len() - 23));
        }
        let _ = same_however_split(&file, &format!("round {round}"));
    }
}

#[test]
fn stray_bytes_after_a_pcapng_capture_are_reported() {
    // A section header, an interface and no packet, then 1 to 11 bytes: fewer than any block has.
    let mut file = vec![0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a];
    file.extend([1, 0, 0, 0]);
    file.extend([0xff; 8]);
    file.extend([28, 0, 0, 0, 1, 0, 0, 0, 20, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
    file.extend([20, 0, 0, 0]);
    assert_eq!(same_however_split(&file, "whole"), Ok((Vec::new(), None)));
    for n in 1..12 {
        let cut = [&file[..], &vec![6; n]].concat();
        let (_, warning) = same_however_split(&cut, "stray bytes").unwrap();
        assert_eq!(
            warning.as_deref(),
            Some("bad or truncated pcapng block at byte 48"),
            "{n} bytes"
        );
    }
}

#[test]
fn sequential_readers_return_a_record_as_soon_as_it_is_there() {
    let data = [0x02; 44];
    let records = [(1, &data[..]), (2, &data[..])];
    for ext in [0, 8] {
        let file = classic(ext, &records);
        // tshark on a pipe reads both layouts as plain pcap.
        let first = file[40..84].to_vec();
        for at in 84..file.len() {
            let mut p = ChunkParser::sequential();
            p.feed(&file[..at]);
            assert_eq!(p.poll().unwrap(), Poll::Frame, "{at} bytes");
            assert_eq!(p.frame().unwrap().data, first);
        }
        let mut r = CaptureReader::sequential(&file[..84]).unwrap();
        assert_eq!(r.next_frame().unwrap().unwrap().data, first);
    }
}

#[test]
fn projected_fields_preserve_values_and_order() {
    use oxishark_core::dissect::{Compat, FieldPlan, Fields, dissect_into};
    use oxishark_core::table::COLUMNS;

    let mut result = Fields::default();
    let mut all = Fields::default();
    let mut skipped = false;
    for (path, bytes) in corpus_files() {
        if !path
            .components()
            .any(|part| part.as_os_str() == "synthetic")
        {
            continue;
        }
        let capture = read_capture(&bytes).unwrap();
        for names in COLUMNS.chunks(13) {
            let plan = FieldPlan::new(names.iter().copied());
            for frame in &capture.frames {
                // Both without statistics: with them the first fragment of an IPv6 datagram stays data.
                dissect_into(frame, Compat::default(), &mut all, false);
                plan.extract(frame, Compat::default(), &mut result, false);
                skipped |= result.0.len() < all.0.len();
                let selected = |(name, _): &&(&str, String)| names.contains(name);
                assert!(
                    result
                        .0
                        .iter()
                        .filter(selected)
                        .eq(all.0.iter().filter(selected)),
                    "{} frame {} {names:?}",
                    path.display(),
                    frame.number
                );
            }
        }
    }
    assert!(skipped, "the projection never skipped a field");
}

/// A frame of a Simple Packet Block has no time. The conversations refer to positions in the list of its
/// fields, so everything else must be as in a frame at time 0 (#1300).
#[test]
fn a_frame_without_a_time_differs_only_in_the_time() {
    use oxishark_core::{Flows, Limits, Prefs, dissect::Compat, table::record_fields};

    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let mut out = [&kind.to_le_bytes()[..], &[0; 4], body].concat();
        out.resize(out.len().next_multiple_of(4) + 4, 0);
        let len = u32::try_from(out.len()).unwrap().to_le_bytes();
        out[4..8].copy_from_slice(&len);
        let end = out.len() - 4;
        out[end..].copy_from_slice(&len);
        out
    }

    let fields = |bytes: &[u8]| {
        let mut reader = CaptureReader::new(bytes).unwrap();
        let mut flows = Flows::new(Prefs::default(), Limits::default());
        flows.set_ip_defrag(true);
        let mut rows = Vec::new();
        while let Some((frame, info)) = reader.next_record().unwrap() {
            rows.push(record_fields(&frame, &info, &mut flows, Compat::default()).0);
        }
        rows
    };
    let mut noted = 0;
    for (path, bytes) in corpus_files() {
        let Ok(capture) = read_capture(&bytes) else {
            continue;
        };
        let Some(first) = capture.frames.first() else {
            continue;
        };
        let link = [&first.linktype.to_le_bytes()[..], &[0; 4]].concat();
        let section = [&0x1a2b_3c4d_u32.to_le_bytes()[..], &[1, 0, 0, 0], &[255; 8]].concat();
        let start = [block(0x0a0d_0d0a, &section), block(1, &link)].concat();
        let (mut simple, mut enhanced) = (start.clone(), start);
        for frame in capture.frames.iter().take(400) {
            let len = u32::try_from(frame.data.len()).unwrap().to_le_bytes();
            simple.extend(block(3, &[&len[..], frame.data].concat()));
            enhanced.extend(block(6, &[&[0; 12][..], &len, &len, frame.data].concat()));
        }
        let (simple, mut enhanced) = (fields(&simple), fields(&enhanced));
        for row in &mut enhanced {
            let all = row.len();
            row.retain(|(name, _)| *name != "frame.time_epoch");
            assert_eq!(row.len() + 1, all);
            noted += usize::from(row.iter().any(|(name, _)| *name == "tcp.stream"));
        }
        assert_eq!(simple, enhanced, "{}", path.display());
    }
    assert!(noted > 1000, "{noted}");
}

/// A `Fields` that is reused from frame to frame (its strings, TCP segment and lists are kept for the
/// next frame, #767) gives what a fresh one gives, also when TCP and other frames alternate.
#[test]
fn a_reused_fields_equals_a_fresh_one() {
    use oxishark_core::dissect::{Compat, Fields, dissect_into};

    let files = corpus_files();
    let captures: Vec<_> = files
        .iter()
        .filter_map(|(_, bytes)| read_capture(bytes).ok())
        .collect();
    assert!(captures.len() > 20);
    for collect_stats in [false, true] {
        let mut reused = Fields::default();
        // Round robin over the captures, so that neighbouring frames come from different protocols.
        let longest = captures.iter().map(|c| c.frames.len()).max().unwrap_or(0);
        let mut tcp = 0;
        let mut checked = 0;
        for at in 0..longest.min(300) {
            for capture in &captures {
                let Some(frame) = capture.frames.get(at) else {
                    continue;
                };
                let mut fresh = Fields::default();
                dissect_into(frame, Compat::default(), &mut fresh, collect_stats);
                dissect_into(frame, Compat::default(), &mut reused, collect_stats);
                assert_eq!(
                    reused.0, fresh.0,
                    "frame {} stats {collect_stats}",
                    frame.number
                );
                tcp += usize::from(fresh.get("tcp.srcport").is_some());
                checked += 1;
            }
        }
        assert!(tcp > 50 && checked > tcp, "{tcp} of {checked}");
    }
}

#[test]
fn obsolete_packet_blocks_respect_offset_and_keep_good_prefix() {
    fn block(bytes: &mut Vec<u8>, kind: u32, words: &[u32]) {
        let size = 12 + u32::try_from(words.len()).unwrap() * 4;
        for word in [kind, size].iter().chain(words).chain([&size]) {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
    }
    let mut data = Vec::new();
    block(
        &mut data,
        0x0a0d_0d0a,
        &[0x1a2b_3c4d, 1, u32::MAX, u32::MAX],
    );
    // Default microsecond clock, offset -1 second. The upper half of
    // the first packet word counts drops and is not part of the id.
    block(
        &mut data,
        1,
        &[1, 65535, 0x0008_000e, u32::MAX, u32::MAX, 0],
    );
    block(&mut data, 2, &[42 << 16, 0, 1_000_001, 3, 5, 0xff63_6261]);
    let good = vec![(1, 0, 1000, 5, 1, b"abc".to_vec())];
    assert_eq!(whole(&data), Ok((good.clone(), None)));
    for (id, warning) in [(1, "bad packet block"), (0, "if_tsoffset")] {
        let mut broken = data.clone();
        block(&mut broken, 2, &[id, 0, 0, 0, 0]);
        let (frames, message) = whole(&broken).unwrap();
        assert_eq!(frames, good);
        assert!(message.unwrap().contains(warning));
        for end in 0..=broken.len() {
            let bytes = &broken[..end];
            expect_same(bytes, &[1], true, "packet block");
            assert_eq!(pushed(bytes, 3), streamed(bytes, &[1], true));
        }
    }
}

#[test]
fn snoop_ethernet_records_and_padding() {
    fn words(out: &mut Vec<u8>, values: &[u32]) {
        for v in values {
            out.extend(v.to_be_bytes());
        }
    }
    let mut data = b"snoop\0\0\0".to_vec();
    words(&mut data, &[2, 4]);
    words(&mut data, &[60, 3, 28, 7, 42, 123_456]);
    data.extend(b"abcX");
    words(&mut data, &[0, 0, 24, 0, 43, 0]);
    let frames = vec![
        (1, 42, 123_456_000, 60, 1, b"abc".to_vec()),
        (2, 43, 0, 0, 1, vec![]),
    ];
    assert_eq!(whole(&data), Ok((frames.clone(), None)));
    for cut in 0..=data.len() {
        let bytes = &data[..cut];
        expect_same(bytes, &[1], true, "snoop");
        assert_eq!(pushed(bytes, 2), streamed(bytes, &[3], false));
    }
    for (cap, size, micros) in [
        (5, 28, 0),
        (2, 27, 0),
        (1, 28, 1_000_000),
        (u32::MAX, 24, 0),
    ] {
        let mut bad = data.clone();
        words(&mut bad, &[u32::MAX, cap, size, 0, 44, micros]);
        let (kept, warning) = whole(&bad).unwrap();
        assert_eq!(kept, frames);
        assert!(warning.unwrap().contains("bad snoop record"));
    }
    // Captured length above the original length is read as is (tshark does the same).
    let mut longer = data.clone();
    words(&mut longer, &[40, 3, 28, 0, 44, 5]);
    longer.extend(b"xyzX");
    let (kept, warning) = whole(&longer).unwrap();
    assert_eq!((kept.len(), warning), (3, None));
    assert_eq!((kept[2].3, kept[2].5.clone()), (40, b"xyz".to_vec()));
    for header in [[1, 4], [2, 8]] {
        let mut bad = b"snoop\0\0\0".to_vec();
        words(&mut bad, &header);
        assert!(whole(&bad).is_err());
    }
}

fn tiny_section() -> Vec<u8> {
    // Section with one interface, one byte of payload and three pad bytes.
    [
        0x0a0d_0d0au32,
        28,
        0x1a2b_3c4d,
        1,
        u32::MAX,
        u32::MAX,
        28,
        1,
        20,
        1,
        65535,
        20,
        6,
        36,
        0,
        0,
        7,
        1,
        1,
        0xaa,
        36,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect()
}

#[test]
fn name_blocks_are_opt_in_and_consumed_once() {
    let section = tiny_section();
    let mut input = section[..48].to_vec();
    for &label in b"ab" {
        input.extend(
            [4u32, 28, 0x0006_0001, 0x0102_00c0, u32::from(label), 0, 28]
                .into_iter()
                .flat_map(u32::to_le_bytes),
        );
    }
    input.extend(section[48..].repeat(2));
    for limit in [None, Some(0), Some(1)] {
        let mut reader = CaptureReader::new(Pieces {
            bytes: &input,
            sizes: &[1],
            n: 0,
            interrupt: true,
        })
        .unwrap();
        if let Some(n) = limit {
            reader.collect_address_names(oxishark_core::Compat::V42, n);
        }
        if limit == Some(0) {
            assert!(reader.next_record().unwrap().is_none());
            assert!(reader.warning().is_some());
            continue;
        }
        let (_, info) = reader.next_record().unwrap().unwrap();
        let expected = limit.map(|_| ("192.0.2.1".parse().unwrap(), "b"));
        assert_eq!(info.address_names().next(), expected);
        let (_, info) = reader.next_record().unwrap().unwrap();
        assert!(info.address_names().next().is_none());
    }
}

#[test]
fn copy_sections_in_one_byte_reads_preserves_input_ids() {
    let section = tiny_section();
    let input = section.repeat(3);
    let mut reader = CaptureReader::new(Pieces {
        bytes: &input,
        sizes: &[1],
        n: 0,
        interrupt: true,
    })
    .unwrap();
    let mut blocks = CopyBlocks::default();
    let header = reader.prepare_pcapng_copy(&[], true, &mut blocks).unwrap();
    assert_eq!(header, section[..28]);
    for id in 0..3u32 {
        if id > 0 {
            // The section header, which adds nothing, and its interface.
            assert!(reader.next_copy_block(&mut blocks).unwrap());
            assert!(blocks.is_empty());
            assert!(reader.next_copy_block(&mut blocks).unwrap());
        }
        assert_eq!(blocks.interfaces, section[28..48]);
        assert_eq!(blocks.len(), 20);
        blocks.interfaces.clear();
        assert!(!reader.next_copy_block(&mut blocks).unwrap());
        let (frame, record) = reader.next_record().unwrap().unwrap();
        assert_eq!(frame.data, &[0xaa]);
        assert_eq!(record.interface.section_number, id + 1);
        assert_eq!(record.interface.interface_id, 0);
        let mut expected = section[48..].to_vec();
        expected[8..12].copy_from_slice(&id.to_le_bytes());
        assert_eq!(record.packet_block.unwrap(), expected);
    }
    assert!(!reader.next_copy_block(&mut blocks).unwrap());
    assert!(reader.next_record().unwrap().is_none());
}

#[test]
fn copy_blocks_in_small_reads_keep_their_kind_and_interface() {
    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let size = u32::try_from(body.len() + 12).unwrap().to_le_bytes();
        [&kind.to_le_bytes()[..], &size, body, &size].concat()
    }
    let section = tiny_section();
    let secrets = block(10, b"KSLT\x04\0\0\0key\n");
    let names = block(4, &[0; 4]);
    let statistics = block(5, &[0; 12]);
    // A first section without packets: the statistics of the second are still before any packet
    // and belong to the second interface of the output.
    let input = [
        &section[..48],
        &statistics,
        &section[..28],
        &secrets,
        &section[28..48],
        &statistics,
        &names,
        &section[48..],
        &statistics,
        &secrets,
    ]
    .concat();
    for sizes in PATTERNS {
        let mut reader = CaptureReader::new(Pieces {
            bytes: &input,
            sizes,
            n: 0,
            interrupt: true,
        })
        .unwrap();
        let mut blocks = CopyBlocks::default();
        let comments = ["note".to_owned()];
        let header = reader.prepare_pcapng_copy(&comments, true, &mut blocks);
        assert_eq!(header.unwrap().len(), 28 + 12);
        assert_eq!(blocks.interfaces, section[28..48].repeat(2));
        assert_eq!(blocks.secrets, secrets);
        assert_eq!(blocks.names, names);
        let mut second = statistics.clone();
        second[8] = 1;
        let expected = [(0, statistics.clone()), (1, second)];
        assert!(blocks.statistics.clone().into_iter().eq(expected));
        let mut pending = Vec::new();
        blocks.write_pending(&mut pending).unwrap();
        assert_eq!(pending.len(), 40 + secrets.len() + names.len());
        assert_eq!(blocks.pending(), 0);
        let (_, record) = reader.next_record().unwrap().unwrap();
        assert_eq!(record.packet_block.unwrap()[8], 1);
        while reader.next_copy_block(&mut blocks).unwrap() {}
        assert_eq!(blocks.secrets, secrets);
        assert_eq!(blocks.len(), secrets.len() + 2 * statistics.len());
        assert!(reader.next_record().unwrap().is_none());
        assert!(reader.warning().is_none());
    }
    // A second section is refused where the caller cannot flatten it.
    let mut reader = CaptureReader::new(&input[..]).unwrap();
    let refused = reader.prepare_pcapng_copy(&[], false, &mut CopyBlocks::default());
    assert!(refused.is_err());
}

#[test]
fn missing_custom_block_enterprise_number_stops_decoding() {
    let section = tiny_section();
    for kind in [0xbadu32, 0x4000_0bad] {
        for (offset, count) in [(48, 0), (section.len(), 1)] {
            let mut data = section[..offset].to_vec();
            data.extend(kind.to_le_bytes());
            data.extend(12u32.to_le_bytes().repeat(2));
            data.extend_from_slice(&section[48..]);
            let result = whole(&data);
            assert_eq!(streamed(&data, &[1], true), result);
            assert_eq!(pushed(&data, 3), result);
            let (rows, warning) = result.unwrap();
            assert_eq!(rows.len(), count);
            assert!(warning.unwrap().contains("CB"));
        }
    }
}

#[test]
fn short_interface_statistics_stop_before_later_packets() {
    let section = tiny_section();
    for (offset, count) in [(48, 0), (section.len(), 1)] {
        for size in [12u32, 16, 20, 24] {
            let mut data = section[..offset].to_vec();
            data.extend(5u32.to_le_bytes());
            data.extend(size.to_le_bytes());
            data.extend(vec![0; (size - 12) as usize]);
            data.extend(size.to_le_bytes());
            data.extend_from_slice(&section[48..]);
            let result = whole(&data);
            assert_eq!(streamed(&data, &[1], true), result);
            assert_eq!(pushed(&data, 3), result);
            let (rows, warning) = result.unwrap();
            if size == 24 {
                assert_eq!(rows.len(), count + 1);
                assert_eq!(warning, None);
            } else {
                assert_eq!(rows.len(), count);
                assert!(warning.unwrap().contains("ISB"));
            }
        }
    }
}

#[test]
fn interface_statistics_options_stay_inside_the_block() {
    let section = tiny_section();
    for len in [0u16, 1, 4, 5, 8, u16::MAX] {
        let mut data = section.clone();
        data.extend(5u32.to_le_bytes());
        data.extend(32u32.to_le_bytes());
        data.extend([0; 12]);
        data.extend(4u16.to_le_bytes());
        data.extend(len.to_le_bytes());
        data.extend([0; 4]);
        data.extend(32u32.to_le_bytes());
        data.extend_from_slice(&section[48..]);
        let result = whole(&data);
        assert_eq!(streamed(&data, &[1], true), result);
        assert_eq!(pushed(&data, 3), result);
        let (rows, warning) = result.unwrap();
        if len > 4 {
            assert_eq!(rows.len(), 1);
            assert!(warning.unwrap().contains("option of length"));
        } else {
            assert_eq!(rows.len(), 2);
            assert_eq!(warning, None);
        }
    }
}

/// Where each record begins, also behind blocks that are no packets and however the bytes arrive.
#[test]
fn record_offsets_point_at_the_records() {
    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let len = u32::try_from(12 + body.len()).unwrap().to_le_bytes();
        [&kind.to_le_bytes(), &len[..], body, &len].concat()
    }
    let offsets = |bytes: &[u8], size: usize| {
        let source = Pieces {
            bytes,
            sizes: &[size],
            n: 0,
            interrupt: false,
        };
        let mut reader = CaptureReader::new(source).unwrap();
        assert_eq!(reader.record_offset(), None);
        let mut all = Vec::new();
        while reader.next_frame().unwrap().is_some() {
            all.push(reader.record_offset().unwrap());
        }
        all
    };
    let pcap = classic(0, &[(1, &[0; 60]), (2, &[0; 14]), (3, &[0; 20])]);
    let mut enhanced = vec![0; 20];
    enhanced[12] = 4;
    enhanced[16] = 4;
    enhanced.extend([0; 4]);
    let pcapng = [
        block(
            0x0a0d_0d0a,
            &[&0x1a2b_3c4d_u32.to_le_bytes()[..], &[1, 0, 0, 0], &[255; 8]].concat(),
        ),
        block(1, &[1, 0, 0, 0, 0, 0, 0, 0]),
        block(6, &enhanced),
        block(4, &[0; 4]),
        block(3, &[4, 0, 0, 0, 0, 0, 0, 0]),
        block(6, &enhanced),
    ]
    .concat();
    for size in [1, 7, 100_000] {
        assert_eq!(offsets(&pcap, size), [24, 24 + 76, 24 + 76 + 30]);
        assert_eq!(
            offsets(&pcapng, size),
            [48, 48 + 36 + 16, 48 + 36 + 16 + 20]
        );
    }
}
