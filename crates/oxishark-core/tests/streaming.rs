//! `CaptureReader` against `read_capture`: the same frames, warning and errors for the same bytes,
//! whatever the source does with them (1-byte reads, odd chunk sizes, interrupted reads), and for
//! every truncation point of the corpus files.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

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
    assert_eq!(reader.prepare_pcapng_copy().unwrap(), section[..48]);
    for id in 0..3u32 {
        if id > 0 {
            assert_eq!(
                reader.next_copy_interfaces().unwrap().unwrap(),
                section[28..48]
            );
        }
        assert!(reader.next_copy_interfaces().unwrap().is_none());
        let (frame, record) = reader.next_record().unwrap().unwrap();
        assert_eq!(frame.data, &[0xaa]);
        assert_eq!(record.interface.section_number, id + 1);
        assert_eq!(record.interface.interface_id, 0);
        let mut expected = section[48..].to_vec();
        expected[8..12].copy_from_slice(&id.to_le_bytes());
        assert_eq!(record.packet_block.unwrap(), expected);
    }
    assert!(reader.next_copy_interfaces().unwrap().is_none());
    assert!(reader.next_record().unwrap().is_none());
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
