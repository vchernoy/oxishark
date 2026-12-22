#![no_main]
use libfuzzer_sys::fuzz_target;
use oxishark_core::{CaptureReader, compress};
use std::io::Read;

/// A source that hands out at most `n` bytes per read.
struct Chunked<'a>(&'a [u8], usize);

impl Read for Chunked<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let k = self.0.len().min(self.1).min(buf.len());
        let (head, tail) = self.0.split_at(k);
        buf[..k].copy_from_slice(head);
        self.0 = tail;
        Ok(k)
    }
}

const MAGICS: [&[u8]; 4] = [b"", b"\x1f\x8b\x08\x00", b"\x04\x22\x4d\x18", b"\x28\xb5\x2f\xfd"];

// Compressed inputs (gzip, LZ4 frame, Zstandard; the first byte picks a magic to put in front so
// the mutator reaches each decoder). The decompressed stream is read through to its end, capped,
// with the source split into small reads; it must neither panic nor use memory beyond the
// decoder's window (libFuzzer's RSS limit catches that), and the capture reader on top must cope
// with whatever comes out.
fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let mut input = MAGICS[usize::from(sel & 3)].to_vec();
    input.extend_from_slice(rest);
    let step = 1 + usize::from(sel >> 2) * 7;
    if let Ok((_, mut r)) = compress::reader(Chunked(&input, step)) {
        let mut buf = [0u8; 8192];
        let mut total = 0usize;
        while let Ok(n) = r.read(&mut buf) {
            if n == 0 {
                break;
            }
            total += n;
            if total > 64 << 20 {
                break;
            }
        }
    }
    if let Ok((_, r)) = compress::reader(&input[..]) {
        if let Ok(mut c) = CaptureReader::new(r) {
            let mut n = 0u32;
            while let Ok(Some(_)) = c.next_frame() {
                n += 1;
                if n > 100_000 {
                    break;
                }
            }
        }
    }
});
