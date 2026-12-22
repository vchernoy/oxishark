#![no_main]
use libfuzzer_sys::fuzz_target;
use oxishark_core::{CaptureReader, OpenError, read_capture};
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

// The whole-buffer reader must not panic, and the streaming reader must agree with it: same
// frames, same warning, same error, however the input is split into reads.
fuzz_target!(|data: &[u8]| {
    let whole = read_capture(data);
    let n = 1 + usize::from(data.first().copied().unwrap_or(0)) % 64;
    let stream = CaptureReader::new(Chunked(data, n));
    match (whole, stream) {
        (Ok(cap), Ok(mut r)) => {
            let mut k = 0;
            while let Ok(Some(f)) = r.next_frame() {
                let w = &cap.frames[k];
                assert_eq!(
                    (w.number, w.ts_sec, w.ts_nsec, w.orig_len, w.linktype),
                    (f.number, f.ts_sec, f.ts_nsec, f.orig_len, f.linktype)
                );
                assert_eq!(w.data, f.data);
                k += 1;
            }
            assert_eq!(k, cap.frames.len());
            assert_eq!(r.warning(), cap.warning.as_deref());
        }
        (Err(a), Err(OpenError::Format(b))) => assert_eq!(a.0, b.0),
        // An empty input is an empty capture for the reader, an error for `read_capture`.
        (Err(_), Ok(r)) => assert!(r.is_empty() && data.is_empty()),
        _ => panic!("readers disagree"),
    }
});
