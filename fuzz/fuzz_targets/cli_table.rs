#![no_main]
use libfuzzer_sys::fuzz_target;
use oxishark_core::table::{write_tsv_header, write_tsv_row};
use oxishark_core::{Compat, CaptureReader};

// Whole pipeline as the CLI runs it: stream the capture, dissect and render every frame.
fuzz_target!(|data: &[u8]| {
    if let Ok(mut r) = CaptureReader::new(data) {
        let mut out = Vec::new();
        let _ = write_tsv_header(&mut out);
        while let Ok(Some(f)) = r.next_frame() {
            out.clear();
            let _ = write_tsv_row(&mut out, &f, Compat::default());
        }
    }
});
