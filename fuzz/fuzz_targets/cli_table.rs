#![no_main]
use libfuzzer_sys::fuzz_target;
use oxishark_core::{read_capture, table::to_tsv};

// Whole pipeline as the CLI runs it: parse the capture, dissect and render every frame.
fuzz_target!(|data: &[u8]| {
    if let Ok(cap) = read_capture(data) {
        let _ = to_tsv(&cap.frames, oxishark_core::Compat::default());
    }
});
