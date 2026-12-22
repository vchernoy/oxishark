#![no_main]
use libfuzzer_sys::fuzz_target;
use oxishark_core::table::{record_fields, write_tsv_header, write_tsv_row};
use oxishark_core::{CaptureReader, Compat, Flows, Limits, Prefs};

// Whole pipeline as the CLI runs it: stream the capture, dissect and render every frame.
fuzz_target!(|data: &[u8]| {
    if let Ok(mut r) = CaptureReader::new(data) {
        let mut flows = Flows::new(Prefs::default(), Limits::default());
        let mut out = Vec::new();
        let _ = write_tsv_header(&mut out);
        while let Ok(Some((fr, info))) = r.next_record() {
            out.clear();
            let fields = record_fields(&fr, &info, &mut flows, Compat::default());
            let _ = write_tsv_row(&mut out, &fr, &fields);
        }
    }
});
