#![no_main]
use libfuzzer_sys::fuzz_target;
use oxishark_core::{Frame, dissect};

/// Link types the dissector may special-case, plus a few it does not know.
const LINKTYPES: [u32; 9] = [1, 0, 12, 101, 113, 228, 229, 105, 0xffff];

// First byte picks the link type, the rest is the frame.
fuzz_target!(|input: &[u8]| {
    let Some((&sel, data)) = input.split_first() else {
        return;
    };
    let linktype = LINKTYPES[usize::from(sel) % LINKTYPES.len()];
    let frame = Frame {
        number: 1,
        ts_sec: 0,
        ts_nsec: 0,
        orig_len: data.len() as u32,
        linktype,
        data: data.to_vec(),
    };
    let _ = dissect(&frame);
});
