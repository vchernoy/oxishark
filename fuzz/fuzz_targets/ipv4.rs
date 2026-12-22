#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// IPv4 header with options and fragments, then arbitrary payload.
fuzz_target!(|data: &[u8]| {
    let mut v = data.to_vec();
    if v.len() > 1 && v[0] & 0x80 != 0 {
        v[1] = 0x40 | (v[1] & 0x0f);
    } // keep version 4 half the time
    common::run(&common::eth(0x0800), &v);
});
