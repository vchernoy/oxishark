#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// LLDP TLVs.
fuzz_target!(|data: &[u8]| {
    let Some((&b, rest)) = data.split_first() else {
        return;
    };
    let mut v = vec![b];
    v.extend_from_slice(rest);
    common::run(&common::eth(0x88cc), &v);
});
