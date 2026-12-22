#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// MPLS label stacks (unicast and multicast) followed by guessed payloads.
fuzz_target!(|data: &[u8]| {
    let Some((&b, rest)) = data.split_first() else {
        return;
    };
    let mut v = vec![b];
    v.extend_from_slice(rest);
    common::run(
        &common::eth(if b & 0x10 != 0 { 0x8848 } else { 0x8847 }),
        &v,
    );
});
