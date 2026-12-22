#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// TCP conversations: out-of-order, overlapping, huge sequence jumps, evictions, any server port.
fuzz_target!(|data: &[u8]| {
    common::stream(0, data);
});
