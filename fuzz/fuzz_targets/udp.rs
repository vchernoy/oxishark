#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// plain UDP payload (heuristics) over UDP.
fuzz_target!(|data: &[u8]| {
    common::over_udp(40000, 40000, data);
});
