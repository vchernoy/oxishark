#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// NTP over UDP.
fuzz_target!(|data: &[u8]| {
    common::over_udp(40000, 123, data);
});
