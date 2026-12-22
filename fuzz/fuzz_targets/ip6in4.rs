#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// IPv6-in-IP tunnel behind IP.
fuzz_target!(|data: &[u8]| {
    common::over_ip(41, &[], data);
});
