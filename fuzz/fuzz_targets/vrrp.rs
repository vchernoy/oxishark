#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// VRRP behind IP.
fuzz_target!(|data: &[u8]| {
    common::over_ip(112, &[], data);
});
