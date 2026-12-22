#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// GRE (and the IP it carries) behind IP.
fuzz_target!(|data: &[u8]| {
    common::over_ip(47, &[], data);
});
