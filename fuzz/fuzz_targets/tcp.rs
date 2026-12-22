#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// TCP header and options behind IPv4/IPv6; the input starts with the 20-byte header.
fuzz_target!(|data: &[u8]| {
    common::over_ip(6, &[], data);
});
