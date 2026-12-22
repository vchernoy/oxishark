#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// DHCPv6 over UDP.
fuzz_target!(|data: &[u8]| {
    common::over_udp(40000, 547, data);
});
