#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// ARP (and RARP-shaped) payloads.
fuzz_target!(|data: &[u8]| {
    common::run(&common::eth(0x0806), data);
});
