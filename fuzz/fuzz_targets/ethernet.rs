#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// Whole Ethernet frame, no assumptions about the EtherType.
fuzz_target!(|data: &[u8]| {
    common::run(&[], data);
});
