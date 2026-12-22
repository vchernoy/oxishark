#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// HTTP over TCP port 80: headers, chunked, content-length, pipelining, upgrade, across segments.
fuzz_target!(|data: &[u8]| {
    common::stream(80, data);
});
