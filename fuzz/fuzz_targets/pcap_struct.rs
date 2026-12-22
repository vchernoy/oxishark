#![no_main]
mod capgen;
use libfuzzer_sys::fuzz_target;

// Classic pcap built from choices: every magic, both byte orders, bad snaplen/caplen. All the
// readers must agree and none may panic.
fuzz_target!(|data: &[u8]| {
    let step = 1 + usize::from(data.first().copied().unwrap_or(0)) % 37;
    let file = capgen::pcap(&mut capgen::Src(data));
    capgen::agree(&file, 0);
    capgen::agree(&file, step);
});
