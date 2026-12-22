#![no_main]
mod capgen;
use libfuzzer_sys::fuzz_target;

// pcapng built from choices: every block type, options, several sections, lying lengths.
fuzz_target!(|data: &[u8]| {
    let step = 1 + usize::from(data.first().copied().unwrap_or(0)) % 37;
    let file = capgen::pcapng(&mut capgen::Src(data));
    capgen::agree(&file, 0);
    capgen::agree(&file, step);
});
