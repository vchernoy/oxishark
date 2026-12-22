#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// 802.1Q / 802.1ad tags, optionally stacked.
fuzz_target!(|data: &[u8]| {
    let Some((&b, rest)) = data.split_first() else {
        return;
    };
    let mut p = common::eth([0x8100, 0x88a8, 0x9100, 0x88a8][usize::from(b >> 6)]);
    if b & 0x20 != 0 {
        p.extend_from_slice(&[0x00, 0x64, 0x81, 0x00]);
    } // inner tag (QinQ)
    if b & 0x10 != 0 {
        p.extend_from_slice(&[0x00, 0xc8, 0x08, 0x00]);
    } // ... then IPv4
    let mut v = vec![b];
    v.extend_from_slice(rest);
    common::run(&p, &v);
});
