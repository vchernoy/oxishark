#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// ICMP behind a valid IPv4 header (errors embed further IP headers).
fuzz_target!(|data: &[u8]| {
    let Some((&b, rest)) = data.split_first() else {
        return;
    };
    let mut p = common::eth(0x0800);
    p.extend(common::ipv4(1, rest.len()));
    let mut v = vec![b];
    v.extend_from_slice(rest);
    common::run(&p, &v);
});
