#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

// ICMPv6 (neighbour discovery options, errors) behind a valid IPv6 header.
fuzz_target!(|data: &[u8]| {
    let Some((&b, rest)) = data.split_first() else {
        return;
    };
    let mut p = common::eth(0x86dd);
    p.extend(common::ipv6(58, rest.len()));
    let mut v = vec![b];
    v.extend_from_slice(rest);
    common::run(&p, &v);
});
