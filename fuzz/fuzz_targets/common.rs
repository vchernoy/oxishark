//! Shared by the per-layer harnesses: wrap the fuzz input in the lower-layer headers of the
//! parser under test, so the mutator spends its time on that parser and not on finding an
//! EtherType, then run every consumer of the dissected frame.
#![allow(dead_code)]

use oxishark_core::{Compat, Flows, Frame, Limits, Prefs, dissect_as};

const MACS: [u8; 12] = [0, 1, 2, 3, 4, 5, 0, 6, 7, 8, 9, 10];

pub fn eth(ethertype: u16) -> Vec<u8> {
    let mut v = MACS.to_vec();
    v.extend_from_slice(&ethertype.to_be_bytes());
    v
}

/// Minimal IPv4 header (IHL 5) for `proto` with a total length covering `payload_len` bytes.
pub fn ipv4(proto: u8, payload_len: usize) -> Vec<u8> {
    let total = (20 + payload_len).min(0xffff) as u16;
    let mut v = vec![
        0x45, 0, 0, 0, 0, 1, 0, 0, 64, proto, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ];
    v[2..4].copy_from_slice(&total.to_be_bytes());
    v
}

/// IPv6 header with next header `nh`.
pub fn ipv6(nh: u8, payload_len: usize) -> Vec<u8> {
    let mut v = vec![0x60, 0, 0, 0, 0, 0, nh, 64];
    v[4..6].copy_from_slice(&(payload_len.min(0xffff) as u16).to_be_bytes());
    v.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    v.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    v
}

/// Runs the dissector in every way the CLI and the statistics code use it. The first byte of
/// `data` picks the compat level and whether the frame is dissected twice (the second time with
/// flow state from the first, which exercises fragment and stream reassembly).
pub fn run(prefix: &[u8], data: &[u8]) {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let compat = [Compat::V46, Compat::V42, Compat::V40, Compat::V44][usize::from(sel & 3)];
    let mut frame = prefix.to_vec();
    frame.extend_from_slice(rest);
    let fr = Frame {
        number: 1,
        ts_sec: 0,
        ts_nsec: 0,
        orig_len: frame.len() as u32,
        linktype: 1,
        data: &frame,
    };
    let _ = dissect_as(&fr, compat);
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    let _ = flows.dissect(&fr, compat);
    if sel & 4 != 0 {
        let fr2 = Frame { number: 2, ..fr };
        let _ = flows.dissect(&fr2, compat);
    }
}
