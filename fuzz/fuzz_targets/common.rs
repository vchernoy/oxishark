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

/// UDP header for a datagram with `payload_len` payload bytes.
pub fn udp_hdr(sport: u16, dport: u16, payload_len: usize) -> Vec<u8> {
    let mut v = sport.to_be_bytes().to_vec();
    v.extend_from_slice(&dport.to_be_bytes());
    v.extend_from_slice(&((8 + payload_len).min(0xffff) as u16).to_be_bytes());
    v.extend_from_slice(&[0, 0]);
    v
}

/// Frame the fuzz input as IP protocol `proto` (IPv4, or IPv6 when bit 3 of the selector byte is
/// set) carrying `l4_hdr` followed by the rest of the input.
pub fn over_ip(proto: u8, l4_hdr: &[u8], data: &[u8]) {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let len = l4_hdr.len() + rest.len();
    let mut p = if sel & 8 != 0 {
        let mut p = eth(0x86dd);
        p.extend(ipv6(proto, len));
        p
    } else {
        let mut p = eth(0x0800);
        p.extend(ipv4(proto, len));
        p
    };
    p.extend_from_slice(l4_hdr);
    let mut v = vec![sel];
    v.extend_from_slice(rest);
    run(&p, &v);
}

/// UDP datagram from `sport` to `dport` whose payload is the fuzz input.
pub fn over_udp(sport: u16, dport: u16, data: &[u8]) {
    let n = data.len().saturating_sub(1);
    over_ip(17, &udp_hdr(sport, dport, n), data);
}

/// A TCP segment (IPv4, 20 byte header) for the stateful harnesses.
pub fn tcp_frame(
    (src, dst): ([u8; 4], [u8; 4]),
    (sport, dport): (u16, u16),
    (seq, ack, flags): (u32, u32, u8),
    payload: &[u8],
) -> Vec<u8> {
    let mut f = eth(0x0800);
    let mut ip = ipv4(6, 20 + payload.len());
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    f.extend(ip);
    f.extend_from_slice(&sport.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    f.extend_from_slice(&seq.to_be_bytes());
    f.extend_from_slice(&ack.to_be_bytes());
    f.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    f.extend_from_slice(payload);
    f
}

/// Stateful run: the input is a selector byte then records of
/// `flow, flags, seq(4), ack(4), repeat, len, payload`. Segments of one conversation arrive in
/// any order, overlap, jump in sequence space, and many conversations compete for small limits.
/// `server_port` of 0 lets the selector choose.
pub fn stream(server_port: u16, data: &[u8]) {
    let Some((&sel, mut rest)) = data.split_first() else {
        return;
    };
    let compat = [Compat::V46, Compat::V42, Compat::V40, Compat::V44][usize::from(sel & 3)];
    let port = if server_port != 0 {
        server_port
    } else {
        [80, 53, 8080, 443][usize::from((sel >> 4) & 3)]
    };
    let limits = if sel & 4 != 0 {
        Limits {
            max_flows: 4,
            max_segments: 32,
            max_reasm_bytes: 2048,
        }
    } else {
        Limits::default()
    };
    let prefs = Prefs {
        analyze: sel & 8 == 0 || sel & 0x40 != 0,
        relative: sel & 0x80 == 0,
        desegment: sel & 0x40 == 0 || sel & 8 != 0,
    };
    let mut flows = Flows::new(prefs, limits);
    let mut number = 0u64;
    while rest.len() >= 12 && number < 4096 {
        let (h, tail) = rest.split_at(12);
        let len = usize::from(h[11]).min(tail.len());
        let (body, next) = tail.split_at(len);
        rest = next;
        let mut payload = Vec::new();
        for _ in 0..=(h[10] & 63) {
            payload.extend_from_slice(body);
        }
        let n = u32::from(h[0] & 0x7f);
        let (a, b) = ([10, 0, 0, (n & 255) as u8], [10, 0, 1, 1]);
        let (cport, ends) = (
            1000 + n as u16,
            if h[0] & 0x80 != 0 { (b, a) } else { (a, b) },
        );
        let ports = if h[0] & 0x80 != 0 {
            (port, cport)
        } else {
            (cport, port)
        };
        let seq = u32::from_be_bytes([h[2], h[3], h[4], h[5]]);
        let ack = u32::from_be_bytes([h[6], h[7], h[8], h[9]]);
        let frame = tcp_frame(ends, ports, (seq, ack, h[1]), &payload);
        number += 1;
        let fr = Frame {
            number,
            ts_sec: number,
            ts_nsec: 0,
            orig_len: frame.len() as u32,
            linktype: 1,
            data: &frame,
        };
        let _ = flows.dissect(&fr, compat);
        assert!(flows.len() <= limits.max_flows.max(1));
        assert!(flows.segments() <= limits.max_segments);
        assert!(flows.reasm_bytes() <= limits.max_reasm_bytes);
    }
}
