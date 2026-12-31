//! Pins what the link layer emits (Ethernet with VLAN tags and trailers, radiotap and WLAN, PPP,
//! Linux cooked, null and loopback, ARP, LLDP, MPLS) so that the code can move between modules
//! without changing a field. Each hand-built frame is dissected as captured, with an FCS declared
//! (Ethernet), and cut at every length; the output is compared with `link_golden.txt`, which was
//! recorded from the code before it moved.

use super::{Compat, Fields, fill};
use crate::capture::Frame;
use std::fmt::Write as _;

const CASES: &[(&str, u32, u32, &str)] = &[
    (
        "eth_ipv4_udp",
        1,
        46,
        "010203040506a1a2a3a4a5a608004500002000010000401100000a0000010a00000204d2270f000c000061626364",
    ),
    (
        "eth_ipv4_padded",
        1,
        60,
        "010203040506a1a2a3a4a5a608004500002000010000401100000a0000010a00000204d2270f000c0000616263640000000000000000000000000000",
    ),
    (
        "eth_ipv4_trailer",
        1,
        68,
        "010203040506a1a2a3a4a5a608004500002000010000401100000a0000010a00000204d2270f000c00006162636400000000000000000000000000000102030405060708",
    ),
    (
        "eth_ipv4_prp",
        1,
        66,
        "010203040506a1a2a3a4a5a608004500002000010000401100000a0000010a00000204d2270f000c00006162636400000000000000000000000000000001a00c88fb",
    ),
    (
        "eth_ipv6_udp",
        1,
        66,
        "010203040506a1a2a3a4a5a686dd60000000000c1140000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f04d2270f000c000061626364",
    ),
    (
        "eth_vlan_ipv4",
        1,
        66,
        "010203040506a1a2a3a4a5a68100206408004500002000010000401100000a0000010a00000204d2270f000c0000616263640000000000000000000000000000dead",
    ),
    (
        "eth_qinq",
        1,
        54,
        "010203040506a1a2a3a4a5a688a800018100000208004500002000010000401100000a0000010a00000204d2270f000c000061626364",
    ),
    (
        "eth_ad_pair",
        1,
        56,
        "010203040506a1a2a3a4a5a688a8000188a8000208004500002000010000401100000a0000010a00000204d2270f000c0000616263640000",
    ),
    (
        "eth_vlan_len",
        1,
        60,
        "010203040506a1a2a3a4a5a6810000010028aaaa03000000080000000000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "eth_8023_snap",
        1,
        60,
        "010203040506a1a2a3a4a5a60028aaaa0300000008004500002000010000401100000a0000010a000002000000000000000000000000000000000000",
    ),
    (
        "eth_8023_llc_stp",
        1,
        60,
        "010203040506a1a2a3a4a5a6002642420300000000008000000000000000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "eth_zero_type",
        1,
        64,
        "010203040506a1a2a3a4a5a600000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "eth_invalid_len",
        1,
        64,
        "010203040506a1a2a3a4a5a605e60000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "eth_unknown",
        1,
        64,
        "010203040506a1a2a3a4a5a612340000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "eth_xns",
        1,
        60,
        "010203040506a1a2a3a4a5a6060000000014000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    ),
    ("eth_short_header", 1, 10, "010203040506a1a2a3a4"),
    (
        "eth_arp_request",
        1,
        60,
        "010203040506a1a2a3a4a5a608060001080006040001a1a2a3a4a5a60a0000010000000000000a000002000000000000000000000000000000000000",
    ),
    (
        "eth_arp_reply",
        1,
        60,
        "010203040506a1a2a3a4a5a608060001080006040002a1a2a3a4a5a60a0000010102030405060a000002000000000000000000000000000000000000",
    ),
    (
        "eth_arp_gratuitous",
        1,
        60,
        "010203040506a1a2a3a4a5a608060001080006040001a1a2a3a4a5a60a0000010000000000000a000001000000000000000000000000000000000000",
    ),
    (
        "eth_arp_probe",
        1,
        60,
        "010203040506a1a2a3a4a5a608060001080006040001a1a2a3a4a5a6000000000000000000000a000002000000000000000000000000000000000000",
    ),
    (
        "eth_lldp",
        1,
        60,
        "010203040506a1a2a3a4a5a688cc02070400000000000004030570310602007800000000000000000000000000000000000000000000000000000000",
    ),
    (
        "eth_mpls",
        1,
        60,
        "010203040506a1a2a3a4a5a68847000641ff000c813f4500002000010000401100000a0000010a00000204d2270f000c000061626364000000000000",
    ),
    (
        "eth_ipv4_fcs_declared",
        1,
        64,
        "010203040506a1a2a3a4a5a608004500002000010000401100000a0000010a00000204d2270f000c0000616263640000000000000000000000000000aabbccdd",
    ),
    (
        "eth_cut_capture",
        1,
        70,
        "010203040506a1a2a3a4a5a608004500002000010000401100000a0000010a00000204d2270f000c0000616263640000000000000000000000000000",
    ),
    (
        "radiotap_beacon",
        127,
        54,
        "000008000000000080000000ffffffffffffa1a2a3a4a5a6a1a2a3a4a5a6000000000000000000000000000000047373696401028284",
    ),
    (
        "radiotap_data_snap",
        127,
        76,
        "00000c00020000001000000008010000010203040506a1a2a3a4a5a60000000000000000aaaa0300000008004500002000010000401100000a0000010a00000204d2270f000c000061626364",
    ),
    (
        "radiotap_ack",
        127,
        18,
        "0000080000000000d4000000010203040506",
    ),
    (
        "radiotap_qos_data",
        127,
        74,
        "000008000000000088010000010203040506a1a2a3a4a5a600000000000000000000aaaa0300000008004500002000010000401100000a0000010a00000204d2270f000c000061626364",
    ),
    (
        "ppp_ipv4",
        9,
        36,
        "ff0300214500002000010000401100000a0000010a00000204d2270f000c000061626364",
    ),
    (
        "ppp_compressed",
        9,
        33,
        "214500002000010000401100000a0000010a00000204d2270f000c000061626364",
    ),
    (
        "ppp_ipv6",
        9,
        56,
        "ff03005760000000000c1140000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f04d2270f000c000061626364",
    ),
    ("ppp_unknown", 9, 14, "ff03c02100000000000000000000"),
    (
        "cooked_v1_ipv4",
        113,
        48,
        "000000010006a1a2a3a4a5a6000008004500002000010000401100000a0000010a00000204d2270f000c000061626364",
    ),
    (
        "cooked_v1_ipv4_halen4",
        113,
        48,
        "0004000100040a0000090000000008004500002000010000401100000a0000010a00000204d2270f000c000061626364",
    ),
    (
        "cooked_v1_802_2",
        113,
        26,
        "000000010006a1a2a3a4a5a60000000400000000000000000000",
    ),
    (
        "cooked_v2_ipv4",
        276,
        52,
        "080000000000000300010006a1a2a3a4a5a600004500002000010000401100000a0000010a00000204d2270f000c000061626364",
    ),
    (
        "null_ipv4",
        0,
        36,
        "020000004500002000010000401100000a0000010a00000204d2270f000c000061626364",
    ),
    (
        "null_ipv6",
        0,
        56,
        "1e00000060000000000c1140000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f04d2270f000c000061626364",
    ),
    (
        "null_ethertype",
        0,
        36,
        "000800004500002000010000401100000a0000010a00000204d2270f000c000061626364",
    ),
    (
        "loop_ipv4",
        108,
        36,
        "000000024500002000010000401100000a0000010a00000204d2270f000c000061626364",
    ),
    (
        "loop_unknown",
        108,
        24,
        "000000630000000000000000000000000000000000000000",
    ),
    (
        "raw_ipv4",
        101,
        32,
        "4500002000010000401100000a0000010a00000204d2270f000c000061626364",
    ),
];

const GOLDEN: &str = include_str!("link_golden.txt");
const COMPATS: [Compat; 4] = [Compat::V40, Compat::V42, Compat::V44, Compat::V46];

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap_or_default())
        .collect()
}

/// The protocol chain and every field with its value, in dissection order.
fn render(f: &Fields) -> String {
    let mut out = f.chain().join(",");
    for (name, value) in &f.0 {
        let _ = write!(out, ";{name}={value}");
    }
    out
}

fn dissect_cut(linktype: u32, orig_len: u32, data: &[u8], compat: Compat, fcs: usize) -> String {
    let frame = Frame {
        number: 1,
        ts_sec: 1,
        ts_nsec: 2,
        orig_len,
        linktype,
        data,
    };
    let mut fields = Fields::scratch(compat);
    fill(&frame, &mut fields, fcs, true);
    render(&fields)
}

fn fnv(hash: &mut u64, text: &str) {
    for byte in text.bytes().chain([0xff]) {
        *hash = (*hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
}

fn report() -> String {
    let mut out = String::new();
    for (name, linktype, orig_len, hex) in CASES {
        let data = unhex(hex);
        for compat in COMPATS {
            let fcs_options: &[usize] = if *linktype == 1 { &[0, 4] } else { &[0] };
            for &fcs in fcs_options {
                let full = dissect_cut(*linktype, *orig_len, &data, compat, fcs);
                let mut hash = 0xcbf2_9ce4_8422_2325_u64;
                for cut in 0..=data.len() {
                    fnv(
                        &mut hash,
                        &dissect_cut(*linktype, *orig_len, &data[..cut], compat, fcs),
                    );
                }
                let _ = writeln!(out, "{name} {compat:?} fcs={fcs} cuts={hash:016x} {full}");
            }
        }
    }
    out
}

#[test]
fn link_layer_output_is_unchanged() {
    let report = report();
    for (got, want) in report.lines().zip(GOLDEN.lines()) {
        assert_eq!(got, want);
    }
    assert_eq!(report.lines().count(), GOLDEN.lines().count());
}
