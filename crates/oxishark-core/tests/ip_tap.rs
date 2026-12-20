//! Whether an IPv4 header cut short inside its options reaches the IP statistics tap. The frames
//! and results are observations of tshark 4.2.2, 4.4.19, 4.6.4 and 4.6.10 (see "Cut-short IPv4
//! headers with options" in `docs/tshark-behaviour.md`, generator `tools/oracle/ipopt_tap_matrix.py`).

#![allow(clippy::expect_used)]

use oxishark_core::stats::{Spec, Table};
use oxishark_core::{Compat, Flows, Limits, Prefs, read_capture};

/// A `LINKTYPE_RAW` capture of one IPv4/UDP frame with the given option area, cut to `cap` bytes.
fn capture(options: &[u8], ihl: usize, cap: usize) -> Vec<u8> {
    let hl = ihl * 4;
    let mut area = options.to_vec();
    area.resize(hl - 20, 0);
    let mut frame = vec![
        0x40 | ihl as u8,
        0,
        0,
        (hl + 8) as u8,
        0,
        1,
        0,
        0,
        64,
        17,
        0,
        0,
    ];
    frame.extend_from_slice(&[10, 0, 0, 1, 203, 0, 113, 9]);
    frame.extend_from_slice(&area);
    frame.extend_from_slice(&[0x03, 0xe8, 0x07, 0xd0, 0, 8, 0, 0]);
    frame.truncate(cap);
    let mut pcap = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    pcap.extend_from_slice(&[0xff, 0xff, 0, 0, 101, 0, 0, 0]);
    pcap.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    pcap.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    pcap.extend_from_slice(&((hl + 8) as u32).to_le_bytes());
    pcap.extend_from_slice(&frame);
    pcap
}

fn tapped(options: &[u8], ihl: usize, cap: usize, compat: Compat) -> bool {
    let bytes = capture(options, ihl, cap);
    let cap = read_capture(&bytes).expect("capture");
    let mut flows = Flows::new(Prefs::default(), Limits::default());
    let mut table = Table::new(Spec::parse("conv,ip").expect("spec"));
    for fr in &cap.frames {
        let fields = flows.dissect(fr, compat);
        table.frame(fr);
        table.add(fr, &fields);
    }
    table.render(compat).contains("10.0.0.1")
}

#[test]
fn cut_headers_with_options_follow_the_observed_table() {
    // (option bytes, IHL, captured bytes, tapped on 4.2.2, 4.4.19, 4.6.4, 4.6.10)
    let cases: &[(&[u8], usize, usize, [bool; 4])] = &[
        (&[0x00], 6, 21, [false, true, true, true]),
        (&[1; 11], 8, 31, [false, false, false, false]),
        (&[99, 3], 6, 22, [false, false, false, false]),
        (&[99, 4, 4], 6, 23, [false, true, false, false]),
        (&[7, 7, 4, 0, 0, 0], 8, 26, [false, false, false, false]),
        (&[7, 40], 8, 22, [false, false, false, true]),
        (
            &[7, 40, 4, 0, 0, 0, 0, 0, 0, 0],
            8,
            30,
            [false, true, true, true],
        ),
        (&[99, 1], 6, 22, [false, true, true, true]),
        (&[7, 2, 4, 0], 8, 26, [false, false, false, false]),
        // Kind 154 has a minimum length of 8 from 4.6.4 only (4.4: an unknown kind).
        (&[154, 4, 4, 0], 6, 23, [false, true, false, false]),
        (
            &[154, 4, 4, 0, 0, 0, 0, 0],
            8,
            26,
            [false, true, false, false],
        ),
    ];
    let versions = [Compat::V42, Compat::V44, Compat::V46Early, Compat::V46];
    for (opts, ihl, cap, want) in cases {
        for (compat, want) in versions.iter().zip(want) {
            assert_eq!(
                tapped(opts, *ihl, *cap, *compat),
                *want,
                "options {opts:02x?}, IHL {ihl}, captured {cap}, {compat:?}"
            );
        }
    }
}
