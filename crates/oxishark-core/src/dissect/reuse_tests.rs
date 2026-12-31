//! Tests of `dissect.rs`: see the module name.

use super::{Compat, Fields, Frame, dissect_as, dissect_into};

#[test]
fn reuse_clears_fields_and_taps_between_packets() {
    let packet = Frame {
        number: 1,
        ts_sec: 0,
        ts_nsec: 0,
        linktype: 101,
        orig_len: 28,
        data: &[
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0, 1, 0, 2, 0, 8,
            0, 0,
        ],
    };
    let mut fields = Fields::default();
    let reference = dissect_as(&packet, Compat::V46);
    for enabled in [true, false, true] {
        dissect_into(&packet, Compat::V46, &mut fields, enabled);
        assert_eq!(fields.0, reference.0);
        assert_eq!(fields.5.ip.len(), usize::from(enabled));
        assert_eq!(fields.5.udp.len(), usize::from(enabled));
    }
    let capacity = fields.0.capacity();
    let empty = Frame {
        data: &[],
        orig_len: 0,
        ..packet
    };
    dissect_into(&empty, Compat::V42, &mut fields, true);
    assert_eq!(fields.0, dissect_as(&empty, Compat::V42).0);
    assert_eq!(fields.0.capacity(), capacity);
    assert!(fields.5.ip.is_empty() && fields.5.udp.is_empty());
}

/// The TCP segment's allocation of the frame before is filled again, not left as it was (#767).
#[test]
fn a_reused_fields_has_the_segment_of_its_frame() {
    let tcp = |seq: u8, sport: u8, flags: u8| -> Vec<u8> {
        let mut d = vec![
            0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0, sport, 0, 80,
            0, 0, 0, seq, 0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0,
        ];
        d.truncate(40);
        d
    };
    let udp = [
        0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0, 1, 0, 2, 0, 8, 0,
        0,
    ];
    let packets = [
        tcp(1, 10, 2),
        udp.to_vec(),
        tcp(9, 11, 16),
        tcp(5, 12, 24),
        udp.to_vec(),
    ];
    let mut reused = Fields::default();
    for (number, data) in packets.iter().cycle().take(20).enumerate() {
        let frame = Frame {
            number: number as u64 + 1,
            ts_sec: 0,
            ts_nsec: 0,
            linktype: 101,
            orig_len: data.len() as u32,
            data,
        };
        let mut fresh = Fields::default();
        dissect_into(&frame, Compat::V46, &mut fresh, true);
        dissect_into(&frame, Compat::V46, &mut reused, true);
        assert_eq!(reused.0, fresh.0, "frame {number}");
        assert_eq!(
            format!("{:?}", reused.segment()),
            format!("{:?}", fresh.segment()),
            "frame {number}"
        );
    }
    assert!(reused.segment().is_none(), "the last frame is UDP");
}

#[test]
fn quotes_cut_by_the_snap_length() {
    let quote_cut_short = |data: &[u8], reported, v6, kind| {
        super::quote_cut_short(data, reported, v6, kind, Compat::V46)
    };
    let udp = |n: usize| -> Vec<u8> {
        let mut q = vec![
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        ];
        q.extend([0, 1, 0, 2, 0, 8, 0, 0]);
        q.truncate(n);
        q
    };
    // cut inside the quoted UDP header: lost; whole: counted
    assert!(quote_cut_short(&udp(24), Some(28), false, Some(3)));
    assert!(!quote_cut_short(&udp(28), Some(28), false, Some(3)));
    let mut fragment = udp(20);
    fragment[7] = 5;
    assert!(!quote_cut_short(&fragment, Some(28), false, Some(3)));
    fragment.truncate(19);
    assert!(quote_cut_short(&fragment, Some(28), false, Some(3)));
    // nothing quoted: lost only for ICMPv6 and redirects
    assert!(quote_cut_short(&[], Some(0), true, Some(1)));
    assert!(quote_cut_short(&[], Some(0), false, Some(5)));
    assert!(!quote_cut_short(&[], Some(0), false, Some(3)));
    // a protocol tshark does not know, behind a complete header: counted
    let mut other = udp(24);
    other[9] = 253;
    assert!(!quote_cut_short(&other, Some(28), false, Some(3)));
    // an IPv4 packet quoted in ICMPv6 is never a problem
    assert!(!quote_cut_short(&udp(24), Some(28), true, Some(1)));
}

#[test]
fn bridged_ethernet_needs_the_complete_inner_header() {
    let mut data = vec![0; 12];
    data.extend([
        8, 0, 0x45, 0, 0, 38, 0, 0, 0, 0, 64, 47, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
    ]);
    data.extend([0, 0, 0x65, 0x58]);
    data.extend([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x88, 0xb5]);
    let mut fields = Fields::default();
    for (size, enabled, expected) in [(52, true, 2), (51, true, 1), (52, false, 0)] {
        let frame = Frame {
            number: 1,
            ts_sec: 0,
            ts_nsec: 0,
            linktype: 1,
            orig_len: 52,
            data: data.get(..size).unwrap_or_default(),
        };
        dissect_into(&frame, Compat::V46, &mut fields, enabled);
        assert_eq!(fields.5.eth.len(), expected);
        assert_eq!(
            fields.get_all("eth.src").count(),
            if size == 52 { 2 } else { 1 }
        );
    }
}

#[test]
fn reuse_clears_the_ethernet_tap() {
    let mut data = [0u8; 14];
    data[13] = 0x01;
    let frame = Frame {
        number: 1,
        ts_sec: 0,
        ts_nsec: 0,
        linktype: 1,
        orig_len: 14,
        data: &data,
    };
    let mut fields = Fields::default();
    for enabled in [true, true, false, true] {
        dissect_into(&frame, Compat::V46, &mut fields, enabled);
        assert_eq!(fields.5.eth.len(), usize::from(enabled));
    }
}

#[test]
fn narrow_stats_plan_keeps_taps_without_rendering_all_fields() {
    let data = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0,
        192, 0, 2, 1, 192, 0, 2, 2, 0, 1, 0, 2, 0, 8, 0, 0,
    ];
    let frame = Frame {
        number: 1,
        ts_sec: 1,
        ts_nsec: 0,
        linktype: 1,
        orig_len: data.len() as u32,
        data: &data,
    };

    let narrow = super::FieldPlan::new(std::iter::empty()).with_narrow_stats();
    let mut fields = Fields::default();
    narrow.extract_with_flags(&frame, Compat::V46, &mut fields, true, None, 0);
    assert_eq!(fields.0, []);
    assert_eq!(fields.chain(), &["eth", "ip", "udp"]);
    assert_eq!(fields.5.eth.len(), 1);
    assert_eq!(fields.5.ip.len(), 1);
    assert_eq!(fields.5.udp.len(), 1);

    let ordinary = super::FieldPlan::new(std::iter::empty());
    let mut fields = Fields::default();
    ordinary.extract_with_flags(&frame, Compat::V46, &mut fields, true, None, 0);
    assert!(fields.0.iter().any(|(name, _)| *name == "udp.srcport"));
}
