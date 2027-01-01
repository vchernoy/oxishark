//! Tests of `dissect.rs`: see the module name.

use super::{Compat, Fields, udp::openvpn_udp};

fn control() -> [u8; 83] {
    let mut payload = [0; 83];
    payload[0] = 0x3d;
    payload[9] = 3;
    payload[10] = 0x23;
    payload[12] = 0x49;
    payload[13] = 0x5a;
    payload[37] = 7;
    payload
}

#[test]
fn measured_complete_alternate_layout_array_overrun() {
    let mut payload = control();
    for compat in [Compat::V46Early, Compat::V46] {
        let mut f = Fields::scratch(compat);
        openvpn_udp(&payload[..43], 43, &mut f);
        assert_eq!(f.chain(), &["openvpn", "_ws.malformed"]);
        assert!(f.fieldless_protocol("_ws.malformed"));
        assert!(!f.fieldless_protocol("_ws.short"));

        let mut f = Fields::scratch(compat);
        openvpn_udp(&payload, 83, &mut f);
        assert_eq!(f.chain(), &["openvpn"]);
        assert!(!f.fieldless_protocol("_ws.malformed"));
    }
    payload[37] = 0;
    let mut f = Fields::default();
    openvpn_udp(&payload[..43], 43, &mut f);
    assert_eq!(f.chain(), &["openvpn"]);
}

#[test]
fn measured_complete_plain_layout_array_overrun() {
    let mut payload = control();
    // One of the first three ID bytes, plus the fourth: plain layout.
    payload[12] = 0;
    payload[9] = 128;
    for compat in [Compat::V46Early, Compat::V46] {
        for length in [43, 83] {
            let mut f = Fields::scratch(compat);
            let datagram = payload.get(..length).unwrap_or_default();
            openvpn_udp(datagram, length, &mut f);
            assert_eq!(f.chain(), &["openvpn", "_ws.malformed"]);
            assert!(f.fieldless_protocol("_ws.malformed"));
            assert!(!f.fieldless_protocol("_ws.short"));
        }
    }
    for (captured, reported) in [(37, 37), (14, 37)] {
        let mut f = Fields::default();
        openvpn_udp(
            payload.get(..captured).unwrap_or_default(),
            reported,
            &mut f,
        );
        assert_eq!(f.chain(), &["openvpn"]);
    }
    // The alternate count overflows 43 bytes, but is not selected here.
    for count in [0, 3] {
        payload[9] = count;
        let mut f = Fields::default();
        openvpn_udp(&payload[..43], 43, &mut f);
        assert_eq!(f.chain(), &["openvpn"]);
        assert!(!f.fieldless_protocol("_ws.malformed"));
    }
}

#[test]
fn measured_short_complete_boundaries() {
    let mut payload = control();
    for compat in [Compat::V46Early, Compat::V46] {
        for length in [9, 10, 11, 12, 14, 16, 20, 24, 26, 28, 30, 32] {
            let mut f = Fields::scratch(compat);
            openvpn_udp(&payload[..length], length, &mut f);
            assert_eq!(f.chain(), &["openvpn", "_ws.malformed"]);
            assert!(f.fieldless_protocol("_ws.malformed"));
            assert!(!f.fieldless_protocol("_ws.short"));
        }
        // A complete alternate-prefix HMAC ends at 29 bytes and is not malformed.
        let complete_hmac = payload;
        let mut f = Fields::scratch(compat);
        openvpn_udp(&complete_hmac[..29], 29, &mut f);
        assert_eq!(f.chain(), &["openvpn"]);

        let mut plain = payload;
        plain[12] = 0;
        let mut f = Fields::scratch(compat);
        openvpn_udp(&plain[..14], 14, &mut f);
        assert_eq!(f.chain(), &["openvpn", "_ws.malformed"]);

        plain[9] = 1;
        for (bytes, length) in [
            (&plain[..14], 14),
            (&payload[..33], 33),
            (&payload[..36], 36),
            (&payload[..37], 37),
        ] {
            let mut f = Fields::scratch(compat);
            openvpn_udp(bytes, length, &mut f);
            assert_eq!(f.chain(), &["openvpn"]);
        }

        let mut f = Fields::scratch(compat);
        openvpn_udp(&payload[..14], 37, &mut f);
        assert_eq!(f.chain(), &["openvpn"]);
    }

    let mut f = Fields::scratch(Compat::V42);
    openvpn_udp(&payload[..14], 14, &mut f);
    assert_eq!(f.chain(), &["openvpn"]);

    let mut f = Fields::scratch(Compat::V46);
    f.16 = Some(14);
    openvpn_udp(&payload[..14], 14, &mut f);
    assert_eq!(f.chain(), &["openvpn"]);

    payload[0] = 0x83;
    let mut f = Fields::scratch(Compat::V46);
    openvpn_udp(&payload[..14], 14, &mut f);
    assert_eq!(f.chain(), &["openvpn"]);
}

#[test]
fn measured_snapshot_read_order() {
    let mut payload = control();
    for compat in [Compat::V46Early, Compat::V46] {
        for count in [10, 60, 255] {
            payload[37] = count;
            for (captured, reported, exception) in [
                (14, 76, "_ws.short"),
                (38, 76, "_ws.short"),
                (46, 76, "_ws.short"),
                (74, 76, "_ws.malformed"),
                (74, 78, "_ws.short"),
            ] {
                let mut f = Fields::scratch(compat);
                openvpn_udp(&payload[..captured], reported, &mut f);
                assert_eq!(f.chain(), &["openvpn", exception]);
                assert!(f.fieldless_protocol(exception));
            }
        }
        payload[37] = 7;
        let mut f = Fields::scratch(compat);
        openvpn_udp(&payload[..74], 76, &mut f);
        assert_eq!(f.chain(), &["openvpn", "_ws.short"]);

        // The same capture cut in the complementary plain layout.
        let mut plain = payload;
        plain[12] = 0;
        plain[9] = 128;
        let mut f = Fields::scratch(compat);
        openvpn_udp(&plain[..43], 83, &mut f);
        assert_eq!(f.chain(), &["openvpn", "_ws.short"]);
    }

    let mut f = Fields::scratch(Compat::V42);
    openvpn_udp(&payload[..43], 83, &mut f);
    assert_eq!(f.chain(), &["openvpn"]);

    let mut f = Fields::scratch(Compat::V46);
    f.16 = Some(83);
    openvpn_udp(&payload[..43], 83, &mut f);
    assert_eq!(f.chain(), &["openvpn"]);

    payload[0] = 0x83;
    let mut f = Fields::scratch(Compat::V46);
    openvpn_udp(&payload[..43], 83, &mut f);
    assert_eq!(f.chain(), &["openvpn"]);
}

#[test]
fn unmeasured_layouts_keep_the_previous_boundary() {
    let payload = control();
    for (offset, value) in [(0, 0x83), (9, 0), (10, 0), (12, 0)] {
        let mut changed = payload;
        changed[offset] = value;
        let mut f = Fields::default();
        openvpn_udp(&changed[..43], 43, &mut f);
        assert_eq!(f.chain(), &["openvpn"]);
    }
    for (captured, reported) in [(37, 37), (14, 37)] {
        let mut f = Fields::default();
        openvpn_udp(&payload[..captured], reported, &mut f);
        assert_eq!(f.chain(), &["openvpn"]);
    }
    let mut f = Fields::scratch(Compat::V46);
    f.16 = Some(43);
    openvpn_udp(&payload[..43], 43, &mut f);
    assert_eq!(f.chain(), &["openvpn"]);

    let mut f = Fields::scratch(Compat::V42);
    openvpn_udp(&payload[..43], 43, &mut f);
    assert_eq!(f.chain(), &["openvpn"]);
}
