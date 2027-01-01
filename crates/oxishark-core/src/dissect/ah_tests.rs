//! Tests of `dissect.rs`: see the module name.

use super::{Fields, authentication_header};

#[test]
fn the_headers_are_walked_to_the_protocol_behind_them() {
    // Two headers (12 and 16 bytes), then a UDP header.
    let mut data = vec![51, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2];
    data.extend_from_slice(&[17, 2, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 9, 9, 9, 9]);
    data.extend_from_slice(&[0, 53, 0, 53, 0, 8, 0, 0]);
    let mut fields = Fields::default();
    let rest = super::ah_chain(51, &data, Some(data.len()), false, false, &mut fields);
    let (proto, payload, reported) = rest.expect("complete headers");
    assert_eq!((proto, payload.len(), reported), (17, 8, Some(8)));
    assert_eq!(fields.get_all("ah.next_header").count(), 2);
    assert_eq!(fields.get("ah.icv"), Some("<MISSING>"));
    // A header cut inside its check value stops the walk.
    let mut fields = Fields::default();
    let cut = data.get(..20).unwrap_or_default();
    assert!(super::ah_chain(51, cut, Some(data.len()), false, false, &mut fields).is_none());
    // A quote is walked to the protocol behind the headers too (#1112), and one cut inside a
    // header stops there without an exception.
    let mut fields = Fields::default();
    let kept = super::ah_chain(51, &data, Some(data.len()), true, false, &mut fields);
    assert_eq!(kept.map(|r| r.0), Some(17));
    assert_eq!(fields.get_all("ah.icv").count(), 2);
    let mut fields = Fields::default();
    assert!(super::ah_chain(51, cut, Some(data.len()), true, false, &mut fields).is_none());
    assert!(!fields.thrown());
}

#[test]
fn ipv6_extension_headers_behind_ah_are_dissected() {
    let ah = |next: u8, len_words: u8| {
        let size = (usize::from(len_words) + 2) * 4;
        let mut h = vec![next, len_words, 0, 0, 0, 0, 0, 7, 0, 0, 0, 9];
        h.resize(size, 0xab);
        h
    };
    let opt_hdr = |next: u8| vec![next, 0, 1, 4, 0, 0, 0, 0];
    let udp = [0x03, 0xe8, 0x07, 0xd0, 0, 12, 0, 0, b'a', b'b', b'c', b'd'];
    let icmpv6 = [128, 0, 0, 0, 0, 1, 0, 2, b'p', b'i', b'n', b'g'];
    let wrap = |nh: u8, payload: &[u8]| {
        let mut pkt = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x86, 0xdd];
        let plen = u16::try_from(payload.len()).unwrap_or(0).to_be_bytes();
        pkt.extend([0x60, 0, 0, 0, plen[0], plen[1], nh, 64]);
        pkt.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        pkt.extend(payload);
        pkt
    };
    let dissect = |pkt: &[u8]| {
        let fr = crate::Frame {
            number: 1,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: u32::try_from(pkt.len()).unwrap_or(0),
            linktype: 1,
            data: pkt,
        };
        super::dissect_as(&fr, super::Compat::V46)
    };

    // Destination options and hop-by-hop options behind AH continue to UDP.
    for ext_nh in [0u8, 60] {
        let pkt = wrap(51, &[ah(ext_nh, 4), opt_hdr(17), udp.to_vec()].concat());
        let f = dissect(&pkt);
        assert_eq!(f.get("udp.srcport"), Some("1000"), "ext {ext_nh}");
        assert_eq!(f.get("udp.dstport"), Some("2000"), "ext {ext_nh}");
        assert_eq!(f.get_all("ah.next_header").count(), 1, "ext {ext_nh}");
        assert_eq!(
            f.chain(),
            ["eth", "ipv6", "ah", "udp", "data"],
            "ext {ext_nh}"
        );
    }
    // Chained AH followed by destination options and ICMPv6.
    let pkt = wrap(
        51,
        &[ah(51, 1), ah(60, 2), opt_hdr(58), icmpv6.to_vec()].concat(),
    );
    let f = dissect(&pkt);
    assert_eq!(f.get_all("ah.next_header").count(), 2);
    assert_eq!(f.get("icmpv6.type"), Some("128"));
    // Destination options before AH still work.
    let pkt = wrap(60, &[opt_hdr(51), ah(17, 4), udp.to_vec()].concat());
    let f = dissect(&pkt);
    assert_eq!(f.get("udp.srcport"), Some("1000"));
    // Truncated AH still records the IP tap and throws malformed/short.
    let pkt = wrap(51, &[60, 4, 0, 0, 0, 0, 0, 7, 0, 0, 0, 9, 1, 2]);
    let f = dissect(&pkt);
    assert_eq!(f.5.ip.len(), 1);
    assert!(f.thrown());
}

#[test]
fn fixed_fields_appear_only_at_complete_boundaries() {
    let header = [59, 4, 0, 0, 0, 0, 0, 1, 255, 255, 255, 255];
    for end in 0..=header.len() {
        let mut fields = Fields::default();
        authentication_header(
            header.get(..end).unwrap_or_default(),
            None,
            None,
            &mut fields,
        );
        assert_eq!(fields.get("ah.next_header"), (end >= 2).then_some("59"));
        assert_eq!(fields.get("ah.length"), (end >= 2).then_some("4"));
        assert_eq!(fields.get("ah.spi"), (end >= 8).then_some("0x00000001"));
        assert_eq!(
            fields.get("ah.sequence"),
            (end >= 12).then_some("4294967295")
        );
    }
}
