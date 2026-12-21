//! Additional pcap link information is separate from the protocol selector.
#![allow(clippy::expect_used)]
use oxishark_core::CaptureReader;

#[test]
fn declared_fcs_length_is_independent_of_link_type() {
    for le in [false, true] {
        for (network, expected) in [(1, None), (0x0400_0001, Some(0)), (0x2400_0001, Some(4))] {
            let mut data = if le {
                vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]
            } else {
                vec![0xa1, 0xb2, 0xc3, 0xd4, 0, 2, 0, 4]
            };
            for word in [0u32, 0, 65535, network, 1, 0, 4, 4] {
                data.extend(if le {
                    word.to_le_bytes()
                } else {
                    word.to_be_bytes()
                });
            }
            data.extend([1, 2, 3, 4]);
            let mut reader = CaptureReader::new(data.as_slice()).expect("header");
            assert_eq!(reader.pcap_header(), Some((1, 65535, false)));
            assert_eq!(reader.pcap_fcs_length(), expected);
            let frame = reader.next_frame().expect("read").expect("frame");
            assert_eq!(frame.linktype, 1);
            assert_eq!(frame.data, [1, 2, 3, 4]);
        }
    }
}
