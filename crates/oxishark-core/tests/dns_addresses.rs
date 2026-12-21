//! Only complete IN address records contribute to the offline name table.
use oxishark_core::dns_addresses;

#[test]
fn compressed_owner_and_partial_answers() {
    let mut message = b"\0\x0c\x81\x80\0\x01\0\x02\0\0\0\0\x03ask\x04test\0\0\x01\0\x01".to_vec();
    message.extend(b"\xc0\x0c\0\x01\0\x01\0\0\0\x04\0\x04\xc0\0\x02\x01");
    let first = message.len();
    message.extend(b"\xc0\x0c\0\x1c\0\x01\0\0\0\x04\0\x10");
    message.extend(1_u128.to_be_bytes());
    for n in 0..message.len() {
        let records = dns_addresses(message.get(..n).unwrap_or_default());
        assert_eq!(records.len(), usize::from(n >= first));
    }
    let rows: Vec<_> = dns_addresses(&message)
        .into_iter()
        .map(|(addr, name)| format!("{addr} {name}"))
        .collect();
    assert_eq!(rows, ["192.0.2.1 ask.test", "::1 ask.test"]);
}

#[test]
fn queries_and_bad_lengths_do_not_supply_names() {
    for (flags, class, size) in [(0, 1, 4), (0x80, 3, 4), (0x80, 1, 3), (0x80, 1, 5)] {
        let mut msg = vec![
            0, 1, flags, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, class, 0, 0, 0, 1, 0, size,
        ];
        msg.extend([192, 0, 2, 1, 0]);
        assert_eq!(dns_addresses(&msg), Vec::new());
    }
}
