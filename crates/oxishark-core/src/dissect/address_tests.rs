//! Tests of `dissect.rs`: see the module name.

use super::{ipv4_addr, mac};
use std::net::Ipv4Addr;

#[test]
fn every_octet_matches_standard_formatting() {
    for octet in 0..=u8::MAX {
        let ip = [0, octet, 100, 255];
        assert_eq!(ipv4_addr(&ip), Ipv4Addr::from(ip).to_string());
        assert_eq!(
            mac(&[0, 1, octet, 10, 16, 255]),
            format!("00:01:{octet:02x}:0a:10:ff")
        );
    }
}
