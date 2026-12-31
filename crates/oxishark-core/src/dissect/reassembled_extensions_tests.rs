//! Tests of `dissect.rs`: see the module name.

use super::{Addr, Compat, Fields, reassembled_extensions};

fn fields() -> Fields {
    let mut f = Fields::scratch(Compat::V42);
    f.3 = Some((Addr::new(&[1; 16]).unwrap(), Addr::new(&[2; 16]).unwrap()));
    f
}

#[test]
fn options_and_routing_headers_lead_to_the_upper_layer() {
    // Destination options (PadN), then a type 2 routing header with one segment left.
    let mut data = vec![43, 0, 1, 4, 0, 0, 0, 0];
    data.extend_from_slice(&[58, 2, 2, 1, 0, 0, 0, 0]);
    data.extend_from_slice(&[9; 16]);
    data.extend_from_slice(&[128, 0, 0, 0]);
    let mut f = fields();
    let (nh, rest) = reassembled_extensions(60, &data, &mut f).expect("walked");
    assert_eq!((nh, rest), (58, &[128, 0, 0, 0][..]));
    // The segment left puts the address of the routing header in place of the destination.
    assert_eq!(f.3.map(|(_, dst)| dst), Addr::new(&[9; 16]));
}

#[test]
fn a_header_that_runs_past_the_data_ends_the_walk() {
    let mut f = fields();
    assert!(reassembled_extensions(60, &[58, 3, 1, 0], &mut f).is_none());
    // A routing header too short for its type is an exception too.
    let mut f = fields();
    assert!(reassembled_extensions(43, &[58, 0, 2, 0, 0, 0, 0, 0], &mut f).is_none());
}

#[test]
fn no_extension_header_leaves_the_protocol_as_it_is() {
    let mut f = fields();
    let (nh, rest) = reassembled_extensions(58, &[1, 2, 3], &mut f).expect("no headers");
    assert_eq!((nh, rest), (58, &[1, 2, 3][..]));
}
