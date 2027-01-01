//! Tests of the MPLS label stack (`dissect/link.rs`).

use super::{Fields, link::mpls};

#[test]
fn unterminated_stack_has_bounded_field_count() {
    let mut fields = Fields::default();
    let data = [0, 1, 0, 64].repeat(1000);
    mpls(&data, &mut fields);
    assert_eq!(fields.get_all("mpls.label").count(), 64);
    assert_eq!(fields.get_all("mpls.ttl").count(), 64);
}
