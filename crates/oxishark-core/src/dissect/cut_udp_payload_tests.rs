//! Tests of `dissect.rs`: see the module name.

use super::{Compat, heuristics_need};

#[test]
fn heuristics_read_the_first_bytes() {
    let need = |payload: &[u8], n| {
        [Compat::V42, Compat::V44].map(|compat| heuristics_need(payload, n, true, compat))
    };
    // #204: a payload of 0x20 and eleven zeros is looked at as a whole on 4.4 and 4.6.
    assert_eq!(need(&[0x20, 0, 0, 0], 12), [4, 12]);
    assert_eq!(need(&[0x40, 0, 0, 0], 13), [10, 10]);
    assert_eq!(need(&[0x40, 0, 8, 0], 13), [4, 4]);
    // #1355: lengths, and the counts of a DNS message.
    assert_eq!([1, 3, 4].map(|n| need(&[], n)[0]), [1, 1, 4]);
    assert_eq!([12, 13].map(|n| need(&[0; 4], n)[0]), [4, 10]);
    assert_eq!([101, 102].map(|n| need(b"text", n)[0]), [4, 6]);
    let query = [1, 2, 1, 0, 0, 1, 0, 0, 0, 0];
    assert_eq!([9, 10].map(|cut| need(&query[..cut], 40)[0]), [10, 12]);
    assert_eq!(heuristics_need(&query, 40, false, Compat::V42), 4);
}
