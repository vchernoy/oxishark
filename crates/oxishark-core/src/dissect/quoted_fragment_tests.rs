//! Tests of `dissect.rs`: see the module name.

use super::Fields;

fn fields() -> Fields {
    let mut f = Fields::default();
    for name in ["a", "b", "c", "d"] {
        f.set(name, 1);
    }
    f.11.extend(["eth", "ip", "icmp", "ip", "udp"]);
    f
}

#[test]
fn cut_span_removes_the_stretch_only() {
    let mut f = fields();
    f.cut_span((1, 3, 0), (3, 5, 0));
    let names: Vec<_> = f.0.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, ["a", "d"]);
    assert_eq!(f.11, ["eth", "ip", "icmp"]);
}

#[test]
fn cut_span_beyond_the_lists_is_clamped() {
    // A plan that keeps fewer fields than the dissection that made the span.
    let mut f = fields();
    f.cut_span((2, 4, 9), (40, 50, 90));
    assert_eq!(f.0.len(), 2);
    assert_eq!(f.11.len(), 4);
}

#[test]
fn cut_span_starting_after_the_end_does_nothing() {
    let mut f = fields();
    f.cut_span((10, 10, 10), (20, 20, 20));
    assert_eq!(f.0.len(), 4);
    assert_eq!(f.11.len(), 5);
}

#[test]
fn a_span_that_ends_before_it_starts_does_nothing() {
    let mut f = fields();
    f.cut_span((3, 4, 0), (1, 2, 0));
    assert_eq!(f.0.len(), 4);
}
