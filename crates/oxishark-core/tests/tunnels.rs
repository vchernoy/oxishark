//! IP tunnels share one bounded payload and must not consume stack per layer.
use oxishark_core::{Frame, dissect, table::field_layer_values};

#[test]
fn deep_ip_in_ip_and_truncated_inner_header() {
    let mut data = Vec::new();
    for layer in (1..=1024u16).rev() {
        data.extend([0x45, 0]);
        data.extend((layer * 20).to_be_bytes());
        data.extend([0, 0, 0, 0, 64, 4, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2]);
    }
    let frame = Frame {
        number: 1,
        ts_sec: 0,
        ts_nsec: 0,
        linktype: 228,
        orig_len: 20480,
        data: &data,
    };
    let all = dissect(&frame);
    assert_eq!(all.get_all("ip.src").count(), 1024);
    assert_eq!(field_layer_values(&frame, &all, "ip.len", 1024), ["20"]);
    let cut = Frame {
        data: data.get(..20461).unwrap_or_default(),
        ..frame
    };
    let short = dissect(&cut);
    assert_eq!(short.get_all("ip.src").count(), 1023);
    assert_eq!(short.get_all("ip.version").count(), 1024);
}
