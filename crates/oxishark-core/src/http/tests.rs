//! The tests of the media lists and the GIF check (`media.rs`).

use super::{TAKEN, gif_throws, listed};

/// Cut at every length, a GIF is read only where a block ends (observed on tshark 4.2.2,
/// 4.4.19 and 4.6.4, #719): after the palette (25), the extension (33), the image (48), the file (49).
#[test]
fn gif_is_cut_between_blocks() {
    let mut gif = b"GIF89a\x01\0\x01\0\x81\0\0".to_vec();
    gif.extend_from_slice(&[0, 0x11, 0x22].repeat(4));
    gif.extend_from_slice(b"\x21\xf9\x04\0\0\0\0\0");
    gif.extend_from_slice(b"\x2c\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0\x3b");
    assert_eq!(gif.len(), 49);
    let ends: Vec<usize> = (0..=gif.len())
        .filter(|&n| !gif_throws(&gif[..n]))
        .collect();
    assert_eq!(
        ends,
        [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 25, 33, 48, 49
        ]
    );
    // A byte that starts no block is skipped, and nothing behind the trailer is read.
    assert!(!gif_throws(&[&gif[..33], b"\x99\x01"].concat()));
    assert!(!gif_throws(&[&gif[..], b"JUNKJUNK"].concat()));
    // Not the signature of a GIF.
    gif[3] = b'9';
    assert!(!gif_throws(&gif[..30]));
}

#[test]
fn every_type_is_found_in_any_case() {
    let names: Vec<&[u8]> = TAKEN.split(|b| *b == b'\n').collect();
    let (last, names) = names.split_last().unwrap();
    assert_eq!((last.len(), names.len()), (0, 303));
    for name in names {
        assert!(listed(name) && listed(&name.to_ascii_uppercase()));
        let mut longer = name.to_vec();
        longer.push(b'x');
        for other in [&longer[..], &name[1..], &name[..name.len() - 1]] {
            assert_eq!(listed(other), names.contains(&other));
        }
    }
    for other in [&b""[..], b"\n", b"/", b"text/none", b"application/json\n"] {
        assert!(!listed(other));
    }
}

/// `TEXT_FIELDS` is the set of fields `new_text_field` gives, whatever the case of the header name,
/// and a bit of the mask is the place of the field in it.
#[test]
fn every_new_text_field_is_found_by_its_header() {
    use super::{TEXT_FIELDS, new_text_field, text_field};
    for (at, name) in TEXT_FIELDS.iter().enumerate() {
        let header = name.trim_start_matches("http.").replace('_', "-");
        for h in [header.clone(), header.to_uppercase()] {
            assert_eq!(new_text_field(h.as_bytes(), !0), Some(*name), "{h}");
            assert_eq!(new_text_field(h.as_bytes(), 1 << at), Some(*name), "{h}");
            assert_eq!(new_text_field(h.as_bytes(), !(1 << at)), None, "{h}");
            assert_eq!(text_field(h.as_bytes()), None, "{h}");
        }
    }
    assert_eq!(new_text_field(b"etag", !0), None);
    assert_eq!(new_text_field(b"", !0), None);
    assert_eq!(text_field(b"Cookie"), Some("http.cookie"));
}
