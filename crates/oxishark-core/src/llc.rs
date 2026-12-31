//! What stands behind an 802.3 length, as far as it decides `_ws.malformed`: the LLC header with
//! SNAP and a spanning tree message (#1379). Their fields are not there yet (#550).

/// Where the items of a configuration message end, as tshark reads them one after the other.
const CONFIGURATION: [usize; 9] = [5, 7, 13, 17, 27, 29, 31, 33, 35];

/// Whether an item runs past the end of the frame. `data` are the captured bytes, `reported` is
/// how many there were on the wire. A capture that ends inside an item which the frame holds is
/// no error of the frame.
pub(crate) fn ends_early(data: &[u8], reported: usize) -> bool {
    // An unnumbered control field has one byte, the others two.
    let header = match data.get(2) {
        Some(control) if control & 3 != 3 => 4,
        _ => 3,
    };
    if let Some(early) = missing(&[1, 2, 3, header], data.len(), reported) {
        return early;
    }
    let (Some(&[dsap, ssap, control]), Some(message)) = (data.first_chunk(), data.get(header..))
    else {
        return false;
    };
    if (dsap, ssap) == (0xaa, 0xaa) {
        // SNAP: the organization and the protocol.
        return missing(&[header + 5], data.len(), reported).unwrap_or(false);
    }
    // Unnumbered information, and information frames.
    dsap == 0x42 && (control == 3 || control & 1 == 0) && bpdu(message, reported - header)
}

/// A spanning tree message; without a byte there is none.
fn bpdu(data: &[u8], reported: usize) -> bool {
    if reported < 4 {
        return reported > 0;
    }
    let early = |items: &[usize]| missing(items, data.len(), reported);
    match data.get(3) {
        Some(0) => early(&CONFIGURATION),
        // Rapid spanning tree has one more byte.
        Some(2) => early(&CONFIGURATION).or_else(|| early(&[36])),
        _ => None,
    }
    .unwrap_or(false)
}

/// For the first item the capture does not hold: whether the frame does not hold it either.
fn missing(ends: &[usize], captured: usize, reported: usize) -> Option<bool> {
    let end = ends.iter().find(|&&end| end > captured)?;
    Some(*end > reported)
}

#[cfg(test)]
mod tests {
    use super::ends_early;

    #[test]
    fn spanning_tree_needs_4_35_or_36_bytes() {
        for (kind, need) in [(0u8, 35), (2, 36), (1, 4), (0x80, 4)] {
            for header in [&[0x42u8, 0x42, 3][..], &[0x42, 0, 3], &[0x42, 0x42, 0, 0]] {
                let mut frame = header.to_vec();
                frame.extend([0, 0, 0, kind]);
                frame.resize(80, 0);
                for size in 0..=60 {
                    let whole = header.len() + size;
                    let early = size > 0 && size < need;
                    assert_eq!(ends_early(&frame[..whole], whole), early, "{kind} {size}");
                }
            }
        }
        // A test frame (control 0xe3) and other addresses carry no such message.
        assert!(!ends_early(&[0x42, 0x42, 0xe3, 0, 0], 5));
        assert!(!ends_early(&[0x44, 0x44, 3, 0, 0], 5));
    }

    #[test]
    fn an_llc_header_has_three_or_four_bytes() {
        for (size, early) in [(0, true), (1, true), (2, true), (3, false)] {
            assert_eq!(ends_early(&[0xfe, 0xfe, 3][..size], size), early);
        }
        assert!(ends_early(&[4, 4, 1], 3));
        assert!(!ends_early(&[4, 4, 1, 1], 4));
        let snap = [0xaa, 0xaa, 3, 0, 0, 0, 8, 0];
        assert!((0..8).all(|size| ends_early(&snap[..size], size)));
        assert!(!ends_early(&snap, 8));
        assert!(!ends_early(&[0xaa, 0xab, 3], 3));
    }

    #[test]
    fn a_cut_capture_shows_only_what_it_reached() {
        let mut frame = [0u8; 60];
        frame[..3].copy_from_slice(&[0x42, 0x42, 3]);
        // The type is not captured: too few bytes for it are still seen.
        assert!(ends_early(&frame[..3], 6));
        assert!(!ends_early(&frame[..3], 7));
        assert!(!ends_early(&frame[..2], 6));
        // The timers of a message with 28 bytes: the first one is there, the second one is not.
        assert!(!ends_early(&frame[..28], 32));
        assert!(ends_early(&frame[..32], 33));
        assert!(!ends_early(&frame[..29], 33));
    }
}
