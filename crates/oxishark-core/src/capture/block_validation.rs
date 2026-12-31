//! Pcapng block length and option diagnostics; decoder state and cursor stay in the parent.

use super::Rd;

/// Blocks that tshark reads as records: packets and custom blocks.
pub(super) fn is_record_block(btype: u32) -> bool {
    matches!(btype, 2 | 3 | 6 | 0x0000_0bad | 0x4000_0bad)
}

/// Whether the options in `opts` (a list of code, length and value padded to 32 bits) all fit,
/// and the length of the first that does not. A code 0 with length 0 ends the list.
fn option_overflow(r: Rd, mut opts: &[u8]) -> Option<usize> {
    while let (Some(code), Some(len)) = (r.u16(opts, 0), r.u16(opts, 2)) {
        if code == 0 && len == 0 {
            return None;
        }
        let len = usize::from(len);
        opts = match opts.get(4 + len.next_multiple_of(4)..) {
            Some(rest) => rest,
            None => return Some(len),
        };
    }
    None
}

/// Where the options of a name resolution block start: after the record with type 0.
fn name_records_end(r: Rd, body: &[u8]) -> Option<usize> {
    let mut at = 0;
    loop {
        let (kind, len) = (r.u16(body, at)?, usize::from(r.u16(body, at + 2)?));
        at += 4;
        if kind == 0 {
            return Some(at);
        }
        at += len.next_multiple_of(4);
    }
}

/// The error for a block with an option that does not fit in it, and whether the block is
/// metadata (tshark 4.2.2 and 4.6.10 stop at it, like at a length mismatch).
pub(super) fn option_error(r: Rd, btype: u32, body: &[u8]) -> Option<(String, bool)> {
    let start = match btype {
        0x0a0d_0d0a => 16,
        1 => 8,
        5 => 12,
        4 => name_records_end(r, body)?,
        2 | 6 => (r.u32(body, 12)? as usize)
            .checked_next_multiple_of(4)?
            .checked_add(20)?,
        _ => return None,
    };
    let len = option_overflow(r, body.get(start..)?)?;
    Some((
        format!("pcapng: Not enough data to handle option of length {len}"),
        !is_record_block(btype),
    ))
}

/// The error for a block whose trailing length differs from the leading one, and whether it is a
/// metadata block (exit 3 before the first packet; 2 on 4.2 for a packet or custom block, which are
/// records, and for any block after the first packet), as observed with tshark 4.2.2.
pub(super) fn trailer_mismatch(
    r: Rd,
    input: &[u8],
    btype: u32,
    blen: usize,
) -> Option<(String, bool)> {
    let trailer = r.u32(input, blen - 4).unwrap_or(0) as usize;
    (trailer != blen).then(|| {
        let record = is_record_block(btype);
        (
            format!("pcapng: total block lengths (first {blen} and second {trailer}) don't match"),
            !record,
        )
    })
}

#[cfg(test)]
mod block_validation_tests {
    use super::{Rd, is_record_block, option_error, trailer_mismatch};

    #[test]
    fn option_padding_and_terminator_in_both_byte_orders() {
        for le in [true, false] {
            let r = Rd { le };
            // Five value bytes need eight padded bytes, but only four fit.
            let bad = if le {
                [1, 0, 5, 0, 0, 0, 0, 0]
            } else {
                [0, 1, 0, 5, 0, 0, 0, 0]
            };
            for (kind, start, metadata) in [
                (0x0a0d_0d0a, 16, true),
                (1, 8, true),
                (5, 12, true),
                (4, 4, true), // name records end at a zero record
                (2, 24, false),
                (6, 24, false),
            ] {
                let mut body = vec![0; start];
                if matches!(kind, 2 | 6) {
                    // One captured byte plus its padding before the options.
                    let caplen = if le {
                        1u32.to_le_bytes()
                    } else {
                        1u32.to_be_bytes()
                    };
                    body[12..16].copy_from_slice(&caplen);
                }
                body.extend_from_slice(&bad);
                assert_eq!(
                    option_error(r, kind, &body),
                    Some((
                        "pcapng: Not enough data to handle option of length 5".to_owned(),
                        metadata,
                    )),
                    "{kind:#x}, {le}"
                );
                // Length one fits in the same four padded bytes.
                body[start + if le { 2 } else { 3 }] = 1;
                assert_eq!(option_error(r, kind, &body), None);
                // Preserve the behavior of stopping at opt_endofopt, even
                // with malformed bytes after the terminator.
                body[start..start + 4].fill(0);
                body.extend_from_slice(&bad);
                assert_eq!(option_error(r, kind, &body), None);
            }
            assert_eq!(option_error(r, 9, &bad), None);
        }
    }

    #[test]
    fn trailer_errors_distinguish_record_and_metadata_blocks() {
        for le in [true, false] {
            let r = Rd { le };
            let mut input = [0; 12];
            let eight = if le {
                8u32.to_le_bytes()
            } else {
                8u32.to_be_bytes()
            };
            input[8..].copy_from_slice(&eight);
            let message = "pcapng: total block lengths (first 12 and second 8) don't match";
            for (kind, record) in [
                (2, true),
                (3, true),
                (6, true),
                (0x0000_0bad, true),
                (0x4000_0bad, true),
                (0x0a0d_0d0a, false),
                (1, false),
                (4, false),
                (5, false),
            ] {
                assert_eq!(is_record_block(kind), record);
                assert_eq!(
                    trailer_mismatch(r, &input, kind, 12),
                    Some((message.to_owned(), !record)),
                    "{kind:#x}, {le}"
                );
            }
            let twelve = if le {
                12u32.to_le_bytes()
            } else {
                12u32.to_be_bytes()
            };
            input[8..].copy_from_slice(&twelve);
            assert_eq!(trailer_mismatch(r, &input, 1, 12), None);
            assert_eq!(trailer_mismatch(r, &input, 6, 12), None);
        }
    }

    #[test]
    fn padding_name_records_and_the_end_option() {
        for le in [true, false] {
            let r = Rd { le };
            let head = |code: u16, len: u16| {
                let both = [code, len];
                both.map(|v| if le { v.to_le_bytes() } else { v.to_be_bytes() })
                    .concat()
            };
            let zeros = |n: usize| vec![0; n];
            for (kind, body, len) in [
                // Five value bytes take eight. Six are enough without the padding only.
                (1, [zeros(8), head(1, 5), zeros(6)].concat(), 5),
                // Code 0 with a length is an option like any other, not the end of the list.
                (
                    1,
                    [zeros(8), head(0, 4), zeros(4), head(1, 99)].concat(),
                    99,
                ),
                // A name record of five bytes, padded, then the end record, then the options.
                (
                    4,
                    [head(1, 5), zeros(8), head(0, 0), head(1, 99)].concat(),
                    99,
                ),
            ] {
                let message = format!("pcapng: Not enough data to handle option of length {len}");
                assert_eq!(
                    option_error(r, kind, &body),
                    Some((message, true)),
                    "{kind}, {le}"
                );
            }
        }
    }
}
