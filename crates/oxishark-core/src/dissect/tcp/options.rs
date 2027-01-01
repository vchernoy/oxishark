//! TCP options: the walk over the option area, the fields tshark reads in each kind, the SACK
//! blocks and the rules for options that are cut or malformed.

use super::super::{Compat, Fields, HeaderPresence, OptionWalk, be16, be32, byte};

/// The SACK blocks (left edge, right edge) tshark has kept for a segment; four at most.
#[derive(Default)]
struct Sack(Vec<(u32, u32)>);

/// A SACK option (`opt` is the whole option, `len` its length byte). tshark reads the blocks, then
/// shows a "D-SACK" if the first block ends at or before the ACK number (or lies inside the second
/// one); that reads the first eight data bytes, which throws when the option is shorter than 10.
fn sack_throws(opt: &[u8], len: usize, ack: u32, st: &mut Sack) -> bool {
    let (mut at, mut left) = (2usize, len - 2);
    while left >= 4 {
        let Some(l) = be32(opt, at) else { return true };
        left -= 4;
        if left < 4 {
            break;
        }
        let Some(r) = be32(opt, at + 4) else {
            return true;
        };
        left -= 4;
        if st.0.len() < 4 {
            st.0.push((l, r));
        }
        at += 8;
    }
    // Sequence numbers compare modulo 2^32.
    let before = |a: u32, b: u32| a.wrapping_sub(b) >> 31 != 0;
    let first_right = st.0.first().map_or(0, |b| b.1);
    let inside_second = match st.0.get(1) {
        Some(&(l, r)) => before(l, first_right) && !before(r, first_right),
        None => false,
    };
    (!before(ack, first_right) || inside_second) && len < 10
}

/// Where the fields end that tshark reads in a TCP option, in the order of reading, from the first
/// byte of the option on: `len` is its length byte, `opt` what there is of it. The first one behind
/// `len` is an exception, and so is one behind the captured bytes. An option with a length that its
/// kind does not have only gets a note, and nothing in it is read (#1289; every kind and length, cut
/// at every byte, 4.2.2 to 4.6.10). SACK (5) has rules of its own.
fn option_fields(kind: u8, len: usize, opt: &[u8], compat: Compat) -> [usize; 6] {
    let layouts: &[usize] = match kind {
        3 => &[3],
        2 | 20 | 28 => &[4],
        4 | 22 | 23 => &[],
        21 if len == 6 && compat != Compat::V46 => return [6, 7, 7, 7, 7, 7],
        6 | 7 | 11..=13 | 21 => &[6],
        8 => &[10],
        19 => &[18],
        // (an experiment has a number of two bytes)
        29 | 253 | 254 if len < 4 => return [2; 6],
        27 => return [if len == 8 { 4 } else { 2 }; 6],
        30 => return multipath_fields(len, opt),
        76 => return probe_fields(len, opt),
        78 => &[16],
        172 | 174 => &[5, 8, 11],
        _ => return [len; 6],
    };
    [if layouts.contains(&len) { len } else { 2 }; 6]
}

/// [`option_fields`] for Multipath TCP (30), whose subtype is the high half of the third byte.
fn multipath_fields(len: usize, opt: &[u8]) -> [usize; 6] {
    let Some(first) = byte(opt, 2) else {
        return [3; 6];
    };
    let (layouts, other): (&[usize], _) = match first >> 4 {
        0 => (&[4, 12, 20, 22, 24], 4),
        1 => (&[12, 16, 24], 3),
        2 => {
            // The flags of a data sequence signal announce the numbers in it.
            let Some(flags) = byte(opt, 3) else {
                return [4; 6];
            };
            let number = |there: u8, wide: u8| match (flags & there, flags & wide) {
                (0, _) => 0,
                (_, 0) => 4,
                _ => 8,
            };
            let ack = 4 + number(1, 2);
            let data = ack + number(4, 8);
            if data == ack {
                return [4, ack, ack, ack, ack, ack];
            }
            let checksum = if len >= data + 10 { 8 } else { 6 };
            return [4, ack, data, data + 4, data + 6, data + checksum];
        }
        3 => (&[8, 10, 16, 18, 20, 22, 28, 30], 4),
        4 => return [len.max(3); 6],
        5 => (&[4], 3),
        6 | 7 => return [4, 12, 12, 12, 12, 12],
        8 => return [4; 6],
        _ => return [3; 6],
    };
    [if layouts.contains(&len) { len } else { other }; 6]
}

/// [`option_fields`] for Riverbed's probe (76), by the version and the type in the third byte.
fn probe_fields(len: usize, opt: &[u8]) -> [usize; 6] {
    let end = match byte(opt, 2) {
        _ if len < 3 => len,
        Some(0x0c | 0x0e | 0x14) => 4,
        Some(0x10 | 0x12) => 8,
        Some(first) if first & 1 == 1 => match first >> 4 {
            0 | 3 | 4 => 10,
            1 => 14,
            5 => 18,
            6..=10 => 8,
            _ => 3,
        },
        _ => 3,
    };
    [4, 8, 12, 16, end, end].map(|at: usize| at.min(end))
}

/// Whether tshark notes that a SACK option of `olen` bytes ends inside a block ("suboption would go
/// past end of option", which `_ws.malformed` matches), and whether it leaves the option there, so
/// that a capture which ends behind that is not short (all lengths and four places to cut each).
fn sack_remainder(opt: &[u8], olen: usize) -> (bool, bool) {
    let blocks = olen.saturating_sub(2);
    let (rest, at) = (blocks % 8, 2 + blocks / 8 * 8);
    let have = opt.len().min(olen).saturating_sub(at);
    // The left edge of the block is read when it is there, and then the right one is missing.
    let edge = rest >= 4 && have >= 4;
    // (a rest of one to three bytes is noted when the capture ends in front of it, too)
    let noted = (1..4).contains(&rest) && opt.len() >= at;
    (edge || noted, edge)
}

/// Keep the SACK blocks read before an exception for the bytes-in-flight calculation.
fn sack_option(opt: &[u8], olen: usize, ack: u32, sack: &mut Sack, f: &mut Fields) -> bool {
    let first = sack.0.len();
    let threw = sack_throws(opt, olen, ack, sack);
    // 4.2 keeps three blocks, 4.6 four.
    let keep = if f.compat().is_40_or_42() { 3 } else { 4 };
    if let Some(sg) = f.2.as_deref_mut() {
        sg.sack_option = true;
        sg.sack = sack
            .0
            .get(first..)
            .unwrap_or(&[])
            .iter()
            .copied()
            .take(keep)
            .collect();
    }
    threw
}

/// A malformed option can end dissection even when the snapshot cuts a later option.
pub(super) fn tcp_options(d: &[u8], hl: usize, reported: usize, f: &mut Fields) -> OptionWalk {
    let opts = d.get(20..hl.min(d.len())).unwrap_or(&[]);
    let mut pos = 0usize;
    let mut sack = Sack::default();
    let declared = hl - 20;
    let mut eol = false;
    // A note over bytes that are not there throws before 4.6.10.
    let notes_throw = f.compat() != Compat::V46;
    let quoted = f.2.as_deref().is_some_and(|sg| sg.in_error);
    // Reading a byte that the header declares but the capture does not hold throws.
    while pos < declared {
        let Some(&kind) = opts.get(pos) else {
            // (an option that ends behind the segment is no fault of the capture)
            return if 20 + pos <= reported {
                OptionWalk::Cut
            } else {
                OptionWalk::Malformed
            };
        };
        if eol && kind != 0 {
            // "Non-zero header padding" is noted over the whole rest of the options: a capture
            // that ends before them throws.
            if notes_throw && opts.len() < declared {
                return OptionWalk::Cut;
            }
            break;
        }
        match kind {
            0 => {
                eol = true;
                pos += 1;
            }
            1 => pos += 1,
            _ => {
                if pos + 1 >= declared {
                    break; // the length byte lies past the end of the options
                }
                let Some(&olen) = opts.get(pos + 1) else {
                    return OptionWalk::Cut;
                };
                let olen = usize::from(olen);
                // Too short, or reaching past the end of the header's option area: tshark notes
                // it and stops reading options (no exception).
                if olen < 2 {
                    break;
                }
                if pos + olen > declared {
                    // Noted over the rest of the options except the two bytes read: a capture
                    // that ends before that throws.
                    if notes_throw && opts.len() + 2 < declared {
                        return OptionWalk::Cut;
                    }
                    break;
                }
                // The option's own bytes are cut off: its fields are read as far as they go, then
                // the dissector throws.
                let opt = opts.get(pos..).unwrap_or(&[]);
                let (threw, cut) = if kind == 5 {
                    let (noted, left) = sack_remainder(opt, olen);
                    if noted {
                        f.9.mark(HeaderPresence::MALFORMED);
                    }
                    let threw = sack_option(opt, olen, be32(d, 8).unwrap_or(0), &mut sack, f);
                    (threw, olen > opt.len() && !left)
                } else {
                    let fields = option_fields(kind, olen, opt, f.compat());
                    let missing = fields.into_iter().find(|&end| end > olen.min(opt.len()));
                    let threw = missing.is_some_and(|end| end > olen);
                    (threw, missing.is_some() && !threw)
                };
                // (in a header quoted in an ICMP error only the end of the capture stops it)
                if threw && (cut || !quoted) {
                    return if cut && 20 + pos + olen <= reported {
                        OptionWalk::Cut
                    } else {
                        OptionWalk::Malformed
                    };
                }
                if kind == 78 && olen == 16 {
                    // Riverbed's option throws, but only in the check that follows the options:
                    // the sequence analysis is still shown, the payload is only `data`.
                    if let Some(sg) = f.2.as_deref_mut() {
                        sg.late_throw = true;
                    }
                }
                match (kind, olen) {
                    (2, 4) => {
                        if let Some(val) = be16(opt, 2) {
                            f.set("tcp.options.mss_val", val);
                        }
                    }
                    (3, 3) => {
                        if let Some(val) = byte(opt, 2) {
                            f.set("tcp.options.wscale.shift", val);
                            if let Some(sg) = f.2.as_deref_mut() {
                                sg.wscale = Some(val.min(14));
                            }
                        }
                    }
                    (8, 10) => {
                        if let Some(val) = be32(opt, 2) {
                            f.set("tcp.options.timestamp.tsval", val);
                        }
                    }
                    _ => {}
                }
                if cut {
                    return OptionWalk::Cut;
                }
                pos += olen;
            }
        }
    }
    OptionWalk::Done
}
