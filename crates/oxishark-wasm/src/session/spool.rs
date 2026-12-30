//! The on-disk spool record layout, shared by the writer and incremental restore.
//! Keep byte decoding separate from session state and frame indexing.
use super::packet;
use oxishark_core::Frame;
use oxishark_core::capture::{PacketInterface, PacketMetadata};

/// Bytes of the record header the spooled stream puts before the captured bytes of each frame:
/// `ts_sec` (u64), `ts_nsec`, `orig_len`, `linktype`, `len` (u32 each), all little endian. The
/// header makes the stream self-describing, so a stored capture can be indexed again without the
/// original file ([`super::Session::restore`]).
pub(super) const SPOOL_HDR: usize = 24;
/// The spooled stream format, kept in the manifest of a stored capture (`web/store.js`).
pub(super) const SPOOL_FORMAT: u32 = 4;
// Format 4 stores numeric options after a tagged precision byte on timed packets.
pub(super) const WITH_OPTIONS: u8 = 0x10;
pub(super) const NO_TIME: u8 = 255;
// Format 3 uses spare length bits for common precisions. A zero tag
// means legacy storage, where only the manifest may know the digits.
pub(super) const MICRO: u32 = 1 << 29;
pub(super) const NANO: u32 = 1 << 30;
pub(super) const EXTRA_PRECISION: u32 = MICRO | NANO;
/// In format 2 the high bit of the bounded length marks two extra u32s
/// (section, interface) before the packet. Format 1 never set this bit.
const HAS_INTERFACE: u32 = 1 << 31;
/// A record longer than this is taken as a corrupt stream (a captured frame is far shorter).
const MAX_RECORD: usize = 1 << 28;

/// The record header of `fr`.
pub(super) fn spool_header(
    fr: &Frame<'_>,
    interface: PacketInterface,
    tag: u32,
) -> [u8; SPOOL_HDR] {
    let mut h = [0u8; SPOOL_HDR];
    let (a, rest) = h.split_at_mut(8);
    a.copy_from_slice(&fr.ts_sec.to_le_bytes());
    for (chunk, v) in rest.chunks_exact_mut(4).zip([
        fr.ts_nsec,
        fr.orig_len,
        fr.linktype,
        u32::try_from(fr.data.len()).unwrap_or(u32::MAX)
            | tag
            | if interface.section_number == 0 {
                0
            } else {
                HAS_INTERFACE
            },
    ]) {
        chunk.copy_from_slice(&v.to_le_bytes());
    }
    h
}

/// The little-endian u32 at `at`.
fn le32(b: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_le_bytes(b.get(at..end)?.try_into().ok()?))
}

/// A complete record borrows its captured bytes from the restore buffer.
pub(super) struct Record<'a> {
    pub(super) frame: Frame<'a>,
    pub(super) interface: PacketInterface,
    pub(super) precision: Option<u8>,
    pub(super) header: usize,
    pub(super) packet: PacketMetadata,
}

/// Decode exactly one record at the start of the buffer. A partial record
/// needs more bytes; invalid tags and oversized records are errors. The
/// caller owns the buffer and decides when to consume the decoded record.
#[inline]
pub(super) fn read(rest: &[u8], number: u64) -> Result<Option<Record<'_>>, String> {
    let (Some(sec_lo), Some(sec_hi), Some(nsec), Some(orig), Some(link), Some(len)) = (
        le32(rest, 0),
        le32(rest, 4),
        le32(rest, 8),
        le32(rest, 12),
        le32(rest, 16),
        le32(rest, 20),
    ) else {
        return Ok(None);
    };
    let (interface, header) = if len & HAS_INTERFACE == 0 {
        (PacketInterface::default(), SPOOL_HDR)
    } else {
        let (Some(section_number), Some(interface_id)) =
            (le32(rest, SPOOL_HDR), le32(rest, SPOOL_HDR + 4))
        else {
            return Ok(None);
        };
        (
            PacketInterface {
                section_number,
                interface_id,
            },
            SPOOL_HDR + 8,
        )
    };
    let mut packet = PacketMetadata::default();
    let (precision, header) = match len & EXTRA_PRECISION {
        MICRO => (Some(6), header),
        NANO => (Some(9), header),
        EXTRA_PRECISION => {
            let Some(&digits) = rest.get(header) else {
                return Ok(None);
            };
            if (WITH_OPTIONS..=WITH_OPTIONS + 9).contains(&digits) {
                let Some(&mask) = rest.get(header + 1) else {
                    return Ok(None);
                };
                if !(1..=15).contains(&mask) {
                    return Err("the stored capture has invalid packet options".to_owned());
                }
                let Some((meta, end)) = packet::read(rest, header + 1) else {
                    return Ok(None);
                };
                packet = meta;
                (Some(digits - WITH_OPTIONS), end)
            } else if digits <= 9 || digits == NO_TIME {
                (Some(digits), header + 1)
            } else {
                return Err("the stored capture has invalid timestamp precision".to_owned());
            }
        }
        _ => (None, header),
    };
    let len = (len & !(HAS_INTERFACE | EXTRA_PRECISION)) as usize;
    if len > MAX_RECORD {
        return Err("the stored capture is corrupt (record too long)".to_owned());
    }
    let Some(data) = rest.get(header..header + len) else {
        return Ok(None);
    };
    let fr = Frame {
        number,
        ts_sec: u64::from(sec_hi) << 32 | u64::from(sec_lo),
        ts_nsec: nsec,
        orig_len: orig,
        linktype: link,
        data,
    };
    Ok(Some(Record {
        frame: fr,
        interface,
        precision,
        header,
        packet,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixed little-endian header, three captured bytes from a 16-byte
    // wire record. The last word includes the captured length and tags.
    const HEADER: [u8; 24] = [
        8, 7, 6, 5, 4, 3, 2, 1, 0x15, 0xcd, 0x5b, 7, 16, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0,
    ];
    const DATA: [u8; 3] = [0x12, 0x34, 0x56];

    #[test]
    fn header_encoding_preserves_existing_layout() {
        let frame = Frame {
            number: 99,
            ts_sec: 0x0102_0304_0506_0708,
            ts_nsec: 123_456_789,
            orig_len: 16,
            linktype: 1,
            data: &DATA,
        };
        let mut want = HEADER;
        want[23] = 0x20;
        let encoded = spool_header(&frame, PacketInterface::default(), MICRO);
        assert_eq!(encoded, want);

        let interface = PacketInterface {
            section_number: 2,
            interface_id: 7,
        };
        want[23] = 0xe0;
        let encoded = spool_header(&frame, interface, EXTRA_PRECISION);
        assert_eq!(encoded, want);
        assert_eq!(SPOOL_FORMAT, 4);
    }

    #[test]
    fn complete_records_and_every_partial_prefix() {
        let interface = PacketInterface {
            section_number: 2,
            interface_id: 7,
        };
        let options = PacketMetadata {
            flags: Some(0x1234_5678),
            queue: Some(42),
            id: Some(0x1_0000_0000),
            drops: Some(u64::MAX),
        };
        let mut extended = vec![2, 0, 0, 0, 7, 0, 0, 0, 0x16, 15];
        extended.extend_from_slice(&[0x78, 0x56, 0x34, 0x12, 42, 0, 0, 0]);
        extended.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
        extended.extend_from_slice(&[255; 8]);
        let empty = PacketMetadata::default();
        for (tag, extra, precision, expected_interface, expected_packet) in [
            (0, &[][..], None, PacketInterface::default(), empty),
            (0x20, &[][..], Some(6), PacketInterface::default(), empty),
            (0x40, &[][..], Some(9), PacketInterface::default(), empty),
            (0x60, &[3][..], Some(3), PacketInterface::default(), empty),
            (
                0x60,
                &[255][..],
                Some(NO_TIME),
                PacketInterface::default(),
                empty,
            ),
            (0x80, &extended[..8], None, interface, empty),
            (0xe0, &extended[..], Some(6), interface, options),
        ] {
            let mut buf = HEADER.to_vec();
            buf[23] = tag;
            buf.extend_from_slice(extra);
            buf.extend_from_slice(&DATA);
            for n in 0..buf.len() {
                let partial = read(&buf[..n], 99).unwrap();
                assert!(partial.is_none(), "tag {tag:#x}, prefix {n}");
            }
            // Subsequent bytes must not become part of this packet.
            buf.extend_from_slice(&[0xff; 5]);
            let record = read(&buf, 99).unwrap().unwrap();
            assert_eq!(record.header, HEADER.len() + extra.len());
            assert_eq!(record.frame.number, 99);
            assert_eq!(record.frame.ts_sec, 0x0102_0304_0506_0708);
            assert_eq!(record.frame.ts_nsec, 123_456_789);
            assert_eq!(record.frame.orig_len, 16);
            assert_eq!(record.frame.linktype, 1);
            assert_eq!(record.frame.data, DATA);
            assert_eq!(record.frame.data.as_ptr(), buf[record.header..].as_ptr());
            assert_eq!(record.interface, expected_interface);
            assert_eq!(record.precision, precision);
            assert_eq!(record.packet, expected_packet);
        }
    }

    #[test]
    fn malformed_tags_and_oversize_are_errors_not_partial_records() {
        let mut buf = HEADER.to_vec();
        buf[23] = 0x60;
        for digits in [10, 26, 254] {
            buf.truncate(24);
            buf.push(digits);
            assert_eq!(
                read(&buf, 1).err().as_deref(),
                Some("the stored capture has invalid timestamp precision")
            );
        }
        buf.truncate(24);
        buf.push(0x16);
        assert!(read(&buf, 1).unwrap().is_none());
        for mask in [0, 16, 255] {
            buf.truncate(25);
            buf.push(mask);
            assert_eq!(
                read(&buf, 1).err().as_deref(),
                Some("the stored capture has invalid packet options")
            );
        }
        buf.truncate(24);
        buf[20..24].copy_from_slice(&0x1000_0001u32.to_le_bytes());
        assert_eq!(
            read(&buf, 1).err().as_deref(),
            Some("the stored capture is corrupt (record too long)")
        );
    }
}
