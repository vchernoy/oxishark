//! The data of `DNS` records whose fields are not shown. They are read all the same: a message that
//! ends inside them is malformed, or short when the capture ends there. What a record consists of is
//! in the RFCs; like the readers in [`crate::dns_rr`], these go through the message, and the data
//! length only counts where a part has no length of its own.

use crate::Compat;
use crate::dissect::{Fields, be16, be32, byte};
use crate::dns::owner;

/// The data of one record, read from its start. A read that leaves the message ends the dissection
/// (`None`).
struct Data<'a, 'f> {
    message: &'a [u8],
    start: usize,
    len: usize,
    pos: usize,
    fields: &'f mut Fields,
}

impl Data<'_, '_> {
    /// Goes on by `size` bytes.
    fn skip(&mut self, size: usize) -> Option<()> {
        self.fields.take(self.message, self.pos, size)?;
        self.pos += size;
        Some(())
    }

    /// Goes on by numbers of these sizes: the first one that is not there decides whether the
    /// message is short or malformed.
    fn numbers(&mut self, sizes: &[usize]) -> Option<()> {
        sizes.iter().try_for_each(|size| self.skip(*size))
    }

    /// Goes on by `size` bytes that are read one by one.
    fn bytes(&mut self, size: usize) -> Option<()> {
        (0..size).try_for_each(|_| self.skip(1))
    }

    fn byte(&mut self) -> Option<usize> {
        self.skip(1)?;
        byte(self.message, self.pos - 1).map(usize::from)
    }

    fn word(&mut self) -> Option<usize> {
        self.skip(2)?;
        be16(self.message, self.pos - 2).map(usize::from)
    }

    fn name(&mut self) -> Option<()> {
        let Some((_, end, _, _)) = owner(self.message, self.pos, self.fields) else {
            // (it runs to the end of what is there and wants one more byte)
            self.fields.take(self.message, self.message.len(), 1)?;
            return None;
        };
        self.pos = end;
        Some(())
    }

    /// A length byte and that many bytes.
    fn text(&mut self) -> Option<()> {
        let len = self.byte()?;
        self.skip(len)
    }

    /// Two length bytes and that many bytes.
    fn block(&mut self) -> Option<()> {
        let len = self.word()?;
        self.skip(len)
    }

    /// How much of the data is left; `None` when more than all of it was read.
    fn left(&self) -> Option<usize> {
        self.len.checked_sub(self.pos - self.start)
    }

    /// Whether the data goes on with one more part: a single byte is none.
    fn more(&self) -> bool {
        self.left().is_some_and(|left| left > 1)
    }

    /// The bytes that are left of the data. One byte too few (a length of -1) stands for the rest of
    /// the message, which cannot be empty, and fewer are an exception.
    fn rest(&mut self) -> Option<()> {
        if let Some(size) = self.left() {
            return self.skip(size);
        }
        if self.pos - self.start - self.len == 1 {
            return self.skip(1);
        }
        self.fields.exception(false);
        None
    }

    /// The type bit map of `CSYNC`. All of it has to be there before the first type is listed.
    fn types(&mut self) -> Option<()> {
        let Some(left) = self.left() else {
            self.fields.exception(false);
            return None;
        };
        self.fields.take(self.message, self.pos, left)?;
        let at = (self.start, self.pos, self.len);
        crate::dns_sec::type_bits(self.message, at, self.fields).then_some(())
    }

    /// The type bit map of `NXT` (RFC 2535), one bit for each type from 0 up. It does not end before
    /// the message when the data is shorter than what was read.
    fn old_types(&mut self) -> Option<()> {
        for group in 0usize.. {
            if self.left() == Some(0) {
                break;
            }
            let bits = self.byte()?;
            for bit in (0..8).filter(|bit| bits & 0x80 >> bit != 0) {
                self.fields.set("dns.resp.type", group * 8 + bit);
            }
        }
        Some(())
    }

    /// `IPSECKEY` (RFC 4025): the kind of the gateway says what it is.
    fn ipsec_key(&mut self) -> Option<()> {
        self.skip(1)?;
        let kind = self.byte()?;
        self.skip(1)?;
        match kind {
            1 => self.skip(4)?,
            2 => self.skip(16)?,
            3 => self.name()?,
            _ => {}
        }
        self.rest()
    }

    /// `HIP` (RFC 8005): an identity tag, a key and the names of servers.
    fn host_identity(&mut self) -> Option<()> {
        let tag = self.byte()?;
        self.skip(1)?;
        let key = self.word()?;
        self.skip(tag)?;
        self.skip(key)?;
        while self.more() {
            self.name()?;
        }
        Some(())
    }

    /// `A6` (RFC 2874): a prefix length, the other bits of the address and the name of the prefix.
    fn address_part(&mut self) -> Option<()> {
        let prefix = self.byte()?;
        let Some(bits) = 128usize.checked_sub(prefix) else {
            // From 4.4 on it is short instead when the capture cut the message, wherever that is.
            let cut = self.message.len() < self.fields.12;
            let old = matches!(self.fields.compat(), Compat::V40 | Compat::V42);
            self.fields.exception(cut && !old);
            return None;
        };
        self.bytes(bits.div_ceil(8))?;
        if prefix > 0 {
            self.name()?;
        }
        Some(())
    }

    /// `APL` (RFC 3123): address prefixes, one after the other.
    fn prefixes(&mut self) -> Option<()> {
        while self.more() {
            self.numbers(&[2, 1])?;
            let len = self.byte()? & 0x7f;
            self.skip(len)?;
        }
        Some(())
    }

    /// `LOC` (RFC 1876): only version 0 has a known form.
    fn location(&mut self) -> Option<()> {
        if self.byte()? != 0 {
            return self.rest();
        }
        self.numbers(&[1, 1, 1, 4, 4, 4])
    }

    /// The addresses of `WINS` servers and their number in front: as many as it says, or until the
    /// end of the data is met.
    fn servers(&mut self) -> Option<()> {
        self.skip(4)?;
        let mut count = be32(self.message, self.pos - 4)?;
        while count > 0 && self.left() != Some(0) {
            self.skip(4)?;
            count -= 1;
        }
        Some(())
    }

    fn read(&mut self, rtype: u16) -> Option<()> {
        match rtype {
            // MD, MF, NSAP-PTR
            3 | 4 | 23 => self.name(),
            // RP
            17 => self.name().and_then(|()| self.name()),
            // AFSDB, RT, KX, LP
            18 | 21 | 36 | 107 => self.skip(2).and_then(|()| self.name()),
            // X25
            19 => self.text(),
            // ISDN: the second text is optional
            20 => {
                self.text()?;
                if self.more() {
                    self.text()?;
                }
                Some(())
            }
            // NSAP, DHCID, OPENPGPKEY
            22 | 49 | 61 => self.rest(),
            // SIG
            24 => {
                self.numbers(&[2, 1, 1, 4, 4, 4, 2])?;
                self.name()?;
                self.rest()
            }
            // PX
            26 => {
                self.skip(2)?;
                self.name()?;
                self.name()
            }
            // GPOS
            27 => (0..3).try_for_each(|_| self.text()),
            29 => self.location(),
            // NXT
            30 => self.name().and_then(|()| self.old_types()),
            // CERT
            37 => self.numbers(&[2, 2, 1]).and_then(|()| self.rest()),
            38 => self.address_part(),
            42 => self.prefixes(),
            // SSHFP
            44 => self.numbers(&[1, 1]).and_then(|()| self.rest()),
            45 => self.ipsec_key(),
            // NSEC3PARAM
            51 => self.numbers(&[1, 1, 2]).and_then(|()| self.text()),
            // TLSA
            52 => self.numbers(&[1, 1, 1]).and_then(|()| self.rest()),
            55 => self.host_identity(),
            // CSYNC
            62 => self.numbers(&[4, 2]).and_then(|()| self.types()),
            // ZONEMD
            63 => self.numbers(&[4, 1, 1]).and_then(|()| self.rest()),
            // DSYNC
            66 => self.numbers(&[2, 1, 2]).and_then(|()| self.name()),
            // NID, L64
            104 | 106 => self.numbers(&[2, 8]),
            // L32
            105 => self.numbers(&[2, 4]),
            // EUI48
            108 => self.skip(6),
            // EUI64
            109 => self.skip(8),
            // TKEY
            249 => {
                self.name()?;
                self.numbers(&[4, 4, 2, 2])?;
                self.block()?;
                self.block()
            }
            // TSIG
            250 => {
                self.name()?;
                self.numbers(&[6, 2])?;
                self.block()?;
                self.numbers(&[2, 2])?;
                self.block()
            }
            // WINS, WINS-R
            65281 => self.numbers(&[4, 4, 4]).and_then(|()| self.servers()),
            65282 => self.numbers(&[4, 4, 4]).and_then(|()| self.name()),
            // KEY: its tag is made of all bytes
            25 => {
                self.numbers(&[2, 1, 1])?;
                self.bytes(self.left().unwrap_or_default())?;
                self.rest()
            }
            // DLV
            _ => self.numbers(&[2, 1, 1]).and_then(|()| self.rest()),
        }
    }
}

/// Reads the data of a record of type `rtype`, when it is one of these: `Some(false)` when the
/// dissection ends inside it.
pub(crate) fn rdata(
    message: &[u8],
    rtype: u16,
    (start, len): (usize, usize),
    fields: &mut Fields,
) -> Option<bool> {
    let known = matches!(
        rtype,
        3 | 4 | 17..=27 | 29 | 30 | 36..=38 | 42 | 44 | 45 | 49 | 51 | 52 | 55 | 61..=63
            | 104..=109 | 249 | 250 | 32769 | 65281 | 65282
    ) || rtype == 66 && matches!(fields.compat(), Compat::V46Early | Compat::V46);
    known.then(|| {
        let mut data = Data {
            message,
            start,
            len,
            pos: start,
            fields,
        };
        data.read(rtype).is_some()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dissect::Fields;

    /// Whether the dissection goes on behind data of `len` bytes, and its mark if it does not.
    fn read(rtype: u16, data: &[u8], len: usize, reported: usize) -> (Option<bool>, Fields) {
        let mut fields = Fields::default();
        fields.12 = reported;
        (rdata(data, rtype, (0, len), &mut fields), fields)
    }

    /// For each kind of layout one record that is all there. Any shorter message is malformed, and
    /// short when only the capture ends before it.
    #[test]
    fn a_record_ends_where_its_data_ends() {
        let records: [(u16, &[u8]); 9] = [
            (17, b"\x01a\0\x01b\0"),
            (20, b"\x0212\x013"),
            (27, b"\x011\x012\x013"),
            (42, b"\0\x01\x08\x01\x0a\0\x02\x10\x82\x20\x01"),
            (45, b"\x0a\x03\x02\x01g\0key"),
            (51, b"\x01\0\0\x0a\x02\xab\xcd"),
            (55, b"\x02\x02\0\x03hikey\x01s\0"),
            (250, b"\x01h\0\0\0\0\0\0\0\x01\x2c\0\x02ma\0\x07\0\0\0\0"),
            (65281, b"\0\0\0\0\0\0\0\x02\0\0\0\x03\0\0\0\x01\x0a\0\0\x01"),
        ];
        for (rtype, data) in records {
            let size = data.len();
            let (whole, fields) = read(rtype, data, size, size);
            assert_eq!((whole, fields.11.len()), (Some(true), 0), "{rtype}");
            for end in 0..size {
                let cut = data.get(..end).unwrap();
                for (reported, mark) in [(end, "_ws.malformed"), (size, "_ws.short")] {
                    let (read, fields) = read(rtype, cut, size, reported);
                    assert_eq!(read, Some(false), "{rtype} {end}");
                    assert_eq!(fields.11.last(), Some(&mark), "{rtype} {end}");
                }
            }
        }
        assert_eq!(read(1, b"\x0a\0\0\x01", 4, 4).0, None);
    }

    /// `A6`: a prefix has 128 bits at most, and the name of the prefix is there unless it is empty.
    #[test]
    fn an_address_part_follows_its_prefix_length() {
        let run = |data: &[u8], reported| {
            let (read, fields) = read(38, data, data.len(), reported);
            (read, fields.11.last().copied())
        };
        assert_eq!(run(&[0; 17], 17), (Some(true), None));
        assert_eq!(run(b"\x80\x01a\0", 4), (Some(true), None));
        assert_eq!(run(b"\x79\xff\x01a\0", 5), (Some(true), None));
        assert_eq!(run(b"\x81\x01a\0", 4), (Some(false), Some("_ws.malformed")));
        assert_eq!(run(b"\x81\x01a\0", 9), (Some(false), Some("_ws.short")));
    }

    #[test]
    fn the_old_type_bit_map_has_one_bit_for_each_type() {
        let (read, fields) = read(30, b"\0\x62\x01", 3, 3);
        assert_eq!(read, Some(true));
        let types: Vec<_> = fields.get_all("dns.resp.type").collect();
        assert_eq!(types, ["1", "2", "6", "15"]);
    }
}
