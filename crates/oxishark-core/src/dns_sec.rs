//! `DNS` resource record data of the `DNSSEC` types: `RRSIG`, `DNSKEY`, `DS`, `NSEC` and `NSEC3`.
//! Like the readers in [`crate::dns_rr`], these go through the message and not through the data
//! length of the record; only the byte strings at the end of a record (a signature, a key, a
//! digest, a type bit map) are sized by the data length.

use crate::Compat;
use crate::dissect::{Fields, be16, be32, byte, slice};
use crate::dns::owner;
use crate::dns_rr::hex;

/// A byte string field: an empty one reads `<MISSING>`.
fn bytes(raw: &[u8]) -> String {
    if raw.is_empty() {
        "<MISSING>".to_string()
    } else {
        hex(raw)
    }
}

/// The data of a record of type `rtype`, when this module reads it: `Some(false)` when the
/// dissection ends inside it.
pub(crate) fn rdata(
    d: &[u8],
    rtype: u16,
    (at, rdlen): (usize, usize),
    f: &mut Fields,
) -> Option<bool> {
    Some(match rtype {
        46 => rrsig(d, (at, rdlen), f),
        48 | 60 => dnskey(d, (at, rdlen), f),
        43 | 59 => ds(d, (at, rdlen), f),
        47 => nsec(d, (at, rdlen), f),
        50 => nsec3(d, (at, rdlen), f),
        _ => return None,
    })
}

/// The bytes at `pos` that fill what is left of the data after `used` bytes of it: nothing for
/// none left, the whole rest of the message for one byte too few (a length of -1), and an
/// exception, which ends the dissection, for any shorter data.
fn tail<'a>(
    d: &'a [u8],
    pos: usize,
    rdlen: usize,
    used: usize,
    f: &mut Fields,
) -> Option<&'a [u8]> {
    match rdlen.checked_sub(used) {
        Some(n) => f.take(d, pos, n),
        None if used - rdlen == 1 => f.take(d, pos, 1).and(d.get(pos..)),
        None => {
            f.exception(false);
            None
        }
    }
}

/// A time of the `RRSIG` record as the release shows it (UTC, whole seconds).
fn time(secs: u32, f: &Fields) -> String {
    // Days since 1970-01-01 to a civil date (proleptic Gregorian calendar).
    let days = i64::from(secs / 86400) + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let rest = secs % 86400;
    let (hour, minute, second) = (rest / 3600, rest % 3600 / 60, rest % 60);
    if matches!(f.compat(), Compat::V46 | Compat::V46Early) {
        return format!(
            "{year}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.000000000+0000"
        );
    }
    let names = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let name = usize::try_from(month - 1)
        .ok()
        .and_then(|i| names.get(i))
        .copied()
        .unwrap_or("");
    format!("{name} {day:2}, {year} {hour:02}:{minute:02}:{second:02}.000000000 UTC")
}

fn rrsig(d: &[u8], (at, rdlen): (usize, usize), f: &mut Fields) -> bool {
    let fixed = (|| {
        f.set("dns.rrsig.type_covered", be16(d, at)?);
        f.set("dns.rrsig.algorithm", byte(d, at + 2)?);
        f.set("dns.rrsig.labels", byte(d, at + 3)?);
        f.set("dns.rrsig.original_ttl", be32(d, at + 4)?);
        let expiration = time(be32(d, at + 8)?, f);
        f.set("dns.rrsig.signature_expiration", expiration);
        let inception = time(be32(d, at + 12)?, f);
        f.set("dns.rrsig.signature_inception", inception);
        f.set("dns.rrsig.key_tag", be16(d, at + 16)?);
        let (signer, after, _, _) = owner(d, at + 18, f)?;
        f.set("dns.rrsig.signers_name", signer);
        Some(after)
    })();
    let Some(after) = fixed else {
        return false;
    };
    let Some(signature) = tail(d, after, rdlen, after - at, f) else {
        return false;
    };
    // An empty byte string is no field at all.
    if !signature.is_empty() {
        f.set("dns.rrsig.signature", hex(signature));
    }
    true
}

/// The key tag of RFC 4034 appendix B over the data of a `DNSKEY` record.
fn key_tag(key: &[u8]) -> u16 {
    if byte(key, 3) == Some(1) {
        // RSA/MD5: the 16 bits before the last byte.
        return key
            .len()
            .checked_sub(3)
            .and_then(|i| be16(key, i))
            .unwrap_or_default();
    }
    let mut sum: u32 = 0;
    for (i, &b) in key.iter().enumerate() {
        sum = sum.wrapping_add(if i % 2 == 0 {
            u32::from(b) << 8
        } else {
            u32::from(b)
        });
    }
    sum = sum.wrapping_add(sum >> 16);
    u16::try_from(sum & 0xffff).unwrap_or(0)
}

fn dnskey(d: &[u8], (at, rdlen): (usize, usize), f: &mut Fields) -> bool {
    let Some(flags) = be16(d, at) else {
        return false;
    };
    f.set("dns.dnskey.flags", format!("0x{flags:04x}"));
    f.set(
        "dns.dnskey.flags.reserved",
        format!("0x{:04x}", (flags & 0xfe7e) >> 1),
    );
    let Some(protocol) = byte(d, at + 2) else {
        return false;
    };
    f.set("dns.dnskey.protocol", protocol);
    let Some(algorithm) = byte(d, at + 3) else {
        return false;
    };
    f.set("dns.dnskey.algorithm", algorithm);
    if rdlen < 4 {
        f.set("dns.key_id_buffer_too_short", 1);
    } else if let Some(data) = slice(d, at, rdlen) {
        f.set("dns.dnskey.key_id", key_tag(data));
    } else {
        return false;
    }
    let Some(key) = tail(d, at + 4, rdlen, 4, f) else {
        return false;
    };
    f.set("dns.dnskey.public_key", bytes(key));
    true
}

fn ds(d: &[u8], (at, rdlen): (usize, usize), f: &mut Fields) -> bool {
    let Some(tag) = be16(d, at) else {
        return false;
    };
    f.set("dns.ds.key_id", format!("0x{tag:04x}"));
    let Some(algorithm) = byte(d, at + 2) else {
        return false;
    };
    f.set("dns.ds.algorithm", algorithm);
    let Some(kind) = byte(d, at + 3) else {
        return false;
    };
    f.set("dns.ds.digest_type", kind);
    let Some(digest) = tail(d, at + 4, rdlen, 4, f) else {
        return false;
    };
    f.set("dns.ds.digest", bytes(digest));
    true
}

/// Where the type bit map of a record ends: the end of its data, or, for data shorter than what
/// was read before the bit map, nowhere (it runs until a read goes past the end of the message).
fn bitmap_end(at: usize, after: usize, rdlen: usize) -> usize {
    rdlen
        .checked_sub(after - at)
        .map_or(usize::MAX, |len| after + len)
}

/// A type bit map that has `end` as the end of the record data: each type it lists is one more
/// `dns.resp.type`. Behind a block that does not fit in the data the map has no end either: more
/// types are listed until a read leaves the message, which is malformed.
fn bitmap(d: &[u8], start: usize, mut end: usize, f: &mut Fields) -> bool {
    let mut pos = start;
    while pos < end {
        if f.tree_full() {
            f.exception(false);
            return false;
        }
        let (Some(window), Some(len)) = (byte(d, pos), byte(d, pos + 1)) else {
            return false;
        };
        let len = usize::from(len);
        // (byte by byte: the types in front of a missing byte are listed)
        let bits = d.get(pos + 2..).unwrap_or_default();
        let bits = bits.get(..len).unwrap_or(bits);
        for (i, &b) in bits.iter().enumerate() {
            for bit in 0..8 {
                if b & (0x80 >> bit) != 0 {
                    f.set("dns.resp.type", usize::from(window) * 256 + i * 8 + bit);
                }
            }
        }
        if bits.len() < len {
            return false;
        }
        pos += 2 + len;
        if pos > end {
            end = usize::MAX;
        }
    }
    true
}

/// The type bit map at `pos` of a record whose data of `len` bytes begins at `at`.
pub(crate) fn type_bits(d: &[u8], (at, pos, len): (usize, usize, usize), f: &mut Fields) -> bool {
    bitmap(d, pos, bitmap_end(at, pos, len), f)
}

fn nsec(d: &[u8], (at, rdlen): (usize, usize), f: &mut Fields) -> bool {
    let Some((next, after, _, _)) = owner(d, at, f) else {
        return false;
    };
    f.set("dns.nsec.next_domain_name", next);
    bitmap(d, after, bitmap_end(at, after, rdlen), f)
}

/// Base 32 with the extended hex alphabet and no padding. The last group of a hash that does not
/// fill one needs a byte after the hash in the message.
fn base32hex(hash: &[u8], more: bool) -> Option<String> {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    if hash.len() % 5 != 0 && !more {
        return None;
    }
    let mut out = String::new();
    for chunk in hash.chunks(5) {
        let mut buf = [0u8; 5];
        buf.iter_mut().zip(chunk).for_each(|(b, c)| *b = *c);
        let bits = buf.iter().fold(0u64, |v, &b| v << 8 | u64::from(b));
        let chars = (chunk.len() * 8).div_ceil(5);
        for i in 0..chars {
            let index = usize::try_from(bits >> (35 - 5 * i) & 31).unwrap_or(0);
            out.push(char::from(ALPHABET.get(index).copied().unwrap_or(b'0')));
        }
    }
    Some(out)
}

fn nsec3(d: &[u8], (at, rdlen): (usize, usize), f: &mut Fields) -> bool {
    let Some(algo) = byte(d, at) else {
        return false;
    };
    f.set("dns.nsec3.algo", algo);
    let Some(flags) = byte(d, at + 1) else {
        return false;
    };
    f.set("dns.nsec3.flags", flags);
    let Some(iterations) = be16(d, at + 2) else {
        return false;
    };
    f.set("dns.nsec3.iterations", iterations);
    let Some(salt_len) = byte(d, at + 4) else {
        return false;
    };
    f.set("dns.nsec3.salt_length", salt_len);
    let salt_len = usize::from(salt_len);
    let Some(salt) = f.take(d, at + 5, salt_len) else {
        return false;
    };
    f.set("dns.nsec3.salt_value", bytes(salt));
    let pos = at + 5 + salt_len;
    let Some(hash_len) = byte(d, pos).map(usize::from) else {
        return false;
    };
    f.set("dns.nsec3.hash_length", hash_len);
    let Some(hash) = f.take(d, pos + 1, hash_len) else {
        return false;
    };
    let after = pos + 1 + hash_len;
    let Some(text) = base32hex(hash, d.len() > after) else {
        return false;
    };
    if !text.is_empty() {
        f.set("dns.nsec3.hash_value", text);
    }
    bitmap(d, after, bitmap_end(at, after, rdlen), f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_use_the_extended_hex_alphabet() {
        // RFC 4648 section 10 test vectors, in lower case and without padding.
        assert_eq!(base32hex(b"foobar", true).as_deref(), Some("cpnmuoj1e8"));
        assert_eq!(base32hex(b"fooba", false).as_deref(), Some("cpnmuoj1"));
        assert_eq!(base32hex(b"foob", true).as_deref(), Some("cpnmuog"));
        assert_eq!(base32hex(b"foob", false), None);
    }

    #[test]
    fn key_tags_follow_rfc_4034() {
        // Flags 0x0101, protocol 3, algorithm 8 and a two-byte key.
        assert_eq!(key_tag(&[1, 1, 3, 8, 0xab, 0xcd]), 0x0101 + 0x0308 + 0xabcd);
    }
}
