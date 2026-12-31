//! How long an NTP message has to be. tshark reads control messages (mode 6, RFC 9327) and private
//! ones (mode 7) to their end; one that ends earlier is malformed, or short if the capture cut it.
//! All rules are observed: every length, operation and request code on 4.0.17 to 4.6.10.

use crate::dissect::{Compat, be16};

/// The bytes tshark needs of a message of `reported` bytes, of which `payload` was captured.
pub(crate) fn need(payload: &[u8], reported: usize, compat: Compat) -> usize {
    let ends: &[usize] = match payload.first().map(|b| b & 7) {
        Some(6) => &[2, 4, 8, 10, 12],
        Some(7) => return private(payload, reported),
        _ => &[1, 2, 3, 4, 8, 12, 16, 24, 32, 40, 48],
    };
    // A header that ends early is short or malformed by where the field ends that is cut (swept
    // over every length on 4.2.2, 4.4.7 and 4.6.4).
    if let Some(&end) = ends.iter().find(|&&end| end > payload.len()) {
        return end;
    }
    match payload {
        [flags, ..] if flags & 7 == 6 => control(payload, reported, compat),
        // A tail shorter than a key identifier is ignored.
        _ if reported >= 52 => reported,
        _ => 48,
    }
}

/// A control message with its whole header.
fn control(payload: &[u8], reported: usize, compat: Compat) -> usize {
    const HEADER: usize = 12;
    let there = payload.len();
    let number = |at| be16(payload, at).map_or(0, usize::from);
    let (association, mut count) = (number(6), number(10));
    let flags = payload.get(1).copied().unwrap_or(0);
    let (response, operation) = (flags & 0x80 != 0, flags & 0x1f);
    let need = match operation {
        // The status of all associations: pairs of two numbers. Up to 4.6.9 a count that is no
        // multiple of four runs past every end, and the count is used up afterwards.
        1 if association == 0 => {
            let end = HEADER + count / 4 * 4;
            let early = compat != Compat::V46;
            if there < end || early && count % 4 != 0 {
                return there - there % 2 + 2;
            }
            if early {
                count = 0;
            }
            end
        }
        1..=5 if !text_stops(payload.get(HEADER..).unwrap_or_default(), count) => there + 1,
        7..=12 => HEADER + count,
        _ => HEADER,
    };
    // An authenticator is looked for at the next multiple of eight, in requests and in the
    // responses that carry more than text.
    let end = HEADER + count;
    let aligned = end.next_multiple_of(8);
    let looks = !response || matches!(operation, 8..=12) && count > 0;
    if need > there || end > there || aligned >= reported || !looks {
        return need;
    }
    match reported - aligned {
        20 | 24 => reported,
        _ if compat == Compat::V44 => aligned,
        // (on 4.6 this is so in the protocol hierarchy; `-Y _ws.short` needs one byte less there)
        _ => aligned + 1,
    }
}

/// Where tshark is in the text of a control message, a list like `stratum=2, refid="GPS"`.
#[derive(Clone, Copy)]
enum Text {
    Start,
    /// The list ends at an item that begins with no name.
    Stop,
    Name,
    /// A name and white space.
    Spaced,
    /// More than one name.
    Names,
    /// After the equals sign of one name, and of several.
    Equals,
    EqualsNames,
    Value,
    /// Just after the opening quote.
    Open(u8),
    Quoted(u8),
    /// A backslash right after the opening quote, and the quote after that.
    Escape(u8),
    Escaped(u8),
    Closed,
    /// Skipped until the next comma; the last byte of the message is not read.
    Rest,
    /// The same, the last byte is read.
    RestAll,
}

/// Whether tshark is done with a text of `count` bytes before it runs out of `data`.
fn text_stops(data: &[u8], count: usize) -> bool {
    use Text::{
        Closed, Equals, EqualsNames, Escape, Escaped, Name, Names, Open, Quoted, Rest, RestAll,
        Spaced, Start, Stop, Value,
    };
    if data.len() >= count {
        return true;
    }
    let mut at = Start;
    for &b in data {
        let word = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_');
        let space = matches!(b, b' ' | b'\t' | b'\r' | b'\n');
        at = match at {
            Stop => return true,
            Open(q) | Quoted(q) | Escaped(q) if b == q => Closed,
            Escape(q) if b == q => Escaped(q),
            Open(q) if b == b'\\' => Escape(q),
            Open(_) | Escaped(_) if space => at,
            Open(q) | Quoted(q) | Escape(q) => Quoted(q),
            Start if word => Name,
            Start if space => Start,
            Start => Stop,
            _ if b == b',' => Start,
            Rest | RestAll => at,
            Name if word => Name,
            Name | Spaced if space => Spaced,
            Names if word || space => Names,
            Spaced | Closed if word => Names,
            Name | Spaced if b == b'=' => Equals,
            Names if b == b'=' => EqualsNames,
            Equals | EqualsNames if word => Value,
            Equals | EqualsNames | Closed if space => at,
            Equals if matches!(b, b'"' | b'\'') => Open(b),
            EqualsNames if matches!(b, b'"' | b'\'') => RestAll,
            Value if word || b == b' ' => Value,
            Value if space => Closed,
            _ => Rest,
        };
    }
    matches!(at, Stop) || matches!(at, Rest) && data.len() + 1 == count
}

/// A private message (ntpdc). Of one that is cut on the wire and in the capture too, only the
/// authenticator tells malformed from short exactly.
fn private(payload: &[u8], reported: usize) -> usize {
    const HEADER: usize = 8;
    /// The implementation whose items tshark knows (XNTPD).
    const XNTPD: u8 = 3;
    let there = payload.len();
    // (inside a message that is long enough on the wire, the next byte is missing in the capture)
    let &[flags, authentication, implementation, code, ..] = payload else {
        return there + 1;
    };
    let known = implementation == XNTPD;
    if known && there < HEADER {
        return there + 1;
    }
    let response = flags & 0x80 != 0;
    if known {
        // (the upper four bits are the error code and reserved)
        let number = |at| be16(payload, at).map_or(0, |n| usize::from(n & 0xfff));
        let (items, distance) = (number(4), number(6));
        for start in (0..items).map(|i| HEADER + i * distance) {
            let item = payload.get(start..).unwrap_or_default();
            if item.len() < distance {
                return start + distance;
            }
            // (the size of this item says how many numbers follow its first 20 bytes; a smaller one
            // means numbers without end)
            if code == 7 && distance < 19 && item.len() >= 20 {
                return reported + 1;
            }
            if item.len() < item_size(code, response, item, distance) {
                return there + 1;
            }
        }
    }
    if authentication & 0x80 != 0 && !response {
        // The time and the number of the key have their place after the longest request, the digest
        // takes the rest.
        return match there {
            0..184 => 184,
            184..192 => 192,
            _ => reported.max(196),
        };
    }
    4
}

/// The bytes tshark reads of an item of a private message.
fn item_size(code: u8, response: bool, item: &[u8], distance: usize) -> usize {
    // (these have more if the item is about IPv6)
    let v6 = |at: usize| item.get(at..at + 4).is_some_and(|f| f != [0; 4]);
    match code {
        2 if response => 189,
        3 if response => 119,
        36 if response => 52,
        39 if response => 332,
        7 if distance < 19 => 20,
        7 if distance == 19 => 21,
        20 if v6(24) => 48,
        42 if v6(32) => 72,
        0 | 2 | 3 | 20 => 32,
        1 => 72,
        4 => 80,
        5 => 52,
        6 | 42 => 40,
        8 | 11 | 22 => 24,
        9 => 16,
        10 => 168,
        12 | 13 | 21 | 32 | 33 | 36 | 39 => 4,
        16 => 56,
        17..=19 => 50,
        26 | 27 => 8,
        28 => 36,
        29 => 64,
        30 | 31 => 48,
        34 | 38 => 60,
        37 => 20,
        44 | 45 => 136,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::{need, text_stops};
    use crate::dissect::Compat;

    fn control(operation: u8, association: u8, count: u8, data: &[u8]) -> Vec<u8> {
        let header = [0x16, operation, 0, 1, 0, 0, 0, association, 0, 0, 0, count];
        [&header, data].concat()
    }

    fn private(code: u8, items: u8, distance: u8, data: &[u8]) -> Vec<u8> {
        [&[0x17, 0, 3, code, 0, items, 0, distance], data].concat()
    }

    /// Whether a message that is not cut is long enough.
    fn whole(message: &[u8], compat: Compat) -> bool {
        need(message, message.len(), compat) <= message.len()
    }

    // Every expectation below was read from tshark 4.0.17, 4.2.2, 4.4.19 and 4.6.10 (see
    // `lengths` in tools/oracle/ntp.py).
    #[test]
    fn control_messages_need_what_they_count() {
        for compat in [Compat::V40, Compat::V42, Compat::V44, Compat::V46] {
            assert!(whole(&control(0, 0, 9, b""), compat));
            assert!(whole(&control(8, 0, 4, b"abcd"), compat));
            assert!(!whole(&control(8, 0, 4, b"abc"), compat));
            assert!(whole(&control(2, 0, 9, b"stratum=2"), compat));
            assert!(!whole(&control(2, 0, 9, b"stratum="), compat));
            // Without an association the first operation is a list of pairs, else a text.
            assert!(!whole(&control(1, 0, 8, b"\0\x01\0\x02\0\x03\0"), compat));
            assert!(whole(&control(1, 1, 8, b"\0\x01\0"), compat));
            let odd = control(1, 0, 6, b"\0\x01\0\x02\0\x03");
            assert_eq!(whole(&odd, compat), compat == Compat::V46);
        }
    }

    #[test]
    fn texts_stop_at_an_item_without_a_name() {
        // (the text there is, how many bytes are missing, whether tshark gets by)
        for (text, missing, stops) in [
            (&b""[..], 0, true),
            (b"", 1, false),
            (b"a=1, ", 9, false),
            (b"a=1, =", 9, true),
            (b"a=1,,", 9, true),
            (b"a=\"x, =", 9, false),
            (b"a=\"x\", =", 9, true),
            (b"a='x\", =", 9, false),
            (b"a=\"\\\", =", 9, true),
            (b"a=1:", 1, true),
            (b"a=1:", 2, false),
            (b"a b=\"x", 1, false),
            (b"a b=\"x, =", 9, true),
            (b"\xff\xfe", 9, true),
        ] {
            assert_eq!(
                text_stops(text, text.len() + missing),
                stops,
                "{text:?} {missing}"
            );
        }
    }

    #[test]
    fn private_messages_need_their_items() {
        let least = |code, items, distance| {
            (0..700).find(|&n| whole(&private(code, items, distance, &vec![0; n]), Compat::V46))
        };
        assert_eq!(least(42, 1, 72), Some(72));
        assert_eq!(least(42, 1, 0), Some(40));
        assert_eq!(least(42, 3, 72), Some(216));
        assert_eq!(least(1, 2, 8), Some(80));
        assert_eq!(least(14, 4, 0), Some(0));
        // The sizes of this one follow from the message; too small a size never ends.
        assert_eq!(least(7, 1, 18), None);
        assert_eq!(least(7, 1, 19), Some(21));
        assert_eq!(least(7, 1, 100), Some(100));
        // An item about IPv6 is longer.
        let mut monitor = [0; 72];
        monitor[35] = 1;
        assert!(!whole(&private(42, 1, 0, &monitor[..71]), Compat::V46));
        assert!(whole(&private(42, 1, 0, &monitor), Compat::V46));
        // A request with an authenticator is as long as the longest one.
        let mut request = private(0, 0, 0, &[0; 188]);
        request[1] = 0x80;
        assert!(whole(&request, Compat::V46));
        assert!(!whole(&request[..195], Compat::V46));
        request[0] |= 0x80;
        assert!(whole(&request[..8], Compat::V46));
        // Other implementations have no items here.
        assert!(whole(&[0x17, 0, 2, 42, 0, 1, 0, 72], Compat::V46));
    }

    #[test]
    fn a_capture_that_ends_early_is_short() {
        let full = private(42, 5, 72, &[0; 360]);
        for cut in 1..full.len() {
            let need = need(&full[..cut], full.len(), Compat::V46);
            assert!(need > cut && need <= full.len(), "{cut}: {need}");
        }
        let text = control(2, 0, 60, &b"version=\"ntpd 4.2.8\", ".repeat(3));
        for cut in 1..72 {
            let need = need(&text[..cut], text.len(), Compat::V46);
            assert!(need > cut && need <= text.len(), "{cut}: {need}");
        }
    }
}
