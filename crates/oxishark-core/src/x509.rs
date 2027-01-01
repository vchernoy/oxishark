//! X.509 certificates (RFC 5280) in the TLS Certificate message, as the fields of tshark's
//! certificate tree (issue #733).
//!
//! The order and the values come from the PDML and `-T fields` output of tshark 4.2.2, 4.4.7 and
//! 4.6.4 on generated certificates (`docs/tshark-behaviour.md`, "X.509 certificates"). Every
//! element is a slice of the one around it, so the work is linear in the size of the certificate
//! (each byte is looked at a fixed number of times) and nothing recurses. What does not decode
//! is left out: tshark's `ber.error.*` items are not modelled.

use crate::dissect::Compat;
use crate::tls::{Sink, bytes, utc};
use std::cell::Cell;
use std::fmt::Write as _;

const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const ENUMERATED: u8 = 0x0a;
const UTF8: u8 = 0x0c;
const PRINTABLE: u8 = 0x13;
const TELETEX: u8 = 0x14;
const IA5: u8 = 0x16;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const VISIBLE: u8 = 0x1a;
const UNIVERSAL: u8 = 0x1c;
const BMP: u8 = 0x1e;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;

const RSA: &str = "1.2.840.113549.1.1.1";

/// The flags of a key usage extension, first bit first.
const KEY_USAGE: [&str; 9] = [
    "x509ce.KeyUsage.digitalSignature",
    "x509ce.KeyUsage.contentCommitment",
    "x509ce.KeyUsage.keyEncipherment",
    "x509ce.KeyUsage.dataEncipherment",
    "x509ce.KeyUsage.keyAgreement",
    "x509ce.KeyUsage.keyCertSign",
    "x509ce.KeyUsage.cRLSign",
    "x509ce.KeyUsage.encipherOnly",
    "x509ce.KeyUsage.decipherOnly",
];
const REASONS: [&str; 9] = [
    "x509ce.ReasonFlags.unused",
    "x509ce.ReasonFlags.keyCompromise",
    "x509ce.ReasonFlags.cACompromise",
    "x509ce.ReasonFlags.affiliationChanged",
    "x509ce.ReasonFlags.superseded",
    "x509ce.ReasonFlags.cessationOfOperation",
    "x509ce.ReasonFlags.certificateHold",
    "x509ce.ReasonFlags.privilegeWithdrawn",
    "x509ce.ReasonFlags.aACompromise",
];
const NETSCAPE_TYPES: [&str; 8] = [
    "ns.cert.exts.CertType.ssl.client",
    "ns.cert.exts.CertType.ssl.server",
    "ns.cert.exts.CertType.smime",
    "ns.cert.exts.CertType.object.signing",
    "ns.cert.exts.CertType.reserved.for.future.use",
    "ns.cert.exts.CertType.ssl.ca",
    "ns.cert.exts.CertType.smime.ca",
    "ns.cert.exts.CertType.object.signing.ca",
];

/// Whether the certificate tree makes this field.
pub(crate) fn is_field(name: &str) -> bool {
    match name.as_bytes().first() {
        Some(b'x') => ["x509af.", "x509ce.", "x509if.", "x509sat."]
            .iter()
            .any(|p| name.starts_with(p)),
        Some(b'p') => name.starts_with("pkcs1.") || name.starts_with("pkix"),
        Some(b'o') => name.starts_with("ocsp."),
        Some(b'n') => name.starts_with("ns_cert_exts.") || name.starts_with("ns.cert.exts."),
        Some(b'b') => name.starts_with("ber."),
        _ => false,
    }
}

/// Why the reading of a structure ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stop {
    /// Another element is there, or none.
    Other,
    /// The data ended inside an element: tshark gives up on the whole segment.
    Cut,
}

type Read<T> = Result<T, Stop>;

/// What a part of the certificate that stopped means for the parts behind it: only a [`Stop::Cut`]
/// ends them too.
fn part(result: Read<()>) -> Read<()> {
    match result {
        Err(Stop::Cut) => result,
        _ => Ok(()),
    }
}

/// How far an element may go past the end of the one around it. tshark reads it wherever it ends;
/// the limit keeps the work on a hostile certificate linear.
const OVERLAP: usize = 32;

/// The first byte of the tag of the element at `at`, where its contents start, and their length,
/// which is `None` when it is indefinite.
fn header(data: &[u8], mut at: usize) -> Read<(u8, usize, Option<usize>)> {
    let mut next = || {
        let byte = data.get(at).copied().ok_or(Stop::Cut);
        at += 1;
        byte
    };
    let tag = next()?;
    if tag & 0x1f == 0x1f {
        while next()? & 0x80 != 0 {}
    }
    let len = match next()? {
        0x80 if tag & 0x20 != 0 => None,
        0x80 => return Err(Stop::Cut),
        long @ 0x81.. => {
            let mut len = 0usize;
            for _ in 0..long & 0x7f {
                let digit = usize::from(next()?);
                len = len.checked_mul(256).ok_or(Stop::Cut)? + digit;
            }
            Some(len)
        }
        short => Some(usize::from(short)),
    };
    Ok((tag, at, len))
}

#[cfg(test)]
thread_local! {
    /// The elements looked at, for the tests that bound the work.
    pub(crate) static STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// One element in the data.
struct Element {
    tag: u8,
    body: (usize, usize),
    /// Where the next one starts.
    next: usize,
}

impl Element {
    /// The element at `at`, which has to end before `limit`. One of indefinite length ends with two
    /// zero bytes behind its elements.
    fn at(data: &[u8], at: usize, limit: usize) -> Read<Self> {
        #[cfg(test)]
        STEPS.with(|n| n.set(n.get() + 1));
        let (tag, start, len) = header(data, at)?;
        let within = |start: usize, len: usize| {
            start
                .checked_add(len)
                .filter(|&end| end <= limit)
                .ok_or(Stop::Cut)
        };
        if let Some(len) = len {
            let end = within(start, len)?;
            return Ok(Self {
                tag,
                body: (start, end),
                next: end,
            });
        }
        let (mut at, mut open) = (start, 1usize);
        loop {
            let past = within(at, 2)?;
            if data.get(at..past) == Some(&[0, 0]) {
                open -= 1;
                if open == 0 {
                    return Ok(Self {
                        tag,
                        body: (start, at),
                        next: past,
                    });
                }
                at = past;
                continue;
            }
            #[cfg(test)]
            STEPS.with(|n| n.set(n.get() + 1));
            let (_, start, len) = header(data, at)?;
            open += usize::from(len.is_none());
            at = within(start, len.unwrap_or(0))?;
        }
    }
}

/// The elements in a part of the data.
#[derive(Clone, Copy)]
pub(crate) struct Der<'d> {
    data: &'d [u8],
    at: usize,
    end: usize,
    /// Learns how far into the data its elements go.
    reach: Option<&'d Cell<usize>>,
}

impl<'d> Der<'d> {
    fn new(data: &'d [u8]) -> Self {
        Self {
            data,
            at: 0,
            end: data.len(),
            reach: None,
        }
    }

    pub(crate) fn watched<'w>(self, reach: &'w Cell<usize>) -> Der<'w>
    where
        'd: 'w,
    {
        Der {
            reach: Some(reach),
            ..self
        }
    }

    /// Whether so much of the data ends before this part does.
    pub(crate) fn holds(self, reach: usize) -> bool {
        reach <= self.end
    }

    /// The element at `at`, whatever it is; nothing if the data ends in it. It belongs to an entry
    /// of a list that ends at `end`. `over` is how many bytes elements may still take behind the
    /// ends of their entries: they are the bytes of the entries that follow, so a list of such
    /// elements would take time and room by the square of its size. Without any left the element
    /// ends with its entry, and the result says that it is not whole.
    pub(crate) fn element(
        data: &'d [u8],
        at: usize,
        end: usize,
        over: &mut usize,
    ) -> Option<(Self, bool)> {
        let limit = data.len().min(end.saturating_add(*over));
        let one = |end| Self {
            data,
            at,
            end,
            reach: None,
        };
        if let Ok(element) = Element::at(data, at, limit) {
            *over -= element.next.saturating_sub(end);
            return Some((one(element.next), true));
        }
        // (the end of one of indefinite length is not looked for any further)
        let there = match header(data, at) {
            Ok((_, body, Some(len))) => body.checked_add(len).is_some_and(|e| e <= data.len()),
            Ok((_, _, None)) => limit < data.len(),
            Err(_) => false,
        };
        if there {
            *over = 0;
        }
        there.then(|| (one(end), false))
    }

    pub(crate) fn bytes(self) -> &'d [u8] {
        self.data.get(self.at..self.end).unwrap_or_default()
    }

    fn is_empty(self) -> bool {
        self.at >= self.end
    }

    /// The tag of the next element.
    fn tag(self) -> Option<u8> {
        self.data.get(self.at).copied().filter(|_| !self.is_empty())
    }

    /// Takes the next element off: its tag (the first byte of a longer one) and its contents.
    fn take(&mut self) -> Read<(u8, Self)> {
        if self.is_empty() {
            return Err(Stop::Other);
        }
        let limit = self.data.len().min(self.end + OVERLAP);
        let element = Element::at(self.data, self.at, limit);
        if let Some(reach) = self.reach {
            // (one that does not end may have been looked for up to the limit)
            let to = element.as_ref().map_or(limit, |e| e.next);
            reach.set(reach.get().max(to));
        }
        let element = element?;
        self.at = element.next;
        let (at, end) = element.body;
        Ok((element.tag, Self { at, end, ..*self }))
    }

    /// The contents of an element that need not be there: nothing, and the cursor stays, if the
    /// next one has another tag.
    fn maybe(&mut self, tag: u8) -> Read<Option<Self>> {
        if self.tag() != Some(tag) {
            return Ok(None);
        }
        self.take().map(|(_, body)| Some(body))
    }

    /// The contents of the next element, which has to have this tag.
    fn want(&mut self, tag: u8) -> Read<Self> {
        if let Some(body) = self.maybe(tag)? {
            return Ok(body);
        }
        // (the data can also end inside the other element)
        let mut other = *self;
        other.take().and(Err(Stop::Other))
    }

    /// The contents of the next element of a structure if it has this tag. Another one is skipped.
    fn field(&mut self, tag: u8) -> Read<Option<Self>> {
        let (got, body) = self.take()?;
        Ok((got == tag).then_some(body))
    }

    /// How many elements there are.
    fn count(mut self) -> Read<usize> {
        let mut n = 0;
        loop {
            match self.take() {
                Ok(_) => n += 1,
                Err(Stop::Other) => return Ok(n),
                Err(stop) => return Err(stop),
            }
        }
    }

    /// The elements with this tag, up to the first other one.
    fn all(mut self, tag: u8) -> impl Iterator<Item = Self> {
        std::iter::from_fn(move || self.want(tag).ok())
    }
}

/// An object identifier in dotted form, or nothing if a number in it is too long.
fn oid(d: &[u8]) -> String {
    let mut out = String::new();
    let mut value = 0u64;
    for &b in d {
        if value >> 57 != 0 {
            return String::new();
        }
        value = value << 7 | u64::from(b & 0x7f);
        if b & 0x80 != 0 {
            continue;
        }
        if out.is_empty() {
            let first = (value / 40).min(2);
            let _ = write!(out, "{first}.{}", value - first * 40);
        } else {
            let _ = write!(out, ".{value}");
        }
        value = 0;
    }
    if out.is_empty() { "0".to_string() } else { out }
}

/// An integer of up to eight bytes.
fn integer(d: &[u8]) -> Option<i64> {
    let start = if *d.first()? & 0x80 == 0 { 0 } else { -1 };
    let d = if d.len() == 9 {
        d.strip_prefix(&[0])?
    } else {
        d
    };
    (d.len() <= 8).then(|| d.iter().fold(start, |v, &b| v << 8 | i64::from(b)))
}

/// Text of single bytes: those above ASCII are replaced, and it ends at the first zero.
fn ascii(d: &[u8]) -> String {
    d.iter()
        .take_while(|&&b| b != 0)
        .map(|&b| {
            if b < 0x80 {
                char::from(b)
            } else {
                char::REPLACEMENT_CHARACTER
            }
        })
        .collect()
}

fn utf8(d: &[u8]) -> String {
    let d = d.split(|&b| b == 0).next().unwrap_or_default();
    String::from_utf8_lossy(d).into_owned()
}

/// Text of `N` bytes a character, up to the first zero; what is no character, and a cut one at
/// the end, are replaced.
fn wide<const N: usize>(d: &[u8]) -> String {
    let chars = d.chunks(N).map(|c| {
        if c.len() < N {
            return char::REPLACEMENT_CHARACTER;
        }
        let code = c.iter().fold(0u32, |v, &b| v << 8 | u32::from(b));
        char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER)
    });
    chars.take_while(|&c| c != '\0').collect()
}

/// The upper half of ITU-T T.61 from 0xa0 on, accents excepted; `\u{fffd}` for unused positions.
const T61: &str = concat!(
    "\u{a0}\u{a1}\u{a2}\u{a3}$\u{a5}#\u{a7}\u{a4}\u{fffd}\u{fffd}\u{ab}\u{fffd}\u{fffd}\u{fffd}\u{fffd}",
    "\u{b0}\u{b1}\u{b2}\u{b3}\u{d7}\u{b5}\u{b6}\u{b7}\u{f7}\u{fffd}\u{fffd}\u{bb}\u{bc}\u{bd}\u{be}\u{bf}",
    "\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}",
    "\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}",
    "\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}",
    "\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}\u{fffd}",
    "\u{2126}\u{c6}\u{d0}\u{aa}\u{126}\u{fffd}\u{132}\u{13f}\u{141}\u{d8}\u{152}\u{ba}\u{de}\u{166}\u{14a}\u{149}",
    "\u{138}\u{e6}\u{111}\u{f0}\u{127}\u{131}\u{133}\u{140}\u{142}\u{f8}\u{153}\u{df}\u{fe}\u{167}\u{14b}\u{fffd}",
);

/// The accents of T.61, which stand before their letter: the byte, the combining character, and the
/// letters that have a character of their own with it.
const ACCENTS: [(u8, char, &str); 14] = [
    (0xc1, '\u{300}', "AÀEÈIÌNǸOÒUÙWẀYỲaàeèiìnǹoòuùwẁyỳ"),
    (
        0xc2,
        '\u{301}',
        "AÁCĆEÉGǴIÍKḰLĹMḾNŃOÓPṔRŔSŚUÚWẂYÝZŹaácćeégǵiíkḱlĺmḿnńoópṕrŕsśuúwẃyýzź",
    ),
    (
        0xc3,
        '\u{302}',
        "AÂCĈEÊGĜHĤIÎJĴOÔSŜUÛWŴYŶZẐaâcĉeêgĝhĥiîjĵoôsŝuûwŵyŷzẑ",
    ),
    (0xc4, '\u{303}', "AÃEẼIĨNÑOÕUŨVṼYỸaãeẽiĩnñoõuũvṽyỹ"),
    (0xc5, '\u{304}', "AĀEĒGḠIĪOŌUŪYȲaāeēgḡiīoōuūyȳ"),
    (0xc6, '\u{306}', "AĂEĔGĞIĬOŎUŬaăeĕgğiĭoŏuŭ"),
    (
        0xc7,
        '\u{307}',
        "AȦBḂCĊDḊEĖFḞGĠHḢIİMṀNṄOȮPṖRṘSṠTṪWẆXẊYẎZŻaȧbḃcċdḋeėfḟgġhḣmṁnṅoȯpṗrṙsṡtṫwẇxẋyẏzż",
    ),
    (0xc8, '\u{308}', "AÄEËHḦIÏOÖUÜWẄXẌYŸaäeëhḧiïoötẗuüwẅxẍyÿ"),
    (0xca, '\u{30a}', "AÅUŮaåuůwẘyẙ"),
    (
        0xcb,
        '\u{327}',
        "CÇDḐEȨGĢHḨKĶLĻNŅRŖSŞTŢcçdḑeȩgģhḩkķlļnņrŗsştţ",
    ),
    (0xcd, '\u{30b}', "OŐUŰoőuű"),
    (0xce, '\u{328}', "AĄEĘIĮOǪUŲaąeęiįoǫuų"),
    (
        0xcf,
        '\u{30c}',
        "AǍCČDĎEĚGǦHȞIǏKǨLĽNŇOǑRŘSŠTŤUǓZŽaǎcčdďeěgǧhȟiǐjǰkǩlľnňoǒrřsštťuǔzž",
    ),
    (0xcc, '\u{332}', ""),
];

/// Text in ITU-T T.61 (a `TeletexString`).
fn teletex(d: &[u8]) -> String {
    let mut out = String::new();
    let mut d = d.iter();
    while let Some(&b) = d.next() {
        if let Some((_, accent, letters)) = ACCENTS.iter().find(|a| a.0 == b) {
            let base = d.next().map(|&b| char::from(b));
            let mut pairs = letters.chars();
            let composed = std::iter::from_fn(|| Some((pairs.next()?, pairs.next()?)))
                .find(|&(from, _)| Some(from) == base);
            match composed {
                Some((_, letter)) => out.push(letter),
                None if base == Some(' ') && *accent == '\u{301}' => out.push('\u{b4}'),
                None => {
                    out.extend(base);
                    out.push(*accent);
                }
            }
            continue;
        }
        out.push(match b {
            0 | b'#' | b'$' | b'\\' | b'^' | b'`' | b'{' | b'}' | b'~' => {
                char::REPLACEMENT_CHARACTER
            }
            0xa0.. => T61
                .chars()
                .nth(usize::from(b - 0xa0))
                .unwrap_or(char::REPLACEMENT_CHARACTER),
            _ => char::from(b),
        });
    }
    out
}

/// The decimal number of `n` digits at the start of `d`, which is taken off.
fn digits(d: &mut &[u8], n: usize) -> Option<i64> {
    let (number, rest) = d.split_at_checked(n)?;
    let value = number.iter().try_fold(0, |v, b| {
        b.is_ascii_digit().then(|| v * 10 + i64::from(b - b'0'))
    })?;
    *d = rest;
    Some(value)
}

/// A `UTCTime` (`YYMMDDhhmm[ss]` and `Z` or an offset): `2026-01-31 23:59:59 (UTC)`.
fn utc_time(d: &[u8]) -> Option<String> {
    let mut rest = d;
    let year = digits(&mut rest, 2)?;
    let year = year + if year < 50 { 2000 } else { 1900 };
    let (month, day) = (digits(&mut rest, 2)?, digits(&mut rest, 2)?);
    let (hour, minute) = (digits(&mut rest, 2)?, digits(&mut rest, 2)?);
    let mut out = format!("{year}-{month:02}-{day:02} {hour:02}:{minute:02}");
    if let Some(second) = digits(&mut rest, 2) {
        let _ = write!(out, ":{second:02}");
    }
    match rest.split_first() {
        Some((b'Z', [])) => out.push_str(" (UTC)"),
        Some((sign @ (b'+' | b'-'), offset)) if offset.len() == 4 => {
            let offset = std::str::from_utf8(offset).ok()?;
            let _ = write!(out, " (UTC{}{offset})", char::from(*sign));
        }
        _ => return None,
    }
    Some(out)
}

/// Days from 1970-01-01 to a date of the Gregorian calendar.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let (y, m) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let of_era = y.rem_euclid(400);
    y.div_euclid(400) * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + (153 * m + 2) / 5 + day
        - 1
        - 719_468
}

/// A `GeneralizedTime` as an absolute time.
fn generalized_time(d: &[u8], iso: bool) -> Option<String> {
    let mut rest = d;
    let year = digits(&mut rest, 4)?;
    let (month, day) = (digits(&mut rest, 2)?, digits(&mut rest, 2)?);
    let (hour, minute) = (digits(&mut rest, 2)?, digits(&mut rest, 2)?);
    let second = digits(&mut rest, 2).unwrap_or_default();
    if !(1..=12).contains(&month) || day > 31 || hour > 23 || minute > 59 {
        return None;
    }
    let mut nanos = 0u32;
    if let Some((b'.' | b',', fraction)) = rest.split_first() {
        let n = fraction.iter().take_while(|b| b.is_ascii_digit()).count();
        for i in 0..9 {
            let digit = fraction.get(i).filter(|_| i < n).map_or(0, |b| b - b'0');
            nanos = nanos * 10 + u32::from(digit);
        }
        rest = fraction.get(n..)?;
    }
    let offset = match rest.split_first() {
        None | Some((b'Z', [])) => 0,
        Some((sign @ (b'+' | b'-'), mut offset)) => {
            let seconds = digits(&mut offset, 2)? * 3600 + digits(&mut offset, 2)? * 60;
            if *sign == b'+' { seconds } else { -seconds }
        }
        _ => return None,
    };
    let secs = days(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second - offset;
    Some(utc(secs, nanos, iso))
}

/// How the value of a name attribute is written.
enum Attribute {
    Directory,
    /// A string of one type: its tag and its field.
    Text(u8, &'static str),
    Unique,
    Unknown,
}

fn attribute(oid: &str, compat: Compat) -> Attribute {
    match oid {
        "2.5.4.5" | "2.5.4.46" | "1.3.6.1.5.5.7.9.3" | "1.3.6.1.5.5.7.9.4"
        | "1.3.6.1.5.5.7.9.5" => Attribute::Text(PRINTABLE, "x509sat.PrintableString"),
        "2.5.4.6" | "1.3.6.1.4.1.311.60.2.1.3" => Attribute::Text(PRINTABLE, "x509sat.CountryName"),
        "2.5.4.20" => Attribute::Text(PRINTABLE, "x509sat.TelephoneNumber"),
        "2.5.4.27" => Attribute::Text(PRINTABLE, "x509sat.DestinationIndicator"),
        "0.9.2342.19200300.100.1.25" | "1.2.840.113549.1.9.1" => {
            Attribute::Text(IA5, "x509sat.IA5String")
        }
        "0.9.2342.19200300.100.1.1" => Attribute::Text(UTF8, "x509af.Userid"),
        "2.5.4.45" => Attribute::Unique,
        "2.5.4.2"
        | "2.5.4.3"
        | "2.5.4.4"
        | "2.5.4.7"
        | "2.5.4.8"
        | "2.5.4.9"
        | "2.5.4.10"
        | "2.5.4.11"
        | "2.5.4.12"
        | "2.5.4.13"
        | "2.5.4.15"
        | "2.5.4.17"
        | "2.5.4.18"
        | "2.5.4.19"
        | "2.5.4.41"
        | "2.5.4.42"
        | "2.5.4.43"
        | "2.5.4.44"
        | "2.5.4.51"
        | "2.5.4.54"
        | "2.5.4.65"
        | "1.2.840.113549.1.9.7"
        | "1.2.840.113549.1.9.8"
        | "1.2.840.113549.1.9.13"
        | "1.3.6.1.4.1.311.60.2.1.1"
        | "1.3.6.1.4.1.311.60.2.1.2"
        | "1.3.6.1.5.5.7.9.2" => Attribute::Directory,
        "2.5.4.97" if !compat.is_40_or_42() => Attribute::Directory,
        _ => Attribute::Unknown,
    }
}

/// What a DER element in a message is.
#[derive(Clone, Copy)]
pub(crate) enum Structure {
    Certificate,
    /// The name of a certificate authority.
    Authority,
    /// An OCSP response.
    Response,
}

/// Reads one structure after the other into the fields that are asked for.
pub(crate) struct Tree<'o, 's> {
    out: &'o mut Sink<'s>,
    compat: Compat,
    /// Shows a list of signed certificate timestamps, which are TLS's.
    timestamps: fn(&[u8], Compat, &mut Sink<'_>),
}

impl<'o, 's> Tree<'o, 's> {
    pub(crate) fn new(
        out: &'o mut Sink<'s>,
        compat: Compat,
        timestamps: fn(&[u8], Compat, &mut Sink<'_>),
    ) -> Self {
        Self {
            out,
            compat,
            timestamps,
        }
    }

    /// An item without a value.
    fn node(&mut self, name: &'static str) {
        self.out.put(name, || "1".to_string());
    }

    fn number(&mut self, name: &'static str, n: usize) {
        self.out.put(name, || n.to_string());
    }

    fn octets(&mut self, name: &'static str, d: Der<'_>) {
        self.out.put(name, || bytes(d.bytes()));
    }

    fn oid(&mut self, name: &'static str, d: &mut Der<'_>) -> Read<String> {
        let id = oid(d.want(OID)?.bytes());
        self.out.put(name, || id.clone());
        Ok(id)
    }

    fn boolean(&mut self, name: &'static str, on: bool) {
        // 4.0 prints a flag as a number.
        let text = match (self.compat == Compat::V40, on) {
            (true, true) => "1",
            (true, false) => "0",
            (false, true) => "True",
            (false, false) => "False",
        };
        self.out.put(name, || text.to_owned());
    }

    /// An integer field of 32 bits, which a longer value wraps around.
    fn int(&mut self, name: &'static str, d: Der<'_>) {
        if let Some(v) = integer(d.bytes()) {
            #[allow(clippy::cast_possible_truncation)]
            self.out.put(name, || (v as i32).to_string());
        }
    }

    /// An integer field of 64 bits, which takes the bytes without a sign.
    fn uint(&mut self, name: &'static str, d: Der<'_>) {
        let d = d.bytes();
        if (1..=8).contains(&d.len()) {
            let v = d.iter().fold(0u64, |v, &b| v << 8 | u64::from(b));
            self.out.put(name, || v.to_string());
        }
    }

    /// A bit string: the number of unused bits is an item of its own.
    fn bits<'d>(&mut self, name: &'static str, d: Der<'d>) -> Der<'d> {
        let value = Der { at: d.at + 1, ..d };
        if value.is_empty() {
            if !d.is_empty() {
                self.octets(name, d);
            }
        } else if let Some(unused) = d.bytes().first() {
            self.out.put("ber.bitstring.padding", || unused.to_string());
            self.octets(name, value);
        }
        value
    }

    /// A bit string whose bits have names.
    fn flags(&mut self, name: &'static str, names: &[&'static str], d: Der<'_>) {
        let value = self.bits(name, d).bytes();
        if value.is_empty() {
            return;
        }
        for (i, flag) in names.iter().enumerate() {
            let on = value.get(i / 8).is_some_and(|b| b << (i % 8) & 0x80 != 0);
            self.boolean(flag, on);
        }
    }

    /// 4.6 calls the fields of the key algorithms by another protocol.
    fn alg(&self, old: &'static str, new: &'static str) -> &'static str {
        if self.compat.is_46() { new } else { old }
    }

    /// The fields of one structure. False if the data ended inside it in a way that also ends
    /// what tshark shows of the messages behind it.
    pub(crate) fn read(&mut self, what: Structure, mut d: Der<'_>) -> bool {
        let result = d.want(SEQUENCE).and_then(|mut d| match what {
            Structure::Certificate => self.certificate(&mut d),
            // (the names of a certificate authority stand without their number)
            Structure::Authority => self.relative_names(d),
            Structure::Response => self.response(d),
        });
        result != Err(Stop::Cut)
    }

    fn certificate(&mut self, d: &mut Der<'_>) -> Read<()> {
        if let Some(signed) = d.field(SEQUENCE)? {
            self.node("x509af.signedCertificate_element");
            part(self.signed(signed))?;
        }
        if let Some(algorithm) = d.field(SEQUENCE)? {
            self.node("x509af.algorithmIdentifier_element");
            part(self.algorithm(algorithm).map(|_| ()))?;
        }
        if let Some(signature) = d.field(BIT_STRING)? {
            self.bits("x509af.encrypted", signature);
        }
        Ok(())
    }

    fn signed(&mut self, mut d: Der<'_>) -> Read<()> {
        if let Some(mut v) = d.maybe(0xa0)? {
            match v.want(INTEGER) {
                Ok(v) => self.int("x509af.version", v),
                Err(stop) => part(Err(stop))?,
            }
        }
        if let Some(serial) = d.field(INTEGER)?.filter(|s| !s.is_empty()) {
            self.octets("x509af.serialNumber", serial);
        }
        if let Some(signature) = d.field(SEQUENCE)? {
            self.node("x509af.signature_element");
            part(self.algorithm(signature).map(|_| ()))?;
        }
        if let Some(issuer) = d.maybe(SEQUENCE)? {
            self.number("x509af.issuer", 0);
            part(self.name("x509if.rdnSequence", issuer))?;
        }
        if let Some(mut validity) = d.field(SEQUENCE)? {
            self.node("x509af.validity_element");
            part(self.time("x509af.notBefore", &mut validity))?;
            part(self.time("x509af.notAfter", &mut validity))?;
        }
        if let Some(subject) = d.maybe(SEQUENCE)? {
            self.number("x509af.subject", 0);
            part(self.name("x509af.rdnSequence", subject))?;
        }
        if let Some(key) = d.field(SEQUENCE)? {
            self.node("x509af.subjectPublicKeyInfo_element");
            part(self.key(key))?;
        }
        for (tag, name) in [
            (0x81, "x509af.issuerUniqueIdentifier"),
            (0x82, "x509af.subjectUniqueIdentifier"),
        ] {
            if let Some(id) = d.maybe(tag)? {
                self.bits(name, id);
            }
        }
        let Some(mut wrapped) = d.maybe(0xa3)? else {
            return Ok(());
        };
        let extensions = wrapped.want(SEQUENCE)?;
        self.number("x509af.extensions", extensions.count()?);
        for e in extensions.all(SEQUENCE) {
            self.node("x509af.Extension_element");
            part(self.extension((Some("x509af.extension.id"), "x509af.critical"), e))?;
        }
        Ok(())
    }

    /// An OCSP response (RFC 6960).
    fn response(&mut self, mut d: Der<'_>) -> Read<()> {
        self.uint("ocsp.responseStatus", d.want(ENUMERATED)?);
        let mut d = d.want(0xa0)?.want(SEQUENCE)?;
        self.node("ocsp.responseBytes_element");
        let id = self.oid("ocsp.responseType.id", &mut d)?;
        let body = d.want(OCTET_STRING)?;
        if id != "1.3.6.1.5.5.7.48.1.1" {
            return Ok(());
        }
        let mut d = Der::new(body.bytes()).want(SEQUENCE)?;
        self.node("ocsp.BasicOCSPResponse_element");
        let data = d.want(SEQUENCE)?;
        self.node("ocsp.tbsResponseData_element");
        part(self.response_data(data))?;
        let algorithm = d.want(SEQUENCE)?;
        self.node("ocsp.signatureAlgorithm_element");
        part(self.algorithm(algorithm).map(|_| ()))?;
        self.bits("ocsp.signature", d.want(BIT_STRING)?);
        if let Some(mut certs) = d.maybe(0xa0)? {
            let certs = certs.want(SEQUENCE)?;
            self.number("ocsp.certs", certs.count()?);
            for mut c in certs.all(SEQUENCE) {
                self.node("ocsp.Certificate_element");
                part(self.certificate(&mut c))?;
            }
        }
        Ok(())
    }

    fn response_data(&mut self, mut d: Der<'_>) -> Read<()> {
        if let Some(mut version) = d.maybe(0xa0)? {
            self.int("ocsp.version", version.want(INTEGER)?);
        }
        let (tag, mut responder) = d.take()?;
        match tag {
            0xa1 => {
                self.number("ocsp.responderID", 1);
                let name = responder.want(SEQUENCE)?;
                self.number("ocsp.byName", 0);
                self.name("x509if.rdnSequence", name)?;
            }
            0xa2 => {
                self.number("ocsp.responderID", 2);
                self.octets("ocsp.byKey", responder.want(OCTET_STRING)?);
            }
            _ => return Err(Stop::Other),
        }
        self.moment("ocsp.producedAt", d.want(GENERALIZED_TIME)?);
        let responses = d.want(SEQUENCE)?;
        self.number("ocsp.responses", responses.count()?);
        for r in responses.all(SEQUENCE) {
            self.node("ocsp.SingleResponse_element");
            part(self.single_response(r))?;
        }
        if let Some(mut list) = d.maybe(0xa1)? {
            self.response_extensions("ocsp.responseExtensions", list.want(SEQUENCE)?)?;
        }
        Ok(())
    }

    fn single_response(&mut self, mut d: Der<'_>) -> Read<()> {
        let mut id = d.want(SEQUENCE)?;
        self.node("ocsp.certID_element");
        let hash = id.want(SEQUENCE)?;
        self.node("ocsp.hashAlgorithm_element");
        self.plain_algorithm(hash);
        self.octets("ocsp.issuerNameHash", id.want(OCTET_STRING)?);
        self.octets("ocsp.issuerKeyHash", id.want(OCTET_STRING)?);
        self.octets("ocsp.serialNumber", id.want(INTEGER)?);
        let (tag, mut status) = d.take()?;
        let choice = match tag & 0xdf {
            tag @ 0x80..=0x82 => tag - 0x80,
            _ => return Err(Stop::Other),
        };
        self.number("ocsp.certStatus", usize::from(choice));
        match choice {
            0 => self.node("ocsp.good_element"),
            1 => {
                self.node("ocsp.revoked_element");
                self.moment("ocsp.revocationTime", status.want(GENERALIZED_TIME)?);
                if let Some(mut reason) = status.maybe(0xa0)? {
                    self.uint("ocsp.revocationReason", reason.want(ENUMERATED)?);
                }
            }
            _ => self.node("ocsp.unknown_element"),
        }
        self.moment("ocsp.thisUpdate", d.want(GENERALIZED_TIME)?);
        if let Some(mut next) = d.maybe(0xa0)? {
            self.moment("ocsp.nextUpdate", next.want(GENERALIZED_TIME)?);
        }
        if let Some(mut list) = d.maybe(0xa1)? {
            self.response_extensions("ocsp.singleExtensions", list.want(SEQUENCE)?)?;
        }
        Ok(())
    }

    /// The extensions of a response: like those of a certificate, with fields of another name.
    fn response_extensions(&mut self, label: &'static str, list: Der<'_>) -> Read<()> {
        self.number(label, list.count()?);
        // (called `pkix1explicit.id` up to 4.4, a name that two fields share there)
        let name = self.compat.is_46().then_some("pkix1explicit.oid");
        for e in list.all(SEQUENCE) {
            self.node("pkix1explicit.Extension_element");
            part(self.extension((name, "pkix1explicit.critical"), e))?;
        }
        Ok(())
    }

    /// A `GeneralizedTime` alone.
    fn moment(&mut self, name: &'static str, d: Der<'_>) {
        if let Some(text) = generalized_time(d.bytes(), self.compat.is_46()) {
            self.out.put(name, || text);
        }
    }

    fn time(&mut self, name: &'static str, d: &mut Der<'_>) -> Read<()> {
        let (tag, value) = d.take()?;
        let iso = self.compat.is_46();
        match tag {
            UTC_TIME => {
                self.number(name, 0);
                // (4.6 leaves out one that does not decode)
                let text = utc_time(value.bytes()).or_else(|| (!iso).then(|| ascii(value.bytes())));
                if let Some(text) = text {
                    self.out.put("x509af.utcTime", || text);
                }
            }
            GENERALIZED_TIME => {
                self.number(name, 1);
                if let Some(text) = generalized_time(value.bytes(), iso) {
                    self.out.put("x509af.generalizedTime", || text);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// An algorithm identifier: the parameters of the key algorithms and of RSASSA-PSS have
    /// fields, those of others do not.
    fn algorithm(&mut self, mut d: Der<'_>) -> Read<String> {
        let id = self.oid("x509af.algorithm.id", &mut d)?;
        match id.as_str() {
            "1.2.840.10045.2.1" | "1.3.132.1.12" => {
                part(self.curve(d))?;
            }
            "1.2.840.10040.4.1" if !d.is_empty() => {
                self.node("x509af.DSS_Params_element");
                part(self.dsa(d))?;
            }
            "1.2.840.113549.1.1.10" if !d.is_empty() => {
                self.node(self.alg(
                    "pkcs1.RSASSA_PSS_params_element",
                    "pkixalgs.RSASSA_PSS_params_element",
                ));
                part(self.pss(d))?;
            }
            _ => {}
        }
        Ok(id)
    }

    /// RSASSA-PSS parameters (RFC 4055).
    fn pss(&mut self, mut d: Der<'_>) -> Read<()> {
        let mut d = d.want(SEQUENCE)?;
        if let Some(mut hash) = d.maybe(0xa0)? {
            self.node(self.alg(
                "pkcs1.hashAlgorithm_element",
                "pkixalgs.hashAlgorithm_element",
            ));
            self.plain_algorithm(hash.want(SEQUENCE)?);
        }
        if let Some(mut mask) = d.maybe(0xa1)? {
            self.node(self.alg(
                "pkcs1.maskGenAlgorithm_element",
                "pkixalgs.maskGenAlgorithm_element",
            ));
            let mut mask = mask.want(SEQUENCE)?;
            let id = self.oid("x509af.algorithm.id", &mut mask)?;
            if id == "1.2.840.113549.1.1.8" && !mask.is_empty() {
                self.node(self.alg(
                    "pkcs1.HashAlgorithm_element",
                    "pkixalgs.HashAlgorithm_element",
                ));
                self.plain_algorithm(mask.want(SEQUENCE)?);
            }
        }
        if let Some(mut salt) = d.maybe(0xa2)? {
            let name = self.alg("pkcs1.saltLength", "pkixalgs.saltLength");
            self.int(name, salt.want(INTEGER)?);
        }
        if let Some(mut trailer) = d.maybe(0xa3)? {
            let name = self.alg("pkcs1.trailerField", "pkixalgs.trailerField");
            self.int(name, trailer.want(INTEGER)?);
        }
        Ok(())
    }

    /// A hash algorithm, whose parameters are not looked at.
    fn plain_algorithm(&mut self, mut d: Der<'_>) {
        let _ = self.oid("x509af.algorithm.id", &mut d);
    }

    /// DSA parameters (RFC 3279).
    fn dsa(&mut self, mut d: Der<'_>) -> Read<()> {
        let mut d = d.want(SEQUENCE)?;
        for name in ["x509af.p", "x509af.q", "x509af.g"] {
            self.octets(name, d.want(INTEGER)?);
        }
        Ok(())
    }

    /// Elliptic curve parameters: a named curve, or all of its numbers (RFC 3279).
    fn curve(&mut self, mut d: Der<'_>) -> Read<()> {
        let choice = self.alg("pkcs1.ECParameters", "pkixalgs.ECParameters");
        if d.tag() == Some(OID) {
            self.number(choice, 1);
            let name = self.alg("pkcs1.namedCurve", "pkixalgs.namedCurve");
            self.oid(name, &mut d)?;
            return Ok(());
        }
        let mut d = d.want(SEQUENCE)?;
        self.number(choice, 0);
        self.node(self.alg(
            "pkcs1.specifiedCurve_element",
            "pkixalgs.specifiedCurve_element",
        ));
        let name = self.alg("pkcs1.version", "pkixalgs.version");
        self.int(name, d.want(INTEGER)?);
        let mut field = d.want(SEQUENCE)?;
        self.node(self.alg("pkcs1.fieldID_element", "pkixalgs.fieldID_element"));
        let name = self.alg("pkcs1.fieldType", "pkixalgs.fieldType");
        if self.oid(name, &mut field)? == "1.2.840.10045.1.1" {
            let name = self.alg("pkcs1.Prime_p", "pkixalgs.Prime_p");
            self.int(name, field.want(INTEGER)?);
        }
        let mut curve = d.want(SEQUENCE)?;
        self.node(self.alg("pkcs1.curve_element", "pkixalgs.curve_element"));
        let name = self.alg("pkcs1.a", "pkixalgs.a");
        self.octets(name, curve.want(OCTET_STRING)?);
        let name = self.alg("pkcs1.b", "pkixalgs.b");
        self.octets(name, curve.want(OCTET_STRING)?);
        if let Some(seed) = curve.maybe(BIT_STRING)? {
            let name = self.alg("pkcs1.seed", "pkixalgs.seed");
            self.bits(name, seed);
        }
        let name = self.alg("pkcs1.base", "pkixalgs.base");
        self.octets(name, d.want(OCTET_STRING)?);
        let name = self.alg("pkcs1.order", "pkixalgs.order");
        self.int(name, d.want(INTEGER)?);
        let name = self.alg("pkcs1.cofactor", "pkixalgs.cofactor");
        self.int(name, d.want(INTEGER)?);
        Ok(())
    }

    fn key(&mut self, mut d: Der<'_>) -> Read<()> {
        self.node("x509af.algorithm_element");
        let id = self.algorithm(d.want(SEQUENCE)?)?;
        let key = d.want(BIT_STRING)?;
        let iso = self.compat.is_46();
        let name = "x509af.subjectPublicKey";
        if id != RSA {
            let value = self.bits(name, key);
            if iso && id == "1.2.840.10040.4.1" {
                self.dsa_key(Der::new(value.bytes()))?;
            }
            return Ok(());
        }
        let value = Der::new(key.bytes().get(1..).ok_or(Stop::Other)?);
        if iso {
            self.bits(name, key);
        } else if value.tag() == Some(SEQUENCE) {
            self.octets(name, value);
        }
        self.rsa_key(value)
    }

    fn dsa_key(&mut self, mut d: Der<'_>) -> Read<()> {
        self.octets("x509af.subjectPublicKey.dsa", d.want(INTEGER)?);
        Ok(())
    }

    fn rsa_key(&mut self, mut d: Der<'_>) -> Read<()> {
        let mut key = d.want(SEQUENCE)?;
        if self.compat.is_46() {
            self.node("x509af.subjectPublicKey.rsa");
        }
        if let Some(modulus) = key.field(INTEGER)?.filter(|m| !m.is_empty()) {
            let name = self.alg("pkcs1.modulus", "pkixalgs.modulus");
            self.octets(name, modulus);
        }
        let name = self.alg("pkcs1.publicExponent", "pkixalgs.publicExponent");
        self.int(name, key.want(INTEGER)?);
        Ok(())
    }

    /// The relative distinguished names of a name, after their number.
    fn name(&mut self, label: &'static str, d: Der<'_>) -> Read<()> {
        self.number(label, d.count()?);
        self.relative_names(d)
    }

    fn relative_names(&mut self, d: Der<'_>) -> Read<()> {
        for rdn in d.all(SET) {
            self.number("x509if.RDNSequence_item", rdn.count()?);
            self.relative_name(rdn)?;
        }
        Ok(())
    }

    fn relative_name(&mut self, d: Der<'_>) -> Read<()> {
        for mut a in d.all(SEQUENCE) {
            self.node("x509if.RelativeDistinguishedName_item_element");
            let id = self.oid("x509if.oid", &mut a)?;
            part(self.value(&id, a))?;
        }
        Ok(())
    }

    /// The value of an attribute.
    fn value(&mut self, id: &str, mut d: Der<'_>) -> Read<()> {
        let (tag, value) = d.take()?;
        match attribute(id, self.compat) {
            Attribute::Directory => self.directory_string(tag, value),
            Attribute::Text(want, name) if want == tag => {
                self.out.put(name, || text(tag, value));
            }
            Attribute::Unique if tag == BIT_STRING => {
                self.bits("x509sat.UniqueIdentifier", value);
            }
            _ => {}
        }
        Ok(())
    }

    fn directory_string(&mut self, tag: u8, d: Der<'_>) {
        let (choice, name) = match tag {
            TELETEX => (0, "x509sat.teletexString"),
            PRINTABLE => (1, "x509sat.printableString"),
            UNIVERSAL => (2, "x509sat.universalString"),
            BMP => (3, "x509sat.bmpString"),
            UTF8 => (4, "x509sat.uTF8String"),
            _ => return,
        };
        self.number("x509sat.DirectoryString", choice);
        self.out.put(name, || text(tag, d));
    }

    fn general_names(&mut self, label: &'static str, mut d: Der<'_>) -> Read<()> {
        self.number(label, d.count()?);
        while !d.is_empty() {
            self.general_name("x509ce.GeneralName", &mut d)?;
        }
        Ok(())
    }

    /// A general name, which `label` gives the number of its choice.
    fn general_name(&mut self, label: &'static str, d: &mut Der<'_>) -> Read<()> {
        let (tag, value) = d.take()?;
        let choice = match tag {
            0xa0 | 0xa3..=0xa5 | 0x81 | 0x82 | 0x86..=0x88 => tag & 0x1f,
            _ => return Err(Stop::Other),
        };
        self.number(label, usize::from(choice));
        match choice {
            0 => {
                self.node("x509ce.otherName_element");
                return self.other_name(value);
            }
            1 => self.out.put("x509ce.rfc822Name", || ascii(value.bytes())),
            2 => self.out.put("x509ce.dNSName", || ascii(value.bytes())),
            3 => self.node("x509ce.x400Address_element"),
            4 => {
                let mut value = value;
                if let Some(name) = value.maybe(SEQUENCE)? {
                    self.number("x509ce.directoryName", 0);
                    return self.name("x509if.rdnSequence", name);
                }
            }
            5 => self.node("x509ce.ediPartyName_element"),
            6 => self
                .out
                .put("x509ce.uniformResourceIdentifier", || ascii(value.bytes())),
            7 => self.address(value),
            _ => self.out.put("x509ce.registeredID", || oid(value.bytes())),
        }
        Ok(())
    }

    fn other_name(&mut self, mut d: Der<'_>) -> Read<()> {
        let id = self.oid("x509ce.type_id", &mut d)?;
        let mut value = d.want(0xa0)?;
        let (tag, name) = match id.as_str() {
            "1.3.6.1.4.1.311.20.2.3" => (UTF8, "x509sat.UTF8String"),
            "1.3.6.1.5.5.7.8.5" => (UTF8, "pkixqualified.XmppAddr"),
            "1.3.6.1.5.5.7.8.7" => (IA5, "pkixqualified.SRVName"),
            // Any other type is only named; the names behind it are read.
            _ => return Ok(()),
        };
        let value = value.want(tag)?;
        self.out.put(name, || text(tag, value));
        Ok(())
    }

    /// An address, and in name constraints its mask. 4.2 shows only one without a mask.
    fn address(&mut self, all: Der<'_>) {
        let d = all.bytes();
        let v4 = |b: &[u8]| {
            <[u8; 4]>::try_from(b)
                .map(|b| std::net::Ipv4Addr::from(b).to_string())
                .unwrap_or_default()
        };
        let old = self.compat.is_40_or_42();
        let (size, address, mask) = match d.len() {
            4 | 8 => (4, "x509ce.IPAddress.ipv4", "x509ce.IPAddress.ipv4_mask"),
            16 | 32 => (16, "x509ce.IPAddress.ipv6", "x509ce.IPAddress.ipv6_mask"),
            _ => {
                if !old {
                    self.octets("x509ce.IPAddress.unknown", all);
                }
                return;
            }
        };
        if old && d.len() != size {
            return;
        }
        for (name, b) in [address, mask].into_iter().zip(d.chunks(size)) {
            self.out.put(name, || match size {
                4 => v4(b),
                _ => crate::dissect::ipv6_addr(b),
            });
        }
    }

    fn extension(
        &mut self,
        (name, flag): (Option<&'static str>, &'static str),
        mut d: Der<'_>,
    ) -> Read<()> {
        let id = oid(d.want(OID)?.bytes());
        if let Some(name) = name {
            self.out.put(name, || id.clone());
        }
        if let Some(critical) = d.maybe(BOOLEAN)? {
            self.boolean(flag, critical.bytes().first().is_some_and(|&b| b != 0));
        }
        let value = d.want(OCTET_STRING)?;
        self.extension_value(&id, Der::new(value.bytes()))
    }

    #[allow(clippy::too_many_lines)] // one arm for each extension
    fn extension_value(&mut self, id: &str, mut d: Der<'_>) -> Read<()> {
        match id {
            "2.5.29.9" => {
                let list = d.want(SEQUENCE)?;
                self.number("x509ce.AttributesSyntax", list.count()?);
                for mut a in list.all(SEQUENCE) {
                    self.node("x509ce.Attribute_element");
                    let id = self.oid("x509if.oid", &mut a)?;
                    let mut values = a.want(SET)?;
                    self.number("x509if.values", values.count()?);
                    while !values.is_empty() {
                        let before = values;
                        values.take()?;
                        part(self.value(&id, before))?;
                    }
                }
            }
            "2.5.29.14" => {
                self.octets("x509ce.SubjectKeyIdentifier", d.want(OCTET_STRING)?);
            }
            "2.5.29.15" => {
                self.flags("x509ce.KeyUsage", &KEY_USAGE, d.want(BIT_STRING)?);
            }
            "2.5.29.16" => {
                let mut period = d.want(SEQUENCE)?;
                self.node("x509ce.PrivateKeyUsagePeriod_element");
                let iso = self.compat.is_46();
                for (tag, name) in [(0x80, "x509ce.notBefore"), (0x81, "x509ce.notAfter")] {
                    let time = period
                        .maybe(tag)?
                        .and_then(|t| generalized_time(t.bytes(), iso));
                    if let Some(time) = time {
                        self.out.put(name, || time);
                    }
                }
            }
            "2.5.29.17" | "2.5.29.18" => {
                self.general_names("x509ce.GeneralNames", d.want(SEQUENCE)?)?;
            }
            "2.5.29.19" => {
                let mut basic = d.want(SEQUENCE)?;
                self.node("x509ce.BasicConstraintsSyntax_element");
                if let Some(ca) = basic.maybe(BOOLEAN)? {
                    self.boolean("x509ce.cA", ca.bytes().first().is_some_and(|&b| b != 0));
                }
                if let Some(n) = basic.maybe(INTEGER)? {
                    self.uint("x509ce.pathLenConstraint", n);
                }
            }
            "2.5.29.20" => self.uint("x509ce.CRLNumber", d.want(INTEGER)?),
            "2.5.29.21" => self.uint("x509ce.CRLReason", d.want(ENUMERATED)?),
            "2.5.29.30" => self.name_constraints(d.want(SEQUENCE)?)?,
            "2.5.29.31" | "2.5.29.46" => {
                let list = d.want(SEQUENCE)?;
                self.number("x509ce.CRLDistPointsSyntax", list.count()?);
                for point in list.all(SEQUENCE) {
                    self.node("x509ce.DistributionPoint_element");
                    self.distribution_point(point)?;
                }
            }
            // (Microsoft's application policies have the same layout)
            "2.5.29.32" | "1.3.6.1.4.1.311.21.10" => self.policies(d.want(SEQUENCE)?)?,
            "2.5.29.33" => {
                let list = d.want(SEQUENCE)?;
                self.number("x509ce.PolicyMappingsSyntax", list.count()?);
                for mut m in list.all(SEQUENCE) {
                    self.node("x509ce.PolicyMappingsSyntax_item_element");
                    self.oid("x509ce.issuerDomainPolicy", &mut m)?;
                    self.oid("x509ce.subjectDomainPolicy", &mut m)?;
                }
            }
            "2.5.29.35" => {
                let mut key = d.want(SEQUENCE)?;
                self.node("x509ce.AuthorityKeyIdentifier_element");
                if let Some(id) = key.maybe(0x80)? {
                    self.octets("x509ce.keyIdentifier", id);
                }
                if let Some(names) = key.maybe(0xa1)? {
                    self.general_names("x509ce.authorityCertIssuer", names)?;
                }
                if let Some(serial) = key.maybe(0x82)? {
                    self.octets("x509ce.authorityCertSerialNumber", serial);
                }
            }
            "2.5.29.36" => {
                let mut limits = d.want(SEQUENCE)?;
                self.node("x509ce.PolicyConstraintsSyntax_element");
                for (tag, name) in [
                    (0x80, "x509ce.requireExplicitPolicy"),
                    (0x81, "x509ce.inhibitPolicyMapping"),
                ] {
                    if let Some(n) = limits.maybe(tag)? {
                        self.uint(name, n);
                    }
                }
            }
            "2.5.29.37" => {
                let list = d.want(SEQUENCE)?;
                self.number("x509ce.KeyPurposeIDs", list.count()?);
                for id in list.all(OID) {
                    self.out.put("x509ce.KeyPurposeId", || oid(id.bytes()));
                }
            }
            "2.5.29.54" => self.uint("x509ce.SkipCerts", d.want(INTEGER)?),
            "1.3.6.1.5.5.7.1.1" => {
                let list = d.want(SEQUENCE)?;
                self.number("pkix1implicit.AuthorityInfoAccessSyntax", list.count()?);
                for mut a in list.all(SEQUENCE) {
                    self.node("pkix1implicit.AccessDescription_element");
                    self.oid("pkix1implicit.accessMethod", &mut a)?;
                    self.general_name("pkix1implicit.accessLocation", &mut a)?;
                }
            }
            "1.3.6.1.5.5.7.1.24" => {
                let list = d.want(SEQUENCE)?;
                self.number("pkix1explicit.Features", list.count()?);
                for n in list.all(INTEGER) {
                    self.int("pkix1explicit.Features_item", n);
                }
            }
            "1.3.6.1.5.5.7.48.1.2" => {
                self.octets("ocsp.ReOcspNonce", d.want(OCTET_STRING)?);
            }
            // (in a certificate, and in an OCSP response)
            "1.3.6.1.4.1.11129.2.4.2" | "1.3.6.1.4.1.11129.2.4.5" => {
                let list = d.want(OCTET_STRING)?;
                (self.timestamps)(list.bytes(), self.compat, self.out);
            }
            "1.3.6.1.4.1.311.20.2" => {
                // (one that is longer than the extension is shown as far as it goes)
                let name = match d.want(BMP) {
                    Ok(name) => name.bytes(),
                    Err(Stop::Cut) => d.bytes().get(2..).unwrap_or_default(),
                    Err(Stop::Other) => return Err(Stop::Other),
                };
                self.out.put("x509sat.BMPString", || wide::<2>(name));
            }
            "1.3.6.1.4.1.311.21.1" => self.int("x509sat.Integer", d.want(INTEGER)?),
            "1.3.6.1.4.1.311.21.7" => {
                let mut template = d.want(SEQUENCE)?;
                self.node("x509ce.CertificateTemplate_element");
                self.oid("x509ce.templateID", &mut template)?;
                let major = template.want(INTEGER)?;
                self.int("x509ce.templateMajorVersion", major);
                let minor = template.want(INTEGER)?;
                self.int("x509ce.templateMinorVersion", minor);
            }
            "2.16.840.1.113730.1.1" => {
                self.flags(
                    "ns_cert_exts.CertType",
                    &NETSCAPE_TYPES,
                    d.want(BIT_STRING)?,
                );
            }
            _ => {
                let name = match id {
                    "2.16.840.1.113730.1.2" => "ns_cert_exts.BaseUrl",
                    "2.16.840.1.113730.1.3" => "ns_cert_exts.RevocationUrl",
                    "2.16.840.1.113730.1.4" => "ns_cert_exts.CaRevocationUrl",
                    "2.16.840.1.113730.1.7" => "ns_cert_exts.CertRenewalUrl",
                    "2.16.840.1.113730.1.8" => "ns_cert_exts.CaPolicyUrl",
                    "2.16.840.1.113730.1.12" => "ns_cert_exts.SslServerName",
                    "2.16.840.1.113730.1.13" => "ns_cert_exts.Comment",
                    _ => return Err(Stop::Other),
                };
                let value = d.want(IA5)?;
                self.out.put(name, || ascii(value.bytes()));
            }
        }
        Ok(())
    }

    fn name_constraints(&mut self, mut d: Der<'_>) -> Read<()> {
        self.node("x509ce.NameConstraintsSyntax_element");
        for (tag, name) in [
            (0xa0, "x509ce.permittedSubtrees"),
            (0xa1, "x509ce.excludedSubtrees"),
        ] {
            let Some(trees) = d.maybe(tag)? else {
                continue;
            };
            self.number(name, trees.count()?);
            for mut tree in trees.all(SEQUENCE) {
                self.node("x509ce.GeneralSubtree_element");
                self.general_name("x509ce.base", &mut tree)?;
                for (tag, name) in [(0x80, "x509ce.minimum"), (0x81, "x509ce.maximum")] {
                    if let Some(n) = tree.maybe(tag)? {
                        self.uint(name, n);
                    }
                }
            }
        }
        Ok(())
    }

    fn distribution_point(&mut self, mut d: Der<'_>) -> Read<()> {
        if let Some(mut point) = d.maybe(0xa0)? {
            let (tag, value) = point.take()?;
            match tag {
                0xa0 => {
                    self.number("x509ce.distributionPoint", 0);
                    self.general_names("x509ce.fullName", value)?;
                }
                0xa1 => {
                    self.number("x509ce.distributionPoint", 1);
                    self.number("x509ce.nameRelativeToCRLIssuer", value.count()?);
                    self.relative_name(value)?;
                }
                _ => return Err(Stop::Other),
            }
        }
        if let Some(reasons) = d.maybe(0x81)? {
            self.flags("x509ce.reasons", &REASONS, reasons);
        }
        if let Some(issuer) = d.maybe(0xa2)? {
            self.general_names("x509ce.cRLIssuer", issuer)?;
        }
        Ok(())
    }

    fn policies(&mut self, d: Der<'_>) -> Read<()> {
        self.number("x509ce.CertificatePoliciesSyntax", d.count()?);
        for mut policy in d.all(SEQUENCE) {
            self.node("x509ce.PolicyInformation_element");
            self.oid("x509ce.policyIdentifier", &mut policy)?;
            let Some(qualifiers) = policy.maybe(SEQUENCE)? else {
                continue;
            };
            self.number("x509ce.policyQualifiers", qualifiers.count()?);
            for q in qualifiers.all(SEQUENCE) {
                self.node("x509ce.PolicyQualifierInfo_element");
                part(self.qualifier(q))?;
            }
        }
        Ok(())
    }

    fn qualifier(&mut self, mut d: Der<'_>) -> Read<()> {
        match self.oid("x509ce.id", &mut d)?.as_str() {
            "1.3.6.1.5.5.7.2.1" => {
                let practice = d.want(IA5)?;
                self.out
                    .put("pkix1explicit.DirectoryString", || ascii(practice.bytes()));
            }
            "1.3.6.1.5.5.7.2.2" => {
                let mut notice = d.want(SEQUENCE)?;
                self.node("pkix1implicit.UserNotice_element");
                if let Some(mut reference) = notice.maybe(SEQUENCE)? {
                    self.node("pkix1implicit.noticeRef_element");
                    self.display("pkix1implicit.organization", &mut reference)?;
                    let numbers = reference.want(SEQUENCE)?;
                    self.number("pkix1implicit.noticeNumbers", numbers.count()?);
                    for n in numbers.all(INTEGER) {
                        self.int("pkix1implicit.noticeNumbers_item", n);
                    }
                }
                self.display("pkix1implicit.explicitText", &mut notice)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Text of a user notice in one of four types.
    fn display(&mut self, label: &'static str, d: &mut Der<'_>) -> Read<()> {
        let (tag, value) = d.take()?;
        let (choice, name) = match tag {
            IA5 => (0, "pkix1implicit.ia5String"),
            VISIBLE => (1, "pkix1implicit.visibleString"),
            BMP => (2, "pkix1implicit.bmpString"),
            UTF8 => (3, "pkix1implicit.utf8String"),
            _ => return Err(Stop::Other),
        };
        self.number(label, choice);
        self.out.put(name, || text(tag, value));
        Ok(())
    }
}

/// The text of a string type.
fn text(tag: u8, d: Der<'_>) -> String {
    let d = d.bytes();
    match tag {
        UTF8 => utf8(d),
        TELETEX => teletex(d),
        UNIVERSAL => wide::<4>(d),
        BMP => wide::<2>(d),
        _ => ascii(d),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dissect::FieldPlan;

    fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let body = parts.concat();
        let mut out = vec![tag];
        match u8::try_from(body.len()) {
            Ok(n) if n < 0x80 => out.push(n),
            _ => {
                let n = u32::try_from(body.len()).expect("short");
                out.push(0x84);
                out.extend(n.to_be_bytes());
            }
        }
        out.extend(body);
        out
    }

    fn seq(parts: &[&[u8]]) -> Vec<u8> {
        der(SEQUENCE, parts)
    }

    const RSA_ID: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
    const CN: &[u8] = b"\x06\x03\x55\x04\x03";
    const SAN: &[u8] = b"\x06\x03\x55\x1d\x11";
    const KEY_USAGE_ID: &[u8] = b"\x06\x03\x55\x1d\x0f";

    /// A certificate with this subject and these extensions.
    fn certificate(subject: &[u8], extensions: &[u8]) -> Vec<u8> {
        let algorithm = seq(&[RSA_ID, b"\x05\x00"]);
        let key = der(
            BIT_STRING,
            &[
                b"\0",
                &seq(&[b"\x02\x03\x00\xc0\x01", b"\x02\x03\x01\x00\x01"]),
            ],
        );
        let time = der(UTC_TIME, &[b"250101000000Z"]);
        let signed = seq(&[
            b"\xa0\x03\x02\x01\x02",
            b"\x02\x02\x10\x00",
            &algorithm,
            &seq(&[&der(SET, &[&seq(&[CN, b"\x0c\x02CA"])])]),
            &seq(&[&time, &time]),
            subject,
            &seq(&[&algorithm, &key]),
            &der(0xa3, &[&seq(&[extensions])]),
        ]);
        seq(&[&signed, &algorithm, b"\x03\x03\x00ZZ"])
    }

    fn read(d: &[u8], plan: &FieldPlan, compat: Compat) -> (bool, Vec<(&'static str, String)>) {
        let mut out = Vec::new();
        let mut sink = Sink::List(&mut out, plan);
        let whole = Der::element(d, 0, d.len(), &mut 0).is_none_or(|(one, _)| {
            Tree::new(&mut sink, compat, |_, _, _| {}).read(Structure::Certificate, one)
        });
        (whole, out)
    }

    fn get<'a>(v: &'a [(&'static str, String)], name: &str) -> Vec<&'a str> {
        let named = v.iter().filter(|f| f.0 == name);
        named.map(|f| f.1.as_str()).collect()
    }

    fn sample() -> Vec<u8> {
        let names = seq(&[
            b"\x82\x09a.example",
            b"\x87\x04\x01\x02\x03\x04",
            b"\x81\x03a@b",
        ]);
        let san = seq(&[SAN, b"\x01\x01\xff", &der(OCTET_STRING, &[&names])]);
        let usage = seq(&[KEY_USAGE_ID, b"\x04\x04\x03\x02\x05\xa0"]);
        let subject = seq(&[&der(SET, &[&seq(&[CN, b"\x13\x04host"])])]);
        certificate(&subject, &[san, usage].concat())
    }

    /// 4.0 prints a flag as a number, the other releases as a word.
    #[test]
    fn flags_by_release() {
        for (compat, on, off) in [
            (Compat::V40, "1", "0"),
            (Compat::V42, "True", "False"),
            (Compat::V44, "True", "False"),
            (Compat::V46, "True", "False"),
        ] {
            let (_, v) = read(&sample(), &FieldPlan::default(), compat);
            assert_eq!(get(&v, "x509af.critical"), [on]);
            assert_eq!(get(&v, "x509ce.KeyUsage.keyEncipherment"), [on]);
            assert_eq!(get(&v, "x509ce.KeyUsage.decipherOnly"), [off]);
        }
    }

    #[test]
    fn fields_of_a_certificate() {
        let (whole, v) = read(&sample(), &FieldPlan::default(), Compat::V42);
        assert!(whole);
        for (name, want) in [
            ("x509af.version", "2"),
            ("x509af.serialNumber", "1000"),
            ("x509sat.uTF8String", "CA"),
            ("x509sat.printableString", "host"),
            ("x509af.rdnSequence", "1"),
            ("pkcs1.modulus", "00c001"),
            ("pkcs1.publicExponent", "65537"),
            ("x509af.extensions", "2"),
            ("x509af.critical", "True"),
            ("x509ce.GeneralNames", "3"),
            ("x509ce.dNSName", "a.example"),
            ("x509ce.IPAddress.ipv4", "1.2.3.4"),
            ("x509ce.rfc822Name", "a@b"),
            ("x509ce.KeyUsage", "a0"),
            ("x509ce.KeyUsage.keyEncipherment", "True"),
            ("x509ce.KeyUsage.decipherOnly", "False"),
            ("x509af.encrypted", "5a5a"),
        ] {
            assert_eq!(get(&v, name), [want], "{name}");
        }
        assert_eq!(get(&v, "x509af.utcTime"), ["2025-01-01 00:00:00 (UTC)"; 2]);
        // 4.6 gives the key another protocol, and the padding of its bit string.
        let (_, new) = read(&sample(), &FieldPlan::default(), Compat::V46);
        assert_eq!(get(&new, "pkixalgs.modulus"), ["00c001"]);
        assert_eq!(get(&new, "pkcs1.modulus"), [""; 0]);
        assert_eq!(get(&new, "ber.bitstring.padding"), ["0", "5", "0"]);
        assert!(
            new.iter().all(|f| is_field(f.0)),
            "a name outside the prefixes"
        );
    }

    #[test]
    fn only_the_fields_asked_for() {
        let plan = FieldPlan::new(["x509ce.dNSName"].into_iter());
        assert!(plan.wants_certificates());
        let (_, v) = read(&sample(), &plan, Compat::V42);
        assert_eq!(v, [("x509ce.dNSName", "a.example".to_string())]);
        assert!(!FieldPlan::new(["tls.handshake.type"].into_iter()).wants_certificates());
    }

    /// Every cut and many damaged bytes: no panic, and the fields before a cut stay.
    #[test]
    fn cut_and_damaged() {
        let whole = sample();
        for n in 0..whole.len() {
            // as the rest of a segment that ends early, behind a complete length
            let (mut fields, plan) = (Vec::new(), FieldPlan::default());
            let mut sink = Sink::List(&mut fields, &plan);
            let one = Der::new(whole.get(..n).expect("in range"));
            assert!(
                !Tree::new(&mut sink, Compat::V46, |_, _, _| {}).read(Structure::Certificate, one)
                    || n == 0
            );
        }
        let mut seed = 1u32;
        let mut next = move || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            seed >> 8
        };
        for _ in 0..20_000 {
            let mut d = whole.clone();
            for _ in 0..=next() % 3 {
                let at = next() as usize % d.len();
                *d.get_mut(at).expect("in range") = next().to_le_bytes()[0];
            }
            for compat in [Compat::V42, Compat::V46] {
                read(&d, &FieldPlan::default(), compat);
            }
        }
    }

    /// An element that goes past the end of the one around it is read again there: the work has
    /// to stay linear in the size of the certificate.
    #[test]
    fn overlapping_elements_are_bounded() {
        // Each relative name says that its attribute goes on to the end of the data.
        let mut names = Vec::new();
        for left in (0..8000u32).rev() {
            names.extend([SET, 5, SEQUENCE, 0x82]);
            let len = (left * 7).min(0xffff);
            names.extend(u16::try_from(len).expect("clamped").to_be_bytes());
            names.push(0);
        }
        let (_, v) = read(
            &certificate(&seq(&[&names]), &[]),
            &FieldPlan::default(),
            Compat::V42,
        );
        let bytes: usize = v.iter().map(|f| f.1.len()).sum();
        assert!(bytes < 200_000, "{bytes}");
    }

    #[test]
    fn elements_with_long_tags_and_of_indefinite_length() {
        // The element, and the entry behind it that has to be left alone.
        for one in [
            &b"\x1f\x05\x02ab"[..],
            b"\x3f\x81\x81\x81\x81\x81\x05\x02ab",
            b"\x30\x80\x02\x01\x05\0\0",
            b"\x30\x80\x30\x80\x02\x01\x05\0\0\0\0",
            b"\x30\x85\0\0\0\0\x01a",
        ] {
            let data = [one, b"\0\x01\x02\0"].concat();
            let mut over = 0;
            let der = Der::element(&data, 0, one.len(), &mut over).expect("whole");
            assert_eq!((der.0.bytes(), der.1), (one, true));
        }
        for cut in [
            &b"\x30\x80\x30\x80\x02\x01\x05\0\0"[..],
            b"\x30\x80\x02\x7f",
            b"\x04\x80ab",
            b"\x30\xffabc",
            b"\x1f\x85",
        ] {
            assert!(
                Der::element(cut, 0, cut.len(), &mut 100).is_none(),
                "{cut:02x?}"
            );
        }
    }

    /// Elements that run past the ends of their entries do so for so many bytes in all.
    #[test]
    fn an_element_ends_with_its_entry_when_the_allowance_is_used_up() {
        let data = b"\x04\x06\x04\x03\x04\x01ab";
        let mut over = 7;
        let mut at = |at| {
            let der = Der::element(data, at, at + 2, &mut over);
            (der.map(|(d, whole)| (d.bytes().len(), whole)), over)
        };
        assert_eq!(at(0), (Some((8, true)), 1));
        assert_eq!(at(2), (Some((2, false)), 0));
        assert_eq!(at(4), (Some((2, false)), 0));
    }

    #[test]
    fn object_identifiers() {
        assert_eq!(oid(&RSA_ID[2..]), RSA);
        assert_eq!(oid(b"\x88\x37\x03"), "2.999.3");
        assert_eq!(oid(b""), "0");
        assert_eq!(oid(&[0xff; 12]), "");
    }

    #[test]
    fn integers() {
        assert_eq!(integer(b"\x80"), Some(-128));
        assert_eq!(integer(b"\0\x80\0\0\x01"), Some(0x8000_0001));
        assert_eq!(integer(b"\0\xff\xff\xff\xff\xff\xff\xff\xff"), Some(-1));
        assert_eq!(integer(&[1; 9]), None);
        assert_eq!(integer(b""), None);
    }

    #[test]
    fn times() {
        let utc = |t: &str| utc_time(t.as_bytes());
        assert_eq!(
            utc("2501010000Z").as_deref(),
            Some("2025-01-01 00:00 (UTC)")
        );
        assert_eq!(
            utc("491231235959+0130").as_deref(),
            Some("2049-12-31 23:59:59 (UTC+0130)")
        );
        assert_eq!(
            utc("500101000000Z").as_deref(),
            Some("1950-01-01 00:00:00 (UTC)")
        );
        assert_eq!(utc("250101000000"), None);
        assert_eq!(utc("2501xx000000Z"), None);
        let at = |t: &str| generalized_time(t.as_bytes(), true);
        for (time, want) in [
            ("19500101000000Z", "1950-01-01T00:00:00.000000000+0000"),
            ("20250101000000+0130", "2024-12-31T22:30:00.000000000+0000"),
            ("20240229120000.5Z", "2024-02-29T12:00:00.500000000+0000"),
            ("99991231235959", "9999-12-31T23:59:59.000000000+0000"),
            ("202501010000Z", "2025-01-01T00:00:00.000000000+0000"),
        ] {
            assert_eq!(at(time).as_deref(), Some(want), "{time}");
        }
        for bad in ["20251301000000Z", "2025010100Z", "", "20250101000000X"] {
            assert_eq!(at(bad), None, "{bad}");
        }
    }

    #[test]
    fn strings() {
        assert_eq!(text(TELETEX, Der::new(b"a\xe9z")), "a\u{d8}z");
        assert_eq!(
            text(TELETEX, Der::new(b"\xc2e\xc2 \xc2x\xc2")),
            "\u{e9}\u{b4}x\u{301}\u{301}"
        );
        assert_eq!(text(BMP, Der::new(b"\0a\xd8\x3d\0")), "a\u{fffd}\u{fffd}");
        assert_eq!(
            text(UNIVERSAL, Der::new(b"\0\x01\xf6\0\0\0\0\0")),
            "\u{1f600}"
        );
        assert_eq!(text(PRINTABLE, Der::new(b"a\xe9\0z")), "a\u{fffd}");
        assert_eq!(text(UTF8, Der::new(b"a\xc3\xa9\0z")), "a\u{e9}");
    }
}
