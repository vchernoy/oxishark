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
use std::fmt::Write as _;

const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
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
        Some(b'n') => name.starts_with("ns_cert_exts.") || name.starts_with("ns.cert.exts."),
        Some(b'b') => name.starts_with("ber."),
        _ => false,
    }
}

/// Takes the next element off `d`: its tag and its contents. Nothing for a tag of more than one
/// byte, an indefinite length and one that goes past the end.
fn take<'d>(d: &mut &'d [u8]) -> Option<(u8, &'d [u8])> {
    let (&tag, rest) = d.split_first()?;
    let (&first, rest) = rest.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let (len, rest) = rest.split_at_checked(n)?;
        let len = len.iter().fold(0u32, |v, &b| v << 8 | u32::from(b));
        (usize::try_from(len).ok()?, rest)
    };
    let (body, rest) = rest.split_at_checked(len)?;
    *d = rest;
    Some((tag, body))
}

/// The contents of the next element if it has this tag; `d` stays where it is otherwise.
fn want<'d>(d: &mut &'d [u8], tag: u8) -> Option<&'d [u8]> {
    if d.first() != Some(&tag) {
        return None;
    }
    take(d).map(|(_, body)| body)
}

/// How many elements there are.
fn count(mut d: &[u8]) -> usize {
    std::iter::from_fn(|| take(&mut d)).count()
}

/// The elements with this tag, up to the first other one.
fn all(mut d: &[u8], tag: u8) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || want(&mut d, tag))
}

/// An object identifier in dotted form.
fn oid(d: &[u8]) -> String {
    let mut out = String::new();
    let mut value = 0u64;
    for &b in d {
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

/// Text in ITU-T T.61 (a `TeletexString`), up to the first zero.
fn teletex(d: &[u8]) -> String {
    let mut out = String::new();
    let mut d = d.split(|&b| b == 0).next().unwrap_or_default().iter();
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
            b'#' | b'$' | b'\\' | b'^' | b'`' | b'{' | b'}' | b'~' => char::REPLACEMENT_CHARACTER,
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
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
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
        "2.5.4.97" if compat.is_46() => Attribute::Directory,
        _ => Attribute::Unknown,
    }
}

/// Reads one certificate after the other into the fields that are asked for.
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

    fn octets(&mut self, name: &'static str, d: &[u8]) {
        self.out.put(name, || bytes(d));
    }

    fn oid(&mut self, name: &'static str, d: &mut &[u8]) -> Option<String> {
        let id = oid(want(d, OID)?);
        self.out.put(name, || id.clone());
        Some(id)
    }

    fn boolean(&mut self, name: &'static str, on: bool) {
        self.out
            .put(name, || if on { "True" } else { "False" }.to_string());
    }

    /// An integer field of 32 bits, which a longer value wraps around.
    fn int(&mut self, name: &'static str, d: &[u8]) {
        if let Some(v) = integer(d) {
            #[allow(clippy::cast_possible_truncation)]
            self.out.put(name, || (v as i32).to_string());
        }
    }

    /// An integer field of 64 bits without a sign.
    fn uint(&mut self, name: &'static str, d: &[u8]) {
        if let Some(v) = integer(d) {
            #[allow(clippy::cast_sign_loss)]
            self.out.put(name, || (v as u64).to_string());
        }
    }

    /// A bit string: the number of unused bits is an item of its own.
    fn bits<'d>(&mut self, name: &'static str, d: &'d [u8]) -> &'d [u8] {
        match d.split_first() {
            None => &[],
            Some((_, [])) => {
                self.octets(name, d);
                &[]
            }
            Some((unused, value)) => {
                self.out.put("ber.bitstring.padding", || unused.to_string());
                self.octets(name, value);
                value
            }
        }
    }

    /// A bit string whose bits have names.
    fn flags(&mut self, name: &'static str, names: &[&'static str], d: &[u8]) {
        let value = self.bits(name, d);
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

    pub(crate) fn certificate(&mut self, mut d: &[u8]) -> Option<()> {
        let mut d = want(&mut d, SEQUENCE)?;
        self.node("x509af.signedCertificate_element");
        self.signed(want(&mut d, SEQUENCE)?);
        self.node("x509af.algorithmIdentifier_element");
        self.algorithm(want(&mut d, SEQUENCE)?);
        self.bits("x509af.encrypted", want(&mut d, BIT_STRING)?);
        Some(())
    }

    fn signed(&mut self, mut d: &[u8]) -> Option<()> {
        if let Some(mut v) = want(&mut d, 0xa0) {
            self.int("x509af.version", want(&mut v, INTEGER)?);
        }
        let serial = want(&mut d, INTEGER)?;
        if !serial.is_empty() {
            self.octets("x509af.serialNumber", serial);
        }
        self.node("x509af.signature_element");
        self.algorithm(want(&mut d, SEQUENCE)?);
        let issuer = want(&mut d, SEQUENCE)?;
        self.number("x509af.issuer", 0);
        self.name("x509if.rdnSequence", issuer);
        let mut validity = want(&mut d, SEQUENCE)?;
        self.node("x509af.validity_element");
        self.time("x509af.notBefore", &mut validity);
        self.time("x509af.notAfter", &mut validity);
        let subject = want(&mut d, SEQUENCE)?;
        self.number("x509af.subject", 0);
        self.name("x509af.rdnSequence", subject);
        let key = want(&mut d, SEQUENCE)?;
        self.node("x509af.subjectPublicKeyInfo_element");
        self.key(key);
        for (tag, name) in [
            (0x81, "x509af.issuerUniqueIdentifier"),
            (0x82, "x509af.subjectUniqueIdentifier"),
        ] {
            if let Some(id) = want(&mut d, tag) {
                self.bits(name, id);
            }
        }
        let mut wrapped = want(&mut d, 0xa3)?;
        let extensions = want(&mut wrapped, SEQUENCE)?;
        self.number("x509af.extensions", count(extensions));
        for e in all(extensions, SEQUENCE) {
            self.node("x509af.Extension_element");
            self.extension(e);
        }
        Some(())
    }

    fn time(&mut self, name: &'static str, d: &mut &[u8]) -> Option<()> {
        let (tag, value) = take(d)?;
        let iso = self.compat.is_46();
        match tag {
            UTC_TIME => {
                self.number(name, 0);
                // (4.6 leaves out one that does not decode)
                let text = utc_time(value).or_else(|| (!iso).then(|| ascii(value)))?;
                self.out.put("x509af.utcTime", || text);
            }
            GENERALIZED_TIME => {
                self.number(name, 1);
                let text = generalized_time(value, iso)?;
                self.out.put("x509af.generalizedTime", || text);
            }
            _ => {}
        }
        Some(())
    }

    /// An algorithm identifier: the parameters of the key algorithms and of RSASSA-PSS have
    /// fields, those of others do not.
    fn algorithm(&mut self, mut d: &[u8]) -> Option<String> {
        let id = self.oid("x509af.algorithm.id", &mut d)?;
        match id.as_str() {
            "1.2.840.10045.2.1" | "1.3.132.1.12" => {
                self.curve(d);
            }
            "1.2.840.10040.4.1" if !d.is_empty() => {
                self.node("x509af.DSS_Params_element");
                self.dsa(d);
            }
            "1.2.840.113549.1.1.10" if !d.is_empty() => {
                self.node(self.alg(
                    "pkcs1.RSASSA_PSS_params_element",
                    "pkixalgs.RSASSA_PSS_params_element",
                ));
                self.pss(d);
            }
            _ => {}
        }
        Some(id)
    }

    /// RSASSA-PSS parameters (RFC 4055).
    fn pss(&mut self, mut d: &[u8]) -> Option<()> {
        let mut d = want(&mut d, SEQUENCE)?;
        if let Some(mut hash) = want(&mut d, 0xa0) {
            self.node(self.alg(
                "pkcs1.hashAlgorithm_element",
                "pkixalgs.hashAlgorithm_element",
            ));
            self.plain_algorithm(want(&mut hash, SEQUENCE)?);
        }
        if let Some(mut mask) = want(&mut d, 0xa1) {
            self.node(self.alg(
                "pkcs1.maskGenAlgorithm_element",
                "pkixalgs.maskGenAlgorithm_element",
            ));
            let mut mask = want(&mut mask, SEQUENCE)?;
            let id = self.oid("x509af.algorithm.id", &mut mask)?;
            if id == "1.2.840.113549.1.1.8" && !mask.is_empty() {
                self.node(self.alg(
                    "pkcs1.HashAlgorithm_element",
                    "pkixalgs.HashAlgorithm_element",
                ));
                self.plain_algorithm(want(&mut mask, SEQUENCE)?);
            }
        }
        if let Some(mut salt) = want(&mut d, 0xa2) {
            let name = self.alg("pkcs1.saltLength", "pkixalgs.saltLength");
            self.int(name, want(&mut salt, INTEGER)?);
        }
        if let Some(mut trailer) = want(&mut d, 0xa3) {
            let name = self.alg("pkcs1.trailerField", "pkixalgs.trailerField");
            self.int(name, want(&mut trailer, INTEGER)?);
        }
        Some(())
    }

    /// A hash algorithm, whose parameters are not looked at.
    fn plain_algorithm(&mut self, mut d: &[u8]) {
        self.oid("x509af.algorithm.id", &mut d);
    }

    /// DSA parameters (RFC 3279).
    fn dsa(&mut self, mut d: &[u8]) -> Option<()> {
        let mut d = want(&mut d, SEQUENCE)?;
        for name in ["x509af.p", "x509af.q", "x509af.g"] {
            self.octets(name, want(&mut d, INTEGER)?);
        }
        Some(())
    }

    /// Elliptic curve parameters: a named curve, or all of its numbers (RFC 3279).
    fn curve(&mut self, mut d: &[u8]) -> Option<()> {
        let choice = self.alg("pkcs1.ECParameters", "pkixalgs.ECParameters");
        if d.first() == Some(&OID) {
            self.number(choice, 1);
            let name = self.alg("pkcs1.namedCurve", "pkixalgs.namedCurve");
            self.oid(name, &mut d);
            return Some(());
        }
        let mut d = want(&mut d, SEQUENCE)?;
        self.number(choice, 0);
        self.node(self.alg(
            "pkcs1.specifiedCurve_element",
            "pkixalgs.specifiedCurve_element",
        ));
        let name = self.alg("pkcs1.version", "pkixalgs.version");
        self.int(name, want(&mut d, INTEGER)?);
        let mut field = want(&mut d, SEQUENCE)?;
        self.node(self.alg("pkcs1.fieldID_element", "pkixalgs.fieldID_element"));
        let name = self.alg("pkcs1.fieldType", "pkixalgs.fieldType");
        if self.oid(name, &mut field)? == "1.2.840.10045.1.1" {
            let name = self.alg("pkcs1.Prime_p", "pkixalgs.Prime_p");
            self.int(name, want(&mut field, INTEGER)?);
        }
        let mut curve = want(&mut d, SEQUENCE)?;
        self.node(self.alg("pkcs1.curve_element", "pkixalgs.curve_element"));
        let name = self.alg("pkcs1.a", "pkixalgs.a");
        self.octets(name, want(&mut curve, OCTET_STRING)?);
        let name = self.alg("pkcs1.b", "pkixalgs.b");
        self.octets(name, want(&mut curve, OCTET_STRING)?);
        if let Some(seed) = want(&mut curve, BIT_STRING) {
            let name = self.alg("pkcs1.seed", "pkixalgs.seed");
            self.bits(name, seed);
        }
        let name = self.alg("pkcs1.base", "pkixalgs.base");
        self.octets(name, want(&mut d, OCTET_STRING)?);
        let name = self.alg("pkcs1.order", "pkixalgs.order");
        self.int(name, want(&mut d, INTEGER)?);
        let name = self.alg("pkcs1.cofactor", "pkixalgs.cofactor");
        self.int(name, want(&mut d, INTEGER)?);
        Some(())
    }

    fn key(&mut self, mut d: &[u8]) -> Option<()> {
        self.node("x509af.algorithm_element");
        let id = self.algorithm(want(&mut d, SEQUENCE)?)?;
        let key = want(&mut d, BIT_STRING)?;
        let iso = self.compat.is_46();
        let name = "x509af.subjectPublicKey";
        if id != RSA {
            let mut value = self.bits(name, key);
            if iso && id == "1.2.840.10040.4.1" {
                self.octets("x509af.subjectPublicKey.dsa", want(&mut value, INTEGER)?);
            }
            return Some(());
        }
        let mut value = key.get(1..)?;
        if iso {
            self.bits(name, key);
        } else if value.first() == Some(&SEQUENCE) {
            self.octets(name, value);
        }
        let mut key = want(&mut value, SEQUENCE)?;
        if iso {
            self.node("x509af.subjectPublicKey.rsa");
        }
        let name = self.alg("pkcs1.modulus", "pkixalgs.modulus");
        self.octets(name, want(&mut key, INTEGER)?);
        let name = self.alg("pkcs1.publicExponent", "pkixalgs.publicExponent");
        self.int(name, want(&mut key, INTEGER)?);
        Some(())
    }

    /// The relative distinguished names of a name.
    fn name(&mut self, label: &'static str, d: &[u8]) {
        self.number(label, count(d));
        for rdn in all(d, SET) {
            self.number("x509if.RDNSequence_item", count(rdn));
            self.relative_name(rdn);
        }
    }

    fn relative_name(&mut self, d: &[u8]) {
        for mut a in all(d, SEQUENCE) {
            self.node("x509if.RelativeDistinguishedName_item_element");
            if let Some(id) = self.oid("x509if.oid", &mut a) {
                self.value(&id, a);
            }
        }
    }

    /// The value of an attribute.
    fn value(&mut self, id: &str, mut d: &[u8]) -> Option<()> {
        let (tag, value) = take(&mut d)?;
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
        Some(())
    }

    fn directory_string(&mut self, tag: u8, d: &[u8]) {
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

    fn general_names(&mut self, label: &'static str, mut d: &[u8]) {
        self.number(label, count(d));
        while self.general_name("x509ce.GeneralName", &mut d).is_some() {}
    }

    /// A general name, which `label` gives the number of its choice.
    fn general_name(&mut self, label: &'static str, d: &mut &[u8]) -> Option<()> {
        let (tag, value) = take(d)?;
        let choice = match tag {
            0xa0 | 0xa3..=0xa5 | 0x81 | 0x82 | 0x86..=0x88 => tag & 0x1f,
            _ => return None,
        };
        self.number(label, usize::from(choice));
        match choice {
            0 => {
                self.node("x509ce.otherName_element");
                self.other_name(value);
            }
            1 => self.out.put("x509ce.rfc822Name", || ascii(value)),
            2 => self.out.put("x509ce.dNSName", || ascii(value)),
            3 => self.node("x509ce.x400Address_element"),
            4 => {
                let mut value = value;
                if let Some(name) = want(&mut value, SEQUENCE) {
                    self.number("x509ce.directoryName", 0);
                    self.name("x509if.rdnSequence", name);
                }
            }
            5 => self.node("x509ce.ediPartyName_element"),
            6 => self
                .out
                .put("x509ce.uniformResourceIdentifier", || ascii(value)),
            7 => self.address(value),
            _ => self.out.put("x509ce.registeredID", || oid(value)),
        }
        Some(())
    }

    fn other_name(&mut self, mut d: &[u8]) -> Option<()> {
        let id = self.oid("x509ce.type_id", &mut d)?;
        let mut value = want(&mut d, 0xa0)?;
        let (tag, name) = match id.as_str() {
            "1.3.6.1.4.1.311.20.2.3" => (UTF8, "x509sat.UTF8String"),
            "1.3.6.1.5.5.7.8.5" => (UTF8, "pkixqualified.XmppAddr"),
            "1.3.6.1.5.5.7.8.7" => (IA5, "pkixqualified.SRVName"),
            _ => return None,
        };
        let value = want(&mut value, tag)?;
        self.out.put(name, || text(tag, value));
        Some(())
    }

    /// An address, and in name constraints its mask. 4.2 shows only one without a mask.
    fn address(&mut self, d: &[u8]) {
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
                    self.octets("x509ce.IPAddress.unknown", d);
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

    fn extension(&mut self, mut d: &[u8]) -> Option<()> {
        let id = self.oid("x509af.extension.id", &mut d)?;
        if let Some(critical) = want(&mut d, BOOLEAN) {
            self.boolean("x509af.critical", critical.first().is_some_and(|&b| b != 0));
        }
        let value = want(&mut d, OCTET_STRING)?;
        self.extension_value(&id, value)
    }

    fn extension_value(&mut self, id: &str, mut d: &[u8]) -> Option<()> {
        let d = &mut d;
        match id {
            "2.5.29.9" => {
                let list = want(d, SEQUENCE)?;
                self.number("x509ce.AttributesSyntax", count(list));
                for mut a in all(list, SEQUENCE) {
                    self.node("x509ce.Attribute_element");
                    let id = self.oid("x509if.oid", &mut a)?;
                    let mut values = want(&mut a, SET)?;
                    self.number("x509if.values", count(values));
                    while !values.is_empty() {
                        let before = values;
                        take(&mut values)?;
                        self.value(&id, before);
                    }
                }
            }
            "2.5.29.14" => {
                self.octets("x509ce.SubjectKeyIdentifier", want(d, OCTET_STRING)?);
            }
            "2.5.29.15" => {
                self.flags("x509ce.KeyUsage", &KEY_USAGE, want(d, BIT_STRING)?);
            }
            "2.5.29.16" => {
                let mut period = want(d, SEQUENCE)?;
                self.node("x509ce.PrivateKeyUsagePeriod_element");
                let iso = self.compat.is_46();
                for (tag, name) in [(0x80, "x509ce.notBefore"), (0x81, "x509ce.notAfter")] {
                    if let Some(time) =
                        want(&mut period, tag).and_then(|t| generalized_time(t, iso))
                    {
                        self.out.put(name, || time);
                    }
                }
            }
            "2.5.29.17" | "2.5.29.18" => {
                self.general_names("x509ce.GeneralNames", want(d, SEQUENCE)?);
            }
            "2.5.29.19" => {
                let mut basic = want(d, SEQUENCE)?;
                self.node("x509ce.BasicConstraintsSyntax_element");
                if let Some(ca) = want(&mut basic, BOOLEAN) {
                    self.boolean("x509ce.cA", ca.first().is_some_and(|&b| b != 0));
                }
                self.uint("x509ce.pathLenConstraint", want(&mut basic, INTEGER)?);
            }
            "2.5.29.30" => self.name_constraints(want(d, SEQUENCE)?)?,
            "2.5.29.31" | "2.5.29.46" => {
                let list = want(d, SEQUENCE)?;
                self.number("x509ce.CRLDistPointsSyntax", count(list));
                for point in all(list, SEQUENCE) {
                    self.node("x509ce.DistributionPoint_element");
                    self.distribution_point(point);
                }
            }
            // (Microsoft's application policies have the same layout)
            "2.5.29.32" | "1.3.6.1.4.1.311.21.10" => self.policies(want(d, SEQUENCE)?),
            "2.5.29.33" => {
                let list = want(d, SEQUENCE)?;
                self.number("x509ce.PolicyMappingsSyntax", count(list));
                for mut m in all(list, SEQUENCE) {
                    self.node("x509ce.PolicyMappingsSyntax_item_element");
                    self.oid("x509ce.issuerDomainPolicy", &mut m)?;
                    self.oid("x509ce.subjectDomainPolicy", &mut m)?;
                }
            }
            "2.5.29.35" => {
                let mut key = want(d, SEQUENCE)?;
                self.node("x509ce.AuthorityKeyIdentifier_element");
                if let Some(id) = want(&mut key, 0x80) {
                    self.octets("x509ce.keyIdentifier", id);
                }
                if let Some(names) = want(&mut key, 0xa1) {
                    self.general_names("x509ce.authorityCertIssuer", names);
                }
                if let Some(serial) = want(&mut key, 0x82) {
                    self.octets("x509ce.authorityCertSerialNumber", serial);
                }
            }
            "2.5.29.36" => {
                let mut limits = want(d, SEQUENCE)?;
                self.node("x509ce.PolicyConstraintsSyntax_element");
                for (tag, name) in [
                    (0x80, "x509ce.requireExplicitPolicy"),
                    (0x81, "x509ce.inhibitPolicyMapping"),
                ] {
                    if let Some(n) = want(&mut limits, tag) {
                        self.uint(name, n);
                    }
                }
            }
            "2.5.29.37" => {
                let list = want(d, SEQUENCE)?;
                self.number("x509ce.KeyPurposeIDs", count(list));
                for id in all(list, OID) {
                    self.out.put("x509ce.KeyPurposeId", || oid(id));
                }
            }
            "2.5.29.54" => self.uint("x509ce.SkipCerts", want(d, INTEGER)?),
            "1.3.6.1.5.5.7.1.1" => {
                let list = want(d, SEQUENCE)?;
                self.number("pkix1implicit.AuthorityInfoAccessSyntax", count(list));
                for mut a in all(list, SEQUENCE) {
                    self.node("pkix1implicit.AccessDescription_element");
                    if self.oid("pkix1implicit.accessMethod", &mut a).is_some() {
                        self.general_name("pkix1implicit.accessLocation", &mut a);
                    }
                }
            }
            "1.3.6.1.5.5.7.1.24" => {
                let list = want(d, SEQUENCE)?;
                self.number("pkix1explicit.Features", count(list));
                for n in all(list, INTEGER) {
                    self.int("pkix1explicit.Features_item", n);
                }
            }
            "1.3.6.1.4.1.11129.2.4.2" => {
                let list = want(d, OCTET_STRING)?;
                (self.timestamps)(list, self.compat, self.out);
            }
            "1.3.6.1.4.1.311.20.2" => {
                let name = want(d, BMP)?;
                self.out.put("x509sat.BMPString", || wide::<2>(name));
            }
            "1.3.6.1.4.1.311.21.1" => self.int("x509sat.Integer", want(d, INTEGER)?),
            "1.3.6.1.4.1.311.21.7" => {
                let mut template = want(d, SEQUENCE)?;
                self.node("x509ce.CertificateTemplate_element");
                self.oid("x509ce.templateID", &mut template)?;
                let major = want(&mut template, INTEGER)?;
                self.int("x509ce.templateMajorVersion", major);
                let minor = want(&mut template, INTEGER)?;
                self.int("x509ce.templateMinorVersion", minor);
            }
            "2.16.840.1.113730.1.1" => {
                self.flags(
                    "ns_cert_exts.CertType",
                    &NETSCAPE_TYPES,
                    want(d, BIT_STRING)?,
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
                    _ => return None,
                };
                let value = want(d, IA5)?;
                self.out.put(name, || ascii(value));
            }
        }
        Some(())
    }

    fn name_constraints(&mut self, mut d: &[u8]) -> Option<()> {
        self.node("x509ce.NameConstraintsSyntax_element");
        for (tag, name) in [
            (0xa0, "x509ce.permittedSubtrees"),
            (0xa1, "x509ce.excludedSubtrees"),
        ] {
            let Some(trees) = want(&mut d, tag) else {
                continue;
            };
            self.number(name, count(trees));
            for mut tree in all(trees, SEQUENCE) {
                self.node("x509ce.GeneralSubtree_element");
                self.general_name("x509ce.base", &mut tree)?;
                for (tag, name) in [(0x80, "x509ce.minimum"), (0x81, "x509ce.maximum")] {
                    if let Some(n) = want(&mut tree, tag) {
                        self.uint(name, n);
                    }
                }
            }
        }
        Some(())
    }

    fn distribution_point(&mut self, mut d: &[u8]) -> Option<()> {
        if let Some(mut point) = want(&mut d, 0xa0) {
            let (tag, value) = take(&mut point)?;
            match tag {
                0xa0 => {
                    self.number("x509ce.distributionPoint", 0);
                    self.general_names("x509ce.fullName", value);
                }
                0xa1 => {
                    self.number("x509ce.distributionPoint", 1);
                    self.number("x509ce.nameRelativeToCRLIssuer", count(value));
                    self.relative_name(value);
                }
                _ => return None,
            }
        }
        if let Some(reasons) = want(&mut d, 0x81) {
            self.flags("x509ce.reasons", &REASONS, reasons);
        }
        if let Some(issuer) = want(&mut d, 0xa2) {
            self.general_names("x509ce.cRLIssuer", issuer);
        }
        Some(())
    }

    fn policies(&mut self, d: &[u8]) {
        self.number("x509ce.CertificatePoliciesSyntax", count(d));
        for mut policy in all(d, SEQUENCE) {
            self.node("x509ce.PolicyInformation_element");
            self.oid("x509ce.policyIdentifier", &mut policy);
            let Some(qualifiers) = want(&mut policy, SEQUENCE) else {
                continue;
            };
            self.number("x509ce.policyQualifiers", count(qualifiers));
            for q in all(qualifiers, SEQUENCE) {
                self.node("x509ce.PolicyQualifierInfo_element");
                self.qualifier(q);
            }
        }
    }

    fn qualifier(&mut self, mut d: &[u8]) -> Option<()> {
        match self.oid("x509ce.id", &mut d)?.as_str() {
            "1.3.6.1.5.5.7.2.1" => {
                let practice = want(&mut d, IA5)?;
                self.out
                    .put("pkix1explicit.DirectoryString", || ascii(practice));
            }
            "1.3.6.1.5.5.7.2.2" => {
                let mut notice = want(&mut d, SEQUENCE)?;
                self.node("pkix1implicit.UserNotice_element");
                if let Some(mut reference) = want(&mut notice, SEQUENCE) {
                    self.node("pkix1implicit.noticeRef_element");
                    self.display("pkix1implicit.organization", &mut reference)?;
                    let numbers = want(&mut reference, SEQUENCE)?;
                    self.number("pkix1implicit.noticeNumbers", count(numbers));
                    for n in all(numbers, INTEGER) {
                        self.int("pkix1implicit.noticeNumbers_item", n);
                    }
                }
                self.display("pkix1implicit.explicitText", &mut notice)?;
            }
            _ => {}
        }
        Some(())
    }

    /// Text of a user notice in one of four types.
    fn display(&mut self, label: &'static str, d: &mut &[u8]) -> Option<()> {
        let (tag, value) = take(d)?;
        let (choice, name) = match tag {
            IA5 => (0, "pkix1implicit.ia5String"),
            VISIBLE => (1, "pkix1implicit.visibleString"),
            BMP => (2, "pkix1implicit.bmpString"),
            UTF8 => (3, "pkix1implicit.utf8String"),
            _ => return None,
        };
        self.number(label, choice);
        self.out.put(name, || text(tag, value));
        Some(())
    }
}

/// The text of a string type.
fn text(tag: u8, d: &[u8]) -> String {
    match tag {
        UTF8 => utf8(d),
        TELETEX => teletex(d),
        UNIVERSAL => wide::<4>(d),
        BMP => wide::<2>(d),
        _ => ascii(d),
    }
}
