//! The texts of FTP commands and replies: lines out of the Telnet stream, addresses of data
//! connections, paths, numbers.
//!
//! Behaviour observed with Zeek 9.0.2, by printing its `ftp_request` and `ftp_reply` events and by
//! calling the script functions named below on many inputs.
use std::net::{IpAddr, Ipv6Addr};

/// A line longer than this stops the analysis of the connection.
const MAX_LINE: usize = 1 << 20;

/// Where the reader is in a Telnet command (RFC 854), which FTP control connections may carry.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Telnet {
    #[default]
    Text,
    /// After `IAC` (255).
    Command,
    /// After `WILL`, `WONT`, `DO` or `DONT`: the option comes next.
    Option,
    /// In a subnegotiation, up to `IAC SE`.
    Sub,
    SubCommand,
}

/// One direction of a control connection cut into lines. A line ends with LF or CR LF; a CR alone
/// stays in the text, NUL bytes and Telnet commands are dropped.
#[derive(Debug, Default)]
pub(super) struct Lines {
    line: Vec<u8>,
    telnet: Telnet,
    /// A line grew too long.
    pub(super) failed: bool,
}

impl Lines {
    /// Adds bytes; returns the lines now complete, without their ends.
    pub(super) fn feed(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        const IAC: u8 = 255;
        let mut out = Vec::new();
        for &b in data {
            match self.telnet {
                Telnet::Text => match b {
                    IAC => self.telnet = Telnet::Command,
                    0 => {}
                    b'\n' => {
                        if self.line.last() == Some(&b'\r') {
                            self.line.pop();
                        }
                        out.push(std::mem::take(&mut self.line));
                    }
                    _ => self.line.push(b),
                },
                Telnet::Command => {
                    self.telnet = match b {
                        250 => Telnet::Sub,
                        251..=254 => Telnet::Option,
                        _ => Telnet::Text,
                    };
                    if b == IAC {
                        self.line.push(b);
                    }
                }
                Telnet::Option => self.telnet = Telnet::Text,
                Telnet::Sub => {
                    if b == IAC {
                        self.telnet = Telnet::SubCommand;
                    }
                }
                Telnet::SubCommand => {
                    self.telnet = if b == 240 { Telnet::Text } else { Telnet::Sub };
                }
            }
        }
        if self.line.len() > MAX_LINE {
            self.failed = true;
            self.line = Vec::new();
        }
        out
    }

    /// The text after the last line end, at the end of the stream; none inside a Telnet command.
    pub(super) fn rest(&mut self) -> Option<Vec<u8>> {
        let mut line = std::mem::take(&mut self.line);
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        (!line.is_empty() && self.telnet == Telnet::Text).then_some(line)
    }
}

fn skip_blanks(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
    s.get(n..).unwrap_or_default()
}

/// A command line as (command in upper case, argument); `None` when its first word cannot be a
/// command: 3 to 100 printable characters.
pub(super) fn request(line: &[u8]) -> Option<(String, Vec<u8>)> {
    let line = skip_blanks(line);
    let end = line
        .iter()
        .position(|b| matches!(b, b' ' | 0x09..=0x0d))
        .unwrap_or(line.len());
    let (word, rest) = line.split_at_checked(end)?;
    if !(3..=100).contains(&word.len()) || !word.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    let command = String::from_utf8_lossy(word).to_ascii_uppercase();
    Some((command, skip_blanks(rest).to_vec()))
}

/// One reply line.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Reply {
    /// The code (0 inside a multi-line reply), the text and whether more lines follow.
    Line(u16, Vec<u8>, bool),
    /// An empty line.
    Nothing,
    /// Not an FTP reply (a protocol violation).
    Bad,
}

/// Reads a reply line; `open` is the code of the multi-line reply it stands in, if any.
pub(super) fn reply(line: &[u8], open: &mut Option<u16>) -> Reply {
    if line.is_empty() {
        return Reply::Nothing;
    }
    let digits = line
        .first_chunk::<3>()
        .filter(|d| d.iter().all(u8::is_ascii_digit));
    let code = digits.map(|d| {
        d.iter()
            .fold(0u16, |n, b| n * 10 + u16::from(b.saturating_sub(b'0')))
    });
    let after = line.get(3..).unwrap_or_default();
    if let Some(inside) = *open {
        if code == Some(inside) && after.first() == Some(&b' ') {
            *open = None;
            return Reply::Line(inside, skip_blanks(after).to_vec(), false);
        }
        return Reply::Line(0, line.to_vec(), true);
    }
    let Some(code) = code.filter(|c| *c >= 100) else {
        return Reply::Bad;
    };
    match after.split_first() {
        None => Reply::Line(code, Vec::new(), false),
        Some((b' ', text)) => Reply::Line(code, skip_blanks(text).to_vec(), false),
        Some((b'-', text)) => {
            *open = Some(code);
            Reply::Line(code, skip_blanks(text).to_vec(), true)
        }
        Some(_) => Reply::Bad,
    }
}

/// A number as C's `strtol` reads it (blanks, a sign, digits; 0 without digits), saturating, and
/// what follows it.
fn number(s: &[u8]) -> (i64, &[u8]) {
    let blanks = s
        .iter()
        .take_while(|b| matches!(b, b' ' | 0x09..=0x0d))
        .count();
    let mut rest = s.get(blanks..).unwrap_or_default();
    let negative = rest.first() == Some(&b'-');
    if matches!(rest.first(), Some(b'-' | b'+')) {
        rest = rest.get(1..).unwrap_or_default();
    }
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    let Some((number, rest)) = rest.split_at_checked(digits).filter(|(n, _)| !n.is_empty()) else {
        return (0, s);
    };
    let value = number.iter().fold(0i64, |n, b| {
        n.saturating_mul(10)
            .saturating_add(i64::from(b.saturating_sub(b'0')))
    });
    (if negative { -value } else { value }, rest)
}

/// An address and port `h1,h2,h3,h4,p1,p2`, as in `PORT` (Zeek's `parse_ftp_port`).
pub(super) fn port(text: &[u8]) -> Option<(IpAddr, u16)> {
    let mut bytes = [0u8; 6];
    let mut rest = text;
    for (i, byte) in bytes.iter_mut().enumerate() {
        if i > 0 {
            rest = rest.strip_prefix(b",")?;
        }
        let (value, after) = number(rest);
        if after.len() == rest.len() {
            return None;
        }
        *byte = u8::try_from(value).ok()?;
        rest = after;
    }
    let [a, b, c, d, high, low] = bytes;
    Some((IpAddr::from([a, b, c, d]), u16::from_be_bytes([high, low])))
}

/// The address in the reply to `PASV` (Zeek's `parse_ftp_pasv`): after the first `(`, or else the
/// numbers around the first comma.
pub(super) fn pasv(text: &[u8]) -> Option<(IpAddr, u16)> {
    if let Some(at) = text.iter().position(|b| *b == b'(') {
        return port(text.get(at + 1..)?);
    }
    let comma = text.iter().position(|b| *b == b',')?;
    let before = text.get(..comma)?;
    let digits = before
        .iter()
        .rev()
        .take_while(|b| b.is_ascii_digit())
        .count();
    port(text.get(comma - digits..)?)
}

/// `<d>protocol<d>address<d>port<d>`, as in `EPRT` (Zeek's `parse_eftp_port`). An empty address is
/// `::`.
pub(super) fn eprt(text: &[u8]) -> Option<(IpAddr, u16)> {
    let (delimiter, rest) = skip_blanks(text).split_first()?;
    let delimiter = std::slice::from_ref(delimiter);
    let (_, rest) = number(rest);
    let rest = rest.strip_prefix(delimiter)?;
    let end = rest.iter().position(|b| delimiter.contains(b))?;
    let (address, rest) = rest.split_at_checked(end)?;
    let address = std::str::from_utf8(address).ok()?.trim_start();
    let address = if address.is_empty() {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        self::address(address)?
    };
    let (port, rest) = number(rest.strip_prefix(delimiter)?);
    rest.strip_prefix(delimiter)?;
    Some((address, u16::try_from(port).ok()?))
}

/// An address; IPv4 numbers may have leading zeros, and an IPv4 address written as IPv6 is IPv4.
fn address(text: &str) -> Option<IpAddr> {
    if let Ok(a) = text.parse::<IpAddr>() {
        return Some(a.to_canonical());
    }
    let mut bytes = [0u8; 4];
    let mut parts = text.split('.');
    for b in &mut bytes {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        *b = part.parse().ok()?;
    }
    parts.next().is_none().then(|| IpAddr::from(bytes))
}

/// The address in the reply to `EPSV` (Zeek's `parse_ftp_epsv`): after the first `(`.
pub(super) fn epsv(text: &[u8]) -> Option<(IpAddr, u16)> {
    let at = text.iter().position(|b| *b == b'(')?;
    eprt(text.get(at + 1..)?)
}

/// The last number in a text, or 0 (Zeek's `extract_count(s, F)`).
pub(super) fn last_count(text: &[u8]) -> u64 {
    let Some(end) = text.iter().rposition(u8::is_ascii_digit) else {
        return 0;
    };
    let digits = text.get(..=end).unwrap_or_default();
    let start = digits
        .iter()
        .rposition(|b| !b.is_ascii_digit())
        .map_or(0, |i| i + 1);
    digits
        .get(start..)
        .unwrap_or_default()
        .iter()
        .fold(0u64, |n, b| {
            n.saturating_mul(10)
                .saturating_add(u64::from(b.saturating_sub(b'0')))
        })
}

/// Whether a text begins with a drive (`C:\` or `C:/`).
fn drive(s: &[u8]) -> bool {
    matches!(s, [letter, b':', b'/' | b'\\', ..] if letter.is_ascii_alphabetic())
}

/// The first path in a text, up to a blank or a quote (Zeek's `extract_path`); empty without one.
pub(super) fn path_in(text: &[u8]) -> Vec<u8> {
    let start = (0..text.len()).find(|&i| {
        let rest = text.get(i..).unwrap_or_default();
        rest.first() == Some(&b'/') || drive(rest)
    });
    let rest = start.and_then(|i| text.get(i..)).unwrap_or_default();
    let mut end = 0;
    while let Some(b) = rest.get(end) {
        match b {
            b'"' | b' ' => break,
            // A backslash protects a blank.
            b'\\' if rest.get(end + 1) == Some(&b' ') => end += 2,
            _ => end += 1,
        }
    }
    rest.get(..end).unwrap_or_default().to_vec()
}

/// `name` seen from `dir`, without `.`, `..` and repeated slashes where they can be resolved
/// (Zeek's `build_path_compressed`).
pub(super) fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    if dir.is_empty() || name.first() == Some(&b'/') || drive(name) {
        return compress(name);
    }
    let mut path = dir.to_vec();
    if !path.ends_with(b"/") {
        path.push(b'/');
    }
    path.extend_from_slice(name);
    compress(&path)
}

/// Zeek's `compress_path`.
fn compress(path: &[u8]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for (i, part) in path.split(|b| *b == b'/').enumerate() {
        match part {
            b"" | b"." if i > 0 => {}
            b".." => match parts.last().copied() {
                None | Some(b"" | b"..") => parts.push(part),
                Some(b".") => {
                    parts.pop();
                    parts.push(part);
                }
                Some(_) => {
                    parts.pop();
                }
            },
            _ => parts.push(part),
        }
    }
    if parts.as_slice() == [b""] && path.first() == Some(&b'/') {
        return b"/".to_vec();
    }
    parts.join(&b'/')
}

/// Whether `text` contains `word`, in time linear in both (Knuth, Morris and Pratt).
pub(super) fn contains(text: &[u8], word: &[u8]) -> bool {
    if word.is_empty() {
        return true;
    }
    if word.len() > text.len() {
        return false;
    }
    // border[i]: length of the longest proper prefix of word[..=i] that also ends it.
    let mut border = vec![0usize; word.len()];
    let step = |border: &[usize], mut k: usize, b: u8| {
        while k > 0 && word.get(k) != Some(&b) {
            k = border.get(k - 1).copied().unwrap_or(0);
        }
        k + usize::from(word.get(k) == Some(&b))
    };
    let mut k = 0;
    for (i, &b) in word.iter().enumerate().skip(1) {
        k = step(&border, k, b);
        if let Some(e) = border.get_mut(i) {
            *e = k;
        }
    }
    let mut k = 0;
    for &b in text {
        k = step(&border, k, b);
        if k == word.len() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(data: &[u8]) -> Vec<Vec<u8>> {
        let mut l = Lines::default();
        let mut out = l.feed(data);
        out.extend(l.rest());
        // The same in single bytes.
        let mut one = Lines::default();
        let mut each: Vec<_> = data.iter().flat_map(|b| one.feed(&[*b])).collect();
        each.extend(one.rest());
        assert_eq!(out, each);
        out
    }

    #[test]
    fn lines_like_zeek() {
        assert_eq!(
            lines(b"a\rb\nc\r\n\r\nd\r\r\npart\r"),
            [&b"a\rb"[..], b"c", b"", b"d\r", b"part"]
        );
        assert_eq!(
            lines(b"a \xff\xfb\x01b\xff\xfd\xfec\xff\xffd\xff\xfa\x01\x02\xff\xf0e\xff\xf9f\0\n"),
            [b"a bc\xffdef"]
        );
        assert_eq!(lines(b"\xe9\xff\r\nx"), [&b"\xe9"[..], b"x"]);
        // An unfinished line inside a Telnet command is not given.
        assert_eq!(lines(b"x\npart\xff\xfa"), [b"x"]);
    }

    #[test]
    fn requests() {
        let r = |l: &[u8]| request(l).map(|(c, a)| format!("{c}|{}", a.escape_ascii()));
        assert_eq!(r(b"PaSs  x y ").as_deref(), Some("PASS|x y "));
        assert_eq!(r(b"QUIT\rNOOP").as_deref(), Some("QUIT|\\rNOOP"));
        assert_eq!(r(b" \tA.B").as_deref(), Some("A.B|"));
        for bad in [&b""[..], b"-", b"X1 y", b"\rNOOP", b"NOOP\x01", b"NO\xc3P"] {
            assert_eq!(r(bad), None);
        }
        assert!(request(&[b'L'; 100]).is_some());
        assert!(request(&[b'L'; 101]).is_none());
    }

    #[test]
    fn replies() {
        let mut open = None;
        let mut r = |l: &[u8]| reply(l, &mut open);
        assert_eq!(r(b"220  two"), Reply::Line(220, b"two".to_vec(), false));
        assert_eq!(r(b"221"), Reply::Line(221, b"".to_vec(), false));
        for bad in [
            &b"099 x"[..],
            b"21 x",
            b"2212",
            b"220x y",
            b"220\tx",
            b" 220 x",
        ] {
            assert_eq!(r(bad), Reply::Bad);
        }
        assert_eq!(r(b"220-a"), Reply::Line(220, b"a".to_vec(), true));
        assert_eq!(r(b"220"), Reply::Line(0, b"220".to_vec(), true));
        assert_eq!(r(b"221 b"), Reply::Line(0, b"221 b".to_vec(), true));
        assert_eq!(r(b""), Reply::Nothing);
        assert_eq!(r(b"220 "), Reply::Line(220, b"".to_vec(), false));
        assert_eq!(r(b"221 b"), Reply::Line(221, b"b".to_vec(), false));
    }

    /// What the Zeek functions of the same purpose returned for these texts.
    #[test]
    fn addresses_like_zeek() {
        let show = |a: Option<(IpAddr, u16)>| a.map_or("-".into(), |(a, p)| format!("{a} {p}"));
        for (text, want) in [
            (" 10,0,0,1,4,31 ", "10.0.0.1 1055"),
            ("10, 0, 0, 1, 4, 31", "10.0.0.1 1055"),
            ("+10,0,0,1,4,31x", "10.0.0.1 1055"),
            ("010,0,0,1,4,31,5", "10.0.0.1 1055"),
            ("0,0,0,0,0,0", "0.0.0.0 0"),
            ("10,0,0,1,4", "-"),
            ("10,0,0,1,300,31", "-"),
            ("10,,0,1,4,31", "-"),
            ("-1,0,0,1,4,31", "-"),
            ("(10,0,0,1,4,31)", "-"),
            ("", "-"),
        ] {
            assert_eq!(show(port(text.as_bytes())), want, "PORT {text}");
        }
        for (text, want) in [
            ("Entering 2 (10,0,0,1,4,31).", "10.0.0.1 1055"),
            ("Ent1ering 10,0,0,1,4,31", "10.0.0.1 1055"),
            ("227 -10,0,0,1,4,31", "10.0.0.1 1055"),
            ("Passive ( 10,0,0,1,4,31)", "10.0.0.1 1055"),
            ("Mode (x) (10,0,0,1,4,31)", "-"),
            ("text, 10,0,0,1,4,31", "-"),
            ("(10,0,0,1,4,)", "-"),
            ("text", "-"),
        ] {
            assert_eq!(show(pasv(text.as_bytes())), want, "PASV {text}");
        }
        for (text, want) in [
            ("|1|10.0.0.1|1055|", "10.0.0.1 1055"),
            (" |3|10.0.0.1|5|junk", "10.0.0.1 5"),
            ("|2|2001:db8::1|1055|", "2001:db8::1 1055"),
            ("|2|::ffff:1.2.3.4|5|", "1.2.3.4 5"),
            ("||10.0.0.1|1055|", "10.0.0.1 1055"),
            ("|1||1055|", ":: 1055"),
            ("|1| 010.0.0.1| +5|", "10.0.0.1 5"),
            ("a1a10.0.0.1a5a", "10.0.0.1 5"),
            ("|1|10.0.0.1||", "10.0.0.1 0"),
            ("|1|10.0.0.1|1055", "-"),
            ("|1|10.0.0.x|1055|", "-"),
            ("|1|10.0.0|5|", "-"),
            ("|1|10.0.0.1|65536|", "-"),
            ("|1|10.0.0.1|-1|", "-"),
            ("|1|10.0.0.1|5 |", "-"),
            ("  1|10.0.0.1|77|", "-"),
            ("|", "-"),
        ] {
            assert_eq!(show(eprt(text.as_bytes())), want, "EPRT {text}");
        }
        for (text, want) in [
            ("Extended (|||6446|).", ":: 6446"),
            ("(|1|10.0.0.9|6446|)", "10.0.0.9 6446"),
            ("(||||||6446|)", ":: 0"),
            ("(x) (|||6446|)", "-"),
            ("|||6446|", "-"),
            ("()", "-"),
        ] {
            assert_eq!(show(epsv(text.as_bytes())), want, "EPSV {text}");
        }
    }

    #[test]
    fn paths_and_numbers_like_zeek() {
        for (path, want) in [
            ("/a/b/../c", "/a/c"),
            ("./x", "./x"),
            ("a/./b", "a/b"),
            ("/..", "/.."),
            ("./..", ".."),
            ("a//b", "a/b"),
            ("/a/", "/a"),
            ("//a", "/a"),
            ("a/..", ""),
            ("/a/..", "/"),
            ("//", "/"),
            ("/a/../..", "/.."),
            ("a/../../b", "../b"),
            ("./a/../..", ".."),
            ("c:/a/../b", "c:/b"),
            ("C:\\x\\..\\y", "C:\\x\\..\\y"),
            ("", ""),
        ] {
            assert_eq!(compress(path.as_bytes()), want.as_bytes(), "{path}");
        }
        assert_eq!(join(b".", b"a/b"), b"./a/b");
        assert_eq!(join(b"/d/", b"C:/x"), b"C:/x");
        assert_eq!(join(b"", b"rel"), b"rel");
        for (text, want) in [
            ("\"/a b/c\" is cur", "/a"),
            ("\"/a\\ b\" x", "/a\\ b"),
            ("C:\\foo bar", "C:\\foo"),
            ("\"a/b\"", "/b"),
            ("none", ""),
        ] {
            assert_eq!(path_in(text.as_bytes()), want.as_bytes(), "{text}");
        }
        assert_eq!(last_count(b"x 12 (1234 bytes)"), 1234);
        assert_eq!(last_count(b"99999999999999999999 x"), u64::MAX);
        assert_eq!(last_count(b"x"), 0);
    }

    #[test]
    fn words_in_texts() {
        assert!(contains(b"abc", b""));
        assert!(contains(b"aabaabaaab", b"aabaaab"));
        assert!(!contains(b"aabaabaaab", b"aabaaaab"));
        assert!(!contains(b"", b"a"));
    }
}
