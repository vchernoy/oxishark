//! JA3, JA3S and JA4 fingerprints of TLS hello messages (issue #732).
//!
//! The strings follow the public JA3/JA4 descriptions and were checked against tshark 4.2.2 and
//! 4.6.10 output (`docs/tshark-behaviour.md`, "TLS fingerprints"). The two hashes (MD5 and SHA-256)
//! are in `tls_hash` (no dependency is needed).

use crate::tls_hash::{md5, sha256};
use std::fmt::{Display, Write as _};

/// A GREASE value (RFC 8701): both bytes are the same and end in `a`.
fn grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

/// What the fingerprints read from a hello, collected while it is dissected.
#[derive(Debug, Default)]
pub(crate) struct Hello {
    pub(crate) version: u16,
    pub(crate) ciphers: Vec<u16>,
    pub(crate) exts: Vec<u16>,
    /// One list per extension: tshark joins the lists of repeated extensions with a comma.
    pub(crate) groups: Vec<Vec<u16>>,
    pub(crate) formats: Vec<Vec<u8>>,
    pub(crate) sigalgs: Vec<u16>,
    pub(crate) versions: Vec<u16>,
    /// The first name.
    pub(crate) alpn: Option<Vec<u8>>,
    pub(crate) sni: bool,
    /// The list of extensions was cut: the JA3 string of a client ends before the groups.
    pub(crate) cut: bool,
}

fn join(v: impl Iterator<Item = impl Display>) -> String {
    let mut out = String::new();
    for x in v {
        let dash = if out.is_empty() { "" } else { "-" };
        let _ = write!(out, "{dash}{x}");
    }
    out
}

fn hex(b: &[u8]) -> String {
    crate::dissect::hex_text(b)
}

fn hex4(v: &[u16]) -> String {
    let mut out = String::with_capacity(v.len() * 5);
    for x in v {
        let comma = if out.is_empty() { "" } else { "," };
        let _ = write!(out, "{comma}{x:04x}");
    }
    out
}

/// The first 12 hex digits of a SHA-256 (tshark 4.6 shows zeros for an empty list, 4.2 the hash
/// of the empty string).
fn short(s: &str, level: u8) -> String {
    if s.is_empty() && level >= 2 {
        "0".repeat(12)
    } else {
        hex(&sha256(s.as_bytes()))[..12].to_string()
    }
}

/// The last two characters of the JA4 `a` part: the first and last character of the first ALPN name.
fn alpn_code(alpn: Option<&[u8]>) -> String {
    match alpn {
        Some(a) if !a.is_empty() => {
            let (f, l) = (
                a.first().copied().unwrap_or(0),
                a.last().copied().unwrap_or(0),
            );
            if f.is_ascii_alphanumeric() && l.is_ascii_alphanumeric() {
                format!("{}{}", char::from(f), char::from(l))
            } else {
                let x = hex(a);
                let mut ends = x.chars();
                let (first, last) = (ends.next().unwrap_or('0'), ends.next_back().unwrap_or('0'));
                format!("{first}{last}")
            }
        }
        _ => "00".to_string(),
    }
}

/// The fields of a hello: JA3 and JA4 of a `ClientHello`, JA3S of a `ServerHello`.
/// `level` is `Compat::ja_level`: 0 has no JA4, 2 and up hash an empty list to zeros, 3 drops GREASE
/// from the signature algorithms.
#[allow(clippy::many_single_char_names)]
pub(crate) fn fingerprints(h: &Hello, server: bool, level: u8) -> Vec<(&'static str, String)> {
    let exts: Vec<u16> = h.exts.iter().copied().filter(|&e| !grease(e)).collect();
    let mut out = Vec::new();
    if server {
        let full = format!(
            "{},{},{}",
            h.version,
            h.ciphers.first().copied().unwrap_or_default(),
            join(exts.iter())
        );
        out.push(("tls.handshake.ja3s_full", full.clone()));
        out.push(("tls.handshake.ja3s", hex(&md5(full.as_bytes()))));
        return out;
    }
    let ciphers: Vec<u16> = h.ciphers.iter().copied().filter(|&c| !grease(c)).collect();
    let groups: Vec<String> = h
        .groups
        .iter()
        .map(|g| join(g.iter().filter(|&&g| !grease(g))))
        .collect();
    let full = if h.cut {
        format!(
            "{},{},{}",
            h.version,
            join(ciphers.iter()),
            join(exts.iter())
        )
    } else {
        format!(
            "{},{},{},{},{}",
            h.version,
            join(ciphers.iter()),
            join(exts.iter()),
            groups.join(","),
            h.formats
                .iter()
                .map(|f| join(f.iter()))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    // JA4: protocol, highest offered version, SNI, counts, first ALPN name.
    let top = h
        .versions
        .iter()
        .copied()
        .filter(|&v| v != 0 && !grease(v))
        .max()
        .unwrap_or(h.version);
    let ver = match top {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        // (SSL 2 and what would be SSL 1)
        0x0002 => "s2",
        0x0100 => "s1",
        0xfeff if level > 1 => "d1",
        0xfefd if level > 1 => "d2",
        0xfefc if level > 1 => "d3",
        _ => "00",
    };
    let alpn = alpn_code(h.alpn.as_deref());
    let a = format!(
        "t{ver}{}{:02}{:02}{alpn}",
        if h.sni { 'd' } else { 'i' },
        ciphers.len().min(99),
        exts.len().min(99)
    );
    let mut sorted_c = ciphers;
    sorted_c.sort_unstable();
    let mut sorted_e: Vec<u16> = exts.into_iter().filter(|&e| e != 0 && e != 16).collect();
    sorted_e.sort_unstable();
    let sig: Vec<u16> = h
        .sigalgs
        .iter()
        .copied()
        .filter(|&s| !(level >= 3 && grease(s)))
        .collect();
    let (c, e) = (hex4(&sorted_c), hex4(&sorted_e));
    let tail = if sig.is_empty() {
        String::new()
    } else {
        format!("_{}", hex4(&sig))
    };
    let ja4 = format!(
        "{a}_{}_{}",
        short(&c, level),
        short(&format!("{e}{tail}"), level)
    );
    if level > 0 {
        out.push(("tls.handshake.ja4", ja4));
        out.push(("tls.handshake.ja4_r", format!("{a}_{c}_{e}{tail}")));
    }
    out.push(("tls.handshake.ja3_full", full.clone()));
    out.push(("tls.handshake.ja3", hex(&md5(full.as_bytes()))));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_digests() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(&[b'a'; 100])),
            "2816597888e4a0d3a36b82b83316ab32680eb8f00f8cd3b904d681246d285a0e"
        );
    }

    #[test]
    fn hashes_match_tshark_output() {
        // from tshark 4.2.2 and 4.6.10 on corpus/synthetic/tls_ja.pcap, frame 4
        assert_eq!(
            hex(&md5(b"771,4865-49195,0-10-11-13-16-43,29-23,0")),
            "87991a9b84cb5b4bc5f84c5ecad46032"
        );
        assert_eq!(short("1301,c02b", 3), "777cda164f4b");
        assert_eq!(short("", 1), "e3b0c44298fc");
        assert_eq!(short("", 2), "000000000000");
    }

    #[test]
    fn grease_values() {
        assert!(grease(0x0a0a) && grease(0xfafa) && !grease(0x0a1a) && !grease(0x1301));
    }
}
