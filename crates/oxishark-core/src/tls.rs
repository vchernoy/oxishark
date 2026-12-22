//! TLS: the record layer and the unencrypted parts of the handshake (issue #566).
//!
//! Only what tshark shows without keys is read: the record header, the handshake message headers
//! and the `ClientHello` / `ServerHello` fields (version, session id, cipher suites, compression
//! methods, the SNI, ALPN and `supported_versions` extensions). Everything else in a handshake message
//! and every encrypted record is only labelled by its header. The rules below come from observed
//! tshark 4.2.2 and 4.6.10 output (`docs/tshark-behaviour.md`, "TLS").
//!
//! Safe Rust only; every read is bounds-checked and a short or malformed record yields the fields
//! that could be read before the data ran out.

use crate::dissect::Fields;

/// The handshake message types tshark names (the others show an empty handshake node).
fn known_handshake(t: u8) -> bool {
    matches!(t, 0..=6 | 8 | 11..=16 | 20..=25 | 67)
}

/// What the conversation has told about the records so far.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct State {
    /// A `ServerHello` chose TLS 1.3: records of type 23 show an opaque type.
    v13: bool,
    /// A `ChangeCipherSpec` was sent in this direction: its handshake records are encrypted.
    ccs: [bool; 2],
    /// A segment of the conversation went to TLS by the heuristic: from then on a segment that
    /// starts with a TLS record (of any type) is TLS too.
    pub(crate) bound: bool,
}

/// Where the fields go: a frame's list (which keeps only the fields asked for), or a plain list.
pub(crate) enum Sink<'a> {
    Frame(&'a mut Fields),
    List(&'a mut Vec<(&'static str, String)>),
}

impl Sink<'_> {
    fn put(&mut self, name: &'static str, value: impl FnOnce() -> String) {
        match self {
            Self::Frame(f) => f.set_text(name, value),
            Self::List(v) => v.push((name, value())),
        }
    }
}

fn be16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*d.get(at)?, *d.get(at + 1)?]))
}

fn be24(d: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(*d.get(at)?) << 16 | usize::from(be16(d, at + 1)?))
}

/// The record header of a TLS port: any known content type with a version from SSL 3.0 to TLS 1.3.
fn record_ok(ty: u8, version: u16) -> bool {
    (20..=25).contains(&ty) && (0x0300..=0x0304).contains(&version)
}

/// Whether the segment starts with a record of a known type and version.
pub(crate) fn starts_record(d: &[u8]) -> bool {
    matches!((d.first(), be16(d, 1)), (Some(&t), Some(v)) if record_ok(t, v))
}

/// tshark's heuristic for ports of no TLS dissector: the first record of a segment is a handshake
/// or application data record of SSL 3.0 to TLS 1.2 with a length of 1 to 0x47ff.
pub(crate) fn heuristic(d: &[u8]) -> bool {
    match (d.first(), be16(d, 1), be16(d, 3)) {
        (Some(22 | 23), Some(v), Some(len)) => {
            (0x0300..=0x0303).contains(&v) && (1..=0x47ff).contains(&len)
        }
        _ => false,
    }
}

/// The size of the record at the start of `d` (header included), once its header is there.
pub(crate) fn record_size(d: &[u8]) -> Option<usize> {
    be16(d, 3).map(|n| 5 + usize::from(n))
}

/// Where the complete records at the start of `d` end (`d` starts at a record). The rest is
/// `None` when it is empty or no record (the segment carries something else), or a record that
/// is cut off: `Some` of its start.
pub(crate) fn complete_end(d: &[u8]) -> (usize, bool) {
    let mut at = 0;
    loop {
        let Some(rest) = d.get(at..).filter(|r| !r.is_empty()) else {
            return (at, false);
        };
        // A cut-off header of a record type TLS knows is also waited for.
        let valid = match (rest.first(), be16(rest, 1)) {
            (Some(&t), Some(v)) => record_ok(t, v),
            (Some(&t), None) => (20..=25).contains(&t),
            _ => false,
        };
        if !valid {
            return (at, false);
        }
        match record_size(rest) {
            Some(n) if n <= rest.len() => at += n,
            _ => return (at, true),
        }
    }
}

/// Dissects the records of one segment. `registered` is a port TLS owns; otherwise the heuristic
/// took the segment (its first record is already checked). `dir` is the direction (0 or 1).
pub(crate) fn dissect(d: &[u8], registered: bool, st: &mut State, dir: usize, out: &mut Sink<'_>) {
    st.bound |= !registered;
    let mut at = 0;
    while let (Some(&ty), Some(version), Some(len)) = (d.get(at), be16(d, at + 1), be16(d, at + 3))
    {
        if !record_ok(ty, version) {
            return;
        }
        let len = usize::from(len);
        let Some(body) = d.get(at + 5..at + 5 + len) else {
            return; // the rest of the record is in another segment
        };
        let opaque = ty == 23 && st.v13;
        out.put(
            if opaque {
                "tls.record.opaque_type"
            } else {
                "tls.record.content_type"
            },
            || ty.to_string(),
        );
        out.put("tls.record.version", || format!("0x{version:04x}"));
        out.put("tls.record.length", || len.to_string());
        match ty {
            20 => {
                if let Some(c) = st.ccs.get_mut(dir) {
                    *c = true;
                }
            }
            22 if !st.ccs.get(dir).copied().unwrap_or(false) => handshake(body, st, out),
            _ => {}
        }
        at += 5 + len;
    }
}

/// The handshake messages of one record. A message that is not complete in the record (a
/// fragment) and one of an unknown type (encrypted) show no fields.
fn handshake(b: &[u8], st: &mut State, out: &mut Sink<'_>) {
    let mut p = 0;
    while let (Some(&t), Some(len)) = (b.get(p), be24(b, p + 1)) {
        let Some(body) = b.get(p + 4..p + 4 + len).filter(|_| known_handshake(t)) else {
            return;
        };
        out.put("tls.handshake.type", || t.to_string());
        out.put("tls.handshake.length", || len.to_string());
        match t {
            1 => hello(body, false, st, out),
            2 => hello(body, true, st, out),
            _ => {}
        }
        p += 4 + len;
    }
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, c| {
            let _ = write!(s, "{c:02x}");
            s
        })
}

/// A `ClientHello` (`server` false) or `ServerHello` body.
fn hello(b: &[u8], server: bool, st: &mut State, out: &mut Sink<'_>) {
    let Some(version) = be16(b, 0) else { return };
    out.put("tls.handshake.version", || format!("0x{version:04x}"));
    // 2 bytes of version, 32 of random.
    let Some(&sid_len) = b.get(34) else { return };
    out.put("tls.handshake.session_id_length", || sid_len.to_string());
    let mut p = 35;
    let sid_len = usize::from(sid_len);
    if sid_len > 0 {
        let Some(sid) = b.get(p..p + sid_len) else {
            return;
        };
        out.put("tls.handshake.session_id", || hex(sid));
        p += sid_len;
    }
    if server {
        let Some(suite) = be16(b, p) else { return };
        out.put("tls.handshake.ciphersuite", || format!("0x{suite:04x}"));
        let Some(&method) = b.get(p + 2) else { return };
        out.put("tls.handshake.comp_method", || method.to_string());
        p += 3;
    } else {
        let Some(n) = be16(b, p) else { return };
        out.put("tls.handshake.cipher_suites_length", || n.to_string());
        p += 2;
        let Some(suites) = b.get(p..p + usize::from(n)) else {
            return;
        };
        for s in suites.chunks_exact(2) {
            let v = be16(s, 0).unwrap_or_default();
            out.put("tls.handshake.ciphersuite", || format!("0x{v:04x}"));
        }
        p += usize::from(n);
        let Some(&n) = b.get(p) else { return };
        out.put("tls.handshake.comp_methods_length", || n.to_string());
        p += 1;
        let Some(methods) = b.get(p..p + usize::from(n)) else {
            return;
        };
        for m in methods {
            out.put("tls.handshake.comp_method", || m.to_string());
        }
        p += usize::from(n);
    }
    let Some(n) = be16(b, p) else { return };
    out.put("tls.handshake.extensions_length", || n.to_string());
    let list = b.get(p + 2..).unwrap_or_default();
    extensions(list.get(..usize::from(n)).unwrap_or(list), server, st, out);
}

fn extensions(b: &[u8], server: bool, st: &mut State, out: &mut Sink<'_>) {
    let mut p = 0;
    while let (Some(ty), Some(len)) = (be16(b, p), be16(b, p + 2)) {
        let Some(data) = b.get(p + 4..p + 4 + usize::from(len)) else {
            return;
        };
        out.put("tls.handshake.extension.type", || ty.to_string());
        out.put("tls.handshake.extension.len", || len.to_string());
        match ty {
            0 => server_name(data, out),
            16 => alpn(data, out),
            43 => supported_versions(data, server, st, out),
            _ => {}
        }
        p += 4 + usize::from(len);
    }
}

/// RFC 6066 `server_name`: a list of (type, length, name).
fn server_name(d: &[u8], out: &mut Sink<'_>) {
    let Some(n) = be16(d, 0) else { return };
    out.put("tls.handshake.extensions_server_name_list_len", || {
        n.to_string()
    });
    let list = d.get(2..).unwrap_or_default();
    let list = list.get(..usize::from(n)).unwrap_or(list);
    let mut p = 0;
    while let (Some(&t), Some(len)) = (list.get(p), be16(list, p + 1)) {
        out.put("tls.handshake.extensions_server_name_type", || {
            t.to_string()
        });
        out.put("tls.handshake.extensions_server_name_len", || {
            len.to_string()
        });
        let Some(name) = list.get(p + 3..p + 3 + usize::from(len)) else {
            return;
        };
        out.put("tls.handshake.extensions_server_name", || {
            String::from_utf8_lossy(name).into_owned()
        });
        p += 3 + usize::from(len);
    }
}

/// RFC 7301 `application_layer_protocol_negotiation`: a list of length-prefixed names.
fn alpn(d: &[u8], out: &mut Sink<'_>) {
    let Some(n) = be16(d, 0) else { return };
    out.put("tls.handshake.extensions_alpn_len", || n.to_string());
    let list = d.get(2..).unwrap_or_default();
    let list = list.get(..usize::from(n)).unwrap_or(list);
    let mut p = 0;
    while let Some(&len) = list.get(p) {
        out.put("tls.handshake.extensions_alpn_str_len", || len.to_string());
        let Some(name) = list.get(p + 1..p + 1 + usize::from(len)) else {
            return;
        };
        out.put("tls.handshake.extensions_alpn_str", || {
            String::from_utf8_lossy(name).into_owned()
        });
        p += 1 + usize::from(len);
    }
}

/// RFC 8446 `supported_versions`: a list in a `ClientHello`, the chosen version in a `ServerHello`.
fn supported_versions(d: &[u8], server: bool, st: &mut State, out: &mut Sink<'_>) {
    if server {
        if let Some(v) = be16(d, 0) {
            out.put("tls.handshake.extensions.supported_version", || {
                format!("0x{v:04x}")
            });
            st.v13 |= v == 0x0304;
        }
        return;
    }
    let Some(&n) = d.first() else { return };
    out.put("tls.handshake.extensions.supported_versions_len", || {
        n.to_string()
    });
    let list = d.get(1..).unwrap_or_default();
    for v in list.get(..usize::from(n)).unwrap_or(list).chunks_exact(2) {
        let v = be16(v, 0).unwrap_or_default();
        out.put("tls.handshake.extensions.supported_version", || {
            format!("0x{v:04x}")
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(d: &[u8], registered: bool, st: &mut State, dir: usize) -> Vec<(&'static str, String)> {
        let mut v = Vec::new();
        dissect(d, registered, st, dir, &mut Sink::List(&mut v));
        v
    }

    fn get<'a>(v: &'a [(&'static str, String)], name: &str) -> Vec<&'a str> {
        v.iter()
            .filter(|(n, _)| *n == name)
            .map(|(_, s)| s.as_str())
            .collect()
    }

    fn client_hello(sni: &str) -> Vec<u8> {
        let mut ext = vec![0, 0];
        let list_len = u16::try_from(sni.len() + 3).unwrap();
        ext.extend((list_len + 2).to_be_bytes());
        ext.extend(list_len.to_be_bytes());
        ext.push(0);
        ext.extend(u16::try_from(sni.len()).unwrap().to_be_bytes());
        ext.extend(sni.as_bytes());
        ext.extend([0, 16, 0, 5, 0, 3, 2, b'h', b'2']);
        ext.extend([0, 43, 0, 5, 4, 3, 4, 3, 3]);
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.extend([0, 0, 4, 0x13, 0x01, 0xc0, 0x2f, 1, 0]);
        body.extend(u16::try_from(ext.len()).unwrap().to_be_bytes());
        body.extend(ext);
        let mut hs = vec![1, 0];
        hs.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
        hs.extend(body);
        let mut rec = vec![22, 3, 1];
        rec.extend(u16::try_from(hs.len()).unwrap().to_be_bytes());
        rec.extend(hs);
        rec
    }

    #[test]
    fn client_hello_fields() {
        let d = client_hello("example.com");
        assert!(heuristic(&d));
        let v = run(&d, false, &mut State::default(), 0);
        assert_eq!(get(&v, "tls.record.content_type"), ["22"]);
        assert_eq!(get(&v, "tls.record.version"), ["0x0301"]);
        assert_eq!(get(&v, "tls.handshake.type"), ["1"]);
        assert_eq!(get(&v, "tls.handshake.version"), ["0x0303"]);
        assert_eq!(get(&v, "tls.handshake.ciphersuite"), ["0x1301", "0xc02f"]);
        assert_eq!(
            get(&v, "tls.handshake.extensions_server_name"),
            ["example.com"]
        );
        assert_eq!(get(&v, "tls.handshake.extensions_alpn_str"), ["h2"]);
        assert_eq!(
            get(&v, "tls.handshake.extensions.supported_version"),
            ["0x0304", "0x0303"]
        );
    }

    #[test]
    fn truncated_input_never_panics() {
        let d = client_hello("a.example");
        for end in 0..=d.len() {
            let _ = run(
                d.get(..end).unwrap_or_default(),
                true,
                &mut State::default(),
                0,
            );
        }
    }

    #[test]
    fn heuristic_rules() {
        assert!(heuristic(&[23, 3, 3, 0, 1]));
        assert!(!heuristic(&[23, 3, 4, 0, 1]));
        assert!(!heuristic(&[20, 3, 3, 0, 1]));
        assert!(!heuristic(&[22, 3, 3, 0, 0]));
        assert!(heuristic(&[22, 3, 3, 0x47, 0xff]));
        assert!(!heuristic(&[22, 3, 3, 0x48, 0]));
    }

    #[test]
    fn handshake_after_change_cipher_spec_is_encrypted() {
        let mut d = vec![20, 3, 3, 0, 1, 1];
        d.extend([22, 3, 3, 0, 4, 14, 0, 0, 0]);
        let v = run(&d, true, &mut State::default(), 0);
        assert_eq!(get(&v, "tls.handshake.type"), [] as [&str; 0]);
        let mut st = State::default();
        let _ = run(&d[..6], true, &mut st, 0);
        // the other direction is not affected
        let v = run(&d[6..], true, &mut st, 1);
        assert_eq!(get(&v, "tls.handshake.type"), ["14"]);
    }
}
