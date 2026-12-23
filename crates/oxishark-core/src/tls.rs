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

use crate::dissect::{FieldPlan, Fields};

/// The handshake message types tshark names (the others show an empty handshake node).
fn known_handshake(t: u8) -> bool {
    matches!(t, 0..=6 | 8 | 11..=16 | 20..=25 | 67)
}

/// What the conversation has told about the records so far.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct State {
    /// A `ServerHello` chose TLS 1.3: records of type 23 show an opaque type.
    v13: bool,
    /// A `ChangeCipherSpec` was sent in this direction: its handshake records are encrypted.
    ccs: [bool; 2],
    /// A segment of the conversation went to TLS by the heuristic: from then on every segment that
    /// is not text is TLS's (see [`is_text`]).
    pub(crate) bound: bool,
    /// A whole record with a known version was read: from then on any version is taken.
    pub(crate) seen: bool,
    /// A `HelloRetryRequest` was seen: the next `ClientHello` shows its random as one value.
    hrr: bool,
    /// The `session_id` of the last `ClientHello` (a `ServerHello` that repeats it resumes).
    /// (a hash of it; a clash would show a `tls.resumed` too many).
    client_sid: u32,
    /// The cipher suite and version the `ServerHello` chose (what a later message is built on).
    suite: u16,
    server_version: u16,
    /// The protocol the server's ALPN extension chose (TLS 1.2 and older show it in the clear):
    /// 1 for `h2`, 2 for `http/1.1`.
    alpn_app: u8,
    /// A port TLS owns whose application protocol the data is labelled with (0 for none).
    pub(crate) app_port: u16,
    /// Absolute times are shown in the ISO 8601 form of tshark 4.6.
    pub(crate) iso_time: bool,
    /// Without reassembly on a port the heuristic took: the `ClientHello` record did not end in its
    /// segment and no whole `ClientHello` followed. The server's handshake records after the client's
    /// `ChangeCipherSpec` then show as encrypted (a `NewSessionTicket`, issue #617).
    hello_cut: bool,
    /// The behaviour of the JA3/JA4 fingerprints (`Compat::ja_level`).
    ja: u8,
}

impl State {
    /// A fresh state for a segment seen alone, on a port that names the application protocol.
    pub(crate) fn on_port(app_port: u16, iso_time: bool, ja: u8) -> Self {
        Self {
            app_port,
            iso_time,
            ja,
            ..Self::default()
        }
    }
}

/// The protocol tshark names for the data of a TLS conversation by the port it runs on
/// (observed with tshark 4.2.2: a conversation moved to each port TLS owns).
pub(crate) fn port_app(port: u16) -> Option<&'static str> {
    Some(match port {
        324 => "RPKI-Router Protocol",
        443 | 631 => "Hypertext Transfer Protocol",
        465 => "Simple Mail Transfer Protocol",
        636 => "Lightweight Directory Access Protocol",
        802 => "Modbus/TCP",
        853 => "Domain Name System",
        993 => "Internet Message Access Protocol",
        995 => "Post Office Protocol",
        1300 => "Q.931",
        2221 => "EtherNet/IP (Industrial Protocol)",
        2443 => "Skinny Client Control Protocol",
        3249..=3252 => "Intel Omni-Path FE Header - Omni-Path Fabric Executive Header",
        3496 => "DoIP (ISO13400) Protocol",
        5061 => "Session Initiation Protocol",
        5671 => "Advanced Message Queuing Protocol",
        5684 => "Constrained Application Protocol",
        5868 => "Diameter Protocol",
        8883 => "MQ Telemetry Transport Protocol",
        11207 => "Couchbase Protocol",
        19999 => "Distributed Network Protocol 3.0",
        _ => return None,
    })
}

/// Where the fields go: a frame's list (which keeps only the fields asked for), or a plain list.
pub(crate) enum Sink<'a> {
    Frame(&'a mut Fields),
    List(&'a mut Vec<(&'static str, String)>, &'a FieldPlan),
}

impl Sink<'_> {
    fn put(&mut self, name: &'static str, value: impl FnOnce() -> String) {
        match self {
            Self::Frame(f) => f.set_text(name, value),
            Self::List(v, plan) => {
                if plan.wants(name) {
                    v.push((name, value()));
                }
            }
        }
    }
}

fn be16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*d.get(at)?, *d.get(at + 1)?]))
}

fn be24(d: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(*d.get(at)?) << 16 | usize::from(be16(d, at + 1)?))
}

fn version_ok(version: u16) -> bool {
    (0x0300..=0x0304).contains(&version)
}

/// The record header of a TLS port: any known content type with a version from SSL 3.0 to TLS 1.3.
/// Once the conversation has `seen` such a header the version is not looked at.
fn record_ok(ty: u8, version: u16, seen: bool) -> bool {
    (20..=25).contains(&ty) && (seen || version_ok(version))
}

/// Whether the bytes start with a record of a known type and version.
pub(crate) fn starts_record(d: &[u8], seen: bool) -> bool {
    matches!((d.first(), be16(d, 1)), (Some(&t), Some(v)) if record_ok(t, v, seen))
}

/// Whether the payload is text to tshark, which TLS leaves alone: it starts with four printable
/// ASCII characters (and has more than the four bytes TLS waits with).
pub(crate) fn is_text(d: &[u8]) -> bool {
    d.len() > 4 && d.iter().take(4).all(|b| b.is_ascii_graphic() || *b == b' ')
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
pub(crate) fn complete_end(d: &[u8], seen: bool) -> (usize, bool) {
    let mut at = 0;
    loop {
        let Some(rest) = d.get(at..).filter(|r| !r.is_empty()) else {
            return (at, false);
        };
        match record_size(rest) {
            Some(_) if !starts_record(rest, seen) => return (at, false),
            Some(n) if n <= rest.len() => at += n,
            // A record that is cut, or fewer bytes than a header, whatever they are.
            Some(_) | None => return (at, true),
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
        if !record_ok(ty, version, st.seen) {
            return;
        }
        let len = usize::from(len);
        let Some(body) = d.get(at + 5..at + 5 + len) else {
            // the rest of the record is in another segment
            if ty == 22 && d.get(at + 5) == Some(&1) && !registered {
                st.hello_cut = true;
            }
            return;
        };
        st.seen |= version_ok(version);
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
        let encrypted = st.ccs.get(dir).copied().unwrap_or(false);
        let client_ccs = st.ccs.first().copied().unwrap_or(false);
        let after_cut_hello = st.hello_cut && dir == 1 && client_ccs;
        match ty {
            20 => {
                out.put("tls.change_cipher_spec", || "1".to_string());
                // In TLS 1.3 the message is a compatibility signal and changes nothing.
                if let Some(c) = st.ccs.get_mut(dir).filter(|_| !st.v13) {
                    *c = true;
                }
            }
            21 => alert(body, encrypted, out),
            22 if !encrypted && !after_cut_hello => handshake(body, st, out),
            23 => {
                out.put("tls.app_data", || hex(body));
                let alpn = match st.alpn_app {
                    1 => Some("HyperText Transfer Protocol 2"),
                    2 => Some("Hypertext Transfer Protocol"),
                    _ => None,
                };
                if let Some(name) = alpn.or_else(|| port_app(st.app_port)) {
                    out.put("tls.app_data_proto", || name.to_string());
                }
            }
            _ => {}
        }
        at += 5 + len;
    }
}

/// An alert record: its level and description in the clear, only a label once encrypted.
fn alert(b: &[u8], encrypted: bool, out: &mut Sink<'_>) {
    out.put("tls.alert_message", || "1".to_string());
    if encrypted {
        return;
    }
    if let (2, Some(&level), Some(&desc)) = (b.len(), b.first(), b.get(1)) {
        out.put("tls.alert_message.level", || level.to_string());
        out.put("tls.alert_message.desc", || desc.to_string());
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
            1 => {
                st.hello_cut = false;
                hello(body, false, st, out);
            }
            2 => hello(body, true, st, out),
            4 => new_session_ticket(body, out),
            11 if !st.v13 => certificates(body, out),
            12 => server_key_exchange(body, st, out),
            13 => certificate_request(body, st, out),
            15 => certificate_verify(body, st, out),
            16 => client_key_exchange(body, st, out),
            _ => {}
        }
        p += 4 + len;
    }
}

/// How the key of a cipher suite is exchanged, as far as the messages that carry it differ.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kex {
    Ecdhe,
    Dhe,
    Rsa,
    Other,
}

fn kex(suite: u16) -> Kex {
    match suite {
        0xc006..=0xc00a
        | 0xc010..=0xc014
        | 0xc023
        | 0xc024
        | 0xc027
        | 0xc028
        | 0xc02b
        | 0xc02c
        | 0xc02f
        | 0xc030
        | 0xc072
        | 0xc073
        | 0xc076
        | 0xc077
        | 0xc0ac..=0xc0af
        | 0xcca8
        | 0xcca9 => Kex::Ecdhe,
        0x0011..=0x0016
        | 0x0032
        | 0x0033
        | 0x0038
        | 0x0039
        | 0x0040
        | 0x0044
        | 0x0045
        | 0x0067
        | 0x006a
        | 0x006b
        | 0x0087
        | 0x0088
        | 0x009e
        | 0x009f
        | 0x00a2
        | 0x00a3
        | 0x00be
        | 0x00bf
        | 0x00c3
        | 0x00c4
        | 0xc09e
        | 0xc09f
        | 0xc0a2
        | 0xc0a3
        | 0xccaa => Kex::Dhe,
        0x0001..=0x000a
        | 0x002f
        | 0x0035
        | 0x003b..=0x003d
        | 0x0041
        | 0x0084
        | 0x0096
        | 0x009c
        | 0x009d
        | 0x00ba
        | 0x00c0
        | 0xc09c
        | 0xc09d
        | 0xc0a0
        | 0xc0a1 => Kex::Rsa,
        _ => Kex::Other,
    }
}

/// A length-prefixed value (`width` 1 or 2 length bytes): puts the length and the bytes under the
/// given names and returns the position after it.
fn vector(
    b: &[u8],
    at: usize,
    width: usize,
    names: (&'static str, Option<&'static str>),
    out: &mut Sink<'_>,
) -> Option<usize> {
    let n = if width == 1 {
        usize::from(*b.get(at)?)
    } else {
        usize::from(be16(b, at)?)
    };
    out.put(names.0, || n.to_string());
    let value = b.get(at + width..at + width + n)?;
    if let Some(name) = names.1 {
        out.put(name, || hex(value));
    }
    Some(at + width + n)
}

/// A signature scheme (TLS 1.2): the pair of hash and signature bytes.
fn sig_alg(b: &[u8], at: usize, out: &mut Sink<'_>) -> Option<usize> {
    let (h, s) = (*b.get(at)?, *b.get(at + 1)?);
    out.put("tls.handshake.sig_hash_alg", || format!("0x{h:02x}{s:02x}"));
    out.put("tls.handshake.sig_hash_hash", || h.to_string());
    out.put("tls.handshake.sig_hash_sig", || s.to_string());
    Some(at + 2)
}

/// Whether the connection uses TLS 1.2 signatures (a signature scheme precedes each signature).
fn tls12(st: &State) -> bool {
    st.server_version == 0x0303 && !st.v13
}

fn server_key_exchange(b: &[u8], st: &State, out: &mut Sink<'_>) {
    let mut at = match kex(st.suite) {
        Kex::Ecdhe => {
            let Some(&ty) = b.first() else { return };
            out.put("tls.handshake.server_curve_type", || format!("0x{ty:02x}"));
            let Some(curve) = be16(b, 1) else { return };
            out.put("tls.handshake.server_named_curve", || {
                format!("0x{curve:04x}")
            });
            let names = (
                "tls.handshake.server_point_len",
                Some("tls.handshake.server_point"),
            );
            let Some(at) = vector(b, 3, 1, names, out) else {
                return;
            };
            at
        }
        Kex::Dhe => {
            let p = ("tls.handshake.p_len", Some("tls.handshake.p"));
            let g = ("tls.handshake.g_len", Some("tls.handshake.g"));
            let ys = ("tls.handshake.ys_len", Some("tls.handshake.ys"));
            let Some(at) = vector(b, 0, 2, p, out)
                .and_then(|at| vector(b, at, 2, g, out))
                .and_then(|at| vector(b, at, 2, ys, out))
            else {
                return;
            };
            at
        }
        _ => return,
    };
    if tls12(st) {
        let Some(next) = sig_alg(b, at, out) else {
            return;
        };
        at = next;
    }
    vector(
        b,
        at,
        2,
        ("tls.handshake.sig_len", Some("tls.handshake.sig")),
        out,
    );
}

fn client_key_exchange(b: &[u8], st: &State, out: &mut Sink<'_>) {
    match kex(st.suite) {
        Kex::Ecdhe => {
            vector(
                b,
                0,
                1,
                (
                    "tls.handshake.client_point_len",
                    Some("tls.handshake.client_point"),
                ),
                out,
            );
        }
        Kex::Dhe => {
            vector(
                b,
                0,
                2,
                ("tls.handshake.yc_len", Some("tls.handshake.yc")),
                out,
            );
        }
        Kex::Rsa => {
            vector(
                b,
                0,
                2,
                ("tls.handshake.epms_len", Some("tls.handshake.epms")),
                out,
            );
        }
        Kex::Other => {}
    }
}

fn certificate_verify(b: &[u8], st: &State, out: &mut Sink<'_>) {
    let at = if tls12(st) {
        let Some(at) = sig_alg(b, 0, out) else { return };
        at
    } else {
        0
    };
    vector(
        b,
        at,
        2,
        (
            "tls.handshake.client_cert_vrfy.sig_len",
            Some("tls.handshake.client_cert_vrfy.sig"),
        ),
        out,
    );
}

fn new_session_ticket(b: &[u8], out: &mut Sink<'_>) {
    let Some(hint) = b.get(..4).and_then(|h| <[u8; 4]>::try_from(h).ok()) else {
        return;
    };
    out.put("tls.handshake.session_ticket_lifetime_hint", || {
        u32::from_be_bytes(hint).to_string()
    });
    vector(
        b,
        4,
        2,
        (
            "tls.handshake.session_ticket_length",
            Some("tls.handshake.session_ticket"),
        ),
        out,
    );
}

/// The Certificate message of TLS 1.2 and older: the length of the list, the list, then the
/// length and the DER bytes of every certificate.
fn certificates(b: &[u8], out: &mut Sink<'_>) {
    let Some(total) = be24(b, 0) else { return };
    out.put("tls.handshake.certificates_length", || total.to_string());
    out.put("tls.handshake.certificates", || "1".to_string());
    let Some(list) = b.get(3..3 + total) else {
        return;
    };
    let mut at = 0;
    while let Some(len) = be24(list, at) {
        out.put("tls.handshake.certificate_length", || len.to_string());
        let Some(der) = list.get(at + 3..at + 3 + len) else {
            return;
        };
        out.put("tls.handshake.certificate", || hex(der));
        at += 3 + len;
    }
}

fn certificate_request(b: &[u8], st: &State, out: &mut Sink<'_>) {
    let Some(&n) = b.first() else { return };
    out.put("tls.handshake.cert_types_count", || n.to_string());
    let Some(types) = b.get(1..1 + usize::from(n)) else {
        return;
    };
    for t in types {
        out.put("tls.handshake.cert_type", || t.to_string());
    }
    let mut at = 1 + usize::from(n);
    if tls12(st) {
        let Some(len) = be16(b, at) else { return };
        out.put("tls.handshake.sig_hash_alg_len", || len.to_string());
        let Some(algs) = b.get(at + 2..at + 2 + usize::from(len)) else {
            return;
        };
        for i in 0..algs.len() / 2 {
            sig_alg(algs, i * 2, out);
        }
        at += 2 + usize::from(len);
    }
    let Some(len) = be16(b, at) else { return };
    out.put("tls.handshake.dnames_len", || len.to_string());
    let Some(names) = b.get(at + 2..at + 2 + usize::from(len)) else {
        return;
    };
    let mut p = 0;
    while let Some(n) = be16(names, p) {
        out.put("tls.handshake.dname_len", || n.to_string());
        out.put("tls.handshake.dname", || "1".to_string());
        p += 2 + usize::from(n);
    }
}

/// FNV-1a of a session id (never 0, which stands for no id).
fn sid_hash(b: &[u8]) -> u32 {
    b.iter().fold(0x811c_9dc5_u32, |h, &c| {
        (h ^ u32::from(c)).wrapping_mul(0x0100_0193)
    }) | 1
}

fn hex(b: &[u8]) -> String {
    crate::dissect::hex_text(b)
}

/// A `ClientHello` (`server` false) or `ServerHello` body.
fn hello(b: &[u8], server: bool, st: &mut State, out: &mut Sink<'_>) {
    let Some(version) = be16(b, 0) else { return };
    out.put("tls.handshake.version", || format!("0x{version:04x}"));
    // 2 bytes of version, 32 of random.
    let Some(random) = b.get(2..34) else { return };
    random_field(random, server, b, st, out);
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
        if server {
            if st.client_sid == sid_hash(sid) && !chose_tls13(b) {
                out.put("tls.resumed", || "1".to_string());
            }
        } else {
            st.client_sid = sid_hash(sid);
        }
    } else if !server {
        st.client_sid = 0;
    }
    if server {
        let Some(suite) = be16(b, p) else { return };
        st.suite = suite;
        st.server_version = version;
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
    let Some(n) = be16(b, p) else {
        for (name, value) in crate::tls_ja::fingerprints(b, server, st.ja) {
            out.put(name, || value);
        }
        return;
    };
    out.put("tls.handshake.extensions_length", || n.to_string());
    let list = b.get(p + 2..).unwrap_or_default();
    extensions(list.get(..usize::from(n)).unwrap_or(list), server, st, out);
    for (name, value) in crate::tls_ja::fingerprints(b, server, st.ja) {
        out.put(name, || value);
    }
}

/// The random of a hello: the whole value, and (as tshark does) its time and the rest, except in
/// a TLS 1.3 `ServerHello` and in the `ClientHello` that answers a `HelloRetryRequest`.
fn random_field(random: &[u8], server: bool, b: &[u8], st: &mut State, out: &mut Sink<'_>) {
    /// The fixed random of a `HelloRetryRequest` (RFC 8446 section 4.1.3).
    const HRR: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    out.put("tls.handshake.random", || hex(random));
    let v13 = server && chose_tls13(b);
    let split = if server { !v13 } else { !st.hrr };
    if server && random == HRR {
        st.hrr = true;
    }
    if split {
        if let Some(t) = random.get(..4).and_then(|t| <[u8; 4]>::try_from(t).ok()) {
            out.put("tls.handshake.random_time", || {
                utc(u32::from_be_bytes(t), st.iso_time)
            });
        }
        out.put("tls.handshake.random_bytes", || {
            hex(random.get(4..).unwrap_or_default())
        });
    }
}

/// Whether a `ServerHello` body carries a `supported_versions` extension of TLS 1.3.
fn chose_tls13(b: &[u8]) -> bool {
    let Some(&sid) = b.get(34) else { return false };
    let at = 35 + usize::from(sid) + 3;
    let Some(n) = be16(b, at) else { return false };
    let list = b.get(at + 2..).unwrap_or_default();
    let list = list.get(..usize::from(n)).unwrap_or(list);
    let mut p = 0;
    while let (Some(ty), Some(len)) = (be16(list, p), be16(list, p + 2)) {
        if ty == 43 {
            return be16(list, p + 4) == Some(0x0304);
        }
        p += 4 + usize::from(len);
    }
    false
}

/// Seconds since 1970 as tshark prints an absolute time in UTC (`Jul 21, 2054 12:52:00.000000000 UTC`,
/// or `2054-07-21T12:52:00.000000000+0000` from 4.6).
fn utc(secs: u32, iso: bool) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (days, rem) = (i64::from(secs / 86_400), secs % 86_400);
    // Civil date from days since 1970-01-01 (proleptic Gregorian).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let name = MONTHS
        .get(usize::try_from(month - 1).unwrap_or_default())
        .copied()
        .unwrap_or_default();
    let (h, m, sec) = (rem / 3600, rem % 3600 / 60, rem % 60);
    if iso {
        format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{sec:02}.000000000+0000")
    } else {
        format!("{name} {day:2}, {year:04} {h:02}:{m:02}:{sec:02}.000000000 UTC")
    }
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
            10 => supported_groups(data, out),
            11 => ec_point_formats(data, out),
            13 => signature_algorithms(data, out),
            16 => alpn(data, server, st, out),
            35 => out.put("tls.handshake.extensions.session_ticket", || {
                // tshark's `-T fields` shows an empty byte string as <MISSING>
                if data.is_empty() {
                    "<MISSING>".to_string()
                } else {
                    hex(data)
                }
            }),
            41 => pre_shared_key(data, server, out),
            43 => supported_versions(data, server, st, out),
            45 => psk_modes(data, out),
            51 => key_share(data, server, len, out),
            65281 => {
                if let Some(&n) = data.first() {
                    out.put("tls.handshake.extensions_reneg_info_len", || n.to_string());
                }
            }
            _ => {}
        }
        p += 4 + usize::from(len);
    }
}

/// RFC 8422 / 8446 `supported_groups`.
fn supported_groups(d: &[u8], out: &mut Sink<'_>) {
    let Some(n) = be16(d, 0) else { return };
    out.put("tls.handshake.extensions_supported_groups_length", || {
        n.to_string()
    });
    let list = d.get(2..).unwrap_or_default();
    for g in list.get(..usize::from(n)).unwrap_or(list).chunks_exact(2) {
        let g = be16(g, 0).unwrap_or_default();
        out.put("tls.handshake.extensions_supported_group", || {
            format!("0x{g:04x}")
        });
    }
}

/// RFC 8422 `ec_point_formats`.
fn ec_point_formats(d: &[u8], out: &mut Sink<'_>) {
    let Some(&n) = d.first() else { return };
    out.put("tls.handshake.extensions_ec_point_formats_length", || {
        n.to_string()
    });
    let list = d.get(1..).unwrap_or_default();
    for f in list.get(..usize::from(n)).unwrap_or(list) {
        out.put("tls.handshake.extensions_ec_point_format", || f.to_string());
    }
}

/// RFC 8446 `signature_algorithms`: each scheme, then its hash and signature halves.
fn signature_algorithms(d: &[u8], out: &mut Sink<'_>) {
    let Some(n) = be16(d, 0) else { return };
    out.put("tls.handshake.sig_hash_alg_len", || n.to_string());
    let list = d.get(2..).unwrap_or_default();
    for a in list.get(..usize::from(n)).unwrap_or(list).chunks_exact(2) {
        let (h, s) = (
            a.first().copied().unwrap_or(0),
            a.get(1).copied().unwrap_or(0),
        );
        out.put("tls.handshake.sig_hash_alg", || format!("0x{h:02x}{s:02x}"));
        out.put("tls.handshake.sig_hash_hash", || h.to_string());
        out.put("tls.handshake.sig_hash_sig", || s.to_string());
    }
}

/// RFC 8446 `psk_key_exchange_modes`.
fn psk_modes(d: &[u8], out: &mut Sink<'_>) {
    let Some(&n) = d.first() else { return };
    out.put("tls.extension.psk_ke_modes_length", || n.to_string());
    let list = d.get(1..).unwrap_or_default();
    for m in list.get(..usize::from(n)).unwrap_or(list) {
        out.put("tls.extension.psk_ke_mode", || m.to_string());
    }
}

/// RFC 8446 `key_share`: a list of entries in a `ClientHello`, one entry in a `ServerHello`, only
/// the selected group in a `HelloRetryRequest` (an extension of two bytes).
fn key_share(d: &[u8], server: bool, len: u16, out: &mut Sink<'_>) {
    let entries = if server {
        if len == 2 {
            if let Some(g) = be16(d, 0) {
                out.put("tls.handshake.extensions_key_share_selected_group", || {
                    g.to_string()
                });
            }
            return;
        }
        d
    } else {
        let Some(n) = be16(d, 0) else { return };
        out.put("tls.handshake.extensions_key_share_client_length", || {
            n.to_string()
        });
        let list = d.get(2..).unwrap_or_default();
        list.get(..usize::from(n)).unwrap_or(list)
    };
    let mut p = 0;
    while let (Some(group), Some(n)) = (be16(entries, p), be16(entries, p + 2)) {
        out.put("tls.handshake.extensions_key_share_group", || {
            group.to_string()
        });
        out.put(
            "tls.handshake.extensions_key_share_key_exchange_length",
            || n.to_string(),
        );
        let Some(key) = entries.get(p + 4..p + 4 + usize::from(n)) else {
            return;
        };
        out.put("tls.handshake.extensions_key_share_key_exchange", || {
            // an empty byte string shows as <MISSING> in `-T fields`
            if key.is_empty() {
                "<MISSING>".to_string()
            } else {
                hex(key)
            }
        });
        p += 4 + usize::from(n);
    }
}

/// RFC 8446 `pre_shared_key`: the identities and binders of a `ClientHello`, the chosen identity
/// of a `ServerHello`.
fn pre_shared_key(d: &[u8], server: bool, out: &mut Sink<'_>) {
    if server {
        if let Some(i) = be16(d, 0) {
            out.put("tls.handshake.extensions.psk.identity.selected", || {
                i.to_string()
            });
        }
        return;
    }
    let Some(n) = be16(d, 0) else { return };
    out.put("tls.handshake.extensions.psk.identities.length", || {
        n.to_string()
    });
    let rest = d.get(2..).unwrap_or_default();
    let ids = rest.get(..usize::from(n)).unwrap_or(rest);
    let mut p = 0;
    while let Some(len) = be16(ids, p) {
        out.put(
            "tls.handshake.extensions.psk.identity.identity_length",
            || len.to_string(),
        );
        let Some(id) = ids.get(p + 2..p + 2 + usize::from(len)) else {
            return;
        };
        out.put("tls.handshake.extensions.psk.identity.identity", || hex(id));
        let age = ids.get(p + 2 + usize::from(len)..p + 6 + usize::from(len));
        let Some(age) = age.and_then(|a| <[u8; 4]>::try_from(a).ok()) else {
            return;
        };
        out.put(
            "tls.handshake.extensions.psk.identity.obfuscated_ticket_age",
            || u32::from_be_bytes(age).to_string(),
        );
        p += 6 + usize::from(len);
    }
    if let Some(b) = be16(rest, usize::from(n)) {
        out.put("tls.handshake.extensions.psk.binders_len", || b.to_string());
        out.put("tls.handshake.extensions.psk.binders", || "1".to_string());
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
fn alpn(d: &[u8], server: bool, st: &mut State, out: &mut Sink<'_>) {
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
        if server {
            st.alpn_app = match name {
                b"h2" => 1,
                b"http/1.1" => 2,
                _ => 0,
            };
        }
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
        dissect(
            d,
            registered,
            st,
            dir,
            &mut Sink::List(&mut v, &FieldPlan::default()),
        );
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

    #[test]
    fn random_and_extension_fields() {
        let d = client_hello("example.com");
        let v = run(&d, true, &mut State::default(), 0);
        assert_eq!(get(&v, "tls.handshake.random").len(), 1);
        // the time is the first four bytes (0x07070707)
        assert_eq!(
            get(&v, "tls.handshake.random_time"),
            ["Sep 26, 1973 14:17:43.000000000 UTC"]
        );
        assert_eq!(get(&v, "tls.handshake.random_bytes")[0], "07".repeat(28));
    }

    #[test]
    fn alerts_change_cipher_spec_and_app_data() {
        let mut st = State::on_port(443, false, 1);
        let mut d = vec![21, 3, 3, 0, 2, 2, 48];
        d.extend([20, 3, 3, 0, 1, 1]);
        d.extend([21, 3, 3, 0, 2, 1, 0]);
        d.extend([23, 3, 3, 0, 3, 0xaa, 0xbb, 0xcc]);
        let v = run(&d, true, &mut st, 0);
        assert_eq!(get(&v, "tls.alert_message.level"), ["2"]);
        assert_eq!(get(&v, "tls.alert_message.desc"), ["48"]);
        assert_eq!(get(&v, "tls.alert_message"), ["1", "1"]);
        assert_eq!(get(&v, "tls.change_cipher_spec"), ["1"]);
        assert_eq!(get(&v, "tls.app_data"), ["aabbcc"]);
        assert_eq!(
            get(&v, "tls.app_data_proto"),
            ["Hypertext Transfer Protocol"]
        );
    }

    #[test]
    fn civil_time() {
        assert_eq!(utc(0, false), "Jan  1, 1970 00:00:00.000000000 UTC");
        assert_eq!(utc(951_782_400, true), "2000-02-29T00:00:00.000000000+0000");
    }

    #[test]
    fn certificate_list_has_a_length_and_bytes_per_certificate() {
        // Two certificates of 2 and 1 bytes: list length (3 + 2) + (3 + 1) = 9.
        let msg = [11, 0, 0, 12, 0, 0, 9, 0, 0, 2, 0xaa, 0xbb, 0, 0, 1, 0xcc];
        let mut rec = vec![22, 3, 3, 0, 16];
        rec.extend_from_slice(&msg);
        let v = run(&rec, true, &mut State::default(), 0);
        assert_eq!(get(&v, "tls.handshake.certificates_length"), ["9"]);
        assert_eq!(get(&v, "tls.handshake.certificates"), ["1"]);
        assert_eq!(get(&v, "tls.handshake.certificate_length"), ["2", "1"]);
        assert_eq!(get(&v, "tls.handshake.certificate"), ["aabb", "cc"]);
    }
}
