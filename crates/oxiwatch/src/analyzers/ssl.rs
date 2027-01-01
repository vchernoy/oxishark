//! `ssl.log`: the TLS handshake of each connection, read without decryption.
//!
//! Columns and `ssl_history` letters follow Zeek's `ssl.log` documentation; where it is silent the
//! behaviour was matched against Zeek 9.0.2's output (see `docs/oxiwatch.md`, section `ssl.log`).
//! Each direction of a TCP connection is put back in sequence order, cut into TLS records, and the
//! handshake messages are read until both sides encrypt: then the session counts as established
//! and, like Zeek, nothing later is looked at.
//!
//! `x509.log` comes from the same handshakes: one row per certificate, see [`Certificates`].
mod curves;
mod names;
mod oids;
mod sha256;
mod x509;

use super::http::stream::Stream;
use super::text::flag;
use crate::Output;
use crate::analyzer::{Analyzer, ByConn, Clock, Ctx};
use crate::conn::{Opening, Proto, Uid};
use crate::log::seconds;
use crate::packet::{TCP_ACK, TCP_SYN};
use crate::writer::{EMPTY, LogSpec, Row, UNSET, escape};
use oxishark_core::fingerprint::{self, Client};
use std::collections::HashMap;
use std::net::IpAddr;

/// The columns of Zeek 9's default `ssl.log`, then the fingerprints.
static COLUMNS: [(&str, &str); 21] = [
    ("ts", "time"),
    ("uid", "string"),
    ("id.orig_h", "addr"),
    ("id.orig_p", "port"),
    ("id.resp_h", "addr"),
    ("id.resp_p", "port"),
    ("version", "string"),
    ("cipher", "string"),
    ("curve", "string"),
    ("server_name", "string"),
    ("resumed", "bool"),
    ("last_alert", "string"),
    ("next_protocol", "string"),
    ("established", "bool"),
    ("ssl_history", "string"),
    ("cert_chain_fps", "vector[string]"),
    ("client_cert_chain_fps", "vector[string]"),
    ("sni_matches_cert", "bool"),
    ("ja3", "string"),
    ("ja3s", "string"),
    ("ja4", "string"),
];

pub(crate) static SPEC: LogSpec = LogSpec {
    path: "ssl",
    fields: COLUMNS.split_at(18).0,
};

/// `ssl.log` with its fingerprints.
static FULL_SPEC: LogSpec = LogSpec {
    path: "ssl",
    fields: &COLUMNS,
};

/// The columns of Zeek 9's default `x509.log`.
pub(crate) static X509_SPEC: LogSpec = LogSpec {
    path: "x509",
    fields: &[
        ("ts", "time"),
        ("fingerprint", "string"),
        ("certificate.version", "count"),
        ("certificate.serial", "string"),
        ("certificate.subject", "string"),
        ("certificate.issuer", "string"),
        ("certificate.not_valid_before", "time"),
        ("certificate.not_valid_after", "time"),
        ("certificate.key_alg", "string"),
        ("certificate.sig_alg", "string"),
        ("certificate.key_type", "string"),
        ("certificate.key_length", "count"),
        ("certificate.exponent", "string"),
        ("certificate.curve", "string"),
        ("san.dns", "vector[string]"),
        ("san.uri", "vector[string]"),
        ("san.email", "vector[string]"),
        ("san.ip", "vector[addr]"),
        ("basic_constraints.ca", "bool"),
        ("basic_constraints.path_len", "count"),
        ("host_cert", "bool"),
        ("client_cert", "bool"),
    ],
};

/// Zeek's `X509::relog_known_certificates_after`, in nanoseconds.
const RELOG_AFTER: u64 = 86_400 * 1_000_000_000;
/// Zeek's `X509::known_log_certs_maximum_size`.
const MAX_KNOWN: usize = 1_000_000;

/// Zeek's default `SSL::ssl_ports`: TLS is looked for on these even without a recognised hello.
const SSL_PORTS: [u16; 12] = [443, 465, 563, 585, 614, 636, 989, 990, 992, 993, 995, 5223];
/// Zeek's default `SSL::max_ssl_history_length`.
const MAX_HISTORY: usize = 100;
/// Bytes kept per direction while waiting for missing segments or a complete record.
const MAX_BUFFER: usize = 1 << 20;
/// Bytes of a direction looked at for a hello before giving up on the connection.
const PROBE_BYTES: usize = 4096;
/// The `random` of a `ServerHello` that is a `HelloRetryRequest` (RFC 8446, section 4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn lookup(table: &[(u16, &str)], value: u16) -> String {
    table
        .binary_search_by_key(&value, |(v, _)| *v)
        .ok()
        .and_then(|i| table.get(i))
        .map_or_else(|| format!("unknown-{value}"), |(_, n)| (*n).to_string())
}

fn version_name(v: u16) -> String {
    if v / 255 == 127 {
        format!("TLSv13-draft{}", v % 127)
    } else {
        lookup(names::VERSIONS, v)
    }
}

/// TLS 1.3 or one of its drafts: `change_cipher_spec` no longer starts encryption.
fn is_tls13(v: u16) -> bool {
    v == 0x0304 || v / 255 == 127
}

/// A bounds-checked reader of TLS's length-prefixed structures.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let out = self.0.get(..n)?;
        self.0 = self.0.get(n..)?;
        Some(out)
    }
    fn u8(&mut self) -> Option<u8> {
        self.bytes(1)?.first().copied()
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.bytes(2)?;
        Some(u16::from_be_bytes([*b.first()?, *b.get(1)?]))
    }
    fn u24(&mut self) -> Option<usize> {
        let b = self.bytes(3)?;
        Some(
            usize::from(*b.first()?) << 16 | usize::from(*b.get(1)?) << 8 | usize::from(*b.get(2)?),
        )
    }
    /// A vector with a length prefix of `width` bytes.
    fn vec(&mut self, width: usize) -> Option<&'a [u8]> {
        let n = match width {
            1 => usize::from(self.u8()?),
            2 => usize::from(self.u16()?),
            _ => self.u24()?,
        };
        self.bytes(n)
    }
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The extensions of a hello as (type, body); `None` when their lengths do not add up.
fn extensions(r: &mut Reader<'_>) -> Option<Vec<(u16, Vec<u8>)>> {
    let mut out = Vec::new();
    if r.is_empty() {
        return Some(out);
    }
    let mut list = Reader(r.vec(2)?);
    while !list.is_empty() {
        let code = list.u16()?;
        out.push((code, list.vec(2)?.to_vec()));
    }
    Some(out)
}

/// Whether the start of a direction looks like a TLS hello (Zeek's `dpd_tls_client` and
/// `dpd_tls_server` signatures); `None` while too few bytes have arrived to tell.
fn hello_signature(data: &[u8]) -> Option<bool> {
    let tls_record = |d: &[u8]| -> Option<bool> {
        Some(*d.first()? == 0x16 && *d.get(1)? == 3 && *d.get(2)? <= 3)
    };
    let client = (|| -> Option<bool> {
        Some(tls_record(data)? && *data.get(5)? == 1 && *data.get(9)? == 3 && *data.get(10)? <= 3)
    })();
    if client == Some(true) {
        return Some(true);
    }
    // A server hello, possibly after one alert record.
    let server_at = |d: &[u8]| -> Option<bool> {
        let hello = tls_record(d)? && *d.get(5)? == 2;
        let (major, minor) = (*d.get(9)?, *d.get(10)?);
        Some(hello && ((major == 3 && minor <= 4) || (major == 0x7f && minor <= 0x50)))
    };
    let server = match (data.first(), data.get(1), data.get(2)) {
        (Some(0x15), Some(3), Some(m)) if *m <= 3 => data.get(7..).and_then(server_at),
        (Some(0x15), Some(3) | None, None) => None,
        _ => server_at(data),
    };
    match (client, server) {
        (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ if data.len() >= 16 => Some(false),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Waiting for a hello at the start of either direction.
    Probe,
    /// Reading records.
    Active,
    /// Done: established, not TLS, or a parse error.
    Stopped,
}

/// The rows of `x509.log`: a certificate is logged when it is first seen as a host or a chain
/// certificate, from a server or a client, and again only a day later.
#[derive(Debug, Default)]
struct Certificates {
    /// When each (fingerprint, `host_cert`, `client_cert`) was last logged.
    known: HashMap<(String, bool, bool), u64>,
    rows: Vec<Row>,
}

impl Certificates {
    fn seen(
        &mut self,
        ts: u64,
        cert: &x509::Certificate<'_>,
        fingerprint: &str,
        host: bool,
        client: bool,
    ) {
        let key = (fingerprint.to_string(), host, client);
        if let Some(logged) = self.known.get(&key) {
            if ts.saturating_sub(*logged) <= RELOG_AFTER {
                return;
            }
        }
        if self.known.len() < MAX_KNOWN || self.known.contains_key(&key) {
            self.known.insert(key, ts);
        }
        let mut row = vec![seconds(ts), fingerprint.to_string()];
        row.extend(cert.cells());
        row.push(flag(host));
        row.push(flag(client));
        self.rows.push(row.into());
    }
}

/// What `ssl.log` reports for a connection (Zeek's `SSL::Info`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Default)]
struct Session {
    ts: u64,
    version: Option<u16>,
    cipher: Option<u16>,
    curve: Option<u16>,
    server_name: Option<String>,
    /// The session id the client offered (Zeek's `session_id`).
    offered_id: Option<Vec<u8>>,
    resumed: bool,
    client_ticket_empty_session_seen: bool,
    client_key_exchange_seen: bool,
    client_psk_seen: bool,
    last_alert: Option<u8>,
    next_protocol: Option<String>,
    established: bool,
    hrr_seen: bool,
    history: String,
    /// Fingerprints of the server's and of the client's certificates, once any was seen.
    chains: Option<[Vec<String>; 2]>,
    /// The host names of the server's first certificate.
    server_names: Option<x509::Names>,
    /// A `ClientHello` or `ServerHello` was read (Zeek confirms the protocol).
    confirmed: bool,
    /// A `ClientHello` was read: without one Zeek does not name the service.
    client_hello: bool,
    /// The fingerprints of the hellos, when they are asked for.
    prints: Option<Box<Prints>>,
}

/// The fingerprints of a connection.
#[derive(Debug, Default)]
struct Prints {
    /// Of the first `ClientHello`: the one after a `HelloRetryRequest` differs with the server.
    client: Option<Client>,
    /// JA3S of the first `ServerHello` that is no `HelloRetryRequest`.
    server: Option<String>,
}

impl Prints {
    /// A `ClientHello` (`kind` 1) or `ServerHello` (2), read as the packet fields are.
    fn hello(&mut self, kind: u8, msg: &[u8]) {
        if kind == 1 {
            self.client = self
                .client
                .take()
                .or_else(|| fingerprint::client_hello(msg));
        } else if msg.get(2..34) != Some(&HRR_RANDOM[..]) {
            self.server = self
                .server
                .take()
                .or_else(|| fingerprint::server_hello(msg));
        }
    }
}

impl Session {
    fn add(&mut self, is_client: bool, letter: char) {
        if self.history.len() >= MAX_HISTORY {
            return;
        }
        self.history.push(if is_client {
            letter.to_ascii_uppercase()
        } else {
            letter
        });
    }
}

#[derive(Debug)]
struct Conn {
    index: u64,
    uid: Uid,
    /// The originator and responder as the connection table names them now (it may swap them
    /// after the first packets).
    orig: (IpAddr, u16),
    resp: (IpAddr, u16),
    /// The two endpoints; the arrays below are indexed by sender: 0 for the sender of the
    /// connection's first packet, 1 for the other.
    ends: [(IpAddr, u16); 2],
    /// A SYN without ACK, and a SYN-ACK, sent by each endpoint.
    syn: [bool; 2],
    synack: [bool; 2],
    streams: [Stream; 2],
    /// Bytes of each direction delivered in order and not yet consumed.
    data: [Vec<u8>; 2],
    /// Directions not read any further (cut by the snap length, or too much data).
    broken: [bool; 2],
    /// Handshake bytes of each direction not yet forming a whole message.
    pending: [Vec<u8>; 2],
    /// Each direction has started encrypting.
    encrypted: [bool; 2],
    mode: Mode,
    fingerprints: bool,
    session: Option<Box<Session>>,
}

impl Conn {
    fn session(&mut self, ts: u64) -> &mut Session {
        self.session.get_or_insert_with(|| {
            Box::new(Session {
                ts,
                ..Session::default()
            })
        })
    }

    fn tls13(&self) -> bool {
        self.session
            .as_ref()
            .and_then(|s| s.version)
            .is_some_and(is_tls13)
    }

    fn saw_syn(&mut self, side: usize, ack: bool) {
        let flag = if ack {
            self.synack.get_mut(side)
        } else {
            self.syn.get_mut(side)
        };
        if let Some(f) = flag {
            *f = true;
        }
    }

    /// Starts reading records when either direction begins with a hello, or gives up.
    fn probe(&mut self, ts: u64, certs: &mut Certificates) {
        let looks = self.data.each_ref().map(|d| {
            if d.is_empty() {
                None
            } else {
                hello_signature(d)
            }
        });
        if looks.contains(&Some(true)) {
            self.mode = Mode::Active;
            self.records(0, ts, certs);
            self.records(1, ts, certs);
            return;
        }
        let given_up = |i: usize| {
            looks.get(i) == Some(&Some(false))
                || self.data.get(i).is_some_and(|d| d.len() > PROBE_BYTES)
        };
        if given_up(0) && given_up(1) {
            self.stop();
        }
    }

    /// Reads what direction `side` has gained.
    fn read(&mut self, side: usize, ts: u64, certs: &mut Certificates) {
        if self.mode == Mode::Probe {
            self.probe(ts, certs);
        } else {
            self.records(side, ts, certs);
            if self.broken.get(side) == Some(&true) {
                if let Some(data) = self.data.get_mut(side) {
                    *data = Vec::new();
                }
            }
        }
    }

    /// Adds one segment of direction `side`, of which `announced` bytes were sent.
    fn segment(&mut self, side: usize, flags: u16, seq: u32, payload: &[u8], announced: usize) {
        let (Some(stream), Some(data), Some(broken)) = (
            self.streams.get_mut(side),
            self.data.get_mut(side),
            self.broken.get_mut(side),
        ) else {
            return;
        };
        if *broken {
            return;
        }
        let before = stream.offset();
        for piece in stream.segment(flags, seq, payload) {
            data.extend_from_slice(&piece);
        }
        *broken =
            data.len() > MAX_BUFFER || (announced > payload.len() && stream.offset() > before);
    }

    /// Direction `side` is acknowledged up to `ack`: bytes missing before that never come.
    /// Observed with Zeek 9.0.2: once a connection is read as TLS (because of its port or of a
    /// hello), a hole ends the reading of both directions; before that, the hello may come after
    /// the hole.
    fn acked(&mut self, side: usize, ack: u32, ts: u64, certs: &mut Certificates) {
        if self.mode == Mode::Stopped || self.broken.get(side) != Some(&false) {
            return;
        }
        let skipped = self
            .streams
            .get_mut(side)
            .map(|s| s.acked(ack))
            .unwrap_or_default();
        if skipped.gap == 0 {
            return;
        }
        if self.mode == Mode::Active {
            self.stop();
            return;
        }
        if let Some(data) = self.data.get_mut(side) {
            data.clear();
            for piece in skipped.data {
                data.extend_from_slice(&piece);
            }
        }
        self.read(side, ts, certs);
    }

    /// The index of the originator's endpoint.
    fn orig_index(&self) -> usize {
        usize::from(self.ends[0] != self.orig)
    }

    /// Whether the responder's SYN-ACK was seen.
    fn saw_synack(&self) -> bool {
        self.synack
            .get(1 - self.orig_index())
            .copied()
            .unwrap_or(false)
    }

    /// Observed with Zeek 9.0.2: when the responder's SYN-ACK was not seen, the originator's
    /// data is analyzed only up to its `ClientHello` (and the responder's not at all).
    fn hello_only(&self) -> bool {
        !self.saw_synack() && self.session.as_ref().is_some_and(|s| s.confirmed)
    }

    fn stop(&mut self) {
        self.mode = Mode::Stopped;
        self.streams = [Stream::default(), Stream::default()];
        self.data = [Vec::new(), Vec::new()];
        self.pending = [Vec::new(), Vec::new()];
    }

    /// Reads every whole record of direction `side`.
    fn records(&mut self, side: usize, ts: u64, certs: &mut Certificates) {
        let Some(data) = self.data.get_mut(side).map(std::mem::take) else {
            return;
        };
        let mut rest = data.as_slice();
        while self.mode == Mode::Active && !self.hello_only() {
            let Some((&[ctype, major, _, l0, l1], after)) = rest.split_first_chunk() else {
                break;
            };
            let len = usize::from(u16::from_be_bytes([l0, l1]));
            let Some((body, after)) = after.split_at_checked(len) else {
                break;
            };
            if !(20..=24).contains(&ctype) || major != 3 {
                // Not a TLS record: Zeek reports a protocol violation and stops.
                self.stop();
                return;
            }
            rest = after;
            self.record(side, ctype, body, ts, certs);
        }
        if self.mode == Mode::Stopped {
            return;
        }
        let read = data.len() - rest.len();
        if let Some(d) = self.data.get_mut(side) {
            *d = data;
            d.drain(..read);
        }
    }

    fn record(&mut self, side: usize, ctype: u8, body: &[u8], ts: u64, certs: &mut Certificates) {
        let is_client = side == self.orig_index();
        let encrypted = self.encrypted.get(side).copied().unwrap_or(false);
        let tls13 = self.tls13();
        if encrypted || (tls13 && ctype == 23) {
            // Ciphertext. TLS 1.3 encrypts everything after the ServerHello as application data.
            if let Some(e) = self.encrypted.get_mut(side) {
                *e = true;
            }
            if self.encrypted == [true, true] {
                if let Some(s) = self.session.as_mut() {
                    s.established = true;
                }
                // Zeek logs the session now and detaches its analyzer.
                self.stop();
            }
            return;
        }
        match ctype {
            20 => {
                let s = self.session(ts);
                s.add(is_client, 'i');
                if is_client && s.client_ticket_empty_session_seen && !s.client_key_exchange_seen {
                    s.resumed = true;
                }
                if !tls13 {
                    if let Some(e) = self.encrypted.get_mut(side) {
                        *e = true;
                    }
                }
            }
            21 => {
                let s = self.session(ts);
                for alert in body.chunks_exact(2) {
                    s.add(is_client, 'l');
                    s.last_alert = alert.get(1).copied();
                }
            }
            22 => {
                self.session(ts);
                let Some(pending) = self.pending.get_mut(side) else {
                    return;
                };
                pending.extend_from_slice(body);
                loop {
                    let Some(pending) = self.pending.get_mut(side) else {
                        return;
                    };
                    let mut r = Reader(pending);
                    let (Some(kind), Some(len)) = (r.u8(), r.u24()) else {
                        return;
                    };
                    let Some(msg) = r.bytes(len).map(<[u8]>::to_vec) else {
                        return;
                    };
                    pending.drain(..4 + len);
                    if self
                        .handshake_message(is_client, kind, &msg, ts, certs)
                        .is_none()
                    {
                        self.stop();
                        return;
                    }
                    if self.mode != Mode::Active {
                        return;
                    }
                }
            }
            24 => self.session(ts).add(is_client, 'b'),
            // Application data before encryption: Zeek only notes a weird.
            _ => {
                self.session(ts);
            }
        }
    }

    /// One handshake message; `None` when it does not decode.
    fn handshake_message(
        &mut self,
        is_client: bool,
        kind: u8,
        msg: &[u8],
        ts: u64,
        certs: &mut Certificates,
    ) -> Option<()> {
        let tls13 = self.tls13();
        let s = self.session.as_mut()?;
        if self.fingerprints && matches!(kind, 1 | 2) {
            s.prints.get_or_insert_default().hello(kind, msg);
        }
        let letter = match kind {
            0 => 'h',
            1 => {
                client_hello(s, msg)?;
                'c'
            }
            2 => {
                server_hello(s, msg)?;
                if std::mem::take(&mut s.hrr_seen) {
                    'j'
                } else {
                    's'
                }
            }
            3 => 'v',
            4 => 't',
            5 => 'e',
            6 => 'j',
            8 => 'o',
            11 => {
                certificates(s, is_client, tls13, msg, ts, certs);
                'x'
            }
            12 => {
                server_key_exchange(s, msg);
                'k'
            }
            13 => 'r',
            14 => 'n',
            15 => 'y',
            16 => {
                if is_client {
                    s.client_key_exchange_seen = true;
                }
                'g'
            }
            20 => 'f',
            21 => 'w',
            22 => 'u',
            23 => 'a',
            24 => 'p',
            254 => 'm',
            _ => 'z',
        };
        s.add(is_client, letter);
        Some(())
    }
}

fn client_hello(s: &mut Session, msg: &[u8]) -> Option<()> {
    let mut r = Reader(msg);
    let _version = r.u16()?;
    r.bytes(32)?;
    let session_id = r.vec(1)?;
    r.vec(2)?;
    r.vec(1)?;
    let exts = extensions(&mut r)?;
    // Extensions are handled before the hello itself, as Zeek raises their events first.
    for (code, body) in &exts {
        match code {
            0 => {
                let mut list = Reader(body);
                let mut names = Reader(list.vec(2).unwrap_or_default());
                while let (Some(kind), Some(name)) = (names.u8(), names.vec(2)) {
                    if kind == 0 {
                        s.server_name = Some(String::from_utf8_lossy(name).into_owned());
                        break;
                    }
                }
            }
            35 if !body.is_empty() => s.client_ticket_empty_session_seen = true,
            41 => s.client_psk_seen = true,
            _ => {}
        }
    }
    if !session_id.is_empty() && session_id != [0u8; 32] {
        s.offered_id = Some(session_id.to_vec());
        s.client_ticket_empty_session_seen = false;
    }
    s.client_hello = true;
    s.confirmed = true;
    Some(())
}

fn server_hello(s: &mut Session, msg: &[u8]) -> Option<()> {
    let mut r = Reader(msg);
    let legacy = r.u16()?;
    let random = r.bytes(32)?;
    let session_id = r.vec(1)?;
    let cipher = r.u16()?;
    r.u8()?;
    let exts = extensions(&mut r)?;
    for (code, body) in &exts {
        let mut b = Reader(body);
        match code {
            16 => {
                let mut list = Reader(b.vec(2).unwrap_or_default());
                if let Some(first) = list.vec(1) {
                    s.next_protocol = Some(String::from_utf8_lossy(first).into_owned());
                }
            }
            41 if s.client_psk_seen => s.resumed = true,
            43 => {
                if let (Some(v), true) = (b.u16(), body.len() == 2) {
                    s.version = Some(v);
                }
            }
            51 => {
                if let Some(group) = b.u16() {
                    s.curve = Some(group);
                }
            }
            _ => {}
        }
    }
    let version = *s.version.get_or_insert(legacy);
    s.cipher = Some(cipher);
    if random == HRR_RANDOM {
        s.hrr_seen = true;
    }
    if s.offered_id.as_deref() == Some(session_id) && version / 255 != 127 && version != 0x0304 {
        s.resumed = true;
    }
    s.confirmed = true;
    Some(())
}

fn certificates(
    s: &mut Session,
    is_client: bool,
    tls13: bool,
    msg: &[u8],
    ts: u64,
    log: &mut Certificates,
) {
    let mut r = Reader(msg);
    if tls13 && r.vec(1).is_none() {
        return;
    }
    let mut list = Reader(r.vec(3).unwrap_or_default());
    let mut certs = Vec::new();
    while let Some(der) = list.vec(3) {
        if tls13 && list.vec(2).is_none() {
            break;
        }
        certs.push(der);
    }
    if certs.iter().all(|c| c.is_empty()) {
        return;
    }
    let chains = s.chains.get_or_insert_with(|| [Vec::new(), Vec::new()]);
    let Some(chain) = chains.get_mut(usize::from(is_client)) else {
        return;
    };
    for (i, der) in certs.into_iter().enumerate() {
        let Some(cert) = x509::Certificate::parse(der) else {
            continue;
        };
        let fingerprint = cert.fingerprint();
        log.seen(ts, &cert, &fingerprint, i == 0, is_client);
        if !is_client && chain.is_empty() {
            s.server_names = Some(cert.names());
        }
        chain.push(fingerprint);
    }
}

fn server_key_exchange(s: &mut Session, msg: &[u8]) {
    let ecdh = s
        .cipher
        .map(|c| lookup(names::CIPHERS, c))
        .is_some_and(|n| n.contains("_ECDHE_") || n.contains("_ECDH_anon_"));
    let mut r = Reader(msg);
    if ecdh && r.u8() == Some(3) {
        if let Some(curve) = r.u16() {
            s.curve = Some(curve);
        }
    }
}

/// The `ssl.log` analyzer.
#[derive(Debug, Default)]
pub(crate) struct Ssl {
    fingerprints: bool,
    /// The open TCP connections that may carry TLS.
    conns: ByConn<Box<Conn>>,
    /// The rows of the connections that have ended, with their time and connection number.
    rows: Vec<((u64, u64), Row)>,
    certs: Certificates,
}

impl Ssl {
    pub(crate) fn new(fingerprints: bool) -> Self {
        Self {
            fingerprints,
            ..Self::default()
        }
    }
}

impl Analyzer for Ssl {
    fn spec(&self) -> &'static LogSpec {
        if self.fingerprints { &FULL_SPEC } else { &SPEC }
    }

    fn packet(&mut self, ctx: &Ctx<'_>) {
        if ctx.conn.proto != Proto::Tcp {
            return;
        }
        let Some((flags, seq)) = ctx.tcp() else {
            return;
        };
        if ctx.conn.opening == Opening::Syn {
            return;
        }
        if let Opening::Now(syn) = ctx.conn.opening {
            let ssl_port = SSL_PORTS.contains(&ctx.conn.resp.1);
            // The sender of the first packet: of the SYN, if one came before this packet.
            let (sender, receiver) = if syn.is_some() || ctx.conn.from_orig {
                (ctx.conn.orig, ctx.conn.resp)
            } else {
                (ctx.conn.resp, ctx.conn.orig)
            };
            let mut conn = Conn {
                index: ctx.conn.index,
                uid: ctx.conn.uid,
                orig: ctx.conn.orig,
                resp: ctx.conn.resp,
                ends: [sender, receiver],
                syn: [false; 2],
                synack: [false; 2],
                streams: [Stream::holding(MAX_BUFFER), Stream::holding(MAX_BUFFER)],
                data: [Vec::new(), Vec::new()],
                broken: [false; 2],
                pending: [Vec::new(), Vec::new()],
                encrypted: [false; 2],
                mode: if ssl_port { Mode::Active } else { Mode::Probe },
                fingerprints: self.fingerprints,
                session: None,
            };
            if let Some(seq) = syn {
                conn.saw_syn(0, false);
                conn.segment(0, TCP_SYN, seq, &[], 0);
            }
            self.conns.insert(ctx.conn.index, Box::new(conn));
        }
        let Some(conn) = self.conns.get_mut(&ctx.conn.index) else {
            // Not TLS.
            return;
        };
        conn.orig = ctx.conn.orig;
        conn.resp = ctx.conn.resp;
        let sender = if ctx.conn.from_orig {
            ctx.conn.orig
        } else {
            ctx.conn.resp
        };
        let side = usize::from(sender != conn.ends[0]);
        let syn = flags & TCP_SYN != 0;
        if syn {
            conn.saw_syn(side, flags & TCP_ACK != 0);
        }
        // Observed with Zeek 9.0.2: without the responder's SYN-ACK its data is not analyzed,
        // and without any handshake packet nothing is (see also `hello_only`).
        let from_orig = side == conn.orig_index();
        let saw_syn = conn.syn.get(conn.orig_index()).copied().unwrap_or(false);
        if conn.mode == Mode::Stopped
            || !(conn.saw_synack() || (from_orig && saw_syn))
            || conn.hello_only()
        {
            return;
        }
        let payload = ctx.payload();
        let announced = ctx
            .field("tcp.len")
            .and_then(|l| l.parse::<usize>().ok())
            .unwrap_or(payload.len());
        if let Some(ack) = ctx.ack() {
            conn.acked(1 - side, ack, ctx.ts(), &mut self.certs);
        }
        conn.segment(side, flags, seq, payload, announced);
        conn.read(side, ctx.ts(), &mut self.certs);
        if conn.mode == Mode::Stopped && conn.session.is_none() {
            self.conns.remove(&ctx.conn.index);
        }
    }

    fn ended(&mut self, conn: u64, _clock: Clock) -> Option<&'static str> {
        let c = self.conns.remove(&conn)?;
        let session = c.session.as_ref()?;
        self.rows
            .push(((session.ts, c.index), row(&c, session).into()));
        session.client_hello.then_some("ssl")
    }

    fn decides_service(&self) -> Option<&'static str> {
        Some("ssl")
    }

    fn finish(&mut self) -> Vec<Row> {
        let mut rows = std::mem::take(&mut self.rows);
        rows.sort_by_key(|r| r.0);
        rows.into_iter().map(|(_, r)| r).collect()
    }

    fn other_specs(&self) -> Vec<&'static LogSpec> {
        vec![&X509_SPEC]
    }

    fn finish_others(&mut self) -> Vec<Output> {
        vec![Output {
            spec: &X509_SPEC,
            rows: std::mem::take(&mut self.certs.rows),
        }]
    }

    fn service(&self, conn: u64) -> Option<&'static str> {
        let c = self.conns.get(&conn)?;
        c.session.as_ref()?.client_hello.then_some("ssl")
    }
}

fn opt(value: Option<String>) -> String {
    value.map_or_else(|| UNSET.to_string(), |v| escape(&v))
}

fn row(c: &Conn, s: &Session) -> Vec<String> {
    let chain = |i: usize| -> String {
        match &s.chains {
            None => UNSET.to_string(),
            Some(chains) => {
                let fps: Vec<&str> = chains
                    .get(i)
                    .map(|v| v.iter().map(String::as_str).collect())
                    .unwrap_or_default();
                if fps.is_empty() {
                    EMPTY.to_string()
                } else {
                    fps.join(",")
                }
            }
        }
    };
    let sni_matches = s
        .server_names
        .as_ref()
        .and_then(|names| Some(x509::matches(names, s.server_name.as_deref()?)));
    let mut row = vec![
        seconds(s.ts),
        c.uid.to_string(),
        c.orig.0.to_string(),
        c.orig.1.to_string(),
        c.resp.0.to_string(),
        c.resp.1.to_string(),
        opt(s.version.map(version_name)),
        opt(s.cipher.map(|v| lookup(names::CIPHERS, v))),
        opt(s.curve.map(|v| lookup(names::CURVES, v))),
        opt(s.server_name.clone()),
        flag(s.resumed),
        opt(s.last_alert.map(|v| lookup(names::ALERTS, u16::from(v)))),
        opt(s.next_protocol.clone()),
        flag(s.established),
        if s.history.is_empty() {
            EMPTY.to_string()
        } else {
            s.history.clone()
        },
        chain(0),
        chain(1),
        sni_matches.map_or_else(|| UNSET.to_string(), flag),
    ];
    if c.fingerprints {
        let prints = s.prints.as_ref();
        let client = prints.and_then(|p| p.client.as_ref());
        row.push(opt(client.map(|c| c.ja3.clone())));
        row.push(opt(prints.and_then(|p| p.server.clone())));
        row.push(opt(client.map(|c| c.ja4.clone())));
    }
    row
}

#[cfg(test)]
mod tests {
    use super::{hello_signature, lookup, names, version_name};

    #[test]
    fn names_as_zeek_writes_them() {
        assert_eq!(version_name(0x0303), "TLSv12");
        assert_eq!(version_name(0x7f1c), "TLSv13-draft28");
        assert_eq!(version_name(0x7e81), "TLSv13-draft0");
        assert_eq!(version_name(0x0305), "unknown-773");
        assert_eq!(
            lookup(names::CIPHERS, 0x1302),
            "TLS_AES_256_GCM_SHA384".to_string()
        );
        assert_eq!(lookup(names::CURVES, 29), "x25519");
        assert_eq!(lookup(names::ALERTS, 48), "unknown_ca");
    }

    #[test]
    fn hello_signatures() {
        let client = [0x16, 3, 1, 0, 0x50, 1, 0, 0, 0x4c, 3, 3];
        assert_eq!(hello_signature(&client), Some(true));
        assert_eq!(hello_signature(&client[..6]), None);
        let server = [0x16, 3, 3, 0, 0x50, 2, 0, 0, 0x4c, 3, 3];
        assert_eq!(hello_signature(&server), Some(true));
        assert_eq!(
            hello_signature(b"GET / HTTP/1.1\r\nHost: x\r\n"),
            Some(false)
        );
    }
}
