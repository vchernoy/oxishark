//! `ssh.log`: one row per SSH connection, as Zeek writes it.
//!
//! The columns follow the documentation of Zeek's SSH script (`base/protocols/ssh/main.zeek`: the
//! record `SSH::Info`, the events `ssh_client_version`, `ssh_server_version`, `ssh_capabilities`,
//! `ssh_auth_attempted` and `ssh_server_host_key_fingerprint`, and how they fill the row). The
//! messages are those SSH sends in clear (RFC 4253, 4419, 5656). Nothing is decrypted: like Zeek,
//! the authentication result is guessed from the sizes of the server's encrypted segments. Where
//! Zeek's documentation is silent (that guess, which data its parser rejects, how lines end, when
//! dynamic protocol detection attaches the analyzer), Zeek 9.0.2's output on
//! `tools/corpus/gen_zeek_ssh.py`'s captures was observed first and Zeek's analyzer
//! (`src/analyzer/protocol/ssh/`: `SSH.cc`, `ssh-protocol.pac`, `ssh-analyzer.pac`) and its
//! protocol detection (`src/analyzer/protocol/pia/PIA.cc`) were read; the behaviour is
//! reimplemented, not copied (see `docs/oxiwatch.md`).
use super::http::stream::Stream;
use super::text::{flag, opt_string};
use crate::analyzer::{Analyzer, ByConn, Clock, Ctx};
use crate::conn::{Opening, Proto, Uid};
use crate::log::{is_local, seconds};
use crate::packet::{TCP_ACK, TCP_SYN, Transport};
use crate::writer::{LogSpec, Row, UNSET};
use oxishark_core::fingerprint::md5_hex;
use std::net::IpAddr;

/// Zeek 9's default `ssh.log` columns, then the fingerprints.
static COLUMNS: [(&str, &str); 20] = [
    ("ts", "time"),
    ("uid", "string"),
    ("id.orig_h", "addr"),
    ("id.orig_p", "port"),
    ("id.resp_h", "addr"),
    ("id.resp_p", "port"),
    ("version", "count"),
    ("auth_success", "bool"),
    ("auth_attempts", "count"),
    ("direction", "enum"),
    ("client", "string"),
    ("server", "string"),
    ("cipher_alg", "string"),
    ("mac_alg", "string"),
    ("compression_alg", "string"),
    ("kex_alg", "string"),
    ("host_key_alg", "string"),
    ("host_key_fingerprint", "string"),
    ("hassh", "string"),
    ("hasshServer", "string"),
];

static SPEC: LogSpec = LogSpec {
    path: "ssh",
    fields: COLUMNS.split_at(18).0,
};

/// `ssh.log` with its fingerprints.
static FULL_SPEC: LogSpec = LogSpec {
    path: "ssh",
    fields: &COLUMNS,
};

/// Zeek's `SSH::ports`.
const PORT: u16 = 22;
/// Zeek's `DPD::ignore_violations_after`.
const IGNORE_VIOLATIONS_AFTER: u64 = 10 * 1024;
/// Zeek's `dpd_buffer_size` and `dpd_max_packets`.
const DPD_BUFFER_SIZE: usize = 1024;
const DPD_MAX_CHUNKS: usize = 100;
/// Zeek's `SSH::max_packet_length`, `SSH::max_string_length` and the `max_kexinit_*` limits.
const MAX_PACKET: u32 = 8 * 1024 * 1024;
const MAX_STRING: u32 = 2 * 1024 * 1024;
const MAX_ALGORITHMS: usize = 100;
/// Bytes held after a hole in one direction.
const MAX_HELD: usize = 256 * 1024;
/// Zeek's `SSH::compression_algorithms`: no authentication result is given when one is used.
const COMPRESSION: [&str; 2] = ["zlib", "zlib@openssh.com"];

const MSG_NEWKEYS: u8 = 21;

/// `ssh.log`.
#[derive(Debug, Default)]
pub(super) struct Ssh {
    fingerprints: bool,
    /// The open TCP connections that carry SSH or still may.
    conns: ByConn<Box<Conn>>,
    rows: Vec<(u64, Row)>,
}

#[derive(Debug, Default)]
struct Conn {
    streams: [Stream; 2],
    /// The responder's SYN was seen.
    synack: bool,
    /// Payload bytes of both sides (for `DPD::ignore_violations_after`).
    bytes: u64,
    pia: Pia,
    /// The running analyzer (attached by port or by the signatures), if any.
    analyzer: Option<Box<Parser>>,
    /// The row (`c$ssh`): it outlives the analyzer.
    info: Option<Box<Info>>,
    /// `ssh` is in the connection's `service`.
    confirmed: bool,
    fingerprints: bool,
}

/// Dynamic protocol detection for one connection: Zeek's `dpd_ssh_server` and `dpd_ssh_client`
/// signatures on the start of each direction, with the stream buffer that is replayed to an
/// analyzer it attaches.
#[derive(Debug, Default)]
struct Pia {
    skipping: bool,
    size: usize,
    buffer: Vec<(bool, Vec<u8>)>,
    head: [Vec<u8>; 2],
    matched: [Option<bool>; 2],
    fired: bool,
}

/// One row (Zeek's `SSH::Info`).
#[derive(Debug, Clone)]
struct Info {
    ts: u64,
    uid: Uid,
    orig: (IpAddr, u16),
    resp: (IpAddr, u16),
    version: Option<u8>,
    auth_success: Option<bool>,
    auth_attempts: u32,
    direction: Option<&'static str>,
    client: Option<Vec<u8>>,
    server: Option<Vec<u8>>,
    cipher_alg: Option<Vec<u8>>,
    mac_alg: Option<Vec<u8>>,
    compression_alg: Option<Vec<u8>>,
    kex_alg: Option<Vec<u8>>,
    host_key_alg: Option<Vec<u8>>,
    host_key_fingerprint: Option<String>,
    /// HASSH of the client and of the server, when they are asked for.
    hassh: Option<Box<[Option<String>; 2]>>,
    logged: bool,
    /// The first side's KEXINIT lists, until the other side's arrives.
    capabilities: Option<Capabilities>,
}

#[derive(Debug, Clone)]
struct Capabilities {
    is_server: bool,
    kex: Vec<Vec<u8>>,
    host_key: Vec<Vec<u8>>,
    /// Client to server, server to client.
    cipher: [Vec<Vec<u8>>; 2],
    mac: [Vec<Vec<u8>>; 2],
    compression: [Vec<Vec<u8>>; 2],
}

/// SSH protocol versions as Zeek's parser tracks them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Ver {
    #[default]
    Unknown,
    V1,
    V199,
    V2,
}

/// The parsing state of one direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum State {
    #[default]
    Version,
    KexInit,
    DhGex,
    Dh,
    Ecc,
    Gss,
    Rsa,
    Encrypted,
}

/// Zeek's SSH analyzer for one connection: the parser of both directions and the size guesses.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // the analyzer's own flags
struct Parser {
    flows: [Flow; 2],
    client_ver: Ver,
    server_ver: Ver,
    ver: Ver,
    kex_seen: bool,
    kex_orig: bool,
    kex_cache: Vec<u8>,
    auth_decided: bool,
    skipped_banner: bool,
    saw_client_encrypted: bool,
    fingerprints: bool,
    service_accept: i64,
    failure: i64,
}

#[derive(Debug, Default)]
struct Flow {
    buf: Vec<u8>,
    state: State,
    /// The last line ended with CR: a line feed right after it belongs to that line end.
    after_cr: bool,
    /// The parser threw on this direction: nothing more of it is read.
    failed: bool,
}

/// What a delivery tells the script, in order.
enum Event {
    ClientVersion(Vec<u8>),
    ServerVersion(Vec<u8>),
    Capabilities(Capabilities),
    /// HASSH of the client or of the server.
    Hassh {
        is_server: bool,
        hash: String,
    },
    Fingerprint(String),
    AuthAttempted(bool),
    Confirmation,
    Violation,
}

impl Ssh {
    pub(super) fn new(fingerprints: bool) -> Self {
        Self {
            fingerprints,
            ..Self::default()
        }
    }
}

impl Analyzer for Ssh {
    fn spec(&self) -> &'static LogSpec {
        if self.fingerprints { &FULL_SPEC } else { &SPEC }
    }

    fn packet(&mut self, ctx: &Ctx<'_>) {
        let seen = ctx.conn;
        let Transport::Tcp {
            sport, flags, seq, ..
        } = ctx.packet.transport
        else {
            return;
        };
        if seen.proto != Proto::Tcp {
            return;
        }
        if seen.opening == Opening::Syn {
            return;
        }
        let is_orig = ctx.addrs().0 == seen.orig.0 && sport == seen.orig.1;
        // Zeek's analyzer ignores a connection whose first packet is not the originator's SYN.
        // One that begins with the responder's SYN-ACK counts too.
        let syn = match seen.opening {
            Opening::Now(syn) => syn,
            _ => None,
        };
        let begins = seen.new && flags & TCP_SYN != 0 && is_orig == (flags & TCP_ACK == 0);
        if syn.is_some() || begins {
            let mut conn = Conn {
                streams: [Stream::holding(MAX_HELD), Stream::holding(MAX_HELD)],
                analyzer: (seen.resp.1 == PORT).then(|| Box::new(Parser::new(self.fingerprints))),
                fingerprints: self.fingerprints,
                ..Conn::default()
            };
            if let Some(seq) = syn {
                conn.streams[0].segment(TCP_SYN, seq, &[]);
            }
            self.conns.insert(seen.index, Box::new(conn));
        }
        let Some(conn) = self.conns.get_mut(&seen.index) else {
            return;
        };
        let payload = ctx.payload();
        conn.bytes += payload.len() as u64;
        let side = usize::from(!is_orig);
        let ts = ctx.ts();
        let known = conn.confirmed;
        if let Some(ack) = ctx.ack() {
            let skipped = conn.streams.get_mut(1 - side).map(|s| s.acked(ack));
            if skipped.is_some_and(|d| d.gap > 0) {
                // Observed: after a hole Zeek reads neither direction any further.
                conn.analyzer = None;
                conn.pia.skipping = true;
            }
        }
        // Zeek does not read a responder whose SYN the capture misses: its data is a hole.
        conn.synack |= side == 1 && flags & TCP_SYN != 0;
        let payload = if side == 0 || conn.synack {
            payload
        } else {
            &[]
        };
        let pieces = conn
            .streams
            .get_mut(side)
            .map(|s| s.segment(flags, seq, payload))
            .unwrap_or_default();
        for data in pieces {
            for e in conn.deliver(is_orig, &data) {
                conn.event(e, ts, seen, &mut self.rows);
            }
        }
        if conn.confirmed && !known {
            ctx.keep.set(true);
        }
        if conn.over() {
            if conn.info.is_none() {
                self.conns.remove(&seen.index);
            } else {
                conn.streams = [Stream::default(), Stream::default()];
                conn.pia = Pia {
                    skipping: true,
                    ..Pia::default()
                };
            }
        }
    }

    fn ended(&mut self, conn: u64, _clock: Clock) -> Option<&'static str> {
        let c = self.conns.remove(&conn)?;
        // Zeek's `finalize_ssh`: a row not written at a successful login is written when the
        // connection is removed.
        if let Some(info) = c.info.as_ref().filter(|i| !i.logged) {
            self.rows
                .push((info.ts, cells(info, self.fingerprints).into()));
        }
        c.confirmed.then_some("ssh")
    }

    fn finish(&mut self) -> Vec<Row> {
        let mut rows = std::mem::take(&mut self.rows);
        rows.sort_unstable();
        rows.into_iter().map(|(_, row)| row).collect()
    }

    fn service(&self, conn: u64) -> Option<&'static str> {
        self.conns.get(&conn)?.confirmed.then_some("ssh")
    }

    fn decides_service(&self) -> Option<&'static str> {
        Some("ssh")
    }
}

impl Conn {
    /// Nothing that follows on the connection can matter: no analyzer runs, and the signatures
    /// can no longer attach one.
    fn over(&self) -> bool {
        self.analyzer.is_none()
            && (self.pia.skipping || self.pia.fired || self.pia.matched.contains(&Some(false)))
    }

    /// One in-order piece of a direction's stream: to the analyzer, then to protocol detection.
    fn deliver(&mut self, is_orig: bool, data: &[u8]) -> Vec<Event> {
        let mut events = Vec::new();
        if let Some(p) = self.analyzer.as_mut() {
            p.deliver(is_orig, data, &mut events);
        }
        if !self.pia.skipping {
            let pia = &mut self.pia;
            pia.buffer.push((is_orig, data.to_vec()));
            pia.size += data.len();
            let skip = pia.size > DPD_BUFFER_SIZE || pia.buffer.len() > DPD_MAX_CHUNKS;
            let dir = usize::from(!is_orig);
            if let (Some(head), Some(matched)) = (pia.head.get_mut(dir), pia.matched.get_mut(dir)) {
                if matched.is_none() {
                    head.extend(data.iter().take(6usize.saturating_sub(head.len())));
                    if let Some(h) = head.get(..6) {
                        *matched = Some(signature(h));
                    }
                }
            }
            // `dpd_ssh_client` (originator) requires `dpd_ssh_server` (responder).
            if !pia.fired && pia.matched == [Some(true), Some(true)] {
                pia.fired = true;
                if self.analyzer.is_none() {
                    let mut p = Box::new(Parser::new(self.fingerprints));
                    for (o, d) in &pia.buffer {
                        p.deliver(*o, d, &mut events);
                    }
                    self.analyzer = Some(p);
                }
            }
            if skip {
                pia.skipping = true;
                pia.buffer = Vec::new();
            }
        }
        events
    }

    /// The script's handlers.
    fn event(&mut self, e: Event, ts: u64, seen: &crate::conn::Seen, rows: &mut Vec<(u64, Row)>) {
        match e {
            Event::Violation => {
                // DPD stops the analyzer and withdraws the service, within the first 10 KiB.
                if self.bytes <= IGNORE_VIOLATIONS_AFTER {
                    self.analyzer = None;
                    self.confirmed = false;
                }
            }
            Event::Confirmation => {
                self.confirmed = true;
                self.session(ts, seen);
            }
            Event::ClientVersion(v) => {
                let info = self.session(ts, seen);
                info.client = Some(v);
                info.version = script_version(info.client.as_deref(), info.server.as_deref());
            }
            Event::ServerVersion(v) => {
                let info = self.session(ts, seen);
                info.server = Some(v);
                info.version = script_version(info.client.as_deref(), info.server.as_deref());
            }
            Event::Capabilities(caps) => {
                let Some(info) = self.info.as_mut() else {
                    return;
                };
                capabilities(info, caps);
            }
            Event::Hassh { is_server, hash } => {
                let hashes = self.info.as_mut().map(|i| i.hassh.get_or_insert_default());
                if let Some(slot) = hashes.and_then(|h| h.get_mut(usize::from(is_server))) {
                    *slot = Some(hash);
                }
            }
            Event::Fingerprint(f) => {
                if let Some(info) = self.info.as_mut() {
                    info.host_key_fingerprint = Some(f);
                }
            }
            Event::AuthAttempted(authenticated) => {
                let Some(info) = self.info.as_mut() else {
                    return;
                };
                let compressed = info
                    .compression_alg
                    .as_deref()
                    .is_some_and(|c| COMPRESSION.iter().any(|z| z.as_bytes() == c));
                if info.auth_success != Some(true) && !compressed {
                    info.auth_success = Some(authenticated);
                    info.auth_attempts += 1;
                }
                if authenticated && !info.logged {
                    info.logged = true;
                    rows.push((info.ts, cells(info, self.fingerprints).into()));
                    // `SSH::disable_analyzer_after_detection`.
                    self.analyzer = None;
                }
            }
        }
    }

    /// `set_session`: the row starts with the first event.
    fn session(&mut self, ts: u64, seen: &crate::conn::Seen) -> &mut Info {
        self.info.get_or_insert_with(|| {
            let (o, r) = (is_local(seen.orig.0), is_local(seen.resp.0));
            Box::new(Info {
                ts,
                uid: seen.uid,
                orig: seen.orig,
                resp: seen.resp,
                version: None,
                auth_success: None,
                auth_attempts: 0,
                direction: (o != r).then_some(if o { "OUTBOUND" } else { "INBOUND" }),
                client: None,
                server: None,
                cipher_alg: None,
                mac_alg: None,
                compression_alg: None,
                kex_alg: None,
                host_key_alg: None,
                host_key_fingerprint: None,
                hassh: None,
                logged: false,
                capabilities: None,
            })
        })
    }
}

/// `^[sS][sS][hH]-[12]\.`
fn signature(h: &[u8]) -> bool {
    matches!(
        h,
        [
            b's' | b'S',
            b's' | b'S',
            b'h' | b'H',
            b'-',
            b'1' | b'2',
            b'.'
        ]
    )
}

/// The script's `set_version`: the major version both sides agree on.
fn script_version(client: Option<&[u8]>, server: Option<&[u8]>) -> Option<u8> {
    let (c, s) = (client?, server?);
    if c.is_empty() || s.is_empty() || c.len() <= 4 || s.len() <= 4 {
        return None;
    }
    let ninety_nine = |v: &[u8]| v.len() > 7 && v.get(6..8) == Some(b"99");
    match (c.get(4), s.get(4)) {
        (Some(b'1'), Some(b'2')) => ninety_nine(c).then_some(2),
        (Some(b'2'), Some(b'1')) => ninety_nine(s).then_some(2),
        (Some(b'1'), Some(b'1')) => Some(if ninety_nine(s) && ninety_nine(c) {
            2
        } else {
            1
        }),
        (Some(b'2'), Some(b'2')) => Some(2),
        _ => None,
    }
}

/// The script's `ssh_capabilities` handler: the negotiated algorithms once both sides sent
/// their KEXINIT.
fn capabilities(info: &mut Info, caps: Capabilities) {
    let first = match &info.capabilities {
        None => {
            info.capabilities = Some(caps);
            return;
        }
        Some(c) if c.is_server == caps.is_server => return,
        Some(c) => c.clone(),
    };
    let (client, server) = if caps.is_server {
        (first, caps)
    } else {
        (caps, first)
    };
    let both = |c: &[Vec<Vec<u8>>; 2], s: &[Vec<Vec<u8>>; 2]| {
        let (Some(c0), Some(c1), Some(s0), Some(s1)) = (c.first(), c.get(1), s.first(), s.get(1))
        else {
            return Vec::new();
        };
        let (to_server, to_client) = (find_alg(c0, s0), find_alg(c1, s1));
        if to_server == to_client {
            to_server
        } else {
            let mut out = b"To server: ".to_vec();
            out.extend(to_server);
            out.extend_from_slice(b", to client: ");
            out.extend(to_client);
            out
        }
    };
    info.cipher_alg = Some(both(&client.cipher, &server.cipher));
    info.mac_alg = Some(both(&client.mac, &server.mac));
    info.compression_alg = Some(both(&client.compression, &server.compression));
    info.kex_alg = Some(find_alg(&client.kex, &server.kex));
    info.host_key_alg = Some(find_alg(&client.host_key, &server.host_key));
}

/// HASSH: the MD5 of the lists of key exchange, encryption, authentication and compression
/// algorithms as they are in the KEXINIT, with `;` between them. Those of a server are the ones for
/// the direction to the client.
fn hassh(lists: &[Vec<u8>], is_server: bool) -> String {
    let to_client = usize::from(is_server);
    let used = [0, 2 + to_client, 4 + to_client, 6 + to_client];
    let lists: Vec<&[u8]> = used
        .iter()
        .filter_map(|i| lists.get(*i).map(Vec::as_slice))
        .collect();
    md5_hex(&lists.join(&b';'))
}

/// The first of the client's algorithms that the server also offers.
fn find_alg(client: &[Vec<u8>], server: &[Vec<u8>]) -> Vec<u8> {
    client
        .iter()
        .find(|c| server.contains(c))
        .cloned()
        .unwrap_or_else(|| b"Algorithm negotiation failed".to_vec())
}

fn cells(i: &Info, fingerprints: bool) -> Vec<String> {
    let opt = |v: &Option<Vec<u8>>| opt_string(v.as_deref());
    let mut row = vec![
        seconds(i.ts),
        i.uid.to_string(),
        i.orig.0.to_string(),
        i.orig.1.to_string(),
        i.resp.0.to_string(),
        i.resp.1.to_string(),
        i.version
            .map_or_else(|| UNSET.to_string(), |v| v.to_string()),
        i.auth_success.map_or_else(|| UNSET.to_string(), flag),
        i.auth_attempts.to_string(),
        i.direction.unwrap_or(UNSET).to_string(),
        opt(&i.client),
        opt(&i.server),
        opt(&i.cipher_alg),
        opt(&i.mac_alg),
        opt(&i.compression_alg),
        opt(&i.kex_alg),
        opt(&i.host_key_alg),
        opt_string(i.host_key_fingerprint.as_deref().map(str::as_bytes)),
    ];
    if fingerprints {
        let [client, server] = i.hassh.as_deref().cloned().unwrap_or_default();
        row.extend([client, server].map(|h| h.unwrap_or_else(|| UNSET.to_string())));
    }
    row
}

impl Parser {
    fn new(fingerprints: bool) -> Self {
        Self {
            fingerprints,
            ..Self::default()
        }
    }

    /// One delivery of a direction (`SSH_Analyzer::DeliverStream`).
    fn deliver(&mut self, is_orig: bool, data: &[u8], events: &mut Vec<Event>) {
        let side = usize::from(!is_orig);
        if self.flows.get(side).is_none_or(|f| f.failed) {
            return;
        }
        if self
            .flows
            .get(side)
            .is_some_and(|f| f.state == State::Encrypted)
        {
            self.encrypted(data.len(), is_orig, events);
            return;
        }
        if let Some(f) = self.flows.get_mut(side) {
            f.buf.extend_from_slice(data);
        }
        let mut encrypted = 0;
        if self.parse(is_orig, &mut encrypted, events).is_none() {
            self.flow(is_orig).failed = true;
            events.push(Event::Violation);
            return;
        }
        if encrypted > 0 {
            // The direction started encrypting within this delivery.
            self.encrypted(encrypted, is_orig, events);
        }
    }

    fn flow(&mut self, is_orig: bool) -> &mut Flow {
        let [orig, resp] = &mut self.flows;
        if is_orig { orig } else { resp }
    }

    /// Parses what the direction's buffer holds; `None` where Zeek's parser throws.
    fn parse(
        &mut self,
        is_orig: bool,
        encrypted: &mut usize,
        events: &mut Vec<Event>,
    ) -> Option<()> {
        loop {
            let flow = self.flow(is_orig);
            if flow.after_cr && flow.state != State::Encrypted {
                // A line ended with CR: a line feed right after it belongs to that line end.
                match flow.buf.first() {
                    None => return Some(()),
                    Some(&b) => {
                        if b == b'\n' {
                            flow.buf.remove(0);
                        }
                        flow.after_cr = false;
                    }
                }
            }
            match flow.state {
                State::Encrypted => {
                    *encrypted += flow.buf.len();
                    flow.buf.clear();
                    return Some(());
                }
                State::Version => {
                    // Observed: a line ends with LF, CR or CR LF.
                    let Some(end) = flow.buf.iter().position(|&b| b == b'\n' || b == b'\r') else {
                        return Some(());
                    };
                    let line: Vec<u8> = flow.buf.drain(..=end).collect();
                    let cr = line.last() == Some(&b'\r');
                    let line = line.get(..end).unwrap_or_default().to_vec();
                    if cr {
                        flow.after_cr = true;
                    }
                    self.version_line(is_orig, line, events)?;
                }
                _ => {
                    let flow = self.flow(is_orig);
                    let Some(len) = u32_at(&flow.buf, 0) else {
                        return Some(());
                    };
                    let len = len.min(MAX_PACKET);
                    let total = match self.ver {
                        Ver::V2 => len as usize + 4,
                        Ver::V1 => len as usize + 4 + 8 - (len % 8) as usize,
                        // Zeek's parser cannot size the packet before both versions are known.
                        _ => return None,
                    };
                    let flow = self.flow(is_orig);
                    if flow.buf.len() < total {
                        return Some(());
                    }
                    let packet: Vec<u8> = flow.buf.drain(..total).collect();
                    if self.ver == Ver::V2 {
                        self.packet2(is_orig, &packet, len as usize, events)?;
                    } else {
                        self.packet1(is_orig, &packet, len as usize, events)?;
                    }
                }
            }
        }
    }

    fn version_line(
        &mut self,
        is_orig: bool,
        line: Vec<u8>,
        events: &mut Vec<Event>,
    ) -> Option<()> {
        if !line.starts_with(b"SSH-") {
            // Lines before the server's version are skipped; the client must start with it.
            return if is_orig { None } else { Some(()) };
        }
        let v = classify(&line);
        if is_orig {
            if v != Ver::Unknown {
                self.client_ver = v;
            }
            events.push(Event::ClientVersion(line));
        } else {
            if v != Ver::Unknown {
                self.server_ver = v;
            }
            events.push(Event::ServerVersion(line));
        }
        self.flow(is_orig).state = State::KexInit;
        self.ver = match (self.client_ver, self.server_ver) {
            (c, s) if c == s => {
                if s == Ver::V199 {
                    Ver::V2
                } else {
                    s
                }
            }
            (Ver::V1, Ver::V2) | (Ver::V2, Ver::V1) => Ver::Unknown,
            (Ver::V199, Ver::V2) | (Ver::V2, Ver::V199) => Ver::V2,
            (Ver::V1, Ver::V199) | (Ver::V199, Ver::V1) => Ver::V1,
            _ => self.ver,
        };
        Some(())
    }

    /// An SSH 2 binary packet in clear (`packet` holds its length field too).
    fn packet2(
        &mut self,
        is_orig: bool,
        packet: &[u8],
        len: usize,
        events: &mut Vec<Event>,
    ) -> Option<()> {
        let body = packet.get(4..4 + len)?;
        let pad = usize::from(*body.first()?);
        let msg_type = *body.get(1)?;
        let payload_len = len.checked_sub(pad + 2)?;
        if msg_type == MSG_NEWKEYS {
            self.flow(is_orig).state = State::Encrypted;
        }
        let rest = body.get(2..)?;
        let bounded = rest.get(..payload_len);
        let state = self.flow(is_orig).state;
        let used = match state {
            State::KexInit => {
                self.kexinit(is_orig, bounded?, events)?;
                payload_len
            }
            State::Dh => match msg_type {
                30 => strings(bounded?, 1).map(|_| payload_len)?,
                31 => Self::host_key_reply(bounded?, 3, events).map(|()| payload_len)?,
                _ => bounded.map(<[u8]>::len)?,
            },
            State::DhGex => match msg_type {
                30 => 4,
                34 => 12,
                31 => strings(bounded?, 2).map(|_| payload_len)?,
                32 => strings(bounded?, 1).map(|_| payload_len)?,
                33 => Self::host_key_reply(bounded?, 3, events).map(|()| payload_len)?,
                _ => bounded.map(<[u8]>::len)?,
            },
            State::Ecc => match msg_type {
                30 => strings(rest, 1)?,
                31 => {
                    let used = strings(rest, 3)?;
                    Self::host_key_reply(rest, 3, events)?;
                    used
                }
                _ => return None,
            },
            State::Gss => match msg_type {
                30 => strings(bounded?, 2).map(|_| payload_len)?,
                31 => strings(bounded?, 1).map(|_| payload_len)?,
                32 => {
                    let b = bounded?;
                    let used = strings(b, 2)?;
                    if *b.get(used)? != 0 {
                        strings(b.get(used + 1..)?, 1)?;
                    }
                    payload_len
                }
                33 => Self::host_key_reply(bounded?, 1, events).map(|()| payload_len)?,
                34 => {
                    let b = bounded?;
                    strings(b.get(8..)?, 2).map(|_| payload_len)?
                }
                40 => 12,
                41 => strings(bounded?, 2).map(|_| payload_len)?,
                _ => return None,
            },
            State::Rsa => match msg_type {
                30 => strings(bounded?, 2).map(|_| payload_len)?,
                31 | 32 => strings(bounded?, 1).map(|_| payload_len)?,
                _ => return None,
            },
            State::Version | State::Encrypted => bounded.map(<[u8]>::len)?,
        };
        if msg_type == MSG_NEWKEYS {
            events.push(Event::Confirmation);
        }
        // The padding follows what the message used; the packet must hold both.
        (used + pad <= rest.len()).then_some(())
    }

    /// The host key in a key exchange reply: the first of `count` strings.
    fn host_key_reply(b: &[u8], count: usize, events: &mut Vec<Event>) -> Option<()> {
        strings(b, count)?;
        let key = string_at(b, 0)?.0;
        events.push(Event::Fingerprint(fingerprint(key)));
        Some(())
    }

    fn kexinit(&mut self, is_orig: bool, b: &[u8], events: &mut Vec<Event>) -> Option<()> {
        let mut at = 16;
        let mut lists = Vec::with_capacity(10);
        for _ in 0..10 {
            let (s, next) = string_at(b, at)?;
            lists.push(s.to_vec());
            at = next;
        }
        b.get(at..at + 5)?;
        let list = |i: usize| -> Vec<Vec<u8>> {
            lists
                .get(i)
                .map(|l| {
                    l.split(|&c| c == b',')
                        .take(MAX_ALGORITHMS)
                        .map(<[u8]>::to_vec)
                        .collect()
                })
                .unwrap_or_default()
        };
        let kex = lists.first().cloned().unwrap_or_default();
        self.update_kex(&kex, is_orig);
        events.push(Event::Capabilities(Capabilities {
            is_server: !is_orig,
            kex: list(0),
            host_key: list(1),
            cipher: [list(2), list(3)],
            mac: [list(4), list(5)],
            compression: [list(6), list(7)],
        }));
        if self.fingerprints {
            events.push(Event::Hassh {
                is_server: !is_orig,
                hash: hassh(&lists, !is_orig),
            });
        }
        Some(())
    }

    /// The parser's own negotiation of the key exchange, which decides how the following
    /// messages are read.
    fn update_kex(&mut self, algs: &[u8], is_orig: bool) {
        if !self.kex_seen {
            self.kex_seen = true;
            self.kex_orig = is_orig;
            self.kex_cache = algs.to_vec();
            return;
        }
        if self.kex_orig == is_orig {
            return;
        }
        let (client, server) = if is_orig {
            (algs, self.kex_cache.as_slice())
        } else {
            (self.kex_cache.as_slice(), algs)
        };
        let split = |l: &[u8]| -> Vec<Vec<u8>> {
            l.split(|&c| c == b',')
                .take(MAX_ALGORITHMS)
                .map(<[u8]>::to_vec)
                .collect()
        };
        let server = split(server);
        let Some(alg) = split(client).into_iter().find(|c| server.contains(c)) else {
            return;
        };
        let is = |name: &str| alg == name.as_bytes();
        let starts = |name: &str| alg.starts_with(name.as_bytes());
        let state = if is("rsa1024-sha1") || is("rsa2048-sha256") {
            State::Rsa
        } else if is("diffie-hellman-group1-sha1")
            || is("diffie-hellman-group14-sha1")
            || is("diffie-hellman-group14-sha256")
            || is("diffie-hellman-group16-sha512")
            || is("diffie-hellman-group18-sha512")
        {
            State::Dh
        } else if is("diffie-hellman-group-exchange-sha1")
            || is("diffie-hellman-group-exchange-sha256")
        {
            State::DhGex
        } else if starts("gss-") {
            State::Gss
        } else if starts("ecdh-sha2-")
            || is("ecmqv-sha2")
            || starts("curve25519-sha256")
            || starts("sntrup761x25519-sha512")
            || starts("mlkem")
        {
            State::Ecc
        } else {
            // An unknown algorithm: Zeek keeps reading messages as KEXINIT.
            return;
        };
        for f in &mut self.flows {
            f.state = state;
        }
    }

    /// An SSH 1 packet: the server's public key or the client's session key; either way the
    /// direction is encrypted afterwards.
    fn packet1(
        &mut self,
        is_orig: bool,
        packet: &[u8],
        len: usize,
        events: &mut Vec<Event>,
    ) -> Option<()> {
        let fill = 8 - len % 8;
        let msg_type = *packet.get(4 + fill)?;
        let body = packet.get(5 + fill..(5 + fill).checked_add(len.checked_sub(5)?)?)?;
        // Multiple-precision integers: a size in bits, then the bytes.
        let mp = |at: usize| -> Option<usize> {
            let bits = usize::from(u16::from_be_bytes([*body.get(at)?, *body.get(at + 1)?]));
            let end = at + 2 + bits.div_ceil(8);
            body.get(..end).map(|_| end)
        };
        match msg_type {
            2 => {
                let at = mp(mp(12)?)?;
                let at = mp(mp(at + 4)?)?;
                body.get(at..at + 12)?;
            }
            3 => {
                let at = mp(9)?;
                body.get(at..at + 4)?;
            }
            _ => return None,
        }
        self.flow(is_orig).state = State::Encrypted;
        if msg_type == 3 {
            events.push(Event::Confirmation);
        }
        Some(())
    }

    /// `ProcessEncrypted`: the guess at the authentication from the sizes of the server's
    /// encrypted segments, once the client has sent encrypted data. The service accept comes
    /// first; a success message is 16 bytes shorter; a failure repeats its size; one segment far
    /// larger than the service accept is a banner and is skipped.
    fn encrypted(&mut self, len: usize, is_orig: bool, events: &mut Vec<Event>) {
        if self.auth_decided || self.ver != Ver::V2 {
            return;
        }
        if is_orig {
            self.saw_client_encrypted = true;
            return;
        }
        if !self.saw_client_encrypted {
            return;
        }
        let len = i64::try_from(len).unwrap_or(i64::MAX);
        if self.service_accept == 0 {
            self.service_accept = len;
            return;
        }
        if self.failure == 0 && len + 16 == self.service_accept {
            self.auth_decided = true;
            events.push(Event::AuthAttempted(true));
            return;
        }
        if self.failure == 0 {
            if !self.skipped_banner && len - self.service_accept > 256 {
                self.skipped_banner = true;
                return;
            }
            self.failure = len;
            return;
        }
        if len == self.failure {
            events.push(Event::AuthAttempted(false));
            return;
        }
        if len - self.service_accept == -16 {
            self.auth_decided = true;
            events.push(Event::AuthAttempted(true));
        }
    }
}

fn classify(v: &[u8]) -> Ver {
    match v.get(4) {
        Some(b'2') if v.len() >= 5 => Ver::V2,
        Some(b'1') if v.len() >= 8 && v.get(6..8) == Some(b"99") => Ver::V199,
        Some(b'1') => Ver::V1,
        _ => Ver::Unknown,
    }
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// An SSH string at `at` (its length capped as Zeek caps it) and the offset after it.
fn string_at(b: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let len = u32_at(b, at)?.min(MAX_STRING) as usize;
    let start = at + 4;
    Some((b.get(start..start + len)?, start + len))
}

/// The bytes used by `count` strings at the start of `b`.
fn strings(b: &[u8], count: usize) -> Option<usize> {
    let mut at = 0;
    for _ in 0..count {
        at = string_at(b, at)?.1;
    }
    Some(at)
}

/// Zeek's `host_key_fingerprint` (observed): `SHA256:` and the Base64 SHA-256 of the key, cut to
/// 32 characters (Zeek's buffer holds 32 of the 44).
fn fingerprint(key: &[u8]) -> String {
    let mut out = String::from("SHA256:");
    out.extend(base64(&sha256(key)).chars().take(32));
    out
}

fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                let idx = (n >> (18 - 6 * i)) & 63;
                out.push(char::from(*ALPHABET.get(idx as usize).unwrap_or(&b'A')));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// SHA-256 (FIPS 180-4).
#[allow(clippy::many_single_char_names, clippy::too_many_lines)] // the names of FIPS 180-4
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&(data.len() as u64).wrapping_mul(8).to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            if let (Some(slot), Ok(bytes)) = (w.get_mut(i), <[u8; 4]>::try_from(word)) {
                *slot = u32::from_be_bytes(bytes);
            }
        }
        for i in 16..64 {
            let (w15, w2, w16, w7) = (
                w.get(i - 15).copied().unwrap_or(0),
                w.get(i - 2).copied().unwrap_or(0),
                w.get(i - 16).copied().unwrap_or(0),
                w.get(i - 7).copied().unwrap_or(0),
            );
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(slot) = w.get_mut(i) {
                *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for (k, wi) in K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*k)
                .wrapping_add(*wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 32];
    for (slot, x) in out.chunks_exact_mut(4).zip(h) {
        slot.copy_from_slice(&x.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_and_base64() {
        let d = sha256(b"abc");
        assert_eq!(d.get(..4), Some(&[0xba, 0x78, 0x16, 0xbf][..]));
        assert_eq!(d.get(28..), Some(&[0xf2, 0x00, 0x15, 0xad][..]));
        let long = sha256(&[b'a'; 1000]);
        assert_eq!(long.get(..4), Some(&[0x41, 0xed, 0xec, 0xe4][..]));
        assert_eq!(base64(b"any carnal pleas"), "YW55IGNhcm5hbCBwbGVhcw==");
        assert_eq!(base64(b"any carnal pleasu"), "YW55IGNhcm5hbCBwbGVhc3U=");
        assert_eq!(fingerprint(b"").len(), 7 + 32);
    }

    #[test]
    fn versions_like_zeek() {
        let v = |c: &[u8], s: &[u8]| script_version(Some(c), Some(s));
        assert_eq!(v(b"SSH-2.0-a", b"SSH-1.99-b"), Some(2));
        assert_eq!(v(b"SSH-2.0-a", b"SSH-1.5-b"), None);
        assert_eq!(v(b"SSH-1.5-a", b"SSH-1.99-b"), Some(1));
        assert_eq!(v(b"SSH-1.99-a", b"SSH-1.99-b"), Some(2));
        assert_eq!(v(b"SSH-2.0-x", b"SSH-"), None);
        assert_eq!(v(b"SSH-2.0-x", b"SSH-3.0"), None);
    }

    #[test]
    fn signatures() {
        assert!(signature(b"SSH-2."));
        assert!(signature(b"sSh-1."));
        assert!(!signature(b"SSH-3."));
    }

    #[test]
    fn stream_order() {
        const NONE: [Vec<u8>; 0] = [];
        let mut s = Stream::default();
        assert_eq!(s.segment(TCP_SYN, 99, b""), NONE);
        assert_eq!(s.segment(0, 100, b"ab"), [b"ab"]);
        assert_eq!(s.segment(0, 104, b"ef"), NONE);
        assert_eq!(s.segment(0, 102, b"cd"), [b"cd".to_vec(), b"ef".to_vec()]);
        assert_eq!(s.segment(0, 105, b"fgh"), [b"gh"]);
    }

    /// The examples of the HASSH description (github.com/salesforce/hassh, README): the client
    /// Cyberduck 6.7.1, whose hash it gives, and an OpenSSH 5.3 server, hashed with `md5sum`.
    #[test]
    fn published_hassh() {
        let lists = |own: [&str; 4], is_server: bool| {
            let mut lists = vec![b"other".to_vec(); 10];
            let to_client = usize::from(is_server);
            let places = [0, 2 + to_client, 4 + to_client, 6 + to_client];
            for (i, list) in places.into_iter().zip(own) {
                lists[i] = list.into();
            }
            super::hassh(&lists, is_server)
        };
        let cyberduck = [
            "curve25519-sha256@libssh.org,diffie-hellman-group-exchange-sha256,ecdh-sha2-nistp521,\
             ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha1,\
             diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,diffie-hellman-group14-sha256,\
             diffie-hellman-group15-sha512,diffie-hellman-group16-sha512,\
             diffie-hellman-group17-sha512,diffie-hellman-group18-sha512,\
             diffie-hellman-group14-sha256@ssh.com,diffie-hellman-group15-sha256,\
             diffie-hellman-group15-sha256@ssh.com,diffie-hellman-group15-sha384@ssh.com,\
             diffie-hellman-group16-sha256,diffie-hellman-group16-sha384@ssh.com,\
             diffie-hellman-group16-sha512@ssh.com,diffie-hellman-group18-sha512@ssh.com",
            "aes128-cbc,aes128-ctr,aes192-cbc,aes192-ctr,aes256-cbc,aes256-ctr,blowfish-cbc,\
             blowfish-ctr,cast128-cbc,cast128-ctr,idea-cbc,idea-ctr,serpent128-cbc,serpent128-ctr,\
             serpent192-cbc,serpent192-ctr,serpent256-cbc,serpent256-ctr,3des-cbc,3des-ctr,\
             twofish128-cbc,twofish128-ctr,twofish192-cbc,twofish192-ctr,twofish256-cbc,\
             twofish256-ctr,twofish-cbc,arcfour,arcfour128,arcfour256",
            "hmac-sha1,hmac-sha1-96,hmac-md5,hmac-md5-96,hmac-sha2-256,hmac-sha2-512",
            "zlib@openssh.com,zlib,none",
        ];
        assert_eq!(lists(cyberduck, false), "8a8ae540028bf433cd68356c1b9e8d5b");
        let openssh = [
            "diffie-hellman-group-exchange-sha256,diffie-hellman-group-exchange-sha1,\
             diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
            "aes128-ctr,aes192-ctr,aes256-ctr,arcfour256,arcfour128,aes128-cbc,3des-cbc,\
             blowfish-cbc,cast128-cbc,aes192-cbc,aes256-cbc,arcfour,rijndael-cbc@lysator.liu.se",
            "hmac-md5,hmac-sha1,umac-64@openssh.com,hmac-ripemd160,hmac-ripemd160@openssh.com,\
             hmac-sha1-96,hmac-md5-96",
            "none,zlib@openssh.com",
        ];
        assert_eq!(lists(openssh, true), "b1c6c0d56317555b85c7005a3de29325");
    }
}
