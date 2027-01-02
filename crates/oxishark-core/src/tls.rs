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

use crate::dissect::{Compat, FieldPlan, Fields};
use crate::tls_handshake::{Cut, Msg, find_versions};
use std::num::NonZeroU32;

/// The handshake message types tshark names (the others show an empty handshake node).
fn known_handshake(t: u8) -> bool {
    matches!(t, 0..=6 | 8 | 11..=16 | 20..=25 | 67)
}

/// What the conversation has told about the records so far.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct State {
    /// The last `ServerHello` chose TLS 1.3, or a client sent early data: records of type 23 show
    /// an opaque type.
    v13: bool,
    /// The frame in which the client (0) or the server (1) sent a `ChangeCipherSpec`: from the next
    /// frame on its handshake records of 16 bytes and more are encrypted, until its next hello.
    ccs: [Option<u32>; 2],
    /// A TLS 1.2 `ServerHello` came and no `ServerHelloDone` yet: a `ChangeCipherSpec` of the
    /// server now means that the session is resumed.
    short: bool,
    /// Data that may be `SSLv2` or a record without data came: tshark reads what follows in its way.
    pub(crate) strange: bool,
    /// The direction the last `ClientHello` went.
    client: Option<u8>,
    /// A segment of the conversation went to TLS by the heuristic: from then on every segment that
    /// is not text is TLS's (see [`is_text`]).
    pub(crate) bound: bool,
    /// The cipher suite and version the `ServerHello` chose (what a later message is built on).
    pub(crate) suite: u16,
    server_version: u16,
    /// The protocol the server's ALPN extension chose (TLS 1.2 and older show it in the clear):
    /// 1 for `h2`, 2 for `http/1.1`.
    alpn_app: u8,
    /// A port TLS owns whose application protocol the data is labelled with (0 for none).
    pub(crate) app_port: u16,
    /// The number of the TLS conversation (`tls.stream`, tshark 4.6) and one, once it has one.
    stream: Option<NonZeroU32>,
    /// A handshake message of each side that goes on in the next record.
    fragments: Option<Box<[Fragments; 2]>>,
    /// A segment seen without its conversation. The fields of certificates need the conversation
    /// table anyway (see [`crate::depends_on_flows`]), so they are not read twice.
    pub(crate) alone: bool,
    /// How many bytes DER elements of the segment being read may still take behind the ends of their
    /// entries (see [`crate::x509::Der::element`]).
    pub(crate) over: usize,
    /// The tshark release to follow.
    compat: Compat,
}

impl State {
    /// A fresh state for a segment seen alone, on a port that names the application protocol.
    pub(crate) fn on_port(app_port: u16, compat: Compat) -> Self {
        Self {
            app_port,
            compat,
            ..Self::default()
        }
    }

    /// Which side sends in direction `dir`: 0 for the client, 1 for the server. Without a
    /// `ClientHello` the port tells (`server`, the direction the registered port sends in), and on
    /// a port no dissector owns both directions count as the client's (observed: a `ClientHello`
    /// cut by the end of its segment, without reassembly, makes the server's records after the
    /// client's `ChangeCipherSpec` encrypted, #617).
    fn side(&self, dir: usize, server: Option<usize>) -> usize {
        usize::from(match self.client {
            Some(client) => dir != usize::from(client),
            None => server == Some(dir),
        })
    }

    /// Gives the conversation the next number when TLS sees it for the first time.
    pub(crate) fn number(&mut self, next: &mut u32) {
        if self.stream.is_none() {
            self.stream = NonZeroU32::MIN.checked_add(*next);
            *next += 1;
        }
    }

    /// The bytes held for messages in the making.
    pub(crate) fn size(&self) -> usize {
        self.fragments
            .iter()
            .flat_map(|sides| sides.iter())
            .map(|f| f.data.len() + 4 * f.frames.len())
            .sum()
    }

    /// Whether a side has begun a message.
    fn waits(&self, side: usize) -> bool {
        let held = self.fragments.as_ref().and_then(|sides| sides.get(side));
        held.is_some_and(|held| !held.data.is_empty())
    }

    /// Takes out the message a side has begun.
    fn begun(&mut self, side: usize) -> Option<Fragments> {
        let held = self.fragments.as_mut()?.get_mut(side)?;
        (!held.data.is_empty()).then(|| std::mem::take(held))
    }

    /// Keeps the message a side has begun.
    fn keep(&mut self, side: usize, begun: Fragments) {
        let sides = self.fragments.get_or_insert_with(Box::default);
        if let Some(slot) = sides.get_mut(side) {
            *slot = begun;
        }
    }

    /// Whether the connection has settled on SSL 3.0 to TLS 1.2: from then on a record of any version
    /// is taken.
    pub(crate) fn settled(&self) -> bool {
        (self.server_version == 0x0101 || (0x0300..=0x0303).contains(&self.server_version))
            && !self.v13
    }

    /// Whether the server has said which version it speaks.
    pub(crate) fn chosen(&self) -> bool {
        self.settled() || self.v13
    }

    /// The protocol as the packet list names it, with the version of a record until the server has
    /// chosen one.
    fn name(&self, record: u16) -> &'static str {
        let version = match self.server_version {
            0 => record,
            chosen => chosen,
        };
        match version_name(if self.v13 { 0x0304 } else { version }) {
            // (4.0 calls the Chinese variant of TLS by another name)
            "TLCP" if self.compat == Compat::V40 => "GMTLSv1",
            name => name,
        }
    }

    pub(crate) fn is_v13(&self) -> bool {
        self.v13
    }

    /// Whether a signature scheme precedes the signatures (TLS 1.2).
    pub(crate) fn signs_with_scheme(&self) -> bool {
        self.server_version == 0x0303 && !self.v13
    }

    /// Early data in a `ClientHello` stands for TLS 1.3.
    pub(crate) fn set_v13(&mut self) {
        self.v13 = true;
    }

    /// What a `ServerHello` chose. An unknown version settles nothing.
    pub(crate) fn set_version(&mut self, v13: bool, version: u16) {
        self.v13 = v13;
        self.server_version = if version_name(version).is_empty() {
            0
        } else {
            version
        };
    }

    /// A `ServerHello` was read: whether it resumes a session is told by what follows, not by its
    /// session id.
    pub(crate) fn may_resume(&mut self) {
        self.short = !self.v13;
    }

    /// The application protocol a `ServerHello` chose.
    pub(crate) fn chose_protocol(&mut self, name: &[u8]) {
        self.alpn_app = match name {
            b"h2" => 1,
            b"http/1.1" => 2,
            _ => 0,
        };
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

/// Whether TLS makes the field (certificates included).
pub(crate) fn is_field(name: &str) -> bool {
    name.starts_with("tls.") || name.starts_with("(tls.") || crate::x509::is_field(name)
}

/// Whether a certificate can give the field: its own, and those of the certificate timestamps
/// inside it.
pub(crate) fn in_certificate(name: &str) -> bool {
    name.starts_with("tls.sct.")
        || name.starts_with("tls.handshake.sig_hash_")
        || crate::x509::is_field(name)
}

/// Where the fields go: a frame's list (which keeps only the fields asked for), or a plain list.
pub(crate) enum Sink<'a> {
    Frame(&'a mut Fields),
    List(&'a mut Vec<(&'static str, String)>, &'a FieldPlan),
    /// Nowhere: to see how far a structure can be read.
    Nothing,
}

impl Sink<'_> {
    /// See [`Fields::note_line`].
    fn note_line(&mut self, name: &'static str, render: impl FnOnce() -> String) {
        match self {
            Self::Frame(f) => f.note_line(name, render),
            Self::List(list, plan) if plan.has_lines() => list.push((name, render())),
            Self::List(..) | Self::Nothing => {}
        }
    }

    pub(crate) fn wants(&self, name: &str) -> bool {
        match self {
            Self::Frame(f) => f.wants_tls() && f.wants(name),
            Self::List(_, plan) => plan.wants_tls() && plan.wants(name),
            Self::Nothing => false,
        }
    }

    /// Notes an expert item of the group "malformed": `_ws.malformed` then matches the frame.
    pub(crate) fn malformed(&mut self) {
        match self {
            Self::Frame(f) => f.tls_malformed(),
            Self::List(list, _) if list.last().is_none_or(|(name, _)| *name != MALFORMED) => {
                list.push((MALFORMED, String::new()));
            }
            Self::List(..) | Self::Nothing => {}
        }
    }

    /// See [`Fields::tree_full`].
    pub(crate) fn full(&self) -> bool {
        matches!(self, Self::Frame(f) if f.tree_full())
    }

    /// Whether a field of a certificate is asked for: only then are certificates read.
    pub(crate) fn wants_certificates(&self) -> bool {
        match self {
            Self::Frame(f) => f.wants_certificates(),
            Self::List(_, plan) => plan.wants_certificates(),
            Self::Nothing => false,
        }
    }

    /// See [`FieldPlan::reads_later`].
    pub(crate) fn reads_later(&self) -> bool {
        matches!(self, Self::List(_, plan) if plan.reads_later())
    }

    pub(crate) fn put(&mut self, name: &'static str, value: impl FnOnce() -> String) {
        match self {
            Self::Frame(f) if f.wants_tls() => f.set_text(name, value),
            Self::Frame(f) => f.skip_item(),
            Self::List(v, plan) => {
                if plan.wants_tls() && plan.wants(name) {
                    v.push((name, value()));
                }
            }
            Self::Nothing => {}
        }
    }
}

pub(crate) fn be16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*d.get(at)?, *d.get(at + 1)?]))
}

pub(crate) fn be24(d: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(*d.get(at)?) << 16 | usize::from(be16(d, at + 1)?))
}

fn version_ok(version: u16) -> bool {
    // (0x0101 is TLCP, #1317)
    version == 0x0101 || (0x0300..=0x0304).contains(&version)
}

/// The record header of a TLS port: any known content type with a version from SSL 3.0 to TLS 1.3.
/// Once the conversation has `settled` on a version (see [`State::settled`]) that of a record is not
/// looked at.
fn record_ok(ty: u8, version: u16, settled: bool) -> bool {
    (20..=25).contains(&ty) && (settled || version_ok(version))
}

/// Whether the bytes start with a record of a known type and version.
pub(crate) fn starts_record(d: &[u8], settled: bool) -> bool {
    matches!((d.first(), be16(d, 1)), (Some(&t), Some(v)) if record_ok(t, v, settled))
}

/// Whether the payload is text to tshark, which TLS leaves alone: it starts with four printable
/// ASCII characters (and has more than the four bytes TLS waits with).
pub(crate) fn is_text(d: &[u8]) -> bool {
    d.len() > 4 && d.iter().take(4).all(|b| b.is_ascii_graphic() || *b == b' ')
}

/// Whether the capture leaves too little of a text for the protocols that are asked after TLS: they
/// want eight bytes.
pub(crate) fn cut_text(d: &[u8], wire: usize) -> bool {
    is_text(d) && d.len() < 8 && wire >= 8
}

/// tshark's heuristic for ports of no TLS dissector: the first record of a segment is a handshake
/// or application data record of SSL 3.0 to TLS 1.2 with a length of 1 to 0x47ff.
pub(crate) fn heuristic(d: &[u8]) -> bool {
    match (d.first(), be16(d, 1), be16(d, 3)) {
        (Some(22 | 23), Some(v), Some(len)) => {
            (v == 0x0101 || (0x0300..=0x0303).contains(&v)) && (1..=0x47ff).contains(&len)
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
pub(crate) fn complete_end(d: &[u8], settled: bool) -> (usize, bool) {
    let mut at = 0;
    loop {
        let Some(rest) = d.get(at..).filter(|r| !r.is_empty()) else {
            return (at, false);
        };
        match record_size(rest) {
            Some(_) if !starts_record(rest, settled) => return (at, false),
            Some(n) if n <= rest.len() => at += n,
            // A record that is cut, or fewer bytes than a header, whatever they are.
            Some(_) | None => return (at, true),
        }
    }
}

/// Stands behind a `tls.handshake.certificate` whose fields a note leaves out (see
/// [`FieldPlan::certificates_later`]): they are read from its value.
pub(crate) const LATER: &str = "tls.handshake.certificate later";

/// Stands in a note for an expert item of the group "malformed" (see [`Sink::malformed`]).
pub(crate) const MALFORMED: &str = "(tls.malformed)";

/// The fields of a note, packed: one byte string holds, for each field, the index of its name
/// (one byte, `0xff` and four more bytes for a rare index above 254), the length of its value (a LEB128
/// number) and the value. A field takes two bytes and its value, so that a hostile list of
/// thousands of tiny certificates in each frame does not take dozens of times the size of the
/// file in memory.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Packed {
    /// The distinct names, in the order they first appear.
    names: Vec<&'static str>,
    bytes: Vec<u8>,
}

impl std::fmt::Debug for Packed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl Packed {
    /// Packs `list`.
    pub(crate) fn new(list: &[(&'static str, String)]) -> Self {
        let mut packed = Self::default();
        packed
            .bytes
            .reserve_exact(list.iter().map(|(_, v)| v.len() + 2).sum());
        for (name, value) in list {
            let at = packed
                .names
                .iter()
                .position(|n| n == name)
                .unwrap_or_else(|| {
                    packed.names.push(name);
                    packed.names.len() - 1
                });
            match u8::try_from(at) {
                Ok(at) if at != 0xff => packed.bytes.push(at),
                _ => {
                    packed.bytes.push(0xff);
                    packed.bytes.extend((at as u32).to_le_bytes());
                }
            }
            let mut len = value.len();
            while len >= 0x80 {
                packed.bytes.push((len & 0x7f) as u8 | 0x80);
                len >>= 7;
            }
            packed.bytes.push(len as u8);
            packed.bytes.extend_from_slice(value.as_bytes());
        }
        packed.names.shrink_to_fit();
        packed
    }

    /// The fields in order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&'static str, &str)> {
        let mut at = 0;
        std::iter::from_fn(move || {
            let b = &self.bytes;
            let first = *b.get(at)?;
            at += 1;
            let index = if first == 0xff {
                let n: [u8; 4] = b.get(at..at + 4)?.try_into().ok()?;
                at += 4;
                u32::from_le_bytes(n) as usize
            } else {
                usize::from(first)
            };
            let (mut len, mut shift) = (0usize, 0);
            loop {
                let byte = *b.get(at)?;
                at += 1;
                len |= usize::from(byte & 0x7f) << shift;
                shift += 7;
                if byte < 0x80 {
                    break;
                }
            }
            let value = std::str::from_utf8(b.get(at..at + len)?).ok()?;
            at += len;
            Some((self.names.get(index).copied()?, value))
        })
    }
}

/// Adds the TLS fields of a note that the plan of `f` keeps.
pub(crate) fn add_fields(f: &mut Fields, pairs: &Packed) {
    let mut before = "";
    for (name, value) in pairs.iter() {
        if name == MALFORMED {
            f.tls_malformed();
        } else if name != LATER {
            if f.wants_field(name) || name == crate::http::MALFORMED {
                f.0.push((name, value.to_string()));
            }
        } else if f.reads_later() {
            f.0.push((LATER, String::new()));
        } else if f.wants_certificates() {
            crate::tls_handshake::certificate(&unhex(before), f.compat(), &mut Sink::Frame(f));
        }
        before = value;
    }
}

/// The bytes that [`bytes`] wrote.
fn unhex(text: &str) -> Vec<u8> {
    let digit = |c: u8| char::from(c).to_digit(16).unwrap_or_default().to_le_bytes()[0];
    text.as_bytes()
        .chunks(2)
        .map(|pair| pair.iter().fold(0, |n, &c| n << 4 | digit(c)))
        .collect()
}

/// The number of the TLS conversation, which tshark shows from 4.6.
pub(crate) fn stream(st: &State, out: &mut Sink<'_>) {
    if let Some(number) = st.stream.filter(|_| st.compat.is_46()) {
        out.put("tls.stream", || (number.get() - 1).to_string());
    }
}

/// Where a segment comes from.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Origin {
    /// The direction (0 or 1).
    pub(crate) dir: usize,
    /// The direction a server on a port TLS owns sends in; none when the heuristic took the
    /// segment (its first record is already checked).
    pub(crate) server: Option<usize>,
    pub(crate) frame: u32,
}

/// A version as the packet list names it.
pub(crate) fn version_name(version: u16) -> &'static str {
    match version {
        0x0101 => "TLCP",
        0x0300 => "SSLv3",
        0x0301 => "TLSv1",
        0x0302 => "TLSv1.1",
        0x0303 => "TLSv1.2",
        0x0304 => "TLSv1.3",
        _ => "",
    }
}

/// Dissects the records of one segment that had `wire` bytes before the capture cut it. Returns the
/// exception that ends the segment, as [`Fields::exception`] takes it: `true` when the capture ends
/// before a byte that tshark reads, `false` when the segment does.
pub(crate) fn dissect(
    d: &[u8],
    wire: usize,
    st: &mut State,
    from: Origin,
    out: &mut Sink<'_>,
) -> Option<bool> {
    stream(st, out);
    st.over = d.len();
    if st.server_version != 0 || st.v13 {
        out.note_line("(tls.chosen)", || st.name(0).to_owned());
    }
    // Data that ends inside a field ends the dissection of the segment.
    let stop = records(d, wire, st, from, out).err();
    if stop.is_some() || st.strange {
        out.note_line("(tls.odd)", String::new);
    }
    out.note_line("(tls.version)", || {
        // Until the server has chosen, the first record of the data tells, once it is all here.
        let whole = be16(d, 3).is_some_and(|len| wire >= 5 + usize::from(len));
        st.name(if whole { be16(d, 1).unwrap_or(0) } else { 0 })
            .to_owned()
    });
    stop.map(|stop| d.len() < wire && matches!(stop, Stop::Capture))
}

/// Why nothing more of a segment is shown.
enum Stop {
    /// The capture ends (of a segment that was cut), or the data does.
    Capture,
    /// A message is too short for what it says it holds.
    Message,
}

impl From<Cut> for Stop {
    fn from(Cut: Cut) -> Self {
        Self::Capture
    }
}

/// What the capture leaves of a record header that is all there on the wire: `Ok` when these bytes
/// already are no record.
fn cut_header(rest: &[u8], settled: bool, compat: Compat) -> Result<(), Cut> {
    let first = *rest.first().ok_or(Cut)?;
    if (20..=25).contains(&first) || first == 26 && !compat.is_40_or_42() {
        let version = be16(rest, 1).ok_or(Cut)?;
        if settled || version_ok(version) {
            return Err(Cut);
        }
    } else if first & 0x80 != 0 && !settled {
        // (an SSL 2 record is told by its third byte)
        rest.get(2).ok_or(Cut)?;
    }
    Ok(())
}

/// The start of a record that goes on in another segment. 4.0 does not show it.
fn goes_on(start: &[u8], compat: Compat, out: &mut Sink<'_>) {
    if compat != Compat::V40 {
        out.put("tls.segment.data", || hex(start));
    }
}

fn records(
    d: &[u8],
    wire: usize,
    st: &mut State,
    from: Origin,
    out: &mut Sink<'_>,
) -> Result<(), Stop> {
    st.bound |= from.server.is_none();
    let cut = d.len() < wire;
    let mut at = 0;
    // (what a record that the capture cut leaves behind it is not looked at)
    while at <= d.len() {
        let rest = d.get(at..).unwrap_or_default();
        let left = wire - at;
        let settled = st.settled();
        let (ty, version, len) = match (rest.first(), be16(rest, 1), be16(rest, 3)) {
            (Some(&ty), Some(version), Some(len)) => (ty, version, len),
            _ if !cut || left < 5 => return Ok(()),
            (first, ..) => {
                cut_header(rest, settled, st.compat)?;
                (first.copied().unwrap_or(0), 0, 0)
            }
        };
        // (4.4 and later also know the record type of a DTLS acknowledgement)
        let ack = ty == 26 && !st.compat.is_40_or_42() && (settled || version_ok(version));
        if rest.len() < 5 || !(record_ok(ty, version, settled) || ack) {
            st.strange |= !settled && ty & 0x80 != 0;
            if cut && starts_ssl2(rest, settled).is_some_and(|size| size <= left) {
                return Err(Stop::Capture);
            }
            if cut_ssl2(rest, left, settled) {
                st.strange = true;
                goes_on(rest, st.compat, out);
            } else if settled && st.server_version != 0x0300 && !is_text(rest) {
                out.put("tls.ignored_unknown_record", || "1".to_string());
                if cut {
                    return Err(Stop::Capture);
                }
            } else {
                out.note_line("(tls.odd)", String::new);
            }
            return Ok(());
        }
        let len = usize::from(len);
        let end = at + 5 + len;
        if end > wire {
            // the rest of the record is in another segment
            goes_on(rest, st.compat, out);
            return Ok(());
        }
        let body = d.get(at + 5..end.min(d.len())).unwrap_or_default();
        // (the version of a `ClientHello` record says nothing about the connection)
        if st.server_version == 0 && !(ty == 22 && matches!(body.first(), None | Some(1))) {
            st.server_version = version;
        }
        out.put("tls.record", || "1".to_string());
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
        st.strange |= len == 0;
        // (an empty record is fine when something follows it in the segment)
        let nothing = len == 0 && end == wire;
        if len == 0 && (20..=22).contains(&ty) && !nothing || len > 0x4800 {
            out.put("tls.record.length.invalid", || "1".to_string());
        }
        match ty {
            _ if nothing => return Err(Stop::Message),
            23 if body.len() < len => return Err(Stop::Capture),
            20 if body.is_empty() && len > 0 => return Err(Stop::Capture),
            20 => {
                out.put("tls.change_cipher_spec", || "1".to_string());
                // In TLS 1.3 the message is a compatibility signal and changes nothing.
                let side = st.side(from.dir, from.server);
                if side == 1 && std::mem::take(&mut st.short) {
                    out.put("tls.resumed", || "1".to_string());
                }
                if let Some(c) = st.ccs.get_mut(side).filter(|_| !st.v13) {
                    c.get_or_insert(from.frame);
                }
            }
            21 => alert(body, len, out)?,
            22 => handshake(d, (at + 5, end), st, from, out)?,
            23 => {
                out.put("tls.app_data", || bytes(body));
                let alpn = match st.alpn_app {
                    1 => Some("HyperText Transfer Protocol 2"),
                    2 => Some("Hypertext Transfer Protocol"),
                    _ => None,
                };
                if let Some(name) = alpn.or_else(|| port_app(st.app_port)) {
                    out.put("tls.app_data_proto", || name.to_string());
                }
            }
            // (4.2.2 to 4.6.10 show no message in TLS 1.3)
            24 if st.v13 => {
                if body.is_empty() && len > 0 {
                    return Err(Stop::Capture);
                }
            }
            24 => heartbeat(d, at + 5, end, out)?,
            _ => {}
        }
        at = end;
    }
    Ok(())
}

/// The size of the SSL 2 record that the bytes look like: two bytes with its length, the first one
/// with its top bit set, and a message type (in a `settled` connection only a short `ClientHello`).
fn starts_ssl2(d: &[u8], settled: bool) -> Option<usize> {
    let (&a, &b, &ty) = (d.first()?, d.get(1)?, d.get(2)?);
    let known = ty == 1 && (a == 0x80 || !settled) || !settled && matches!(ty, 0 | 2 | 4);
    (a & 0x80 != 0 && known).then(|| 2 + usize::from(u16::from_be_bytes([a & 0x7f, b])))
}

/// Whether the bytes look like an SSL 2 record that goes on in the next segment (`left`: the bytes
/// up to there). Whole SSL 2 records are not read.
fn cut_ssl2(d: &[u8], left: usize, settled: bool) -> bool {
    starts_ssl2(d, settled).is_some_and(|size| left < size)
}

/// An alert record: its level and description when it has the size of a clear one, else a label.
fn alert(b: &[u8], len: usize, out: &mut Sink<'_>) -> Result<(), Cut> {
    if b.is_empty() && len > 0 {
        return Err(Cut);
    }
    out.put("tls.alert_message", || "1".to_string());
    if len == 2 {
        let (&level, &desc) = (b.first().ok_or(Cut)?, b.get(1).ok_or(Cut)?);
        out.put("tls.alert_message.level", || level.to_string());
        out.put("tls.alert_message.desc", || desc.to_string());
    }
    Ok(())
}

/// RFC 6520. The record from `at` to `end` holds a request or response, its payload and at least
/// 16 bytes of padding. A payload length that leaves less is shown with an expert item, and the
/// rest of the record as the payload.
fn heartbeat(d: &[u8], at: usize, end: usize, out: &mut Sink<'_>) -> Result<(), Cut> {
    let first = d.get(at).filter(|_| at < end);
    if first.is_none() && at < end {
        return Err(Cut);
    }
    out.put("tls.heartbeat_message", || "1".to_string());
    // (read before any of them is shown, whatever the type is)
    let length = usize::from(be16(d, at + 1).ok_or(Cut)?);
    let Some(ty) = first.filter(|t| matches!(t, 1 | 2)) else {
        return Ok(());
    };
    out.put("tls.heartbeat_message.type", || ty.to_string());
    out.put("tls.heartbeat_message.payload_length", || {
        length.to_string()
    });
    let body = at + 3;
    let split = body + length;
    if split + 16 <= end {
        let payload = d.get(body..split).ok_or(Cut)?;
        out.put("tls.heartbeat_message.payload", || bytes(payload));
        let padding = d.get(split..end).ok_or(Cut)?;
        out.put("tls.heartbeat_message.padding", || bytes(padding));
    } else {
        out.malformed();
        out.put("tls.heartbeat_message.payload_length.invalid", || {
            "1".to_string()
        });
        let payload = d.get(body..end).ok_or(Cut)?;
        out.put("tls.heartbeat_message.payload", || bytes(payload));
    }
    Ok(())
}

/// A handshake message that is cut by the end of its record and goes on in the next one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Fragments {
    data: Vec<u8>,
    /// The frame of every piece.
    frames: Vec<u32>,
    /// The capture cut the first piece (its rest are zeros here): the message is waited for and
    /// then not read, and what is behind it in its last record is not either.
    cut: bool,
}

impl Fragments {
    /// Takes what the message still needs from the start of `b`: how many bytes, and whether the
    /// message is complete now.
    fn feed(&mut self, b: &[u8], frame: u32) -> (usize, bool) {
        let mut taken = 0;
        loop {
            // The four bytes of the header first, then what it asks for.
            let size = be24(&self.data, 1);
            let want = size.map_or(4, |n| 4 + n);
            if size.is_some() && self.data.len() >= want {
                break;
            }
            let rest = b.get(taken..).unwrap_or_default();
            let more = rest.len().min(want - self.data.len());
            if more == 0 {
                self.frames.push(frame);
                return (taken, false);
            }
            self.data.extend(rest.iter().take(more));
            taken += more;
        }
        self.frames.push(frame);
        (taken, true)
    }
}

/// The handshake messages of the record from `at` to `end`. A message that the record cuts waits
/// for the next handshake record of its direction; it and a message of an unknown type (or an
/// encrypted one) show an empty node.
fn handshake(
    d: &[u8],
    (mut at, end): (usize, usize),
    st: &mut State,
    from: Origin,
    out: &mut Sink<'_>,
) -> Result<(), Stop> {
    let node = |out: &mut Sink<'_>| out.put("tls.handshake", || "1".to_string());
    let side = st.side(from.dir, from.server);
    if at >= end {
        // (an empty piece of a message counts as one)
        st.waits(side).then(|| node(out));
        return Ok(());
    }
    let record = d.get(at..end.min(d.len())).unwrap_or_default();
    let cut = at + record.len() < end;
    if record.is_empty() {
        return Err(Stop::Capture);
    }
    let mut first = true;
    // (of two cut pieces the second is read as the start of a message)
    let begun = st.begun(side).filter(|held| !(cut && held.cut));
    // Five bytes tell whether a record of 16 bytes and more is encrypted.
    if cut && record.len() < 5 && end - at >= 16 {
        return Err(Stop::Capture);
    }
    if let Some(mut held) = begun {
        // (tshark gives up on a whole message behind a piece that the capture cut)
        if held.cut && be24(record, 1).is_some_and(|n| record.len() >= 4 + n) {
            st.keep(side, held);
            return Err(Stop::Message);
        }
        node(out);
        let (taken, complete) = held.feed(record, from.frame);
        if cut && !complete {
            return Ok(());
        }
        if !complete {
            out.note_line("(tls.odd)", String::new);
            st.keep(side, held);
            return Ok(());
        }
        if held.cut {
            return Ok(());
        }
        at += taken;
        out.put("tls.handshake.fragments", || "1".to_string());
        for f in &held.frames {
            out.put("tls.handshake.fragment", || f.to_string());
        }
        out.put("tls.handshake.fragment.count", || {
            held.frames.len().to_string()
        });
        node(out);
        let len = held.data.len();
        message(&held.data, 0, len, st, from.dir, out).map_err(|Cut| Stop::Message)?;
        first = false;
    } else if end - at >= 16 {
        if looks_encrypted(record) {
            node(out);
            return Ok(());
        }
        let before = |c: &&mut Option<u32>| c.is_some_and(|frame| frame != from.frame);
        if let Some(ccs) = st.ccs.get_mut(side).filter(before) {
            // (the version of a hello is the sixth byte)
            if cut && record.len() < 6 && matches!(record.first(), Some(1 | 2)) {
                return Err(Stop::Capture);
            }
            if !starts_hello(record) {
                node(out);
                return Ok(());
            }
            // A new handshake on the same connection.
            *ccs = None;
        }
    }
    while at < end {
        let rest = d.get(at..end.min(d.len())).unwrap_or_default();
        if cut && rest.len() < 4 && end - at >= 4 {
            return Err(Stop::Capture);
        }
        let len = be24(rest, 1).filter(|n| end - at >= 4 + n);
        if let (true, Some(2), Some(len)) = (cut, rest.first(), len) {
            // The versions of a `ServerHello` are looked for before any of it is shown.
            if len >= 2 {
                be16(d, at + 4).ok_or(Cut)?;
            }
            if let Some(value) = find_versions(d, at + 4, at + 4 + len, true)? {
                be16(d, value).ok_or(Cut)?;
            }
        }
        // An unknown message (tshark takes it for encrypted) has a node only at the start.
        if first || len.is_none() || rest.first().is_some_and(|&t| known_handshake(t)) {
            node(out);
        }
        first = false;
        let Some(len) = len else {
            out.note_line("(tls.odd)", String::new); // (named as a part of the message)
            let mut data = rest.to_vec();
            data.resize(end - at, 0);
            let begun = Fragments {
                data,
                frames: vec![from.frame],
                cut,
            };
            st.keep(side, begun);
            return Ok(());
        };
        let next = at + 4 + len;
        let whole = next <= d.len();
        message(d, at, next, st, from.dir, out)
            .map_err(|Cut| if whole { Stop::Message } else { Stop::Capture })?;
        at = next;
    }
    Ok(())
}

/// Whether a record starts with no message tshark can believe in: an unknown type, a length of
/// 64 KiB and more, or five zero bytes (the nonce of an encrypted `Finished`, where it is the
/// number of the record). A record below 16 bytes is always read.
fn looks_encrypted(record: &[u8]) -> bool {
    !record.first().is_some_and(|&t| known_handshake(t))
        || record.get(1) != Some(&0)
        || record.starts_with(&[0; 5])
}

/// Whether a record that may be encrypted starts with a hello in the clear, whole or its first
/// part. A message of 1024 bytes and more is taken for encrypted data.
fn starts_hello(record: &[u8]) -> bool {
    matches!(record.first(), Some(1 | 2))
        && be24(record, 1).is_some_and(|n| n < 1024)
        && be16(record, 4).is_some_and(version_ok)
}

/// One whole handshake message with its header.
fn message(
    d: &[u8],
    at: usize,
    end: usize,
    st: &mut State,
    dir: usize,
    out: &mut Sink<'_>,
) -> Result<(), Cut> {
    let Some(&ty) = d.get(at).filter(|&&t| known_handshake(t)) else {
        return Ok(());
    };
    out.put("tls.handshake.type", || ty.to_string());
    out.put("tls.handshake.length", || (end - at - 4).to_string());
    match ty {
        1 => st.client = Some(u8::from(dir != 0)),
        14 => st.short = false,
        _ => {}
    }
    let compat = st.compat;
    Msg::new(d, st, out, compat).message(ty, at + 4, end)
}

pub(crate) fn hex(b: &[u8]) -> String {
    crate::dissect::hex_text(b)
}

/// A byte string as `-T fields` shows it: an empty one is `<MISSING>`.
pub(crate) fn bytes(b: &[u8]) -> String {
    if b.is_empty() {
        "<MISSING>".to_string()
    } else {
        hex(b)
    }
}

/// Seconds and nanoseconds since 1970 as tshark prints an absolute time in UTC (`Jul 21, 2054 12:52:00.000000000 UTC`,
/// or `2054-07-21T12:52:00.000000000+0000` from 4.6).
pub(crate) fn utc(secs: i64, nanos: u32, iso: bool) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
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
        format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{sec:02}.{nanos:09}+0000")
    } else {
        format!("{name} {day:2}, {year} {h:02}:{m:02}:{sec:02}.{nanos:09} UTC")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_fields_come_back_as_they_went_in() {
        let long = "x".repeat(70_000);
        let names = [
            "tls.a", "tls.b", "tls.c", "tls.d", "tls.e", "tls.f", "tls.g", "tls.h", "tls.i",
        ];
        let list: Vec<(&'static str, String)> = (0..5000)
            .map(|i| {
                (
                    names[i % names.len()],
                    if i % 7 == 0 {
                        String::new()
                    } else {
                        i.to_string()
                    },
                )
            })
            .chain([("tls.long", long), ("tls.a", "é".to_string())])
            .collect();
        let packed = Packed::new(&list);
        let back: Vec<_> = packed.iter().map(|(n, v)| (n, v.to_string())).collect();
        assert_eq!(back, list);
        assert_eq!(Packed::new(&[]).iter().count(), 0);
        // Two bytes and the text for each field, not a name and a string.
        let tiny: Vec<(&'static str, String)> =
            (0..1000).map(|_| ("tls.a", "01020304".into())).collect();
        assert!(Packed::new(&tiny).bytes.len() <= 1000 * 10);
    }

    fn run(d: &[u8], registered: bool, st: &mut State, dir: usize) -> Vec<(&'static str, String)> {
        run_in(1, d, registered, st, dir)
    }

    /// The fields of a segment in this frame.
    fn run_in(
        frame: u32,
        d: &[u8],
        registered: bool,
        st: &mut State,
        dir: usize,
    ) -> Vec<(&'static str, String)> {
        let mut v = Vec::new();
        dissect(
            d,
            d.len(),
            st,
            Origin {
                dir,
                server: registered.then_some(1),
                frame,
            },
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

    /// Behind a `ChangeCipherSpec` a hello is read only while its message is shorter than 1024 bytes.
    #[test]
    fn a_large_hello_may_be_encrypted_data() {
        let hello = |ty: u8, n: usize| {
            let mut d = vec![0; 4 + n];
            d[..6].copy_from_slice(&[ty, 0, (n >> 8) as u8, n as u8, 3, 3]);
            d
        };
        for ty in [1, 2] {
            assert!(starts_hello(&hello(ty, 1023)));
            assert!(!starts_hello(&hello(ty, 1024)));
        }
    }

    /// #1317: once a server hello chose TLCP, a record of any version is taken; 4.0 names it `GMTLSv1`.
    #[test]
    fn tlcp_settles_the_connection() {
        let mut st = State::on_port(443, Compat::V46);
        assert!(!st.settled());
        st.set_version(false, 0x0101);
        assert!(st.settled());
        assert!(starts_record(&[23, 0x01, 0x02, 0, 1, 0], st.settled()));
        assert!(starts_record(&[20, 0, 0, 0, 1, 1], st.settled()));
        assert_eq!(st.name(0), "TLCP");
        let mut old = State::on_port(443, Compat::V40);
        old.set_version(false, 0x0101);
        assert_eq!(old.name(0), "GMTLSv1");
        assert_eq!(State::on_port(443, Compat::V44).name(0x0101), "TLCP");
        assert_eq!(State::on_port(443, Compat::V40).name(0x0101), "GMTLSv1");
    }

    /// #1317: TLCP uses the record format of TLS with version 0x0101.
    #[test]
    fn tlcp_records_are_read() {
        let mut d = client_hello("example.com");
        d[1..3].copy_from_slice(&[1, 1]);
        d[9..11].copy_from_slice(&[1, 1]);
        assert!(heuristic(&d));
        let v = run(&d, false, &mut State::default(), 0);
        assert_eq!(get(&v, "tls.record.version"), ["0x0101"]);
        assert_eq!(get(&v, "tls.handshake.version"), ["0x0101"]);
        assert_eq!(version_name(0x0101), "TLCP");
        assert!(!heuristic(&[22, 1, 2, 0, 5, 0, 0, 0, 0, 0]));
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
        d.extend(record(22, &message(14, &[0; 12])));
        // what follows in the same frame is read
        let mut st = State::default();
        let v = run_in(1, &d, true, &mut st, 0);
        assert_eq!(get(&v, "tls.handshake.type"), ["14"]);
        let v = run_in(2, &d, true, &mut st, 0);
        assert_eq!(get(&v, "tls.handshake.type"), [] as [&str; 0]);
        // the other direction is not affected
        let v = run_in(3, &d[6..], true, &mut st, 1);
        assert_eq!(get(&v, "tls.handshake.type"), ["14"]);
        // a record below 16 bytes is too short to be encrypted
        let v = run_in(4, &record(22, &message(14, &[])), true, &mut st, 0);
        assert_eq!(get(&v, "tls.handshake.type"), ["14"]);
    }

    #[test]
    fn random_and_extension_fields() {
        let d = client_hello("example.com");
        let v = run(&d, true, &mut State::on_port(0, Compat::V42), 0);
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
        let mut st = State::on_port(443, Compat::V42);
        let mut d = vec![21, 3, 3, 0, 2, 2, 48];
        d.extend([20, 3, 3, 0, 1, 1]);
        d.extend([21, 3, 3, 0, 2, 1, 0]);
        d.extend([23, 3, 3, 0, 3, 0xaa, 0xbb, 0xcc]);
        let v = run(&d, true, &mut st, 0);
        // (tshark reads an alert of two bytes also after a ChangeCipherSpec)
        assert_eq!(get(&v, "tls.alert_message.level"), ["2", "1"]);
        assert_eq!(get(&v, "tls.alert_message.desc"), ["48", "0"]);
        assert_eq!(get(&v, "tls.alert_message"), ["1", "1"]);
        assert_eq!(get(&v, "tls.change_cipher_spec"), ["1"]);
        assert_eq!(get(&v, "tls.app_data"), ["aabbcc"]);
        assert_eq!(
            get(&v, "tls.app_data_proto"),
            ["Hypertext Transfer Protocol"]
        );
    }

    fn message(ty: u8, body: &[u8]) -> Vec<u8> {
        let mut m = vec![ty, 0];
        m.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
        m.extend(body);
        m
    }

    fn record(ty: u8, body: &[u8]) -> Vec<u8> {
        let mut r = vec![ty, 3, 3];
        r.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
        r.extend(body);
        r
    }

    /// A `ClientHello` with one extension.
    fn hello_with(ty: u16, body: &[u8]) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend([7; 32]);
        b.extend([0, 0, 2, 0x13, 1, 1, 0]);
        b.extend(u16::try_from(body.len() + 4).unwrap().to_be_bytes());
        b.extend(ty.to_be_bytes());
        b.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
        b.extend(body);
        record(22, &message(1, &b))
    }

    fn server_hello(suite: u16) -> Vec<u8> {
        let mut b = vec![3, 3];
        b.extend([9; 32]);
        b.push(0);
        b.extend(suite.to_be_bytes());
        b.push(0);
        record(22, &message(2, &b))
    }

    #[test]
    fn a_message_cut_into_records_is_put_together() {
        // Three pieces, the second in the middle of the header, and a whole message behind them.
        let request = message(13, &[1, 1, 0, 2, 4, 3, 0, 0]);
        let mut st = State::on_port(443, Compat::V42);
        let mut d = record(22, &request[..2]);
        d.extend(record(22, &request[2..6]));
        let v = run(&d, true, &mut st, 1);
        assert_eq!(get(&v, "tls.handshake"), ["1", "1"]);
        assert_eq!(get(&v, "tls.handshake.type"), [] as [&str; 0]);
        let mut last = request[6..].to_vec();
        last.extend(message(14, &[]));
        let v = run(&record(22, &last), true, &mut st, 1);
        assert_eq!(get(&v, "tls.handshake.type"), ["13", "14"]);
        assert_eq!(get(&v, "tls.handshake.cert_type"), ["1"]);
        assert_eq!(get(&v, "tls.handshake.sig_hash_alg"), ["0x0403"]);
        assert_eq!(get(&v, "tls.handshake.fragment"), ["1", "1", "1"]);
        assert_eq!(get(&v, "tls.handshake.fragment.count"), ["3"]);
        assert_eq!(st.size(), 0);
    }

    #[test]
    fn fragments_grow_by_what_arrives() {
        // A message that says it has 60000 bytes holds only the bytes that came.
        let mut st = State::default();
        let _ = run(&record(22, &[11, 0, 0xea, 0x60, 1, 2, 3]), true, &mut st, 1);
        assert_eq!(st.size(), 7 + 4);
        for _ in 0..100 {
            let _ = run(&record(22, &[0; 10]), true, &mut st, 1);
        }
        assert_eq!(st.size(), 1007 + 4 * 101);
    }

    #[test]
    fn lengths_out_of_range_add_expert_items() {
        let names = |ty: u16, body: &[u8]| {
            let v = run(&hello_with(ty, body), true, &mut State::default(), 0);
            let malformed = |(n, _): &&(&'static str, String)| n.starts_with("tls.malformed.");
            v.iter()
                .filter(malformed)
                .map(|(n, _)| *n)
                .collect::<Vec<_>>()
        };
        let (small, vector, trailing) = (
            "tls.malformed.buffer_too_small",
            "tls.malformed.vector_length",
            "tls.malformed.trailing_data",
        );
        assert_eq!(names(12, &[2, b'm', b'e']), [] as [&str; 0]);
        assert_eq!(names(12, &[]), [small]); // no room for the length
        assert_eq!(names(12, &[3, b'm', b'e']), [small]); // the value is cut
        assert_eq!(names(12, &[1, b'm', b'e']), [trailing]);
        assert_eq!(names(27, &[0]), [vector]); // an empty list where one entry is needed
    }

    #[test]
    fn a_field_behind_the_data_ends_the_segment() {
        // The heartbeat mode lies behind the extension: tshark reads the next record's first byte
        // (4.6.10 does not).
        let mut d = hello_with(15, &[]);
        let state = || State::on_port(0, Compat::V46Early);
        let v = run(&d, true, &mut state(), 0);
        assert_eq!(
            get(&v, "tls.handshake.extension.heartbeat.mode"),
            [] as [&str; 0]
        );
        assert_eq!(get(&v, "tls.handshake.ja3"), [] as [&str; 0]);
        d.extend(record(21, &[2, 40]));
        let v = run(&d, true, &mut state(), 0);
        assert_eq!(get(&v, "tls.handshake.extension.heartbeat.mode"), ["21"]);
        assert_eq!(get(&v, "tls.malformed.buffer_too_small"), ["1"]);
        assert_eq!(get(&v, "tls.alert_message.desc"), ["40"]);
    }

    #[test]
    fn unknown_extensions_show_their_bytes() {
        let v = run(&hello_with(0x1a1a, &[1, 2]), true, &mut State::default(), 0);
        assert_eq!(get(&v, "tls.handshake.extension.data"), ["0102"]);
        let v = run(&hello_with(0x1a1a, &[]), true, &mut State::default(), 0);
        assert_eq!(get(&v, "tls.handshake.extension.data"), ["<MISSING>"]);
    }

    /// 4.0 knows neither token binding nor session tickets nor the encrypted hello.
    #[test]
    fn extensions_that_4_0_does_not_know() {
        for kind in [24, 35, 65037] {
            for (compat, want) in [(Compat::V40, &["010002"][..]), (Compat::V42, &[])] {
                let mut state = State::on_port(0, compat);
                let v = run(&hello_with(kind, &[1, 0, 2]), true, &mut state, 0);
                let what = (kind, compat);
                assert_eq!(get(&v, "tls.handshake.extension.data"), want, "{what:?}");
                let own = [
                    "tls.token_binding.",
                    "tls.handshake.extensions.session_",
                    "tls.ech.",
                ];
                let named = |f: &&(&str, String)| own.iter().any(|p| f.0.starts_with(p));
                let shown = v.iter().any(|f| named(&f));
                assert_eq!(shown, compat != Compat::V40, "{what:?}");
            }
        }
    }

    #[test]
    fn the_start_of_a_record_is_not_shown_on_4_0() {
        for (compat, want) in [(Compat::V40, &[][..]), (Compat::V42, &["1703030020aabb"])] {
            let state = || State::on_port(0, compat);
            let mut d = record(21, &[2, 40]);
            d.extend([23, 3, 3, 0, 32, 0xaa, 0xbb]);
            let v = run(&d, true, &mut state(), 0);
            assert_eq!(get(&v, "tls.segment.data"), want, "{compat:?}");
            assert_eq!(get(&v, "tls.alert_message.desc"), ["40"]);
        }
    }

    #[test]
    fn key_exchange_depends_on_the_suite() {
        let mut st = State::on_port(443, Compat::V44);
        let _ = run(&server_hello(0x0090), true, &mut st, 1);
        // DHE with a pre-shared key: hint, p, g, public value
        let body = [0, 1, b'h', 0, 1, 5, 0, 1, 2, 0, 1, 3];
        let v = run(&record(22, &message(12, &body)), true, &mut st, 1);
        assert_eq!(get(&v, "tls.handshake.hint"), ["68"]);
        assert_eq!(get(&v, "tls.handshake.ys"), ["03"]);
        let v = run(
            &record(22, &message(16, &[0, 1, b'i', 0, 1, 9])),
            true,
            &mut st,
            0,
        );
        assert_eq!(get(&v, "tls.handshake.identity"), ["69"]);
        assert_eq!(get(&v, "tls.handshake.yc"), ["09"]);
        // 4.2 does not read them
        let mut st = State::on_port(443, Compat::V42);
        let _ = run(&server_hello(0x0090), true, &mut st, 1);
        let v = run(&record(22, &message(12, &body)), true, &mut st, 1);
        assert_eq!(get(&v, "tls.handshake.hint"), [] as [&str; 0]);
    }

    #[test]
    fn a_change_cipher_spec_right_after_the_server_hello_resumes() {
        let mut st = State::on_port(443, Compat::V42);
        let _ = run(&hello_with(35, &[1, 2, 3]), true, &mut st, 0);
        let v = run(&server_hello(0xc02f), true, &mut st, 1);
        assert_eq!(get(&v, "tls.resumed"), [] as [&str; 0]);
        let v = run(&record(20, &[1]), true, &mut st, 1);
        assert_eq!(get(&v, "tls.resumed"), ["1"]);
        // not after a full handshake
        let _ = run(&server_hello(0xc02f), true, &mut st, 1);
        let _ = run(&record(22, &message(14, &[])), true, &mut st, 1);
        let v = run(&record(20, &[1]), true, &mut st, 1);
        assert_eq!(get(&v, "tls.resumed"), [] as [&str; 0]);
    }

    #[test]
    fn a_record_with_a_zero_nonce_is_encrypted() {
        // ClientKeyExchange, ChangeCipherSpec and an encrypted Finished in one segment: the nonce
        // of the first encrypted record is the number 0.
        let mut d = record(22, &message(16, &[7; 32]));
        d.extend(record(20, &[1]));
        let mut finished = vec![0; 8];
        finished.extend([0xa5; 32]);
        d.extend(record(22, &finished));
        let v = run(&d, true, &mut State::default(), 0);
        assert_eq!(get(&v, "tls.handshake"), ["1", "1"]);
        assert_eq!(get(&v, "tls.handshake.type"), ["16"]);
        // four zero bytes are a HelloRequest
        finished[4] = 0xa5;
        let v = run(&record(22, &finished), true, &mut State::default(), 0);
        assert_eq!(get(&v, "tls.handshake.type"), ["0"]);
    }

    #[test]
    fn a_new_hello_after_change_cipher_spec_is_read() {
        let mut st = State::on_port(443, Compat::V42);
        let _ = run_in(1, &hello_with(23, &[]), true, &mut st, 0);
        let _ = run_in(2, &record(20, &[1]), true, &mut st, 0);
        let finished = record(22, &message(20, &[5; 12]));
        let v = run_in(3, &finished, true, &mut st, 0);
        assert_eq!(get(&v, "tls.handshake"), ["1"]);
        assert_eq!(get(&v, "tls.handshake.type"), [] as [&str; 0]);
        let v = run_in(4, &hello_with(23, &[]), true, &mut st, 0);
        assert_eq!(get(&v, "tls.handshake.type"), ["1"]);
        let v = run_in(5, &finished, true, &mut st, 0);
        assert_eq!(get(&v, "tls.handshake.type"), ["20"]);
        // a hello that several records carry
        let hello = hello_with(23, &[]);
        let _ = run_in(6, &record(20, &[1]), true, &mut st, 0);
        let _ = run_in(7, &record(22, &hello[5..25]), true, &mut st, 0);
        let v = run_in(8, &record(22, &hello[25..]), true, &mut st, 0);
        assert_eq!(get(&v, "tls.handshake.type"), ["1"]);
        // Only a hello of less than 1024 bytes, unless it is in the frame of the message.
        let mut large = vec![20, 3, 3, 0, 1, 1];
        large.extend(hello_with(21, &[0; 1100]));
        let v = run_in(9, &large, true, &mut st, 0);
        assert_eq!(get(&v, "tls.handshake.type"), ["1"]);
        let v = run_in(10, &large, true, &mut st, 0);
        assert_eq!(get(&v, "tls.handshake.type"), [] as [&str; 0]);
    }

    #[test]
    fn heartbeats_check_the_payload_length() {
        let mut body = vec![1, 0, 2, b'h', b'i'];
        body.extend([0; 16]);
        let v = run(&record(24, &body), true, &mut State::default(), 0);
        assert_eq!(get(&v, "tls.heartbeat_message.payload"), ["6869"]);
        assert_eq!(get(&v, "tls.heartbeat_message.padding"), ["00".repeat(16)]);
        // the attack: a payload length far beyond the record
        body[1] = 0x40;
        let v = run(&record(24, &body), true, &mut State::default(), 0);
        assert_eq!(
            get(&v, "tls.heartbeat_message.payload_length.invalid"),
            ["1"]
        );
        assert_eq!(get(&v, "tls.heartbeat_message.payload")[0].len(), 36);
    }

    #[test]
    fn cut_messages_never_panic() {
        // Every message type and extension, cut at every byte and with every length byte changed.
        let mut inputs: Vec<Vec<u8>> = Vec::new();
        for ty in 0..70 {
            inputs.push(record(
                22,
                &message(ty, &[0, 9, 1, 0, 3, 0, 0, 2, 0, 1, 7, 0]),
            ));
        }
        for ty in (0..60).chain([13172, 17513, 17613, 64768, 65037, 65281, 65486]) {
            inputs.push(hello_with(ty, &[0, 9, 1, 0, 3, 0, 0, 2, 0, 1, 7, 0]));
        }
        for d in inputs {
            for suite in [0x0005, 0x0033, 0xc02f, 0x00a8, 0xc035] {
                for v13 in [false, true] {
                    for end in 0..=d.len() {
                        let mut st = State::on_port(443, Compat::V46);
                        let _ = run(&server_hello(suite), true, &mut st, 1);
                        st.v13 = v13;
                        let _ = run(&d[..end], true, &mut st, 1);
                    }
                }
            }
            for at in 5..d.len() {
                for b in [0, 1, 0x7f, 0xff] {
                    let mut d = d.clone();
                    d[at] = b;
                    let _ = run(&d, true, &mut State::default(), 0);
                }
            }
        }
    }

    #[test]
    fn civil_time() {
        assert_eq!(utc(0, 0, false), "Jan  1, 1970 00:00:00.000000000 UTC");
        assert_eq!(
            utc(951_782_400, 0, true),
            "2000-02-29T00:00:00.000000000+0000"
        );
    }

    #[test]
    fn certificate_list_has_a_length_and_bytes_per_certificate() {
        let list = |certificates: &[u8]| {
            let len = u8::try_from(certificates.len()).expect("short");
            let mut rec = vec![22, 3, 3, 0, len + 7, 11, 0, 0, len + 3, 0, 0, len];
            rec.extend_from_slice(certificates);
            run(&rec, true, &mut State::default(), 0)
        };
        let v = list(&[0, 0, 3, 4, 1, 0xaa, 0, 0, 2, 4, 0]);
        assert_eq!(get(&v, "tls.handshake.certificates_length"), ["11"]);
        assert_eq!(get(&v, "tls.handshake.certificates"), ["1"]);
        assert_eq!(get(&v, "tls.handshake.certificate_length"), ["3", "2"]);
        assert_eq!(get(&v, "tls.handshake.certificate"), ["0401aa", "0400"]);
        // The bytes are those of the DER element: here one that goes on after its certificate,
        // then one that the segment ends in, which ends everything.
        let v = list(&[0, 0, 2, 4, 3, 0, 0, 1, 4]);
        assert_eq!(get(&v, "tls.handshake.certificate_length"), ["2", "1"]);
        assert_eq!(get(&v, "tls.handshake.certificate"), ["0403000001"]);
    }

    /// Lists whose entries hold an element that says it goes on to the end of the data: the work and
    /// the fields have to stay linear in the size of the segment.
    #[test]
    fn overlong_elements_in_lists_are_bounded() {
        type Entry = Box<dyn Fn(usize) -> Vec<u8>>;
        fn v24(b: &[u8]) -> Vec<u8> {
            let len = u32::try_from(b.len()).unwrap().to_be_bytes();
            [len.get(1..).unwrap(), b].concat()
        }
        fn v16(b: &[u8]) -> Vec<u8> {
            [&u16::try_from(b.len()).unwrap().to_be_bytes(), b].concat()
        }
        const SIZE: usize = 60_000;
        // A header with this tag that ends at the end of the data, `left` bytes on, and what follows.
        fn to_end(tag: &[u8], left: usize, more: &[u8]) -> Vec<u8> {
            let len = u32::try_from(left).unwrap().to_be_bytes();
            [tag, &[0x84], &len, more].concat()
        }
        /// Entries until the data is full.
        fn fill(entry: &Entry) -> Vec<u8> {
            let size = entry(0).len();
            let count = SIZE / size;
            (1..=count)
                .flat_map(|k| entry((count - k) * size))
                .collect()
        }
        let bodies: [fn(usize) -> Vec<u8>; 7] = [
            |_| b"\x1f".to_vec(),
            |_| b"\x30\x80".to_vec(),
            |_| b"\x30\x80\x04\x82\x01\0".to_vec(),
            |left| to_end(b"\x04", left, b""),
            |left| to_end(b"\x30", left + 2, b"\x31\x07"),
            |left| to_end(b"\x3f\x05", left, b""),
            |left| to_end(b"\x1f\x81\x81\x05", left + 2, b"\x30\x80"),
        ];
        let mut all = 0;
        for (i, body) in bodies.into_iter().enumerate() {
            let certificates: Entry = Box::new(move |left| v24(&body(left)));
            let names: Entry = Box::new(move |left| v16(&body(left)));
            let known: Entry = Box::new(move |left| [vec![2], v16(&body(left))].concat());
            let messages: Entry = Box::new(move |left| {
                let list = v24(&v24(&body(left)));
                [vec![11], v24(&list)].concat()
            });
            let answers = [vec![2], v24(&fill(&certificates))].concat();
            for (what, data) in [
                (
                    "certificates",
                    record(22, &message(11, &v24(&fill(&certificates)))),
                ),
                ("messages", record(22, &fill(&messages))),
                (
                    "requests",
                    record(
                        22,
                        &message(13, &[&b"\x01\x01\0\0"[..], &v16(&fill(&names))].concat()),
                    ),
                ),
                ("authorities", hello_with(3, &v16(&fill(&known)))),
                ("answers", record(22, &message(22, &answers))),
            ] {
                crate::x509::STEPS.with(|n| n.set(0));
                let mut st = State::on_port(0, Compat::V46);
                let fields = run(&data, true, &mut st, 0);
                let room: usize = fields.iter().map(|f| f.1.len()).sum();
                let steps = crate::x509::STEPS.with(std::cell::Cell::get);
                assert!(room < 4 * SIZE, "{what} {i}: {room} bytes");
                assert!(fields.len() < 2 * SIZE, "{what} {i}: {}", fields.len());
                assert!(steps < SIZE, "{what} {i}: {steps} elements");
                all += fields.len();
            }
        }
        // Most of the lists are read to their last entry.
        assert!(all > 400_000, "{all}");
    }
}
