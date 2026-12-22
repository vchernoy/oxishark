//! `dns.log`: one row per DNS query and its reply, as Zeek writes it.
//!
//! The columns, their meaning and the pairing of queries with replies follow Zeek's documentation
//! of `dns.log` and its DNS script (`base/protocols/dns/main.zeek`: the record `DNS::Info` and the
//! hooks that fill it). How Zeek's parser decodes a message (names, record types, damaged
//! messages) was observed by running Zeek 9.0.2 on the captures of this repository and of
//! `tools/corpus/gen_zeek_dns.py`; where that left a question, Zeek's parser source was read and
//! its behaviour reimplemented (listed in `docs/oxilog.md`). The tables of names were printed by
//! Zeek (`zeek -e 'print DNS::query_types'` and so on).
//!
//! The DNS messages are parsed here from the transport payload, not taken from oxishark's DNS
//! dissection: Zeek decodes them its own way (names in lower case, which damaged messages still
//! give a row) and only on its DNS ports.
use crate::analyzer::{Analyzer, Ctx};
use crate::conn::Proto;
use crate::log::seconds;
use crate::packet::{TCP_SYN, Transport};
use crate::writer::{EMPTY, LogSpec, UNSET};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Zeek 9's default `dns.log` columns.
pub(super) static SPEC: LogSpec = LogSpec {
    path: "dns",
    fields: &[
        ("ts", "time"),
        ("uid", "string"),
        ("id.orig_h", "addr"),
        ("id.orig_p", "port"),
        ("id.resp_h", "addr"),
        ("id.resp_p", "port"),
        ("proto", "enum"),
        ("trans_id", "count"),
        ("rtt", "interval"),
        ("query", "string"),
        ("qclass", "count"),
        ("qclass_name", "string"),
        ("qtype", "count"),
        ("qtype_name", "string"),
        ("rcode", "count"),
        ("rcode_name", "string"),
        ("AA", "bool"),
        ("TC", "bool"),
        ("RD", "bool"),
        ("RA", "bool"),
        ("Z", "count"),
        ("answers", "vector[string]"),
        ("TTLs", "vector[interval]"),
        ("rejected", "bool"),
        ("opcode", "count"),
        ("opcode_name", "string"),
    ],
};

/// Zeek's `DNS::ports`: the DNS analyzer is attached to a connection whose responder port is one
/// of these.
const UDP_PORTS: [u16; 4] = [53, 137, 5353, 5355];
const TCP_PORT: u16 = 53;
const NETBIOS_PORT: u16 = 137;

/// The UDP ports of Zeek 9.0.2's default `likely_server_ports` (printed at the end of a run):
/// a UDP connection whose first packet comes from one of these to a port that is not one is
/// turned around, so its originator is the client.
const LIKELY_SERVER_UDP: [u16; 24] = [
    53, 67, 88, 123, 137, 161, 162, 389, 443, 514, 1812, 2123, 2152, 3389, 3544, 4011, 4754, 4789,
    5060, 5072, 5353, 5355, 6081, 20000,
];

/// Zeek's `DPD::ignore_violations_after`.
const IGNORE_VIOLATIONS_AFTER: u64 = 10 * 1024;

/// Zeek's `DNS::max_pending_msgs` and `DNS::max_pending_query_ids`.
const MAX_PENDING: usize = 50;

const OP_QUERY: u8 = 0;
const OP_NOTIFY: u8 = 4;
const OP_UPDATE: u8 = 5;

/// Zeek gives up on a message that announces more questions than this (observed: the weird
/// `DNS_Conn_count_too_large`, and no question is decoded).
const MAX_QUESTIONS: u16 = 25;

/// Longest name that is decoded; a longer one (or a compression loop) makes the message invalid.
const MAX_NAME: usize = 512;

/// One `dns.log` row being filled (Zeek's `DNS::Info`, whose flags are booleans).
#[derive(Debug, Clone, Default)]
#[allow(clippy::struct_excessive_bools)]
struct Info {
    ts: u64,
    trans_id: u16,
    rtt: Option<u64>,
    query: Option<Vec<u8>>,
    qclass: Option<u16>,
    qtype: Option<u16>,
    rcode: Option<u8>,
    aa: bool,
    tc: bool,
    rd: bool,
    ra: bool,
    z: u8,
    answers: Vec<Vec<u8>>,
    ttls: Vec<u32>,
    rejected: bool,
    opcode: u8,
    netbios: bool,
    /// The responder port is `NetBIOS`'s: the query is decoded and SRV is named NBSTAT.
    nbns: bool,
    saw_query: bool,
    saw_reply: bool,
}

/// Rows waiting for their other half, per transaction id, in the order the ids first appeared.
#[derive(Debug, Default)]
struct Pending(Vec<(u16, VecDeque<usize>)>);

impl Pending {
    fn has(&self, id: u16) -> bool {
        self.0.iter().any(|(i, q)| *i == id && !q.is_empty())
    }

    fn pop(&mut self, id: u16) -> Option<usize> {
        let at = self.0.iter().position(|(i, _)| *i == id)?;
        let (_, q) = self.0.get_mut(at)?;
        let row = q.pop_front();
        if q.is_empty() {
            self.0.remove(at);
        }
        row
    }

    /// Any id with a waiting row (the first in order).
    fn any(&self) -> Option<u16> {
        self.0.iter().find(|(_, q)| !q.is_empty()).map(|(i, _)| *i)
    }

    /// Adds a row; like Zeek, gives up on (logs) every waiting row when there are too many ids,
    /// or the rows of one id when it has too many.
    fn push(&mut self, id: u16, row: usize, logged: &mut Vec<usize>) {
        if let Some((_, q)) = self.0.iter_mut().find(|(i, _)| *i == id) {
            if q.len() > MAX_PENDING {
                logged.extend(q.drain(..));
            }
            q.push_back(row);
            return;
        }
        if self.0.len() > MAX_PENDING {
            self.drain_into(logged);
        }
        self.0.push((id, VecDeque::from([row])));
    }

    fn drain_into(&mut self, logged: &mut Vec<usize>) {
        for (_, q) in self.0.drain(..) {
            logged.extend(q);
        }
    }
}

/// One direction of a DNS-over-TCP connection: bytes not yet framed into messages.
#[derive(Debug, Default)]
struct Stream {
    next: Option<u32>,
    buf: Vec<u8>,
}

impl Stream {
    /// Adds a segment and returns the complete messages (each without its 2-byte length).
    fn add(&mut self, flags: u16, seq: u32, data: &[u8]) -> Vec<Vec<u8>> {
        if flags & TCP_SYN != 0 {
            self.next = Some(seq.wrapping_add(1));
            self.buf.clear();
            return Vec::new();
        }
        if data.is_empty() {
            return Vec::new();
        }
        let next = *self.next.get_or_insert(seq);
        // Sequence numbers wrap: the signed distance tells old data from a gap.
        #[allow(clippy::cast_possible_wrap)]
        let ahead = seq.wrapping_sub(next) as i32;
        let data = if ahead > 0 {
            // A gap: what was buffered can no longer be framed.
            self.buf.clear();
            data
        } else {
            data.get(ahead.unsigned_abs() as usize..)
                .unwrap_or_default()
        };
        if data.is_empty() {
            return Vec::new();
        }
        self.buf.extend_from_slice(data);
        #[allow(clippy::cast_possible_truncation)]
        let len = data.len() as u32;
        self.next = Some(if ahead > 0 { seq } else { next }.wrapping_add(len));
        let mut out = Vec::new();
        while let Some(len) = u16_at(&self.buf, 0) {
            let end = 2 + usize::from(len);
            let Some(message) = self.buf.get(2..end) else {
                break;
            };
            out.push(message.to_vec());
            self.buf.drain(..end);
        }
        out
    }
}

/// The DNS state of one connection (Zeek's `DNS::State` plus the current row, `c$dns`).
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
struct Conn {
    orig: (IpAddr, u16),
    resp: (IpAddr, u16),
    proto: Proto,
    /// Whether this connection's originator is the responder of oxilog's connection table.
    swapped: bool,
    attached: bool,
    multicast: bool,
    netbios: bool,
    first_message: bool,
    /// Payload bytes so far, as `conn.log` counts them (Zeek's `c$orig$size + c$resp$size`).
    bytes: u64,
    current: Option<usize>,
    pending_query: Option<usize>,
    pending_queries: Pending,
    pending_replies: Pending,
    streams: [Stream; 2],
}

/// The `dns.log` analyzer.
#[derive(Debug, Default)]
pub(super) struct Dns {
    conns: HashMap<String, Conn>,
    /// Every row, by index; `logged` lists the ones written, with their connection.
    rows: Vec<Info>,
    logged: Vec<(String, usize)>,
    /// Connections in which a message was decoded through its answers (Zeek's confirmation of
    /// the protocol, which sets `service` in `conn.log`).
    confirmed: HashSet<String>,
}

impl Analyzer for Dns {
    fn spec(&self) -> &'static LogSpec {
        &SPEC
    }

    fn packet(&mut self, ctx: &Ctx<'_>) {
        let seen = ctx.conn;
        let conn = self.conns.entry(seen.uid.clone()).or_insert_with(|| {
            let udp = seen.proto == Proto::Udp;
            let swapped = udp
                && LIKELY_SERVER_UDP.contains(&seen.orig.1)
                && !LIKELY_SERVER_UDP.contains(&seen.resp.1);
            let (orig, resp) = if swapped {
                (seen.resp, seen.orig)
            } else {
                (seen.orig, seen.resp)
            };
            let attached = match seen.proto {
                Proto::Udp => UDP_PORTS.contains(&resp.1),
                Proto::Tcp => resp.1 == TCP_PORT,
                _ => false,
            };
            Conn {
                orig,
                resp,
                proto: seen.proto,
                swapped,
                attached,
                multicast: is_multicast(resp.0),
                netbios: orig.1 == NETBIOS_PORT || resp.1 == NETBIOS_PORT,
                first_message: true,
                bytes: 0,
                current: None,
                pending_query: None,
                pending_queries: Pending::default(),
                pending_replies: Pending::default(),
                streams: [Stream::default(), Stream::default()],
            }
        });
        conn.bytes += match ctx.packet.transport {
            Transport::Udp { payload, .. } => payload,
            Transport::Tcp { len, .. } => u64::from(len),
            _ => 0,
        };
        if !conn.attached {
            return;
        }
        let from_orig = seen.from_orig != conn.swapped;
        let mut state = Session {
            uid: &seen.uid,
            conn,
            rows: &mut self.rows,
            logged: &mut self.logged,
            confirmed: &mut self.confirmed,
        };
        match ctx.tcp() {
            Some((flags, seq)) => {
                let side = usize::from(!from_orig);
                let messages = state
                    .conn
                    .streams
                    .get_mut(side)
                    .map(|s| s.add(flags, seq, ctx.payload()))
                    .unwrap_or_default();
                for m in messages {
                    state.message(&m, ctx.ts(), from_orig);
                }
            }
            None => state.message(ctx.payload(), ctx.ts(), from_orig),
        }
    }

    fn finish(&mut self) -> Vec<Vec<String>> {
        // Connections end: rows still waiting for their other half are written as they are.
        let mut uids: Vec<String> = self.conns.keys().cloned().collect();
        uids.sort();
        for uid in uids {
            let Some(c) = self.conns.get_mut(&uid) else {
                continue;
            };
            let mut waiting = Vec::new();
            waiting.extend(c.pending_query.take());
            c.pending_queries.drain_into(&mut waiting);
            c.pending_replies.drain_into(&mut waiting);
            self.logged
                .extend(waiting.into_iter().map(|i| (uid.clone(), i)));
        }
        let mut out: Vec<(u64, Vec<String>)> = self
            .logged
            .iter()
            .filter_map(|(uid, i)| {
                let c = self.conns.get(uid)?;
                let info = self.rows.get(*i)?;
                Some((info.ts, cells(uid, c, info)))
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        out.into_iter().map(|(_, row)| row).collect()
    }

    fn service(&self, uid: &str) -> Option<&'static str> {
        self.confirmed.contains(uid).then_some("dns")
    }

    fn decides_service(&self) -> Option<&'static str> {
        Some("dns")
    }
}

fn is_multicast(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v) => v.is_multicast(),
        IpAddr::V6(v) => v.is_multicast(),
    }
}

/// One connection's state together with the analyzer's rows, while a message is handled.
struct Session<'a> {
    uid: &'a str,
    conn: &'a mut Conn,
    rows: &'a mut Vec<Info>,
    logged: &'a mut Vec<(String, usize)>,
    confirmed: &'a mut HashSet<String>,
}

impl Session<'_> {
    fn new_row(&mut self, ts: u64, id: u16) -> usize {
        self.rows.push(Info {
            ts,
            trans_id: id,
            netbios: self.conn.netbios,
            ..Info::default()
        });
        self.rows.len() - 1
    }

    fn log(&mut self, i: usize) {
        self.logged.push((self.uid.to_string(), i));
    }

    fn row(&mut self, i: usize) -> Option<&mut Info> {
        self.rows.get_mut(i)
    }

    /// One DNS message, in the order Zeek's events see it: the message, its questions, its
    /// answers, its end.
    fn message(&mut self, data: &[u8], ts: u64, from_orig: bool) {
        let Some(m) = parse(data, self.conn.netbios) else {
            return;
        };
        if self.conn.first_message {
            self.conn.first_message = false;
            // A UDP connection that starts with a reply from its originator is turned around.
            if m.qr && from_orig && self.conn.proto == Proto::Udp && !self.conn.multicast {
                self.conn.swapped = !self.conn.swapped;
                std::mem::swap(&mut self.conn.orig, &mut self.conn.resp);
            }
        }
        if m.answers_ok {
            self.confirmed.insert(self.uid.to_string());
        }
        // DPD's `ignore_violations_after` (10 KiB): a violation later than that is ignored.
        if m.violation && self.conn.bytes <= IGNORE_VIOLATIONS_AFTER {
            self.conn.attached = false;
            self.confirmed.remove(self.uid);
        }
        // Zeek's script follows standard queries, notifies and updates; for other messages only
        // the rejection and the end event still reach the current row (`c$dns`).
        let tracked = matches!(m.opcode, OP_QUERY | OP_NOTIFY | OP_UPDATE);
        if tracked {
            self.set_session(&m, ts);
        }
        for (name, qtype, qclass) in &m.questions {
            self.question(&m, tracked, name, *qtype, *qclass);
        }
        if m.qr && tracked {
            for a in &m.answers {
                self.reply(&m, a, ts);
            }
        }
        // dns_end
        if m.no_end {
            return;
        }
        if let Some(i) = self.conn.current {
            let both = self.row(i).is_some_and(|r| {
                if m.qr {
                    r.saw_reply = true;
                } else {
                    r.saw_query = true;
                }
                r.saw_query && r.saw_reply
            });
            if both {
                self.log(i);
                self.conn.current = None;
            }
        }
    }

    /// Finds or creates the row of a message (Zeek's `DNS::set_session`).
    fn set_session(&mut self, m: &Message, ts: u64) {
        let id = m.id;
        let cur = if self.conn.multicast {
            // Replies to a multicast query come on other connections: every message is a row.
            let i = self.new_row(ts, id);
            if let Some(r) = self.row(i) {
                r.saw_query = true;
                r.saw_reply = true;
            }
            i
        } else if !m.qr {
            if let Some(i) = self.conn.pending_replies.pop(id) {
                i
            } else {
                let i = self.new_row(ts, id);
                if self.conn.pending_query.is_none() {
                    self.conn.pending_query = Some(i);
                } else {
                    let mut logged = Vec::new();
                    self.conn.pending_queries.push(id, i, &mut logged);
                    for l in logged {
                        self.log(l);
                    }
                }
                i
            }
        } else if let Some(i) = self
            .conn
            .pending_query
            .filter(|&q| self.rows.get(q).is_some_and(|r| r.trans_id == id))
        {
            // Another waiting query takes the place of the one just answered: one with the same
            // id if there is one, else any.
            self.conn.pending_query = if self.conn.pending_queries.has(id) {
                self.conn.pending_queries.pop(id)
            } else {
                self.conn
                    .pending_queries
                    .any()
                    .and_then(|other| self.conn.pending_queries.pop(other))
            };
            i
        } else if let Some(i) = self.conn.pending_queries.pop(id) {
            i
        } else {
            let i = self.new_row(ts, id);
            let mut logged = Vec::new();
            self.conn.pending_replies.push(id, i, &mut logged);
            for l in logged {
                self.log(l);
            }
            i
        };
        self.conn.current = Some(cur);
        if let Some(r) = self.row(cur) {
            if m.qr {
                r.rcode = Some(m.rcode);
                if m.rcode != 0 && m.qdcount == 0 {
                    r.rejected = true;
                }
            }
            r.opcode = m.opcode;
        }
    }

    /// A question: in a query it fills the row; a reply without any record rejects it.
    fn question(&mut self, m: &Message, tracked: bool, name: &[u8], qtype: u16, qclass: u16) {
        let nbns = self.conn.resp.1 == NETBIOS_PORT;
        let Some(r) = self.conn.current.and_then(|i| self.rows.get_mut(i)) else {
            return;
        };
        if !m.qr {
            if !tracked {
                return;
            }
            r.rd = m.rd;
            r.tc = m.tc;
            r.qclass = Some(qclass);
            r.qtype = Some(qtype);
            r.z = m.z;
            r.nbns = nbns;
            let mut query = name.to_vec();
            if nbns {
                if let Some(decoded) = netbios_name(name) {
                    query = decoded;
                }
            }
            r.query = Some(query);
        } else if m.ancount == 0 && m.nscount == 0 && m.arcount == 0 {
            r.rejected = true;
        }
    }

    /// An answer record (Zeek's `DNS::do_reply`).
    fn reply(&mut self, m: &Message, a: &Answer, ts: u64) {
        let Some(text) = &a.text else {
            return;
        };
        let Some(r) = self.conn.current.and_then(|i| self.rows.get_mut(i)) else {
            return;
        };
        if r.query.is_none() {
            r.query = Some(a.owner.clone());
        }
        r.aa = m.aa;
        r.ra = m.ra;
        // A zero round trip means only the reply was seen; Zeek leaves it unset.
        if r.rtt.is_none() && ts != r.ts {
            r.rtt = Some(ts);
        }
        if !text.is_empty() {
            r.answers.push(text.clone());
            r.ttls.push(a.ttl);
        }
    }
}

/// The parts of a DNS message that `dns.log` reports.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
struct Message {
    id: u16,
    qr: bool,
    opcode: u8,
    aa: bool,
    tc: bool,
    rd: bool,
    ra: bool,
    z: u8,
    rcode: u8,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,
    /// The questions decoded before the first damaged part: (name, type, class).
    questions: Vec<(Vec<u8>, u16, u16)>,
    /// The answer records decoded before the first damaged part.
    answers: Vec<Answer>,
    /// The questions and the answer section were all decoded.
    answers_ok: bool,
    /// Zeek stopped without the message's end event (a row it matched is then never written).
    no_end: bool,
    /// Zeek reported a protocol violation: unless the connection has already carried more than
    /// 10 KiB, its DNS analyzer is removed and `service` loses `dns`.
    violation: bool,
}

/// One record of the answer section.
#[derive(Debug)]
struct Answer {
    owner: Vec<u8>,
    ttl: u32,
    /// What Zeek writes for it in `answers`: `None` for records it reports nothing for (they do
    /// not count as an answer), empty for records that count but have no text.
    text: Option<Vec<u8>>,
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]))
}

/// Decodes a name at `at`; returns it (labels joined with dots, ASCII letters in lower case, as
/// Zeek reports names) and the offset after it. A compression pointer must point backwards.
fn name(data: &[u8], at: usize) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut pos = at;
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *data.get(pos)?;
        if len == 0 {
            pos += 1;
            break;
        }
        if len >= 0xC0 {
            let target = usize::from(u16_at(data, pos)? & 0x3FFF);
            if target >= pos {
                return None;
            }
            end.get_or_insert(pos + 2);
            pos = target;
            jumps += 1;
            continue;
        }
        let label = data.get(pos + 1..pos + 1 + usize::from(len))?;
        if !out.is_empty() {
            out.push(b'.');
        }
        out.extend(label.iter().map(u8::to_ascii_lowercase));
        if out.len() > MAX_NAME {
            return None;
        }
        pos += 1 + usize::from(len);
    }
    // Observed: each compression pointer followed also drops one trailing dot of the name (a
    // last label that ends in `.`).
    for _ in 0..jumps {
        if out.last() == Some(&b'.') {
            out.pop();
        }
    }
    Some((out, end.unwrap_or(pos)))
}

/// A `<character-string>`: a length byte and that many bytes, which must end by `end`.
fn char_string(data: &[u8], at: usize, end: usize) -> Option<(&[u8], usize)> {
    char_str(data, at, end).ok()
}

/// A `<character-string>` as Zeek reads it in TXT and HINFO records: at the record's end nothing
/// is read (`Err(at)`); a string longer than the record leaves the reader after its length byte
/// (`Err(at + 1)`).
fn char_str(data: &[u8], at: usize, end: usize) -> Result<(&[u8], usize), usize> {
    if at >= end {
        return Err(at);
    }
    let len = usize::from(*data.get(at).ok_or(at)?);
    let next = at + 1 + len;
    match data.get(at + 1..next) {
        Some(s) if next <= end => Ok((s, next)),
        _ => Err(at + 1),
    }
}

/// Parses a DNS message as far as it is well formed. `None` when it is not a DNS message Zeek
/// handles at all: shorter than the header, or with an opcode Zeek does not decode.
fn parse(data: &[u8], netbios: bool) -> Option<Message> {
    if data.len() < 12 {
        return None;
    }
    let flags = u16_at(data, 2)?;
    let opcode = ((flags >> 11) & 0xF) as u8;
    // On the NetBIOS port every opcode is decoded (only 0, 4 and 5 make rows).
    let known = netbios || matches!(opcode, OP_QUERY | OP_NOTIFY | OP_UPDATE);
    if !known {
        return None;
    }
    let mut m = Message {
        id: u16_at(data, 0)?,
        qr: flags & 0x8000 != 0,
        opcode,
        aa: flags & 0x0400 != 0,
        tc: flags & 0x0200 != 0,
        rd: flags & 0x0100 != 0,
        ra: flags & 0x0080 != 0,
        z: ((flags >> 4) & 0x7) as u8,
        rcode: (flags & 0xF) as u8,
        qdcount: u16_at(data, 4)?,
        ancount: u16_at(data, 6)?,
        nscount: u16_at(data, 8)?,
        arcount: u16_at(data, 10)?,
        ..Message::default()
    };
    // A dynamic update (RFC 2136) has a zone, prerequisites and updates instead of questions,
    // answers and authority records; on the NetBIOS port opcode 5 is a name registration.
    let update = opcode == OP_UPDATE && !netbios;
    if m.qdcount > MAX_QUESTIONS {
        // Zeek takes this for traffic that is not DNS: a protocol violation.
        m.violation = true;
        return Some(m);
    }
    if update && m.qdcount != 1 {
        return Some(m);
    }
    let mut pos = 12;
    let mut zclass = 0;
    for _ in 0..m.qdcount {
        let Some((qname, after)) = name(data, pos) else {
            return Some(m);
        };
        let (Some(qtype), Some(qclass)) = (u16_at(data, after), u16_at(data, after + 2)) else {
            return Some(m);
        };
        pos = after + 4;
        if update {
            // The zone is not reported as a question. Observed: a zone that is not of type SOA
            // ends the message without its end event, so its row is never written.
            if qtype != TYPE_SOA {
                m.no_end = true;
                return Some(m);
            }
            zclass = qclass;
        } else {
            m.questions.push((qname, qtype, qclass));
        }
    }
    let sections = if update {
        [Section::Prerequisite, Section::Update]
    } else {
        [Section::Answer, Section::Other]
    };
    for (section, count) in sections.into_iter().zip([m.ancount, m.nscount]) {
        if section == Section::Other {
            break;
        }
        for _ in 0..count {
            let Some((answer, next)) = record(data, pos, netbios, section, zclass) else {
                // A NAPTR record too short for its fields is a protocol violation for Zeek.
                m.violation = record_type(data, pos) == Some(TYPE_NAPTR);
                return Some(m);
            };
            m.answers.push(answer);
            let Some(next) = next else {
                return Some(m);
            };
            pos = next;
        }
    }
    // Zeek confirms the protocol once the answers (or the prerequisites and updates) are decoded;
    // the authority and additional sections are not decoded by default.
    m.answers_ok = true;
    Some(m)
}

/// The type of the record at `at`, when its data is all in the message.
fn record_type(data: &[u8], at: usize) -> Option<u16> {
    let (_, p) = name(data, at)?;
    let rdlength = usize::from(u16_at(data, p + 8)?);
    (p + 10 + rdlength <= data.len()).then_some(u16_at(data, p)?)
}

/// The section a record is in, as far as `dns.log` cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Answer,
    Prerequisite,
    Update,
    /// Authority and additional records of other messages: not reported.
    Other,
}

const CLASS_NONE: u16 = 254;
const CLASS_ANY: u16 = 255;
const TYPE_ANY: u16 = 255;
const TYPE_SOA: u16 = 6;
const TYPE_NAPTR: u16 = 35;

/// What a record gives: its text (as [`Answer::text`]) and where the next record starts, or
/// `None` when Zeek gives up on the rest of the message after this record.
type Decoded = (Option<Vec<u8>>, Option<usize>);

/// Parses one resource record at `at`: the record and where the next one starts (`None` when the
/// message is given up after this record), or `None` when the message is given up before it.
///
/// Zeek reads each record type field by field, so a record whose stated length is wrong moves
/// the next record to where the fields ended (for names, DS, NSEC, NSEC3, A6) and the rest of the
/// message is then usually unreadable; the rules below were observed on such records.
fn record(
    data: &[u8],
    at: usize,
    netbios: bool,
    section: Section,
    zclass: u16,
) -> Option<(Answer, Option<usize>)> {
    let (owner, p) = name(data, at)?;
    let rtype = u16_at(data, p)?;
    let class = u16_at(data, p + 2)?;
    // Zeek reads the TTL and the length only when they are all there (a missing one reads as
    // zero and nothing is consumed), so a record cut after its class can still count.
    let mut q = p + 4;
    let ttl = data.get(q..q + 4).map_or(0, |b| {
        q += 4;
        b.try_into().map_or(0, u32::from_be_bytes)
    });
    let rdlength = u16_at(data, q).map_or(0, |len| {
        q += 2;
        usize::from(len)
    });
    let start = q;
    let end = start + rdlength;
    if end > data.len() {
        return None;
    }
    let kind = qtype_name(rtype).into_bytes();
    let answer = |text: Option<Vec<u8>>, next: Option<usize>| {
        Some((
            Answer {
                owner: owner.clone(),
                ttl,
                text,
            },
            next,
        ))
    };
    let update = matches!(section, Section::Prerequisite | Section::Update);
    match section {
        // RFC 2136 prerequisites: reported by their class and type; their data is never read
        // (so a prerequisite with data leaves the reader before it).
        Section::Prerequisite => {
            let valid = ttl == 0
                && ((matches!(class, CLASS_ANY | CLASS_NONE) && rdlength == 0) || class == zclass);
            let what: Vec<&[u8]> = match (class, rtype) {
                (CLASS_NONE, TYPE_ANY) => vec![b"pre: NameNotInUse", &owner],
                (CLASS_ANY, TYPE_ANY) => vec![b"pre: NameInUse", &owner],
                (CLASS_NONE, _) => vec![b"pre: NoRRSet", &kind, &owner],
                _ => vec![b"pre: RRSetExists", &kind, &owner],
            };
            return answer(valid.then(|| what.join(&b' ')), Some(start));
        }
        Section::Update if class == CLASS_ANY && ttl == 0 && rdlength == 0 => {
            let what: Vec<&[u8]> = if rtype == TYPE_ANY {
                vec![b"del: RRSet *", &owner]
            } else {
                vec![b"del: RRSet", &kind]
            };
            return answer(Some(what.join(&b' ')), Some(start));
        }
        Section::Update if !((class == CLASS_NONE && ttl == 0) || class == zclass) => {
            return answer(None, Some(start));
        }
        _ => {}
    }
    if rdlength == 0 && end < data.len() {
        // An empty record with more data after it: Zeek gives up, except in an update.
        return if update {
            answer(None, Some(start))
        } else {
            None
        };
    }
    let (mut text, next) = rdata(data, &owner, rtype, start, end, netbios)?;
    if section == Section::Update {
        text = text.map(|t| {
            let mut out = b"add: ".to_vec();
            if let Some(kind) = match rtype {
                1 => Some("A"),
                28 => Some("AAAA"),
                38 => Some("A6"),
                _ => None,
            } {
                out.extend_from_slice(format!("{kind} ").as_bytes());
                out.extend_from_slice(&owner);
                out.push(b' ');
            }
            out.extend_from_slice(&t);
            out
        });
    }
    answer(text, next)
}

/// `N` bytes at `at`, which must be in the message.
fn fixed<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
    data.get(at..at + N)?.try_into().ok()
}

/// The text of one record's data, by type (see [`record`]).
#[allow(clippy::too_many_lines)]
fn rdata(
    data: &[u8],
    owner: &[u8],
    rtype: u16,
    start: usize,
    end: usize,
    netbios: bool,
) -> Option<Decoded> {
    let rdlength = end - start;
    let after_name = |at: usize| -> Option<Decoded> {
        let (n, after) = name(data, at)?;
        Some((Some(n), Some(after)))
    };
    let text = |t: Vec<u8>| Some((Some(t), Some(end)));
    match rtype {
        1 => {
            let b: [u8; 4] = data.get(start..end)?.try_into().ok()?;
            text(Ipv4Addr::from(b).to_string().into_bytes())
        }
        28 | 38 => {
            // AAAA and A6: four 32-bit words from the record's start, whatever its stated
            // length; a word past the end of the message reads as zero and is not consumed.
            let mut b = [0u8; 16];
            let mut q = start;
            for word in b.chunks_mut(4) {
                if let Some(w) = data.get(q..q + 4) {
                    word.copy_from_slice(w);
                    q += 4;
                }
            }
            Some((Some(Ipv6Addr::from(b).to_string().into_bytes()), Some(q)))
        }
        2 | 5 | 12 => after_name(start),
        15 => after_name(start + 2),
        // NetBIOS records (NB, and NBSTAT on the NetBIOS port): decoded, not reported.
        32 => Some((None, Some(end))),
        33 if netbios => {
            // A node status reply: a count of 18-byte names, which must fit the record.
            let names = usize::from(*data.get(start)?);
            (names * 18 < rdlength).then_some((None, Some(end)))
        }
        33 => after_name(start + 6),
        6 => {
            let (mname, after) = name(data, start)?;
            let (_, after) = name(data, after)?;
            if after + 20 > data.len() {
                return None;
            }
            Some((Some(mname), Some(after + 20)))
        }
        16 | 99 => {
            let tag: &[u8] = if rtype == 16 { b"TXT" } else { b"SPF" };
            let mut out = Vec::new();
            let mut q = start;
            while q < end {
                let (s, after) = match char_str(data, q, end) {
                    Ok(v) => v,
                    // A string past the record's end: the strings before it are reported and the
                    // next record is read from just after the length byte.
                    Err(next) => return Some((Some(out), Some(next))),
                };
                if !out.is_empty() {
                    out.push(b' ');
                }
                out.extend_from_slice(tag);
                out.extend_from_slice(format!(" {} ", s.len()).as_bytes());
                out.extend_from_slice(s);
                q = after;
            }
            text(out)
        }
        13 => {
            let (cpu, after) = match char_str(data, start, end) {
                Ok(v) => v,
                Err(next) => return Some((None, Some(next))),
            };
            let (os, after) = match char_str(data, after, end) {
                Ok(v) => v,
                Err(next) => return Some((None, Some(next))),
            };
            let mut out = b"HINFO ".to_vec();
            out.extend_from_slice(cpu);
            out.push(b' ');
            out.extend_from_slice(os);
            // Bytes left after the two strings: the record is reported, the rest is not read.
            Some((Some(out), (after == end).then_some(end)))
        }
        257 => {
            let flags = *data.get(start)?;
            let (tag, after) = char_string(data, start + 1, end)?;
            let value = data.get(after..end)?;
            if value.is_empty() {
                return None;
            }
            let mut out = format!("CAA {flags} ").into_bytes();
            out.extend_from_slice(tag);
            out.push(b' ');
            out.extend_from_slice(value);
            text(out)
        }
        11 | 249 => Some((if rtype == 11 { Some(Vec::new()) } else { None }, Some(end))),
        35 => {
            let order = u16_at(data, start)?;
            let pref = u16_at(data, start + 2)?;
            let (flags, q) = char_string(data, start + 4, end)?;
            let (service, q) = char_string(data, q, end)?;
            let (regexp, q) = char_string(data, q, end)?;
            let (replacement, after) = name(data, q)?;
            let mut out = format!("NAPTR {order} {pref} ").into_bytes();
            out.extend_from_slice(flags);
            out.push(b' ');
            out.extend_from_slice(service);
            out.push(b' ');
            out.extend_from_slice(regexp);
            if !replacement.is_empty() {
                if !regexp.is_empty() {
                    out.push(b' ');
                }
                out.extend_from_slice(&replacement);
            }
            Some((Some(out), Some(after)))
        }
        46 => {
            if rdlength < 18 {
                return None;
            }
            let covered = u16_at(data, start)?;
            let (signer, _) = name(data, start + 18)?;
            let mut out = format!("RRSIG {covered} ").into_bytes();
            if signer.is_empty() {
                out.extend_from_slice(b"<Root>");
            } else {
                out.extend_from_slice(&signer);
            }
            text(out)
        }
        48 => {
            let [_, _, _, algorithm] = fixed::<4>(data, start)?;
            let out = format!("DNSKEY {algorithm}").into_bytes();
            Some((Some(out), (rdlength >= 4).then_some(end)))
        }
        43 => {
            let [_, _, algorithm, digest] = fixed::<4>(data, start)?;
            let out = format!("DS {algorithm} {digest}").into_bytes();
            Some((Some(out), Some(end.max(start + 4))))
        }
        47 => {
            let (next_name, after) = name(data, start)?;
            let mut out = b"NSEC ".to_vec();
            out.extend_from_slice(owner);
            out.push(b' ');
            out.extend_from_slice(&next_name);
            Some((Some(out), Some(end.max(after))))
        }
        50 => {
            // Fields are read as far as the message goes (not the record): at least six bytes,
            // then the salt, the hash and the type bitmaps, each cut at the message's end.
            if data.len() < start + 6 {
                return None;
            }
            let take = |q: usize, n: usize| q + n.min(data.len().saturating_sub(q));
            let mut q = start + 4;
            let salt = usize::from(*data.get(q)?);
            q = take(q + 1, salt);
            if let Some(&hash) = data.get(q) {
                q = take(q + 1, usize::from(hash));
            }
            #[allow(clippy::cast_possible_wrap)]
            let mut bitmaps = rdlength as isize - (q - start) as isize;
            while bitmaps > 0 && q < data.len() {
                let block = u16_at(data, q).inspect(|_| q += 2).unwrap_or(0);
                let len = usize::from(block & 0xFF);
                if len == 0 {
                    break;
                }
                q = take(q, len);
                #[allow(clippy::cast_possible_wrap)]
                {
                    bitmaps -= 2 + len as isize;
                }
            }
            Some((Some(b"NSEC3".to_vec()), Some(q)))
        }
        51 => {
            let fields = start + 5 + usize::from(*data.get(start + 4)?);
            Some((Some(b"NSEC3PARAM".to_vec()), Some(end.max(fields))))
        }
        44 => {
            let mut out = b"SSHFP: ".to_vec();
            for b in data.get(start + 2..end).unwrap_or_default() {
                out.extend_from_slice(format!("{b:02x}").as_bytes());
            }
            Some((Some(out), (rdlength >= 2).then_some(end)))
        }
        29 => {
            if rdlength != 16 {
                return None;
            }
            let size = data.get(start + 1)?;
            let horiz = data.get(start + 2)?;
            let vert = data.get(start + 3)?;
            text(format!("LOC:  {size} {horiz} {vert}").into_bytes())
        }
        64 | 65 => {
            if rdlength < 3 {
                return None;
            }
            let priority = u16_at(data, start)?;
            let (target, _) = name(data, start + 2)?;
            let tag = if rtype == 64 { "SVCB" } else { "HTTPS" };
            let mut out = format!("{tag} {priority} ").into_bytes();
            if target.is_empty() {
                out.push(b'.');
            } else {
                out.extend_from_slice(&target);
            }
            text(out)
        }
        41 => {
            // EDNS options must fit the record; nothing of them is reported.
            let mut q = start;
            while q < end {
                let len = usize::from(u16_at(data, q + 2)?);
                q += 4 + len;
                if q > end {
                    return None;
                }
            }
            Some((None, Some(end)))
        }
        250 => {
            let (_, q) = name(data, start)?;
            let mac = usize::from(u16_at(data, q + 8)?);
            let other = usize::from(u16_at(data, q + 14 + mac)?);
            if q + 16 + mac + other > data.len() {
                return None;
            }
            Some((None, Some(end)))
        }
        65534 => text(b"BIND9 signing signal".to_vec()),
        other => text(format!("<unknown type={other}>").into_bytes()),
    }
}

/// Decodes a `NetBIOS` name (32 letters `a`..`p`, two per byte) and drops its 16th byte (the
/// suffix) and trailing spaces; `None` when the name is not encoded that way.
fn netbios_name(name: &[u8]) -> Option<Vec<u8>> {
    if name.len() != 32 {
        return None;
    }
    let mut out: Vec<u8> = name
        .chunks(2)
        .map(|p| match p {
            [a @ b'a'..=b'p', b @ b'a'..=b'p'] => Some(((a - b'a') << 4) | (b - b'a')),
            _ => None,
        })
        .collect::<Option<Vec<u8>>>()?;
    out.truncate(15);
    while out.last() == Some(&b' ') {
        out.pop();
    }
    (!out.is_empty()).then_some(out)
}

/// Writes bytes as Zeek's ASCII writer does (observed): a backslash doubled; text that is valid
/// UTF-8 without control characters as it is; any other text with every byte outside printable
/// ASCII as `\xNN`. In a container the separator `,` is written `\x2c` and each part between
/// separators is judged on its own.
fn escape(bytes: &[u8], in_set: bool) -> String {
    if in_set {
        return bytes
            .split(|&b| b == b',')
            .map(escape_part)
            .collect::<Vec<_>>()
            .join("\\x2c");
    }
    escape_part(bytes)
}

fn escape_part(bytes: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(bytes) {
        if !text.chars().any(char::is_control) {
            return text.replace('\\', "\\\\");
        }
    }
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7E => out.push(char::from(b)),
            _ => {
                let _ = write!(out, "\\x{b:02x}");
            }
        }
    }
    out
}

/// The time from `from` to `to` as Zeek prints an interval (it can be negative when capture
/// times step back).
#[allow(clippy::cast_precision_loss)]
fn rtt(from: u64, to: u64) -> String {
    let micros = (i128::from(to) - i128::from(from)) / 1000;
    format!("{:.6}", micros as f64 / 1e6)
}

fn opt<T: ToString>(v: Option<T>) -> String {
    v.map_or_else(|| UNSET.to_string(), |v| v.to_string())
}

fn flag(b: bool) -> String {
    if b { "T" } else { "F" }.to_string()
}

fn cells(uid: &str, c: &Conn, r: &Info) -> Vec<String> {
    let netbios_srv = r.nbns && r.qtype == Some(33);
    let vector = |items: Vec<String>| {
        if items.is_empty() {
            UNSET.to_string()
        } else {
            items.join(",")
        }
    };
    vec![
        seconds(r.ts),
        uid.to_string(),
        c.orig.0.to_string(),
        c.orig.1.to_string(),
        c.resp.0.to_string(),
        c.resp.1.to_string(),
        c.proto.name().to_string(),
        r.trans_id.to_string(),
        r.rtt.map_or_else(|| UNSET.to_string(), |t| rtt(r.ts, t)),
        match &r.query {
            None => UNSET.to_string(),
            Some(q) if q.is_empty() => EMPTY.to_string(),
            Some(q) => escape(q, false),
        },
        opt(r.qclass),
        opt(r.qclass.map(qclass_name)),
        opt(r.qtype),
        opt(r.qtype.map(|t| {
            if netbios_srv {
                "NBSTAT".to_string()
            } else {
                qtype_name(t)
            }
        })),
        opt(r.rcode),
        opt(r.rcode.map(rcode_name)),
        flag(r.aa),
        flag(r.tc),
        flag(r.rd),
        flag(r.ra),
        r.z.to_string(),
        vector(r.answers.iter().map(|a| escape(a, true)).collect()),
        vector(r.ttls.iter().map(|t| format!("{t}.000000")).collect()),
        flag(r.rejected),
        r.opcode.to_string(),
        opcode_name(r.opcode, r.netbios),
    ]
}

/// Zeek's `DNS::query_types`.
fn qtype_name(t: u16) -> String {
    let name = match t {
        1 => "A",
        2 => "NS",
        3 => "MD",
        4 => "MF",
        5 => "CNAME",
        6 => "SOA",
        7 => "MB",
        8 => "MG",
        9 => "MR",
        10 => "NULL",
        11 => "WKS",
        12 => "PTR",
        13 => "HINFO",
        14 => "MINFO",
        15 => "MX",
        16 => "TXT",
        17 => "RP",
        18 => "AFSDB",
        19 => "X25",
        20 => "ISDN",
        21 => "RT",
        22 => "NSAP",
        23 => "NSAP-PTR",
        24 => "SIG",
        25 => "KEY",
        26 => "PX",
        27 => "GPOS",
        28 => "AAAA",
        29 => "LOC",
        30 => "NXT",
        31 => "EID",
        32 => "NIMLOC",
        33 => "SRV",
        34 => "ATMA",
        35 => "NAPTR",
        36 => "KX",
        37 => "CERT",
        38 => "A6",
        39 => "DNAME",
        40 => "SINK",
        41 => "OPT",
        42 => "APL",
        43 => "DS",
        44 => "SSHFP",
        45 => "IPSECKEY",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        49 => "DHCID",
        50 => "NSEC3",
        51 => "NSEC3PARAM",
        52 => "TLSA",
        53 => "SMIMEA",
        55 => "HIP",
        56 => "NINFO",
        57 => "RKEY",
        58 => "TALINK",
        59 => "CDS",
        60 => "CDNSKEY",
        61 => "OPENPGPKEY",
        62 => "CSYNC",
        63 => "ZONEMD",
        64 => "SVCB",
        65 => "HTTPS",
        99 => "SPF",
        100 => "UINFO",
        101 => "UID",
        102 => "GID",
        103 => "UNSPEC",
        104 => "NID",
        105 => "L32",
        106 => "L64",
        107 => "LP",
        108 => "EUI48",
        109 => "EUI64",
        249 => "TKEY",
        250 => "TSIG",
        251 => "IXFR",
        252 => "AXFR",
        253 => "MAILB",
        254 => "MAILA",
        255 => "*",
        256 => "URI",
        257 => "CAA",
        32768 => "TA",
        32769 => "DLV",
        65281 => "WINS",
        65282 => "WINS-R",
        65422 => "XPF",
        65521 => "INTEGRITY",
        _ => return format!("query-{t}"),
    };
    name.to_string()
}

/// Zeek's `DNS::classes`.
fn qclass_name(c: u16) -> String {
    match c {
        1 => "C_INTERNET".to_string(),
        2 => "C_CSNET".to_string(),
        3 => "C_CHAOS".to_string(),
        4 => "C_HESIOD".to_string(),
        254 => "C_NONE".to_string(),
        255 => "C_ANY".to_string(),
        _ => format!("qclass-{c}"),
    }
}

/// Zeek's `DNS::base_errors` for the 4-bit header code.
fn rcode_name(r: u8) -> String {
    match r {
        0 => "NOERROR".to_string(),
        1 => "FORMERR".to_string(),
        2 => "SERVFAIL".to_string(),
        3 => "NXDOMAIN".to_string(),
        4 => "NOTIMP".to_string(),
        5 => "REFUSED".to_string(),
        6 => "YXDOMAIN".to_string(),
        7 => "YXRRSET".to_string(),
        8 => "NXRRSet".to_string(),
        9 => "NOTAUTH".to_string(),
        10 => "NOTZONE".to_string(),
        11..=15 => format!("unassigned-{r}"),
        _ => format!("rcode-{r}"),
    }
}

/// Zeek's `DNS::opcodes`, or `DNS::netbios_opcodes` on the `NetBIOS` name service port.
fn opcode_name(op: u8, netbios: bool) -> String {
    let name = if netbios {
        match op {
            0 => "netbios-query",
            5 => "netbios-registration",
            6 => "netbios-release",
            7 => "netbios-wack",
            8 => "netbios-refresh",
            _ => return format!("netbios-opcode-{op}"),
        }
    } else {
        match op {
            0 => "query",
            1 => "iquery",
            2 => "server-status",
            4 => "notify",
            5 => "dynamic-update",
            6 => "dso",
            _ => return format!("opcode-{op}"),
        }
    };
    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let msg =
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03WwW\x07example\x00\x01a\xc0\x10";
        assert_eq!(name(msg, 12), Some((b"www.example".to_vec(), 25)));
        assert_eq!(name(msg, 25), Some((b"a.example".to_vec(), 29)));
        // A pointer to itself or forwards is refused.
        assert_eq!(name(b"\xc0\x00", 0), None);
        // A pointer back into its own name loops until the name is too long.
        let mut looped = vec![0u8; 12];
        looped.extend_from_slice(b"\x01a\xc0\x0c");
        assert_eq!(name(&looped, 12), None);
        assert_eq!(name(b"\x00", 0), Some((Vec::new(), 1)));
    }

    #[test]
    fn netbios() {
        assert_eq!(
            netbios_name(b"fhepfcelehfcepfffacacacacacacaaa"),
            Some(b"WORKGROUP".to_vec())
        );
        assert_eq!(netbios_name(b"www.example.com"), None);
    }

    #[test]
    fn escaping() {
        assert_eq!(escape(b"a\\b\tc,\xe9", false), "a\\\\b\\x09c,\\xe9");
        assert_eq!(escape(b"a,b", true), "a\\x2cb");
        assert_eq!(escape("caf\u{e9}".as_bytes(), false), "caf\u{e9}");
        assert_eq!(escape(b"caf\xc3\xa9\xff", false), "caf\\xc3\\xa9\\xff");
        assert_eq!(escape(b"na\xc3\xafve,\xff", true), "na\u{ef}ve\\x2c\\xff");
    }

    #[test]
    fn tcp_framing() {
        const NONE: Vec<Vec<u8>> = Vec::new();
        let mut s = Stream::default();
        assert_eq!(s.add(TCP_SYN, 99, b""), NONE);
        assert_eq!(s.add(0x18, 100, b"\x00\x02a"), NONE);
        assert_eq!(
            s.add(0x18, 103, b"b\x00\x01c"),
            vec![b"ab".to_vec(), b"c".to_vec()]
        );
        // A retransmission adds nothing.
        assert_eq!(s.add(0x18, 100, b"\x00\x02ab"), NONE);
    }
}
