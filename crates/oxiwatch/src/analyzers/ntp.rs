//! `ntp.log`, `ntp_control.log` and `ntp_private.log`: one row per NTP message, as Zeek writes
//! them.
//!
//! The columns follow the documentation of Zeek's NTP script (`base/protocols/ntp/main.zeek`:
//! the records `NTP::Info`, `NTP::ControlInfo` and `NTP::PrivateInfo`) and its event
//! `ntp_message`. The message format is RFC 5905 (modes 1 to 5), RFC 1119 (mode 6) and the
//! `ntpd` private format (mode 7). Where Zeek's documentation is silent (which datagrams its
//! parser rejects, how extension fields are counted, how values are converted, when roles are
//! turned around), Zeek 9.0.2's output on `tools/corpus/gen_zeek_ntp.py`'s captures was observed
//! first and Zeek's parser (`src/analyzer/protocol/ntp/*.pac`) was read; the behaviour is
//! reimplemented, not copied (see `docs/oxiwatch.md`).
//!
//! Zeek keeps the last message of each kind on the connection and writes it again for every
//! later message of the connection, whatever its kind; this is reproduced.
use super::text::{double, flag, opt_string, string};
use crate::analyzer::{Analyzer, ByConn, Clock, Ctx};
use crate::conn::Proto;
use crate::log::seconds;
use crate::packet::Transport;
use crate::writer::{LogSpec, Row, UNSET};
use std::net::Ipv4Addr;

/// Zeek 9's default `ntp.log` columns.
static SPEC: LogSpec = LogSpec {
    path: "ntp",
    fields: &[
        ("ts", "time"),
        ("uid", "string"),
        ("id.orig_h", "addr"),
        ("id.orig_p", "port"),
        ("id.resp_h", "addr"),
        ("id.resp_p", "port"),
        ("version", "count"),
        ("mode", "count"),
        ("stratum", "count"),
        ("poll", "interval"),
        ("precision", "interval"),
        ("root_delay", "interval"),
        ("root_disp", "interval"),
        ("ref_id", "string"),
        ("ref_time", "time"),
        ("org_time", "time"),
        ("rec_time", "time"),
        ("xmt_time", "time"),
        ("num_exts", "count"),
    ],
};

/// Zeek 9's default `ntp_control.log` columns.
static CONTROL_SPEC: LogSpec = LogSpec {
    path: "ntp_control",
    fields: &[
        ("ts", "time"),
        ("uid", "string"),
        ("id.orig_h", "addr"),
        ("id.orig_p", "port"),
        ("id.resp_h", "addr"),
        ("id.resp_p", "port"),
        ("version", "count"),
        ("mode", "count"),
        ("op_code", "count"),
        ("sequence", "count"),
        ("status", "count"),
        ("association_id", "count"),
        ("resp_bit", "bool"),
        ("err_bit", "bool"),
        ("more_bit", "bool"),
        ("data", "string"),
        ("key_id", "count"),
        ("crypto_checksum", "string"),
    ],
};

/// Zeek 9's default `ntp_private.log` columns.
static PRIVATE_SPEC: LogSpec = LogSpec {
    path: "ntp_private",
    fields: &[
        ("ts", "time"),
        ("uid", "string"),
        ("id.orig_h", "addr"),
        ("id.orig_p", "port"),
        ("id.resp_h", "addr"),
        ("id.resp_p", "port"),
        ("version", "count"),
        ("mode", "count"),
        ("req_code", "count"),
        ("sequence", "count"),
        ("implementation", "count"),
        ("auth_bit", "bool"),
        ("err", "count"),
        ("data", "string"),
    ],
};

/// Zeek's `NTP::ports`: the analyzer is attached to UDP connections to this port.
const PORT: u16 = 123;

/// Zeek's `DPD::ignore_violations_after`.
const IGNORE_VIOLATIONS_AFTER: u64 = 10 * 1024;

/// Seconds from the NTP epoch (1900) to the Unix epoch.
const EPOCH_OFFSET: f64 = -2_208_988_800.0;

/// Which of the three logs an instance writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Standard,
    Control,
    Private,
}

/// One of the NTP logs.
#[derive(Debug)]
pub(super) struct Ntp {
    kind: Kind,
    /// The open connections on the NTP port that no violation has stopped.
    conns: ByConn<Box<Conn>>,
    rows: Vec<(u64, Row)>,
}

impl Ntp {
    pub(super) fn standard() -> Self {
        Self::new(Kind::Standard)
    }

    pub(super) fn control() -> Self {
        Self::new(Kind::Control)
    }

    pub(super) fn private() -> Self {
        Self::new(Kind::Private)
    }

    fn new(kind: Kind) -> Self {
        Ntp {
            kind,
            conns: ByConn::default(),
            rows: Vec::new(),
        }
    }
}

#[derive(Debug, Default)]
struct Conn {
    /// Payload bytes of both sides (for `DPD::ignore_violations_after`).
    bytes: u64,
    /// A message was decoded: `ntp` is in the connection's `service`.
    confirmed: bool,
    /// Zeek's NTP analyzer has turned the connection around (an odd number of times) relative
    /// to the connection table.
    swapped: bool,
    /// Each side's parser (indexed by "sent by the originator" as Zeek sees it) turns the
    /// connection around at most once.
    flipped: [bool; 2],
    /// The last message of this log's kind (`c$ntp`, `c$ntp_control`, ...): its time and the
    /// cells after the endpoints. Every later message writes it again with its original time.
    last: Option<(u64, Vec<String>)>,
}

/// A message's fields for the three logs.
struct Msg {
    version: u8,
    mode: u8,
    body: Body,
}

enum Body {
    Standard(Standard),
    Control(Control),
    Private(Private),
    Other,
}

struct Standard {
    stratum: u8,
    poll: i8,
    precision: i8,
    root_delay: f64,
    root_disp: f64,
    ref_id: [u8; 4],
    ref_time: f64,
    org_time: f64,
    rec_time: f64,
    xmt_time: f64,
    num_exts: usize,
}

struct Control {
    op_code: u8,
    resp: bool,
    err: bool,
    more: bool,
    sequence: u16,
    status: u16,
    association_id: u16,
    data: Vec<u8>,
    mac: Option<(u32, Vec<u8>)>,
}

struct Private {
    req_code: u8,
    auth: bool,
    sequence: u8,
    implementation: u8,
    err: u8,
    data: Vec<u8>,
}

impl Analyzer for Ntp {
    fn spec(&self) -> &'static LogSpec {
        match self.kind {
            Kind::Standard => &SPEC,
            Kind::Control => &CONTROL_SPEC,
            Kind::Private => &PRIVATE_SPEC,
        }
    }

    fn packet(&mut self, ctx: &Ctx<'_>) {
        let seen = ctx.conn;
        let Transport::Udp { payload, .. } = ctx.packet.transport else {
            return;
        };
        if seen.new && seen.proto == Proto::Udp && seen.resp.1 == PORT {
            self.conns.insert(seen.index, Box::default());
        }
        let Some(conn) = self.conns.get_mut(&seen.index) else {
            return;
        };
        conn.bytes += payload;
        let Some(msg) = parse(ctx.payload()) else {
            // A protocol violation: Zeek's DPD stops the analyzer and withdraws the service,
            // unless the connection has already carried more than 10 KiB.
            if conn.bytes <= IGNORE_VIOLATIONS_AFTER {
                self.conns.remove(&seen.index);
            }
            return;
        };
        conn.confirmed = true;
        // Observed (and in Zeek's parser): a server message from the originator, or a client
        // message from the responder, turns the connection around, once per side. The
        // connection table does not follow this yet (#FLIP), so the rows carry Zeek's roles.
        let from_orig = (ctx.addrs().0 == seen.orig.0 && sport(ctx) == seen.orig.1) != conn.swapped;
        let side = usize::from(from_orig);
        if ((msg.mode == 4 && from_orig) || (msg.mode == 3 && !from_orig))
            && !conn.flipped.get(side).copied().unwrap_or(true)
        {
            if let Some(f) = conn.flipped.get_mut(side) {
                *f = true;
            }
            conn.swapped = !conn.swapped;
        }
        let (orig, resp) = if conn.swapped {
            (seen.resp, seen.orig)
        } else {
            (seen.orig, seen.resp)
        };
        let ts = ctx.ts();
        let after_id = |r: Vec<String>| -> Vec<String> {
            let mut row = vec![msg.version.to_string(), msg.mode.to_string()];
            row.extend(r);
            row
        };
        let new = match (&msg.body, self.kind) {
            (Body::Standard(s), Kind::Standard) => Some(after_id(standard_cells(s))),
            (Body::Control(c), Kind::Control) => Some(after_id(control_cells(c))),
            (Body::Private(p), Kind::Private) => Some(after_id(private_cells(p))),
            _ => None,
        };
        if let Some(cells) = new {
            conn.last = Some((ts, cells));
        }
        // The kept record shares the connection's endpoints, so a row written again after the
        // connection was turned around shows the new roles.
        if let Some((at, cells)) = &conn.last {
            let mut row = vec![
                seconds(*at),
                seen.uid.to_string(),
                orig.0.to_string(),
                orig.1.to_string(),
                resp.0.to_string(),
                resp.1.to_string(),
            ];
            row.extend(cells.iter().cloned());
            self.rows.push((*at, row.into()));
        }
    }

    fn ended(&mut self, conn: u64, _clock: Clock) -> Option<&'static str> {
        let service = self.service(conn);
        self.conns.remove(&conn);
        service
    }

    fn finish(&mut self) -> Vec<Row> {
        let mut rows = std::mem::take(&mut self.rows);
        // Zeek writes rows as messages arrive; a stable sort keeps that order for equal times.
        rows.sort_by_key(|(ts, _)| *ts);
        rows.into_iter().map(|(_, row)| row).collect()
    }

    fn service(&self, conn: u64) -> Option<&'static str> {
        (self.kind == Kind::Standard && self.conns.get(&conn)?.confirmed).then_some("ntp")
    }

    fn decides_service(&self) -> Option<&'static str> {
        (self.kind == Kind::Standard).then_some("ntp")
    }
}

fn sport(ctx: &Ctx<'_>) -> u16 {
    match ctx.packet.transport {
        Transport::Udp { sport, .. } | Transport::Tcp { sport, .. } => sport,
        _ => 0,
    }
}

fn standard_cells(s: &Standard) -> Vec<String> {
    let ref_id = match s.stratum {
        // Stratum 0: a kiss code; stratum 1: the name of the reference clock.
        0 | 1 => string(&s.ref_id, false),
        // Above: an IPv4 address (or the start of an MD5 hash of an IPv6 one).
        _ => Ipv4Addr::from(s.ref_id).to_string(),
    };
    vec![
        s.stratum.to_string(),
        double(2f64.powi(i32::from(s.poll))),
        double(2f64.powi(i32::from(s.precision))),
        double(s.root_delay),
        double(s.root_disp),
        ref_id,
        double(s.ref_time),
        double(s.org_time),
        double(s.rec_time),
        double(s.xmt_time),
        s.num_exts.to_string(),
    ]
}

fn control_cells(c: &Control) -> Vec<String> {
    vec![
        c.op_code.to_string(),
        c.sequence.to_string(),
        c.status.to_string(),
        c.association_id.to_string(),
        flag(c.resp),
        flag(c.err),
        flag(c.more),
        opt_string((!c.data.is_empty()).then_some(c.data.as_slice())),
        c.mac
            .as_ref()
            .map_or_else(|| UNSET.to_string(), |(k, _)| k.to_string()),
        opt_string(c.mac.as_ref().map(|(_, sum)| sum.as_slice())),
    ]
}

fn private_cells(p: &Private) -> Vec<String> {
    vec![
        p.req_code.to_string(),
        p.sequence.to_string(),
        p.implementation.to_string(),
        flag(p.auth),
        p.err.to_string(),
        opt_string((!p.data.is_empty()).then_some(p.data.as_slice())),
    ]
}

/// Reads big-endian numbers from a datagram; `None` past its end (Zeek's parser then rejects the
/// datagram).
struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let out = self.data.get(self.at..end)?;
        self.at = end;
        Some(out)
    }

    fn u8(&mut self) -> Option<u8> {
        self.bytes(1).and_then(|b| b.first().copied())
    }

    fn u16(&mut self) -> Option<u16> {
        let b = self.bytes(2)?;
        Some(u16::from_be_bytes([*b.first()?, *b.get(1)?]))
    }

    fn u32(&mut self) -> Option<u32> {
        let b = self.bytes(4)?;
        Some(u32::from_be_bytes(b.try_into().ok()?))
    }

    fn left(&self) -> usize {
        self.data.len().saturating_sub(self.at)
    }

    /// An NTP short format value (RFC 5905: 16 bits of seconds, 16 of fraction). Observed with
    /// Zeek: both halves are read as signed numbers.
    fn short(&mut self) -> Option<f64> {
        #[allow(clippy::cast_possible_wrap)]
        let (s, f) = (self.u16()? as i16, self.u16()? as i16);
        Some(f64::from(s) + f64::from(f) * 2f64.powi(-16))
    }

    /// An NTP timestamp as Unix time; the all-zero timestamp is time 0.
    fn timestamp(&mut self) -> Option<f64> {
        let (s, f) = (self.u32()?, self.u32()?);
        if s == 0 && f == 0 {
            return Some(0.0);
        }
        Some(EPOCH_OFFSET + f64::from(s) + f64::from(f) * 2f64.powi(-32))
    }
}

/// Decodes one datagram as Zeek's NTP parser does; `None` when it rejects it.
fn parse(data: &[u8]) -> Option<Msg> {
    let mut r = Reader { data, at: 0 };
    let first = r.u8()?;
    let version = (first >> 3) & 7;
    let mode = first & 7;
    let body = match mode {
        1..=5 => Body::Standard(standard(&mut r)?),
        6 => Body::Control(control(&mut r)?),
        7 => Body::Private(private(&mut r)?),
        _ => Body::Other,
    };
    Some(Msg {
        version,
        mode,
        body,
    })
}

#[allow(clippy::similar_names)] // the names of RFC 5905
fn standard(r: &mut Reader<'_>) -> Option<Standard> {
    let stratum = r.u8()?;
    #[allow(clippy::cast_possible_wrap)]
    let (poll, precision) = (r.u8()? as i8, r.u8()? as i8);
    let root_delay = r.short()?;
    let root_disp = r.short()?;
    let ref_id: [u8; 4] = r.bytes(4)?.try_into().ok()?;
    let ref_time = r.timestamp()?;
    let org_time = r.timestamp()?;
    let rec_time = r.timestamp()?;
    let xmt_time = r.timestamp()?;
    // Observed: extension fields are looked for when more than 24 bytes follow the header (24 is
    // the longest MAC). Zeek then reads fields while data is left, and stops after a field that
    // started with 24 bytes or fewer left; a field it cannot read rejects the datagram. A MAC of
    // 20 or 24 bytes may follow; anything else after the fields is ignored.
    let mut num_exts = 0;
    if r.left() > 24 {
        while r.left() > 0 {
            let started_with = r.left();
            extension(r)?;
            num_exts += 1;
            if started_with <= 24 {
                break;
            }
        }
    }
    Some(Standard {
        stratum,
        poll,
        precision,
        root_delay,
        root_disp,
        ref_id,
        ref_time,
        org_time,
        rec_time,
        xmt_time,
        num_exts,
    })
}

/// One RFC 5906 extension field as Zeek reads it (observed): type, length, association id,
/// timestamp, filestamp, value length and value, signature length and signature, then padding up
/// to the stated length. A length below 22, or a value longer than the length minus 22, rejects
/// the datagram; a signature that runs past the stated length is read whole.
fn extension(r: &mut Reader<'_>) -> Option<()> {
    let start = r.at;
    r.u16()?;
    let len = usize::from(r.u16()?);
    r.bytes(10)?;
    let value_len = usize::try_from(r.u32()?).ok()?;
    if len < 22 || value_len > len - 22 {
        return None;
    }
    r.bytes(value_len)?;
    let sig_len = usize::try_from(r.u32()?).ok()?;
    r.bytes(sig_len)?;
    let used = r.at - start;
    r.bytes(len.saturating_sub(used))?;
    Some(())
}

fn control(r: &mut Reader<'_>) -> Option<Control> {
    let second = r.u8()?;
    let sequence = r.u16()?;
    let status = r.u16()?;
    let association_id = r.u16()?;
    r.u16()?;
    let count = r.u16()?;
    let data = r.bytes(usize::from(count))?.to_vec();
    // Observed: a MAC (key id and an 8-byte checksum) is read when exactly 12 bytes follow.
    let mac = if r.left() == 12 {
        let key = r.u32()?;
        Some((key, r.bytes(8)?.to_vec()))
    } else {
        None
    };
    Some(Control {
        op_code: second & 0x1f,
        resp: second & 0x80 != 0,
        err: second & 0x40 != 0,
        more: second & 0x20 != 0,
        sequence,
        status,
        association_id,
        data,
        mac,
    })
}

fn private(r: &mut Reader<'_>) -> Option<Private> {
    let second = r.u8()?;
    let implementation = r.u8()?;
    let req_code = r.u8()?;
    let err_len = r.u16()?;
    let data = r.bytes(usize::from(err_len & 0x0fff))?.to_vec();
    let auth = second & 0x80 != 0;
    if auth {
        // A MAC: key id and a 16-byte digest.
        r.bytes(20)?;
    }
    Some(Private {
        req_code,
        auth,
        sequence: second & 0x7f,
        implementation,
        #[allow(clippy::cast_possible_truncation)]
        err: (err_len >> 12) as u8,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn std_msg(tail: &[u8]) -> Vec<u8> {
        let mut m = vec![0x23, 2, 6, 0xec];
        m.extend_from_slice(&[0; 44]);
        m.extend_from_slice(tail);
        m
    }

    fn ext(len: u16, value: &[u8], sig: &[u8]) -> Vec<u8> {
        let mut e = vec![1, 2];
        e.extend_from_slice(&len.to_be_bytes());
        e.extend_from_slice(&[0; 10]);
        e.extend_from_slice(&u32::try_from(value.len()).unwrap().to_be_bytes());
        e.extend_from_slice(value);
        e.extend_from_slice(&u32::try_from(sig.len()).unwrap().to_be_bytes());
        e.extend_from_slice(sig);
        while e.len() < usize::from(len) {
            e.push(0);
        }
        e
    }

    fn exts(tail: &[u8]) -> Option<usize> {
        match parse(&std_msg(tail))?.body {
            Body::Standard(s) => Some(s.num_exts),
            _ => None,
        }
    }

    #[test]
    fn extension_fields_like_zeek() {
        let e28 = ext(28, b"abcd", b"");
        assert_eq!(exts(&[]), Some(0));
        assert_eq!(exts(&[1; 24]), Some(0));
        assert_eq!(exts(&e28), Some(1));
        assert_eq!(exts(&[e28.clone(), e28.clone()].concat()), Some(2));
        // A MAC after a field is read as another field, which fails.
        assert_eq!(exts(&[e28.clone(), vec![0; 20]].concat()), None);
        assert_eq!(exts(&[1; 25]), None);
        // A field that starts with 24 bytes or fewer left is the last one.
        assert_eq!(
            exts(&[e28.clone(), ext(24, b"", b""), e28.clone()].concat()),
            Some(3)
        );
        assert_eq!(exts(&[e28, ext(24, b"", b"")].concat()), Some(2));
        // A signature longer than the stated length is read whole.
        let mut long = ext(24, b"", b"12345678");
        long.extend(ext(28, b"abcd", b""));
        assert_eq!(exts(&long), Some(2));
    }

    #[test]
    fn short_datagrams_are_rejected() {
        assert!(parse(&[]).is_none());
        assert!(parse(&std_msg(&[])[..47]).is_none());
        assert!(matches!(parse(&[0x20]).map(|m| m.body), Some(Body::Other)));
        assert!(parse(&[0x26, 0, 0, 1]).is_none());
    }
}
