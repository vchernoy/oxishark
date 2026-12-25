//! `dhcp.log`: one row per DHCP transaction (messages with the same transaction id close together
//! in time), as Zeek writes it.
//!
//! The columns and how messages are joined into a row follow Zeek's DHCP script
//! (`base/protocols/dhcp/main.zeek`: the record `DHCP::Info`, the event `DHCP::aggregate_msgs`
//! and the expiration of its `join_data` table) and the documented types `DHCP::Msg` and
//! `DHCP::Options`. Where Zeek's documentation is silent (which messages its parser rejects, how
//! options of the wrong length are read, how hardware addresses are written, when a table entry is
//! looked at), Zeek 9.0.2's output on `tools/corpus/gen_zeek_dhcp.py`'s captures was observed
//! first and Zeek's parser (`src/analyzer/protocol/dhcp/*.pac`), `fmt_mac` and the table expiry
//! were read; the behaviour is reimplemented, not copied (see `docs/oxiwatch.md`).
use super::text::{double, opt_string, string};
use crate::analyzer::{Analyzer, ByConn, Clock, Ctx};
use crate::conn::{Proto, Uid};
use crate::log::{interval, seconds};
use crate::packet::Transport;
use crate::writer::{LogSpec, Row, UNSET};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};

/// Zeek 9's default `dhcp.log` columns.
static SPEC: LogSpec = LogSpec {
    path: "dhcp",
    fields: &[
        ("ts", "time"),
        ("uids", "set[string]"),
        ("client_addr", "addr"),
        ("server_addr", "addr"),
        ("mac", "string"),
        ("host_name", "string"),
        ("client_fqdn", "string"),
        ("domain", "string"),
        ("requested_addr", "addr"),
        ("assigned_addr", "addr"),
        ("lease_time", "interval"),
        ("client_message", "string"),
        ("server_message", "string"),
        ("msg_types", "vector[string]"),
        ("duration", "interval"),
    ],
};

/// Zeek's `DHCP::server_ports` and `DHCP::client_ports`: the analyzer is attached to UDP
/// connections whose responder port is one of these.
const PORTS: [u16; 3] = [67, 68, 4011];
const CLIENT_PORT: u16 = 68;
const SERVER_PORT: u16 = 67;

/// Zeek's `DPD::ignore_violations_after`.
const IGNORE_VIOLATIONS_AFTER: u64 = 10 * 1024;

/// The magic cookie that starts the options (RFC 2131), and where Zeek's `dhcp_cookie`
/// signature looks for it on other ports.
const COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
const COOKIE_AT: usize = 236;
/// Zeek's `dpd_buffer_size` and `dpd_max_packets` (with `dpd_match_only_beginning`, matching
/// stops once either is passed).
const DPD_BUFFER_SIZE: usize = 1024;
const DPD_MAX_PACKETS: usize = 100;

const SECOND: u64 = 1_000_000_000;
/// Zeek's `table_expire_interval`: how often the table of transactions is looked at.
const SWEEP: u64 = 10 * SECOND;
/// `join_data`'s `&create_expire`: a transaction is first looked at this long after it started.
const CREATE_EXPIRE: u64 = 10 * SECOND;
/// The expiry function writes a transaction quiet for longer than this ...
const QUIET: u64 = 5 * SECOND;
/// ... or older than `DHCP::max_txid_watch_time`; otherwise it looks again this much later.
const MAX_WATCH: u64 = 30 * SECOND;
const AGAIN: u64 = 5 * SECOND;
/// `DHCP::max_uids_per_log_entry` and `DHCP::max_msg_types_per_log_entry`.
const MAX_UIDS: usize = 10;
const MAX_MSG_TYPES: usize = 50;

/// Zeek's `DHCP::message_types`.
const MESSAGE_TYPES: [&str; 18] = [
    "DISCOVER",
    "OFFER",
    "REQUEST",
    "DECLINE",
    "ACK",
    "NAK",
    "RELEASE",
    "INFORM",
    "FORCERENEW",
    "LEASEQUERY",
    "LEASEUNASSIGNED",
    "LEASEUNKNOWN",
    "LEASEACTIVE",
    "BULKLEASEQUERY",
    "LEASEQUERYDONE",
    "ACTIVELEASEQUERY",
    "LEASEQUERYSTATUS",
    "TLS",
];

/// `dhcp.log`.
#[derive(Debug, Default)]
pub(super) struct Dhcp {
    /// The open UDP connections that carry DHCP or still may.
    conns: ByConn<Box<Conn>>,
    /// Transactions not yet written (`join_data`), in the order they started.
    join: BTreeMap<u64, Info>,
    /// Their numbers in `join`, by transaction id.
    numbers: HashMap<u32, u64>,
    /// Transactions started so far.
    started: u64,
    rows: Vec<(u64, Row)>,
    /// When the table is next looked at (the first packet starts the clock).
    next_sweep: Option<u64>,
}

#[derive(Debug, Default)]
struct Conn {
    attached: bool,
    /// A message was decoded: `dhcp` is in the connection's `service`.
    confirmed: bool,
    bytes: u64,
    /// Zeek's relay agent sub-option parser sums sub-option lengths per direction and never
    /// starts again from zero (observed with several relayed messages on one connection).
    relay_sums: [u8; 2],
    /// Dynamic protocol detection: the packets buffered so far (direction, payload), their
    /// size, whether the signature has matched in each direction, and whether buffering and
    /// matching have stopped.
    buffer: Buffer,
    fired: [bool; 2],
    skipping: bool,
}

/// The first packets of a connection, in one allocation (every UDP connection has them).
#[derive(Debug, Default)]
struct Buffer {
    /// Each packet: 1 if the originator sent it, its length (4 bytes, big-endian), its payload.
    data: Vec<u8>,
    packets: usize,
}

impl Buffer {
    const HEAD: usize = 5;

    fn push(&mut self, is_orig: bool, payload: &[u8]) {
        let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        self.data.reserve_exact(Self::HEAD + payload.len());
        self.data.push(u8::from(is_orig));
        self.data.extend_from_slice(&len.to_be_bytes());
        self.data.extend_from_slice(payload);
        self.packets += 1;
    }

    /// More was buffered than Zeek keeps.
    fn full(&self) -> bool {
        self.packets > DPD_MAX_PACKETS
            || self.data.len() - self.packets * Self::HEAD > DPD_BUFFER_SIZE
    }

    fn packets(&self) -> impl Iterator<Item = (bool, &[u8])> {
        let mut rest = self.data.as_slice();
        std::iter::from_fn(move || {
            let (head, tail) = rest.split_first_chunk::<{ Self::HEAD }>()?;
            let [orig, a, b, c, d] = *head;
            let len = usize::try_from(u32::from_be_bytes([a, b, c, d])).ok()?;
            let (payload, after) = tail.split_at_checked(len)?;
            rest = after;
            Some((orig == 1, payload))
        })
    }
}

impl Conn {
    /// Nothing that follows on the connection can matter: the analyzer does not run and the
    /// signature can no longer attach it.
    fn over(&self) -> bool {
        !self.attached && (self.skipping || self.fired == [true, true])
    }

    fn relay_sum(&mut self, is_orig: bool) -> &mut u8 {
        let [orig, resp] = &mut self.relay_sums;
        if is_orig { orig } else { resp }
    }
}

/// One row being filled (Zeek's `DHCP::Info`).
#[derive(Debug, Clone, Default)]
struct Info {
    xid: u32,
    ts: u64,
    last: u64,
    /// When the expiry may next look at this transaction (it does when the clock is past it).
    eligible: u64,
    uids: Vec<Uid>,
    client_addr: Option<IpAddr>,
    server_addr: Option<IpAddr>,
    mac: Option<Vec<u8>>,
    client_chaddr: Option<Vec<u8>>,
    host_name: Option<Vec<u8>>,
    client_fqdn: Option<Vec<u8>>,
    domain: Option<Vec<u8>>,
    requested_addr: Option<Ipv4Addr>,
    assigned_addr: Option<Ipv4Addr>,
    lease_time: Option<u32>,
    client_message: Option<Vec<u8>>,
    server_message: Option<Vec<u8>>,
    msg_types: Vec<String>,
}

/// What a message gives the script (`DHCP::Msg` and the `DHCP::Options` used by `dhcp.log`).
#[derive(Debug, Default)]
struct Msg {
    xid: u32,
    m_type: u8,
    /// The address handed out (0 for none).
    yiaddr: u32,
    chaddr: Vec<u8>,
    host_name: Option<Vec<u8>>,
    domain_name: Option<Vec<u8>>,
    addr_request: Option<Ipv4Addr>,
    lease: Option<u32>,
    message: Option<Vec<u8>>,
    /// Option 61: hardware type and the address as Zeek formats it.
    client_id: Option<(u8, Vec<u8>)>,
    client_fqdn: Option<Vec<u8>>,
}

impl Analyzer for Dhcp {
    fn spec(&self) -> &'static LogSpec {
        &SPEC
    }

    fn packet(&mut self, ctx: &Ctx<'_>) {
        let ts = ctx.ts();
        self.clock(ts);
        let seen = ctx.conn;
        let Transport::Udp { sport, payload, .. } = ctx.packet.transport else {
            return;
        };
        if seen.new {
            let conn = Conn {
                attached: seen.proto == Proto::Udp && PORTS.contains(&seen.resp.1),
                ..Conn::default()
            };
            self.conns.insert(seen.index, Box::new(conn));
        }
        let Some(conn) = self.conns.get_mut(&seen.index) else {
            return;
        };
        conn.bytes += payload;
        let data = ctx.payload();
        let is_orig = ctx.addrs().0 == seen.orig.0 && sport == seen.orig.1;
        let mut violated = false;
        let mut msgs = Vec::new();
        if conn.attached {
            match parse(data, conn.relay_sum(is_orig)) {
                Some(m) => msgs.push((is_orig, m)),
                None => violated = true,
            }
        }
        // Zeek's dynamic protocol detection buffers the first packets of every UDP connection
        // and matches its `dhcp_cookie` signature on each (observed: any byte, a line feed too,
        // may come before the cookie). A match attaches the analyzer if the connection has none
        // (another port, or the analyzer was stopped by a violation) and replays the buffered
        // packets to it, the current one last, all at the current time.
        if !conn.skipping {
            let mut skip = false;
            if !data.is_empty() {
                conn.buffer.push(is_orig, data);
                skip = conn.buffer.full();
            }
            let dir = usize::from(!is_orig);
            let fired = conn.fired.get(dir).copied().unwrap_or(true);
            if !fired && data.get(COOKIE_AT..COOKIE_AT + 4) == Some(&COOKIE[..]) {
                if let Some(f) = conn.fired.get_mut(dir) {
                    *f = true;
                }
                if !conn.attached {
                    conn.attached = true;
                    conn.relay_sums = [0, 0];
                    let buffer = std::mem::take(&mut conn.buffer);
                    for (o, d) in buffer.packets() {
                        match parse(d, conn.relay_sum(o)) {
                            Some(m) => msgs.push((o, m)),
                            None => violated = true,
                        }
                    }
                    conn.buffer = buffer;
                }
            }
            if skip {
                conn.skipping = true;
                conn.buffer = Buffer::default();
            }
        }
        // "no DHCP message type option" is a violation, but the message is still logged.
        violated |= msgs.iter().any(|(_, m)| m.m_type == 0);
        if violated && conn.bytes <= IGNORE_VIOLATIONS_AFTER {
            // DPD stops the analyzer and withdraws the service (also one confirmed by a message
            // of this packet: the confirmation is handled before the failure).
            conn.attached = false;
            conn.confirmed = false;
        } else if !msgs.is_empty() {
            conn.confirmed = true;
        }
        if conn.over() {
            self.conns.remove(&seen.index);
        }
        for (o, m) in msgs {
            self.aggregate(ts, ctx, o, &m);
        }
    }

    fn ended(&mut self, conn: u64, _clock: Clock) -> Option<&'static str> {
        self.conns.remove(&conn)?.confirmed.then_some("dhcp")
    }

    fn finish(&mut self) -> Vec<Row> {
        // Zeek writes what is left when it terminates.
        for info in std::mem::take(&mut self.join).into_values() {
            self.write(&info, true);
        }
        self.finished()
    }

    fn finished(&mut self) -> Vec<Row> {
        let mut rows = std::mem::take(&mut self.rows);
        rows.sort_by_key(|(ts, _)| *ts);
        rows.into_iter().map(|(_, row)| row).collect()
    }

    fn service(&self, conn: u64) -> Option<&'static str> {
        self.conns.get(&conn)?.confirmed.then_some("dhcp")
    }

    fn decides_service(&self) -> Option<&'static str> {
        Some("dhcp")
    }
}

impl Dhcp {
    /// Zeek's table expiry runs from a timer: when a packet moves the clock past it, entries
    /// whose time has come are offered to the expiry function, then the timer is set again
    /// relative to that packet.
    fn clock(&mut self, now: u64) {
        let Some(at) = self.next_sweep else {
            self.next_sweep = Some(now.saturating_add(SWEEP));
            return;
        };
        if now < at {
            return;
        }
        self.next_sweep = Some(now.saturating_add(SWEEP));
        let mut keep = BTreeMap::new();
        for (number, mut info) in std::mem::take(&mut self.join) {
            if now <= info.eligible {
                keep.insert(number, info);
            } else if now.saturating_sub(info.last) > QUIET
                || now.saturating_sub(info.ts) > MAX_WATCH
            {
                self.numbers.remove(&info.xid);
                self.write(&info, true);
            } else {
                info.eligible = now.saturating_add(AGAIN);
                keep.insert(number, info);
            }
        }
        self.join = keep;
    }

    /// `DHCP::aggregate_msgs`.
    fn aggregate(&mut self, ts: u64, ctx: &Ctx<'_>, is_orig: bool, msg: &Msg) {
        let seen = ctx.conn;
        let number = *self.numbers.entry(msg.xid).or_insert_with(|| {
            self.started += 1;
            self.started
        });
        let info = self.join.entry(number).or_insert_with(|| Info {
            xid: msg.xid,
            ts,
            eligible: ts.saturating_add(CREATE_EXPIRE),
            uids: vec![seen.uid],
            ..Info::default()
        });
        info.last = ts;
        if !info.uids.contains(&seen.uid) {
            info.uids.push(seen.uid);
        }
        info.msg_types.push(message_type(msg.m_type));
        let (orig, resp) = (seen.orig, seen.resp);
        let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let is_client =
            is_orig && (orig.0 == any || orig.1 == CLIENT_PORT || resp.1 == SERVER_PORT);
        if let Some(m) = &msg.message {
            if is_client {
                info.client_message = Some(m.clone());
            } else {
                info.server_message = Some(m.clone());
            }
        }
        if is_client {
            if orig.0 != any && orig.0 != IpAddr::V4(Ipv4Addr::BROADCAST) {
                info.client_addr = Some(orig.0);
            }
            if let Some(h) = &msg.host_name {
                info.host_name = Some(h.clone());
            }
            if let Some(f) = &msg.client_fqdn {
                info.client_fqdn = Some(f.clone());
            }
            match &msg.client_id {
                Some((1, hw)) => info.mac = Some(hw.clone()),
                _ => info.client_chaddr = Some(msg.chaddr.clone()),
            }
            if let Some(a) = msg.addr_request {
                info.requested_addr = Some(a);
            }
        } else {
            if msg.yiaddr != 0 {
                info.server_addr = Some(if is_orig { orig.0 } else { resp.0 });
            }
            if !msg.chaddr.is_empty() && info.mac.is_none() {
                info.mac = Some(msg.chaddr.clone());
            }
            if msg.yiaddr != 0 {
                info.assigned_addr = Some(Ipv4Addr::from(msg.yiaddr));
            }
            if info.client_addr.is_none() {
                if let Some(a) = info.assigned_addr {
                    info.client_addr = Some(IpAddr::V4(a));
                }
            }
            if let Some(d) = &msg.domain_name {
                info.domain = Some(d.clone());
            }
            if let Some(l) = msg.lease {
                info.lease_time = Some(l);
            }
        }
        if info.uids.len() >= MAX_UIDS || info.msg_types.len() >= MAX_MSG_TYPES {
            // Written at once, without the hardware address fallback of the expiry path.
            self.numbers.remove(&msg.xid);
            if let Some(info) = self.join.remove(&number) {
                self.write(&info, false);
            }
        }
    }

    fn write(&mut self, info: &Info, chaddr_fallback: bool) {
        let mac = info.mac.as_ref().or(if chaddr_fallback {
            info.client_chaddr.as_ref()
        } else {
            None
        });
        let addr = |a: Option<IpAddr>| a.map_or_else(|| UNSET.to_string(), |a| a.to_string());
        let addr4 = |a: Option<Ipv4Addr>| a.map_or_else(|| UNSET.to_string(), |a| a.to_string());
        let mut uids: Vec<&str> = info.uids.iter().map(Uid::as_str).collect();
        uids.sort_unstable();
        let row = vec![
            seconds(info.ts),
            uids.join(","),
            addr(info.client_addr),
            addr(info.server_addr),
            opt_string(mac.map(Vec::as_slice)),
            opt_string(info.host_name.as_deref()),
            opt_string(info.client_fqdn.as_deref()),
            opt_string(info.domain.as_deref()),
            addr4(info.requested_addr),
            addr4(info.assigned_addr),
            info.lease_time
                .map_or_else(|| UNSET.to_string(), |l| double(f64::from(l))),
            opt_string(info.client_message.as_deref()),
            opt_string(info.server_message.as_deref()),
            if info.msg_types.is_empty() {
                crate::writer::EMPTY.to_string()
            } else {
                info.msg_types
                    .iter()
                    .map(|t| string(t.as_bytes(), true))
                    .collect::<Vec<_>>()
                    .join(",")
            },
            interval(info.ts, info.last),
        ];
        self.rows.push((info.ts, row.into()));
    }
}

fn message_type(t: u8) -> String {
    usize::from(t)
        .checked_sub(1)
        .and_then(|i| MESSAGE_TYPES.get(i))
        .map_or_else(|| format!("unknown-message-type-{t}"), |s| (*s).to_string())
}

/// A hardware address as Zeek's `fmt_mac` writes it: six bytes, or eight when the seventh or
/// eighth is not zero; nothing for other lengths below eight.
fn fmt_mac(b: &[u8]) -> Vec<u8> {
    let n = match b.len() {
        6 => 6,
        l if l < 8 => return Vec::new(),
        _ if b.get(6..8) == Some(&[0, 0][..]) => 6,
        _ => 8,
    };
    b.iter()
        .take(n)
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(":")
        .into_bytes()
}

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
        self.bytes(1)?.first().copied()
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.bytes(4)?.try_into().ok()?))
    }

    fn done(&self) -> bool {
        self.at >= self.data.len()
    }
}

/// Decodes a message as Zeek's DHCP parser does (observed, and read where the documentation is
/// silent); `None` when it rejects it. `relay_sum` is the direction's running sum of relay agent
/// sub-option lengths.
fn parse(data: &[u8], relay_sum: &mut u8) -> Option<Msg> {
    let mut r = Reader { data, at: 0 };
    r.bytes(4)?; // op, htype, hlen, hops: the hardware address is always read as 16 bytes
    let xid = r.u32()?;
    r.bytes(8)?; // secs, flags, ciaddr
    let yiaddr = r.u32()?;
    r.bytes(8)?; // siaddr, giaddr
    let chaddr = fmt_mac(r.bytes(16)?);
    r.bytes(64 + 128)?; // sname, file
    let cookie: [u8; 4] = r.bytes(4)?.try_into().ok()?;
    let mut msg = Msg {
        xid,
        yiaddr,
        chaddr,
        ..Msg::default()
    };
    let mut m_type = None;
    // Options up to the end option, or to the end of the data. Each option is read with the size
    // of its type whatever its length byte says (an address is always four bytes, a list of
    // addresses a multiple of four); an option cut by the end of the data rejects the message.
    while !r.done() {
        let code = r.u8()?;
        match code {
            0 => continue,
            255 => break,
            _ => {}
        }
        let len = r.u8()?;
        let n = usize::from(len);
        match code {
            53 => {
                let t = r.u8()?;
                m_type.get_or_insert(t);
            }
            1 | 2 | 28 | 58 | 59 => {
                r.bytes(4)?;
            }
            3 | 4 | 5 | 6 | 42 | 44 => {
                r.bytes(n / 4 * 4)?;
            }
            19 | 116 => {
                r.bytes(1)?;
            }
            57 => {
                r.bytes(2)?;
            }
            12 => msg.host_name = Some(r.bytes(n)?.to_vec()),
            15 => {
                let d = r.bytes(n)?;
                // Observed: cut after the last byte that is not zero; a value whose only
                // non-zero byte is the first one (or none) is empty.
                let last = d.iter().rposition(|&b| b != 0).unwrap_or(0);
                let keep = if last == 0 { 0 } else { last + 1 };
                msg.domain_name = Some(d.get(..keep).unwrap_or_default().to_vec());
            }
            50 => msg.addr_request = Some(Ipv4Addr::from(r.u32()?)),
            51 => msg.lease = Some(r.u32()?),
            54 => {
                r.u32()?;
            }
            56 => msg.message = Some(r.bytes(n)?.to_vec()),
            61 => {
                let hwtype = r.u8()?;
                let hw = r.bytes(n.checked_sub(1)?)?;
                let text = if hwtype == 0 {
                    hw.to_vec()
                } else {
                    fmt_mac(hw)
                };
                msg.client_id = Some((hwtype, text));
            }
            81 => {
                r.bytes(3)?;
                msg.client_fqdn = Some(r.bytes(n.checked_sub(3)?)?.to_vec());
            }
            82 => relay_agent(&mut r, len, relay_sum)?,
            _ => {
                r.bytes(n)?;
            }
        }
    }
    msg.m_type = m_type.unwrap_or(0);
    // A wrong cookie is checked after the options were read (observed: the message is dropped).
    (cookie == COOKIE).then_some(msg)
}

/// Option 82: sub-options until the direction's running sum of their sizes equals the option's
/// length (it may run past the option); the end of the data also ends it.
fn relay_agent(r: &mut Reader<'_>, len: u8, sum: &mut u8) -> Option<()> {
    while !r.done() {
        r.u8()?;
        let n = r.u8()?;
        r.bytes(usize::from(n))?;
        *sum = sum.wrapping_add(n.wrapping_add(2));
        if *sum == len {
            break;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_addresses_like_zeek() {
        assert_eq!(fmt_mac(&[1, 2, 3, 4, 5, 6]), b"01:02:03:04:05:06");
        assert_eq!(fmt_mac(&[1, 2, 3, 4, 5, 6, 0, 0, 9]), b"01:02:03:04:05:06");
        assert_eq!(
            fmt_mac(&[1, 2, 3, 4, 5, 6, 7, 0]),
            b"01:02:03:04:05:06:07:00"
        );
        assert_eq!(fmt_mac(&[1, 2]), b"");
        assert_eq!(fmt_mac(&[1, 2, 3, 4, 5, 6, 7]), b"");
    }

    #[test]
    fn message_type_names() {
        assert_eq!(message_type(1), "DISCOVER");
        assert_eq!(message_type(18), "TLS");
        assert_eq!(message_type(0), "unknown-message-type-0");
        assert_eq!(message_type(99), "unknown-message-type-99");
    }
}
