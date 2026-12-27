//! The interface between the connection table and the protocol logs (`dns.log`, `http.log`, ...).
//!
//! Every frame is dissected once and counted by the connection table; then each analyzer sees the
//! packet with its connection. An analyzer keeps its own state and, at the end, gives the rows of
//! its log. Adding a log means adding a file under `src/analyzers/` and one line in
//! [`crate::analyzers::all`], so work on different logs does not touch the same code.
use crate::Output;
use crate::conn::Seen;
use crate::packet::{Packet, TCP_RST, Transport};
use crate::writer::{LogSpec, Row};
use oxishark_core::{Fields, Frame};
use std::cell::Cell;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::net::IpAddr;

/// The time as Zeek's timers see it: a timer that is due runs at the next packet, whichever
/// connection it belongs to, and takes that packet's time for the present.
#[derive(Debug, Clone, Copy, Default)]
pub struct Clock {
    /// The time of the packet being read.
    pub(crate) now: u64,
    /// The time of the packet before it in the capture.
    pub(crate) before: u64,
    /// Only timers due by then have run: `now`, or earlier for a connection that a timer ended.
    pub(crate) due: u64,
}

/// One packet as an analyzer sees it.
pub struct Ctx<'a> {
    /// The frame (its bytes, number and capture time).
    pub frame: &'a Frame<'a>,
    /// What oxishark dissected in the frame (the field names of `oxishark -T fields -e`): the fields
    /// that the logs read (`packet::FIELDS`), for speed. A new one has to be added there.
    pub fields: &'a Fields,
    /// The connection the packet belongs to.
    pub conn: &'a Seen,
    pub(crate) packet: &'a Packet,
    pub(crate) clock: Clock,
    /// The caller drains completed rows after each packet.
    pub(crate) streaming: bool,
    /// Set by an analyzer that has just recognised SSH or FTP: Zeek lets such a connection be
    /// quiet for an hour before it takes the next packet for a new one.
    pub(crate) keep: Cell<bool>,
}

impl Ctx<'_> {
    /// Capture time in nanoseconds since the Unix epoch, cut to microseconds as Zeek reads it. Like
    /// Zeek's clock it never goes back: for a packet older than one before it, the time of that one.
    #[must_use]
    pub fn ts(&self) -> u64 {
        self.clock.now
    }

    /// Sender and receiver addresses.
    #[must_use]
    pub fn addrs(&self) -> (IpAddr, IpAddr) {
        (self.packet.src, self.packet.dst)
    }

    /// The transport payload in the captured bytes (TCP or UDP data, the ICMP body after its
    /// 8-byte header); shorter than announced when the frame was cut by the snap length. A TCP
    /// segment cut like that has none: Zeek does not read it, its data becomes a hole. Nor does it
    /// read what a reset carries.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        let reset =
            matches!(self.packet.transport, Transport::Tcp { flags, .. } if flags & TCP_RST != 0);
        if reset || self.cut() {
            return &[];
        }
        self.packet.payload_bytes(self.frame.data)
    }

    /// A TCP segment of which not all data was captured.
    fn cut(&self) -> bool {
        matches!(
            self.packet.transport,
            Transport::Tcp {
                captured: false,
                ..
            }
        )
    }

    /// TCP flags and sequence number of the packet, if it is TCP. The FIN of a segment that was cut
    /// by the snap length is left out, as its place is after the data (see [`Ctx::payload`]).
    #[must_use]
    pub fn tcp(&self) -> Option<(u16, u32)> {
        match self.packet.transport {
            Transport::Tcp { flags, seq, .. } if self.cut() => Some((flags & !0x01, seq)),
            Transport::Tcp { flags, seq, .. } => Some((flags, seq)),
            _ => None,
        }
    }

    /// The acknowledgement number of the packet, if it is TCP and has the ACK flag.
    #[must_use]
    pub fn ack(&self) -> Option<u32> {
        match self.packet.transport {
            Transport::Tcp { flags, ack, .. } if flags & 0x10 != 0 => Some(ack),
            _ => None,
        }
    }

    /// The first value of a dissected field.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        debug_assert!(
            crate::packet::FIELDS.contains(&name),
            "{name} is not in FIELDS"
        );
        self.fields
            .0
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// A protocol log fed packet by packet.
pub trait Analyzer {
    /// The log's name and columns.
    fn spec(&self) -> &'static LogSpec;
    /// Sees one packet.
    fn packet(&mut self, ctx: &Ctx<'_>);
    /// Connection number `conn` has ended (`clock.due` says when): no packet of it will follow. The analyzer turns what it
    /// kept about it into rows, drops the rest, and gives the service it recognised (what
    /// [`Analyzer::service`] would say). Every connection ends before [`Analyzer::finish`].
    fn ended(&mut self, conn: u64, clock: Clock) -> Option<&'static str>;
    /// Ends the capture: the rows of the log, cells in the order of [`LogSpec::fields`], sorted as
    /// the log should be written.
    fn finish(&mut self) -> Vec<Row>;
    /// Takes the rows that will not change any more, while the capture goes on: called after each
    /// packet and each end of a connection by [`crate::Stream`], as are [`Analyzer::finish_others`]
    /// and [`Analyzer::finish_files`]. An analyzer whose [`Analyzer::finish`] completes rows has to
    /// tell the two apart.
    fn finished(&mut self) -> Vec<Row> {
        self.finish()
    }
    /// Further logs this analyzer writes from the same state (`x509.log` beside `ssl.log`), in the
    /// order of [`Analyzer::finish_others`].
    fn other_specs(&self) -> Vec<&'static LogSpec> {
        Vec::new()
    }
    /// The rows of the logs of [`Analyzer::other_specs`], called after [`Analyzer::finish`].
    fn finish_others(&mut self) -> Vec<Output> {
        Vec::new()
    }
    /// The rows of `files.log` for the files this analyzer saw, with their times, called after
    /// [`Analyzer::finish`]. The rows of all analyzers make one log.
    fn finish_files(&mut self) -> Vec<(u64, Row)> {
        Vec::new()
    }
    /// An application protocol that this analyzer has recognised so far in an open connection,
    /// for the `service` column of `conn.log` (Zeek's names: `dns`, `http`, `ssl`, ...).
    fn service(&self, conn: u64) -> Option<&'static str>;
    /// A service that only this analyzer decides: `conn.log` then names it exactly for the
    /// connections where [`Analyzer::service`] does, instead of where oxishark's dissection saw
    /// the protocol.
    fn decides_service(&self) -> Option<&'static str> {
        None
    }
}

/// State by connection number ([`Seen::index`]).
pub(crate) type ByConn<T> = HashMap<u64, T, BuildHasherDefault<IndexHasher>>;

/// Hashes connection numbers: they count up from one, so nobody can choose them to collide, and
/// a multiplication spreads them well enough.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct IndexHasher(u64);

impl Hasher for IndexHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.write_u64(u64::from(*b));
        }
    }

    fn write_u64(&mut self, n: u64) {
        self.0 = (self.0 ^ n).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}
