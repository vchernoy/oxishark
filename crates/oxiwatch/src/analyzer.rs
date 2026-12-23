//! The interface between the connection table and the protocol logs (`dns.log`, `http.log`, ...).
//!
//! Every frame is dissected once and counted by the connection table; then each analyzer sees the
//! packet with its connection. An analyzer keeps its own state and, at the end, gives the rows of
//! its log. Adding a log means adding a file under `src/analyzers/` and one line in
//! [`crate::analyzers::all`], so work on different logs does not touch the same code.
use crate::Output;
use crate::conn::Seen;
use crate::packet::{Packet, Transport};
use crate::writer::LogSpec;
use oxishark_core::{Fields, Frame};
use std::net::IpAddr;

/// One packet as an analyzer sees it.
pub struct Ctx<'a> {
    /// The frame (its bytes, number and capture time).
    pub frame: &'a Frame<'a>,
    /// What oxishark dissected in the frame (the field names of `oxishark -T fields -e`).
    pub fields: &'a Fields,
    /// The connection the packet belongs to.
    pub conn: &'a Seen,
    pub(crate) packet: &'a Packet,
}

impl Ctx<'_> {
    /// Capture time in nanoseconds since the Unix epoch, cut to microseconds as Zeek reads it.
    #[must_use]
    pub fn ts(&self) -> u64 {
        self.packet.ts
    }

    /// Sender and receiver addresses.
    #[must_use]
    pub fn addrs(&self) -> (IpAddr, IpAddr) {
        (self.packet.src, self.packet.dst)
    }

    /// The transport payload in the captured bytes (TCP or UDP data, the ICMP body after its
    /// 8-byte header); shorter than announced when the frame was cut by the snap length.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.packet.payload_bytes(self.frame.data)
    }

    /// TCP flags and sequence number of the packet, if it is TCP.
    #[must_use]
    pub fn tcp(&self) -> Option<(u16, u32)> {
        match self.packet.transport {
            Transport::Tcp { flags, seq, .. } => Some((flags, seq)),
            _ => None,
        }
    }

    /// The first value of a dissected field (`dns.qry.name`, `http.host`, ...).
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .0
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Every value of a dissected field, in frame order.
    pub fn fields_named<'s>(&'s self, name: &'s str) -> impl Iterator<Item = &'s str> + 's {
        self.fields
            .0
            .iter()
            .filter(move |(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// A protocol log fed packet by packet.
pub trait Analyzer {
    /// The log's name and columns.
    fn spec(&self) -> &'static LogSpec;
    /// Sees one packet.
    fn packet(&mut self, ctx: &Ctx<'_>);
    /// Ends the capture: the rows of the log, one `Vec` of cells per row, in the order of
    /// [`LogSpec::fields`], sorted as the log should be written.
    fn finish(&mut self) -> Vec<Vec<String>>;
    /// Further logs this analyzer writes from the same state (`x509.log` beside `ssl.log`), in the
    /// order of [`Analyzer::finish_others`].
    fn other_specs(&self) -> Vec<&'static LogSpec> {
        Vec::new()
    }
    /// The rows of the logs of [`Analyzer::other_specs`], called after [`Analyzer::finish`].
    fn finish_others(&mut self) -> Vec<Output> {
        Vec::new()
    }
    /// An application protocol that this analyzer recognised in a connection, for the `service`
    /// column of `conn.log` (Zeek's names: `dns`, `http`, `ssl`, ...). Called at the end.
    fn service(&self, _uid: &str) -> Option<&'static str> {
        None
    }
    /// A service that only this analyzer decides: `conn.log` then names it exactly for the
    /// connections where [`Analyzer::service`] does, instead of where oxishark's dissection saw
    /// the protocol.
    fn decides_service(&self) -> Option<&'static str> {
        None
    }
}
