//! `-z follow`: the payload of one TCP or UDP stream as one text, the way tshark prints it.
//!
//! [`TcpFollow`] puts the segments of one TCP stream back in sequence order and hands out the
//! chunks tshark prints, [`UdpFollow`] picks the datagrams of one UDP stream; both report
//! [`Event`]s. [`Writer`] prints chunks in the `ascii`, `hex`, `raw` or `yaml` form.
//! The command line and the browser both use these two, so the web view shows the same text as
//! `oxishark -q -z follow,...`.
//!
//! The TCP rules are observations of tshark's output (inputs, commands and outputs are listed in
//! `docs/tshark-behaviour.md`, "Follow TCP stream"):
//!
//! * Node 0 is the sender of the first packet of the stream, with or without payload.
//! * The first packet of each direction fixes where its data starts (one past a SYN).
//! * Data at the expected sequence number is printed as one chunk (the captured bytes, while the
//!   expected number moves past the whole segment); bytes already printed are left out, so a
//!   retransmission prints nothing and an overlap prints only its new bytes.
//! * Data beyond the expected number waits (only its captured bytes) until the hole is filled.
//! * A packet of the other direction whose acknowledgment number (the relative one when the ACK
//!   flag is set, the raw field otherwise) is past a waiting segment's start declares the hole lost:
//!   a chunk `[N bytes missing in capture file]` with a trailing NUL comes first, carrying the
//!   acknowledging frame's number and a zero time, then the waiting data.
//! * Data still waiting at the end of the capture is not printed.

use crate::capture::Frame;
use crate::dissect::Fields;
use crate::flow::Annotation;
use crate::stats::Endpoint;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::{self, Write};

/// The bar that opens and closes the text forms.
pub const BAR: &str = "===================================================================";

/// How chunks are printed.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Each chunk's length, then its bytes with non-printable ones as dots.
    Ascii,
    /// A hex dump with one offset per direction.
    Hex,
    /// Each chunk as one line of hex digits.
    Raw,
    /// A YAML document with Base64 data.
    Yaml,
}

impl Mode {
    /// The mode named on the command line.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "ascii" => Self::Ascii,
            "hex" => Self::Hex,
            "raw" => Self::Raw,
            "yaml" => Self::Yaml,
            _ => return None,
        })
    }

    /// The name tshark prints in the header.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Hex => "hex",
            Self::Raw => "raw",
            Self::Yaml => "yaml",
        }
    }
}

/// One piece of a stream as tshark prints it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk<'a> {
    /// 0 for the node that sent the stream's first packet, 1 for the other one.
    pub peer: u8,
    /// The frame the bytes came from.
    pub frame: u64,
    /// Seconds and nanoseconds of that frame (zero for a missing-bytes note).
    pub ts: (u64, u32),
    /// The bytes.
    pub data: &'a [u8],
}

/// What a follower reports, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event<'a> {
    /// The stream showed up: node 0 and node 1. Comes once, before any chunk.
    Nodes(Endpoint, Endpoint),
    /// The next chunk.
    Chunk(Chunk<'a>),
}

/// The transport followed.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Proto {
    /// `follow,tcp`.
    Tcp,
    /// `follow,udp`.
    Udp,
}

impl Proto {
    /// `tcp` or `udp`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Which stream: its number (`tcp.stream`, or UDP streams numbered in order of appearance) or
/// its two endpoints, in either order.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Target {
    /// The stream number.
    Number(u32),
    /// Two endpoints.
    Pair(Endpoint, Endpoint),
}

fn endpoint(text: &str) -> Result<Endpoint, &'static str> {
    use crate::flow::Addr;
    use std::net::{IpAddr, SocketAddr};
    let socket = text
        .parse::<SocketAddr>()
        .map_err(|_| "follow - Invalid address or port.")?;
    if socket.port() == 0 {
        return Err("follow - Invalid port.");
    }
    let ip = match socket.ip() {
        IpAddr::V4(ip) => Addr::new(&ip.octets()),
        IpAddr::V6(ip) if !text.contains('%') => Addr::new(&ip.octets()),
        IpAddr::V6(_) => None,
    };
    Ok((ip.ok_or("follow - Invalid address.")?, socket.port()))
}

impl Target {
    /// Two endpoints written `host:port` (`[host]:port` for IPv6), with tshark's messages for bad
    /// ones.
    ///
    /// # Errors
    /// The message tshark prints.
    pub fn pair(first: &str, last: &str) -> Result<Self, &'static str> {
        let a = endpoint(first)?;
        let b = endpoint(last)?;
        if a.0.is_v4() != b.0.is_v4() {
            return Err("follow - Mismatched IP address types.");
        }
        Ok(Self::Pair(a, b))
    }

    /// The `Filter:` line of the header.
    #[must_use]
    pub fn filter(self, proto: Proto) -> String {
        match self {
            Self::Number(n) => format!("{}.stream eq {n}", proto.name()),
            Self::Pair(a, b) => pair_filter(proto.name(), a, b),
        }
    }

    /// The pair target covers a packet from `src` to `dst`.
    #[must_use]
    pub fn matches(self, src: Endpoint, dst: Endpoint) -> bool {
        self == Self::Pair(src, dst) || self == Self::Pair(dst, src)
    }
}

/// `host:port`, IPv6 in brackets, as the header names a node.
#[must_use]
pub fn node((addr, port): Endpoint) -> String {
    let host = addr.text();
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The filter line for an endpoint pair: `proto` is `tcp` or `udp`.
#[must_use]
pub fn pair_filter(proto: &str, (a, p): Endpoint, (b, q): Endpoint) -> String {
    let ip = if a.is_v4() { "ip" } else { "ipv6" };
    let (a, b) = (a.text(), b.text());
    let side = |src: &str, sport: u16, dst: &str, dport: u16| {
        format!(
            "(({ip}.src eq {src} and {proto}.srcport eq {sport}) and ({ip}.dst eq {dst} and {proto}.dstport eq {dport}))"
        )
    };
    format!("{} or {}", side(&a, p, &b, q), side(&b, q, &a, p))
}

/// Prints a follow text: [`Writer::header`], then each chunk, then [`Writer::footer`].
#[derive(Debug, Clone)]
pub struct Writer {
    mode: Mode,
    proto: &'static str,
    offsets: [u64; 2],
}

impl Writer {
    /// A writer for `proto` (`tcp` or `udp`) in `mode`.
    #[must_use]
    pub fn new(proto: &'static str, mode: Mode) -> Self {
        Self {
            mode,
            proto,
            offsets: [0; 2],
        }
    }

    /// The header; `pair` is (node 0, node 1), `None` when the stream has no packet.
    ///
    /// # Errors
    /// The error of `out`.
    pub fn header(
        &self,
        out: &mut impl Write,
        filter: &str,
        pair: Option<(Endpoint, Endpoint)>,
    ) -> io::Result<()> {
        if self.mode == Mode::Yaml {
            writeln!(out, "peers:")?;
            for (peer, endpoint) in [pair.map(|p| p.0), pair.map(|p| p.1)]
                .into_iter()
                .enumerate()
            {
                let (host, port) =
                    endpoint.map_or_else(|| (String::new(), 0), |(addr, port)| (addr.text(), port));
                writeln!(out, "  - peer: {peer}\n    host: {host}\n    port: {port}")?;
            }
            return writeln!(out, "packets:");
        }
        let (a, b) = pair.map_or_else(
            || (":0".to_owned(), ":0".to_owned()),
            |(a, b)| (node(a), node(b)),
        );
        writeln!(
            out,
            "\n{BAR}\nFollow: {},{}\nFilter: {filter}\nNode 0: {a}\nNode 1: {b}",
            self.proto,
            self.mode.name()
        )
    }

    /// A chunk left out by a chunk range: it still moves its direction's hex offset.
    pub fn skip(&mut self, chunk: &Chunk<'_>) {
        if let Some(offset) = self.offsets.get_mut(usize::from(chunk.peer)) {
            *offset += chunk.data.len() as u64;
        }
    }

    /// One chunk.
    ///
    /// # Errors
    /// The error of `out`.
    pub fn chunk(&mut self, out: &mut impl Write, chunk: &Chunk<'_>) -> io::Result<()> {
        let reverse = chunk.peer != 0;
        let bytes = chunk.data;
        match self.mode {
            Mode::Yaml => yaml_chunk(out, chunk),
            Mode::Hex => {
                let offset = if reverse {
                    &mut self.offsets[1]
                } else {
                    &mut self.offsets[0]
                };
                hex_chunk(out, reverse, bytes, offset)
            }
            Mode::Ascii | Mode::Raw => {
                if reverse {
                    out.write_all(b"\t")?;
                }
                if self.mode == Mode::Ascii {
                    writeln!(out, "{}", bytes.len())?;
                    let text: Vec<u8> = bytes
                        .iter()
                        .map(|&b| match b {
                            b' '..=b'~' | b'\r' | b'\n' => b,
                            _ => b'.',
                        })
                        .collect();
                    out.write_all(&text)?;
                } else {
                    let mut line = String::with_capacity(bytes.len() * 2);
                    for b in bytes {
                        let _ = write!(line, "{b:02x}");
                    }
                    out.write_all(line.as_bytes())?;
                }
                writeln!(out)
            }
        }
    }

    /// The closing bar (none in YAML).
    ///
    /// # Errors
    /// The error of `out`.
    pub fn footer(&self, out: &mut impl Write) -> io::Result<()> {
        if self.mode == Mode::Yaml {
            Ok(())
        } else {
            writeln!(out, "{BAR}")
        }
    }
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let b = [
            group.first().copied().unwrap_or(0),
            group.get(1).copied().unwrap_or(0),
            group.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= group.len() {
                let index = ((n >> (18 - 6 * i)) & 63) as usize;
                text.push(BASE64.get(index).map_or('=', |&b| char::from(b)));
            } else {
                text.push('=');
            }
        }
    }
    text
}

fn yaml_chunk(out: &mut impl Write, chunk: &Chunk<'_>) -> io::Result<()> {
    // The reference converts the epoch to floating point before printing it.
    let timestamp = std::time::Duration::new(chunk.ts.0, chunk.ts.1).as_secs_f64();
    writeln!(
        out,
        "  - packet: {}\n    peer: {}\n    timestamp: {timestamp:.9}\n    data: !!binary |",
        chunk.frame, chunk.peer
    )?;
    // 57 input bytes give 76 Base64 characters, padded only on the last line.
    for line in chunk.data.chunks(57) {
        writeln!(out, "      {}", base64(line))?;
    }
    Ok(())
}

fn hex_chunk(
    out: &mut impl Write,
    reverse: bool,
    bytes: &[u8],
    offset: &mut u64,
) -> io::Result<()> {
    let mut text = String::new();
    for line in bytes.chunks(16) {
        if reverse {
            text.push('\t');
        }
        let _ = write!(text, "{offset:08X}  ");
        for i in 0..16 {
            if i == 8 {
                text.push(' ');
            }
            if let Some(b) = line.get(i) {
                let _ = write!(text, "{b:02x} ");
            } else {
                text.push_str("   ");
            }
        }
        text.push(' ');
        // The text column has a space after the eighth byte, and loses one space at its end: a
        // line whose last byte is a space prints one less (observed on 4.2.2, UDP and TCP).
        for (i, &b) in line.iter().enumerate() {
            text.push(if (32..=126).contains(&b) {
                char::from(b)
            } else {
                '.'
            });
            if i == 7 {
                text.push(' ');
            }
        }
        if text.ends_with(' ') {
            text.pop();
        }
        text.push('\n');
        *offset += line.len() as u64;
    }
    out.write_all(text.as_bytes())
}

/// What the follow code needs of one TCP segment.
#[derive(Debug, Clone, Copy)]
pub struct Segment<'a> {
    /// Source address and port.
    pub src: Endpoint,
    /// Destination address and port.
    pub dst: Endpoint,
    /// `tcp.stream`.
    pub stream: u32,
    /// `tcp.seq` (relative unless that preference is off).
    pub seq: u32,
    /// `tcp.ack`: relative when the ACK flag is set, the raw field otherwise.
    pub ack: u32,
    /// The SYN flag is set (the data starts one past `seq`).
    pub syn: bool,
    /// The payload length from the IP header, when known.
    pub seglen: Option<u32>,
    /// The captured payload bytes.
    pub data: &'a [u8],
}

impl<'a> Segment<'a> {
    /// The segment of a frame dissected into `fields` and annotated by its conversation; `None`
    /// for a frame whose TCP header tshark's follow tap does not see.
    #[must_use]
    pub fn of(frame: &Frame<'a>, fields: &Fields, annotation: &Annotation) -> Option<Self> {
        let seg = fields.segment()?;
        // A segment of unknown length (the first piece of a fragmented datagram) does not reach
        // the follow tap either.
        if !seg.follow || seg.in_error || seg.bogus_header || seg.late_throw || seg.seglen.is_none()
        {
            return None;
        }
        let end = seg.data_at.checked_add(seg.data_len)?;
        let mut data = frame.data.get(seg.data_at..end)?;
        if let Some(len) = seg.seglen.and_then(|n| usize::try_from(n).ok()) {
            data = data.get(..len.min(data.len()))?;
        }
        Some(Self {
            src: (seg.src, seg.sport),
            dst: (seg.dst, seg.dport),
            stream: annotation.stream_number(),
            seq: annotation.seq_number(),
            ack: annotation.ack_number(),
            syn: seg.flags & 0x002 != 0,
            seglen: seg.seglen,
            data,
        })
    }
}

/// The frame's TCP segment is the first piece of a fragmented IPv4 datagram. With
/// `ip.defragment` on (tshark's default) such a frame carries no TCP at all until the datagram is
/// complete, so it takes no stream number: the caller leaves it out of the conversation table.
#[must_use]
pub fn in_ipv4_fragment(fields: &Fields) -> bool {
    fields
        .segment()
        .is_some_and(|s| s.first_fragment && !s.in_error)
}

/// Sequence numbers wrap: `a` is before `b` when `b - a` is below 2^31.
fn lt(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) >= 1 << 31
}

#[derive(Debug, Clone)]
struct Waiting {
    seq: u32,
    frame: u64,
    ts: (u64, u32),
    data: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
struct Direction {
    expected: Option<u32>,
    /// Segments beyond `expected`, ordered by sequence number (stable for equal ones).
    waiting: Vec<Waiting>,
}

impl Direction {
    /// Prints the waiting segments that the expected number has reached.
    fn drain(&mut self, peer: u8, held: &mut usize, emit: &mut impl FnMut(&Chunk<'_>)) {
        let Some(mut expected) = self.expected else {
            return;
        };
        while let Some(first) = self.waiting.first() {
            if lt(expected, first.seq) {
                break;
            }
            let w = self.waiting.remove(0);
            *held = held.saturating_sub(w.data.len());
            let end = w.seq.wrapping_add(w.data.len() as u32);
            if lt(expected, end) {
                let skip = expected.wrapping_sub(w.seq) as usize;
                if let Some(data) = w.data.get(skip..) {
                    emit(&Chunk {
                        peer,
                        frame: w.frame,
                        ts: w.ts,
                        data,
                    });
                }
                expected = end;
            }
        }
        self.expected = Some(expected);
    }

    /// The other side acknowledged up to `ack`: holes before waiting data that starts below it
    /// are lost.
    fn acknowledged(
        &mut self,
        ack: u32,
        (peer, frame): (u8, u64),
        held: &mut usize,
        emit: &mut impl FnMut(&Chunk<'_>),
    ) {
        while let (Some(expected), Some(first)) = (self.expected, self.waiting.first()) {
            if !lt(first.seq, ack) {
                break;
            }
            let missing = first.seq.wrapping_sub(expected);
            let note = format!("[{missing} bytes missing in capture file]\0");
            emit(&Chunk {
                peer,
                frame,
                ts: (0, 0),
                data: note.as_bytes(),
            });
            self.expected = Some(first.seq);
            self.drain(peer, held, emit);
        }
    }
}

/// The reassembly state of one followed TCP stream.
#[derive(Debug, Clone, Default)]
pub struct TcpFollow {
    nodes: Option<(Endpoint, Endpoint)>,
    dirs: [Direction; 2],
    held: usize,
}

impl TcpFollow {
    /// (node 0, node 1), once the stream had a packet.
    #[must_use]
    pub fn nodes(&self) -> Option<(Endpoint, Endpoint)> {
        self.nodes
    }

    /// Bytes waiting for a hole to be filled.
    #[must_use]
    pub fn held(&self) -> usize {
        self.held
    }

    /// Takes the next segment of the stream, in file order, and reports the chunks it completes
    /// (after [`Event::Nodes`] for the stream's first packet).
    pub fn push(
        &mut self,
        seg: &Segment<'_>,
        frame: &Frame<'_>,
        mut report: impl FnMut(Event<'_>),
    ) {
        if self.nodes.is_none() {
            self.nodes = Some((seg.src, seg.dst));
            report(Event::Nodes(seg.src, seg.dst));
        }
        let mut emit = |chunk: &Chunk<'_>| report(Event::Chunk(*chunk));
        let (node0, _) = self.nodes.unwrap_or((seg.src, seg.dst));
        let peer = u8::from(seg.src != node0);
        let (mine, other) = if peer == 0 {
            let [a, b] = &mut self.dirs;
            (a, b)
        } else {
            let [a, b] = &mut self.dirs;
            (b, a)
        };
        other.acknowledged(seg.ack, (1 - peer, frame.number), &mut self.held, &mut emit);
        let start = seg.seq.wrapping_add(u32::from(seg.syn));
        let expected = *mine.expected.get_or_insert(start);
        if seg.data.is_empty() {
            return;
        }
        let ts = (frame.ts_sec, frame.ts_nsec);
        if lt(expected, start) {
            let at = mine.waiting.partition_point(|w| !lt(start, w.seq));
            self.held += seg.data.len();
            mine.waiting.insert(
                at,
                Waiting {
                    seq: start,
                    frame: frame.number,
                    ts,
                    data: seg.data.to_vec(),
                },
            );
            return;
        }
        let len = seg.seglen.unwrap_or(seg.data.len() as u32);
        let end = start.wrapping_add(len);
        if !lt(expected, end) {
            return;
        }
        let skip = expected.wrapping_sub(start) as usize;
        if let Some(data) = seg.data.get(skip..).filter(|d| !d.is_empty()) {
            emit(&Chunk {
                peer,
                frame: frame.number,
                ts,
                data,
            });
        }
        mine.expected = Some(end);
        mine.drain(peer, &mut self.held, &mut emit);
    }
}

/// Picks the datagrams of one UDP stream. Streams are numbered in order of their first datagram
/// (an empty one included); node 0 sends the first non-empty datagram of the stream.
pub struct UdpFollow {
    pick: Pick,
    fragments: crate::stats::UdpPayloads,
}

/// Which datagrams belong to the followed UDP stream.
struct Pick {
    target: Target,
    limit: usize,
    seen: HashSet<(Endpoint, Endpoint)>,
    chosen: Option<(Endpoint, Endpoint)>,
    first: Option<Endpoint>,
}

impl Pick {
    fn select(&mut self, (a, b): (Endpoint, Endpoint)) -> Result<bool, &'static str> {
        let Target::Number(target) = self.target else {
            return Ok(self.target.matches(a, b));
        };
        let key = (a.min(b), a.max(b));
        if let Some(chosen) = self.chosen {
            return Ok(chosen == key);
        }
        if !self.seen.insert(key) {
            return Ok(false);
        }
        if self.seen.len() - 1 == target as usize {
            self.chosen = Some(key);
            self.seen = HashSet::new();
            return Ok(true);
        }
        if self.seen.len() > self.limit {
            return Err("too many UDP streams to follow");
        }
        Ok(false)
    }
}

impl UdpFollow {
    /// Follows `target`, remembering at most `limit` earlier endpoint pairs while it looks for a
    /// numbered stream; `fragments` reassembles fragmented datagrams (as `ip.defragment` and
    /// `ipv6.defragment` say).
    #[must_use]
    pub fn new(target: Target, limit: usize, fragments: crate::stats::UdpPayloads) -> Self {
        Self {
            pick: Pick {
                target,
                limit,
                seen: HashSet::new(),
                chosen: None,
                first: None,
            },
            fragments,
        }
    }

    /// Takes the next frame, dissected into `fields` with the statistics taps on, and reports the
    /// stream's datagrams in it.
    ///
    /// # Errors
    /// Conflicting fragments, too many pending fragmented datagrams or too many streams.
    pub fn push(
        &mut self,
        frame: &Frame<'_>,
        fields: &mut Fields,
        mut report: impl FnMut(Event<'_>),
    ) -> Result<(), &'static str> {
        let Self { pick, fragments } = self;
        let completed = fragments.observe(frame, fields)?;
        for (src, dst, bytes) in crate::stats::udp_datagrams(frame, fields).chain(completed) {
            // Empty packets count for numbering but do not set the direction.
            if !pick.select((src, dst))? || bytes.is_empty() {
                continue;
            }
            if pick.first.is_none() {
                pick.first = Some(src);
                report(Event::Nodes(src, dst));
            }
            report(Event::Chunk(Chunk {
                peer: u8::from(pick.first != Some(src)),
                frame: frame.number,
                ts: (frame.ts_sec, frame.ts_nsec),
                data: bytes,
            }));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_examples() {
        for (input, output) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), output);
        }
    }

    #[test]
    fn hex_lines_lose_one_trailing_space() {
        let mut writer = Writer::new("tcp", Mode::Hex);
        let mut out = Vec::new();
        for (peer, data) in [
            (0, &b"ab  "[..]),
            (0, b"aaaaaaa "),
            (1, b"aaaaaaaaaaaaaaa x"),
        ] {
            let chunk = Chunk {
                peer,
                frame: 1,
                ts: (0, 0),
                data,
            };
            writer.chunk(&mut out, &chunk).unwrap();
        }
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "00000000  61 62 20 20                                       ab \n\
             00000004  61 61 61 61 61 61 61 20                           aaaaaaa \n\
             \t00000000  61 61 61 61 61 61 61 61  61 61 61 61 61 61 61 20  aaaaaaaa aaaaaaa\n\
             \t00000010  78                                                x\n"
        );
    }

    #[test]
    fn modes_round_trip() {
        for mode in [Mode::Ascii, Mode::Hex, Mode::Raw, Mode::Yaml] {
            assert_eq!(Mode::parse(mode.name()), Some(mode));
        }
        assert_eq!(Mode::parse("utf-8"), None);
    }
}
