//! Standalone `-z follow,tcp` and `-z follow,udp` output. UDP keeps only endpoint pairs until it
//! finds the stream; TCP runs the conversation table for `tcp.stream` and reassembles one stream
//! (`oxishark_core::follow`).
use super::{Options, Reader, Sink, sink};
use oxishark_core::stats::{Endpoint, udp_datagrams};
use std::collections::HashSet;
use std::io::{self, Write};
use std::process::ExitCode;

use oxishark_core::follow::{Chunk, Mode, Writer};

/// Which transport is followed.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    Number(u32),
    Pair(Endpoint, Endpoint),
}

fn endpoint(text: &str) -> Result<Endpoint, &'static str> {
    use oxishark_core::flow::Addr;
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
    pub(crate) fn pair(first: &str, last: &str) -> Result<Self, &'static str> {
        let a = endpoint(first)?;
        let b = endpoint(last)?;
        if a.0.is_v4() != b.0.is_v4() {
            return Err("follow - Mismatched IP address types.");
        }
        Ok(Self::Pair(a, b))
    }

    fn filter(self, proto: Proto) -> String {
        match self {
            Self::Number(n) => format!("{}.stream eq {n}", proto.name()),
            Self::Pair(a, b) => oxishark_core::follow::pair_filter(proto.name(), a, b),
        }
    }

    fn matches(self, src: Endpoint, dst: Endpoint) -> bool {
        self == Self::Pair(src, dst) || self == Self::Pair(dst, src)
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) struct Spec {
    proto: Proto,
    mode: Mode,
    target: Target,
    chunks: (u32, u32),
}

// The five reference binaries interpret signed chunk bounds modulo 2^32.
fn chunk_number(text: &str) -> Option<u32> {
    let n = text.parse::<i64>().ok()?;
    u32::try_from(n.rem_euclid(1_i64 << 32)).ok()
}

impl Spec {
    pub(crate) fn parse(proto: Proto, mode: &str, target: Target) -> Option<Self> {
        Some(Self {
            proto,
            mode: Mode::parse(mode)?,
            target,
            chunks: (1, u32::MAX),
        })
    }

    pub(crate) fn with_chunks(mut self, text: &str) -> Option<Self> {
        // A leading minus is a sign, the next one separates the bounds.
        let separator = text.char_indices().skip(1).find(|&(_, c)| c == '-');
        self.chunks = if let Some((at, _)) = separator {
            let (first, rest) = text.split_at(at);
            (chunk_number(first)?, chunk_number(rest.strip_prefix('-')?)?)
        } else {
            let n = chunk_number(text)?;
            (n, n)
        };
        (self.chunks.0 > 0 && self.chunks.0 <= self.chunks.1).then_some(self)
    }

    fn writer(self) -> Writer {
        Writer::new(self.proto.name(), self.mode)
    }

    fn header(
        self,
        writer: &Writer,
        out: &mut impl Write,
        pair: Option<(Endpoint, Endpoint)>,
    ) -> io::Result<()> {
        writer.header(out, &self.target.filter(self.proto), pair)
    }
}

/// Prints the chunks inside the chunk range, counting every chunk.
struct Printer {
    writer: Writer,
    range: (u32, u32),
    count: u32,
}

impl Printer {
    fn chunk(&mut self, out: &mut impl Write, chunk: &Chunk<'_>) -> io::Result<()> {
        self.count = self.count.saturating_add(1);
        if (self.range.0..=self.range.1).contains(&self.count) {
            self.writer.chunk(out, chunk)
        } else {
            // Hidden payloads still advance their direction's hex offset.
            self.writer.skip(chunk);
            Ok(())
        }
    }
}

#[derive(Default)]
struct Streams {
    seen: HashSet<(Endpoint, Endpoint)>,
    chosen: Option<(Endpoint, Endpoint)>,
    first: Option<Endpoint>,
}

impl Streams {
    fn select(
        &mut self,
        pair: (Endpoint, Endpoint),
        target: Target,
        limit: usize,
    ) -> io::Result<bool> {
        let Target::Number(target) = target else {
            return Ok(target.matches(pair.0, pair.1));
        };
        let (a, b) = pair;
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
        if self.seen.len() > limit {
            return Err(io::Error::other("too many UDP streams to follow"));
        }
        Ok(false)
    }
}

pub(crate) fn run(spec: Spec, o: &Options, path: &str, reader: Reader) -> ExitCode {
    match spec.proto {
        Proto::Tcp => run_tcp(spec, o, path, reader),
        Proto::Udp => run_udp(spec, o, path, reader),
    }
}

fn printer(spec: Spec) -> Printer {
    Printer {
        writer: spec.writer(),
        range: spec.chunks,
        count: 0,
    }
}

/// The closing part: the header of a stream that never showed up, then the bar.
fn finish(
    spec: Spec,
    printer: &Printer,
    out: &mut super::flush::Out,
    started: bool,
) -> Option<ExitCode> {
    let start = if started {
        Ok(())
    } else {
        spec.header(&printer.writer, out, None)
    };
    match sink(
        start
            .and_then(|()| printer.writer.footer(out))
            .and_then(|()| out.flush()),
    ) {
        Sink::Failed(code) => Some(code),
        _ => None,
    }
}

fn run_tcp(spec: Spec, o: &Options, path: &str, mut reader: Reader) -> ExitCode {
    let compat = super::compat();
    let mut out = super::flush::Out::new(super::OUT_BUF, o.flush_policy(path));
    let stats = match super::start_stats(o, &mut reader) {
        Ok(stats) => stats,
        Err(code) => return code,
    };
    let limits = super::limits();
    let mut flows = oxishark_core::Flows::new(o.prefs, limits);
    let mut follow = oxishark_core::follow::TcpFollow::default();
    let mut printer = printer(spec);
    let mut started = false;
    for _ in 0..o.count.map_or(u64::MAX, u64::from) {
        let fr = match reader.next_record() {
            Ok(Some((fr, _))) => fr,
            Ok(None) => break,
            Err(e) => {
                eprintln!("oxishark: {}", super::read_error(path, &e));
                return ExitCode::from(2);
            }
        };
        let fields = oxishark_core::dissect_as(&fr, compat);
        let Some(annotation) = flows.annotate(&fr, &fields) else {
            continue;
        };
        let Some(seg) = oxishark_core::follow::Segment::of(&fr, &fields, &annotation) else {
            continue;
        };
        let wanted = match spec.target {
            Target::Number(n) => seg.stream == n,
            target @ Target::Pair(..) => target.matches(seg.src, seg.dst),
        };
        if !wanted {
            continue;
        }
        let mut result = Ok(());
        if !started {
            started = true;
            result = spec.header(&printer.writer, &mut out, Some((seg.src, seg.dst)));
        }
        follow.push(&seg, &fr, |chunk| {
            if result.is_ok() {
                result = printer.chunk(&mut out, chunk);
            }
        });
        if result.is_ok() && follow.held() > limits.max_reasm_bytes {
            eprintln!("oxishark: too many out-of-order bytes in the followed TCP stream");
            return ExitCode::from(2);
        }
        match sink(result) {
            Sink::Ok => {}
            Sink::Closed => return ExitCode::SUCCESS,
            Sink::Failed(code) => return code,
        }
    }
    if let Some(code) = finish(spec, &printer, &mut out, started) {
        return code;
    }
    stats.finish();
    super::capture_status(compat, reader.report())
}

fn run_udp(spec: Spec, o: &Options, path: &str, mut reader: Reader) -> ExitCode {
    let compat = super::compat();
    let mut out = super::flush::Out::new(super::OUT_BUF, o.flush_policy(path));
    let stats = match super::start_stats(o, &mut reader) {
        Ok(stats) => stats,
        Err(code) => return code,
    };
    let mut fragments = if o.defrag.v4 == Some(false) {
        oxishark_core::stats::UdpPayloads::ipv6_only()
    } else {
        oxishark_core::stats::UdpPayloads::default()
    };
    if o.defrag.v6 == Some(false) {
        fragments = fragments.first_ipv6_fragments();
    }
    let mut streams = Streams::default();
    let mut printer = printer(spec);
    let limit = super::limits().max_flows;
    let mut fields = oxishark_core::Fields::default();
    for _ in 0..o.count.map_or(u64::MAX, u64::from) {
        let (fr, info) = match reader.next_record() {
            Ok(Some((fr, info))) => (fr, info),
            Ok(None) => break,
            Err(e) => {
                eprintln!("oxishark: {}", super::read_error(path, &e));
                return ExitCode::from(2);
            }
        };
        oxishark_core::dissect::FieldPlan::default().extract_record(
            &fr,
            compat,
            &mut fields,
            true,
            None,
            Some(&info),
        );
        let completed = match fragments.observe(&fr, &mut fields) {
            Err(message) => {
                eprintln!("oxishark: {message}");
                return ExitCode::from(2);
            }
            Ok(result) => result,
        };
        for (src, dst, bytes) in udp_datagrams(&fr, &fields).chain(completed) {
            // Empty packets count for numbering but do not set the direction.
            match streams.select((src, dst), spec.target, limit) {
                Ok(false) => continue,
                Ok(true) if bytes.is_empty() => continue,
                Ok(true) => {}
                Err(e) => {
                    eprintln!("oxishark: {e}");
                    return ExitCode::from(2);
                }
            }
            let start = if streams.first.is_none() {
                streams.first = Some(src);
                spec.header(&printer.writer, &mut out, Some((src, dst)))
            } else {
                Ok(())
            };
            match sink(start.and_then(|()| {
                let chunk = Chunk {
                    peer: u8::from(streams.first != Some(src)),
                    frame: fr.number,
                    ts: (fr.ts_sec, fr.ts_nsec),
                    data: bytes,
                };
                printer.chunk(&mut out, &chunk)
            })) {
                Sink::Ok => {}
                Sink::Closed => return ExitCode::SUCCESS,
                Sink::Failed(code) => return code,
            }
        }
    }
    if let Some(code) = finish(spec, &printer, &mut out, streams.first.is_some()) {
        return code;
    }
    stats.finish();
    super::capture_status(compat, reader.report())
}
