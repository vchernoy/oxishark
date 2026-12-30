//! Standalone `-z follow,tcp` and `-z follow,udp` output. The stream selection, the TCP
//! reassembly and the text forms are `oxishark_core::follow`'s (the browser uses the same code);
//! this file reads the capture, runs the conversation table for `tcp.stream` and prints.
use super::{Options, Reader, Sink, sink};
use oxishark_core::Note;
use oxishark_core::follow::{Chunk, Event, Mode, Writer};
use std::io::{self, Write};
use std::process::ExitCode;

pub(crate) use oxishark_core::follow::{Proto, Target};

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
}

/// Prints the header, the chunks inside the chunk range (counting every chunk) and the footer.
struct Printer {
    spec: Spec,
    writer: Writer,
    count: u32,
    started: bool,
}

impl Printer {
    fn new(spec: Spec) -> Self {
        Self {
            spec,
            writer: Writer::new(spec.proto.name(), spec.mode),
            count: 0,
            started: false,
        }
    }

    fn event(&mut self, out: &mut impl Write, event: Event<'_>) -> io::Result<()> {
        match event {
            Event::Nodes(a, b) => {
                self.started = true;
                let filter = self.spec.target.filter(self.spec.proto);
                self.writer.header(out, &filter, Some((a, b)))
            }
            Event::Chunk(chunk) => self.chunk(out, &chunk),
        }
    }

    fn chunk(&mut self, out: &mut impl Write, chunk: &Chunk<'_>) -> io::Result<()> {
        self.count = self.count.saturating_add(1);
        let (first, last) = self.spec.chunks;
        if (first..=last).contains(&self.count) {
            self.writer.chunk(out, chunk)
        } else {
            // Hidden payloads still advance their direction's hex offset.
            self.writer.skip(chunk);
            Ok(())
        }
    }

    /// The closing part: the header of a stream that never showed up, then the bar.
    fn finish(&self, out: &mut super::flush::Out) -> Option<ExitCode> {
        let start = if self.started {
            Ok(())
        } else {
            let filter = self.spec.target.filter(self.spec.proto);
            self.writer.header(out, &filter, None)
        };
        match sink(
            start
                .and_then(|()| self.writer.footer(out))
                .and_then(|()| out.flush()),
        ) {
            Sink::Failed(code) => Some(code),
            _ => None,
        }
    }
}

pub(crate) fn run(spec: Spec, o: &Options, path: &str, mut reader: Reader) -> ExitCode {
    let compat = super::compat();
    let mut out = super::flush::Out::new(super::OUT_BUF, o.flush_policy(path), super::stdout(o));
    let stats = match super::start_stats(o, &mut reader) {
        Ok(stats) => stats,
        Err(code) => return code,
    };
    let mut printer = Printer::new(spec);
    let mut follower = Follower::new(spec, o);
    let limit = o.count.map_or(u64::MAX, u64::from);
    let mut seen = 0;
    while seen < limit {
        let (fr, info) = match reader.next_record() {
            Ok(Some((fr, info))) => (fr, info),
            Ok(None) => break,
            Err(e) => {
                eprintln!("oxishark: {}", super::read_error(path, &e));
                return ExitCode::from(2);
            }
        };
        seen += 1;
        let mut result = Ok(());
        let pushed = follower.push(&fr, &info, compat, |event| {
            if result.is_ok() {
                result = printer.event(&mut out, event);
            }
        });
        if let Err(message) = pushed {
            eprintln!("oxishark: {message}");
            return ExitCode::from(2);
        }
        match sink(result) {
            Sink::Ok => {}
            Sink::Closed => return ExitCode::SUCCESS,
            Sink::Failed(code) => return code,
        }
    }
    reader.stop_capture(seen >= limit);
    let live = super::live::end(&mut reader, seen, o);
    if let Some(code) = printer.finish(&mut out) {
        return code;
    }
    stats.finish();
    let code = super::capture_status(compat, reader.report());
    live.unwrap_or(code)
}

/// The state of the followed stream.
enum Follower {
    Tcp {
        target: Target,
        flows: Box<oxishark_core::Flows>,
        follow: oxishark_core::follow::TcpFollow,
        max_held: usize,
        /// `ip.defragment` is on: first fragments are not TCP (see `in_ipv4_fragment`).
        defragment: bool,
    },
    Udp {
        follow: Box<oxishark_core::follow::UdpFollow>,
        fields: Box<oxishark_core::Fields>,
    },
}

impl Follower {
    fn new(spec: Spec, o: &Options) -> Self {
        let limits = super::limits();
        match spec.proto {
            Proto::Tcp => Self::Tcp {
                target: spec.target,
                flows: Box::new(oxishark_core::Flows::new(o.decoding.prefs, limits)),
                follow: oxishark_core::follow::TcpFollow::default(),
                max_held: limits.max_reasm_bytes,
                defragment: o.decoding.defrag.v4 != Some(false),
            },
            Proto::Udp => {
                let mut fragments = if o.decoding.defrag.v4 == Some(false) {
                    oxishark_core::stats::UdpPayloads::ipv6_only()
                } else {
                    oxishark_core::stats::UdpPayloads::default()
                };
                if o.decoding.defrag.v6 == Some(false) {
                    fragments = fragments.first_ipv6_fragments();
                }
                Self::Udp {
                    follow: Box::new(oxishark_core::follow::UdpFollow::new(
                        spec.target,
                        limits.max_flows,
                        fragments,
                    )),
                    fields: Box::default(),
                }
            }
        }
    }

    fn push(
        &mut self,
        fr: &oxishark_core::Frame<'_>,
        info: &oxishark_core::capture::RecordInfo<'_>,
        compat: oxishark_core::Compat,
        report: impl FnMut(Event<'_>),
    ) -> Result<(), &'static str> {
        match self {
            Self::Tcp {
                target,
                flows,
                follow,
                max_held,
                defragment,
            } => {
                let fields = oxishark_core::dissect_as(fr, compat);
                if *defragment && oxishark_core::follow::in_ipv4_fragment(&fields) {
                    return Ok(());
                }
                let Some(Note::Segment(annotation)) = flows.annotate(fr, &fields) else {
                    return Ok(());
                };
                let Some(seg) = oxishark_core::follow::Segment::of(fr, &fields, &annotation) else {
                    return Ok(());
                };
                let wanted = match *target {
                    Target::Number(n) => seg.stream == n,
                    pair @ Target::Pair(..) => pair.matches(seg.src, seg.dst),
                };
                if wanted {
                    follow.push(&seg, fr, report);
                    if follow.held() > *max_held {
                        return Err("too many out-of-order bytes in the followed TCP stream");
                    }
                }
                Ok(())
            }
            Self::Udp { follow, fields } => {
                oxishark_core::dissect::FieldPlan::default().extract_record(
                    fr,
                    compat,
                    fields,
                    true,
                    None,
                    Some(info),
                );
                follow.push(fr, fields, report)
            }
        }
    }
}
