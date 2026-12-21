//! Standalone UDP follow output. Keep only endpoint pairs until we find the stream.
use super::{Options, Reader, Sink, sink};
use oxishark_core::stats::{Endpoint, udp_datagrams};
use std::collections::HashSet;
use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

const BAR: &str = "===================================================================";

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Mode {
    Raw,
    Ascii,
    Hex,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) struct Spec {
    mode: Mode,
    number: u32,
}

fn node((addr, port): Endpoint) -> String {
    let host = addr.text();
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

impl Spec {
    pub(crate) fn parse(rest: &str) -> Option<Self> {
        let (mode, stream) = rest.split_once(',')?;
        if !stream.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(Self {
            mode: match mode {
                "ascii" => Mode::Ascii,
                "raw" => Mode::Raw,
                "hex" => Mode::Hex,
                _ => return None,
            },
            number: stream.parse().ok()?,
        })
    }

    fn header(self, out: &mut impl Write, pair: Option<(Endpoint, Endpoint)>) -> io::Result<()> {
        let mode = match self.mode {
            Mode::Ascii => "ascii",
            Mode::Raw => "raw",
            Mode::Hex => "hex",
        };
        let (a, b) = pair.map_or_else(
            || (":0".to_owned(), ":0".to_owned()),
            |(a, b)| (node(a), node(b)),
        );
        writeln!(
            out,
            "\n{BAR}\nFollow: udp,{mode}\nFilter: udp.stream eq {}\nNode 0: {a}\nNode 1: {b}",
            self.number
        )
    }

    fn packet(
        self,
        out: &mut impl Write,
        reverse: bool,
        bytes: &[u8],
        offsets: &mut [u64; 2],
    ) -> io::Result<()> {
        if self.mode == Mode::Hex {
            let [forward, reply] = offsets;
            return hex_packet(out, reverse, bytes, if reverse { reply } else { forward });
        }
        if reverse {
            out.write_all(b"\t")?;
        }
        if self.mode == Mode::Ascii {
            writeln!(out, "{}", bytes.len())?;
            for &b in bytes {
                out.write_all(&[match b {
                    b' '..=b'~' | b'\r' | b'\n' => b,
                    _ => b'.',
                }])?;
            }
        } else {
            for b in bytes {
                write!(out, "{b:02x}")?;
            }
        }
        writeln!(out)
    }
}

fn hex_packet(
    out: &mut impl Write,
    reverse: bool,
    bytes: &[u8],
    offset: &mut u64,
) -> io::Result<()> {
    for line in bytes.chunks(16) {
        if reverse {
            out.write_all(b"\t")?;
        }
        write!(out, "{offset:08X}  ")?;
        for i in 0..16 {
            if i == 8 {
                out.write_all(b" ")?;
            }
            if let Some(b) = line.get(i) {
                write!(out, "{b:02x} ")?;
            } else {
                out.write_all(b"   ")?;
            }
        }
        out.write_all(b" ")?;
        for (i, &b) in line.iter().enumerate() {
            if i == 8 {
                out.write_all(b" ")?;
            }
            out.write_all(&[if (32..=126).contains(&b) { b } else { b'.' }])?;
        }
        writeln!(out)?;
        *offset += line.len() as u64;
    }
    Ok(())
}

#[derive(Default)]
struct Streams {
    seen: HashSet<(Endpoint, Endpoint)>,
    chosen: Option<(Endpoint, Endpoint)>,
    first: Option<Endpoint>,
    offsets: [u64; 2],
}

impl Streams {
    fn select(
        &mut self,
        pair: (Endpoint, Endpoint),
        target: u32,
        limit: usize,
    ) -> io::Result<bool> {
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

pub(crate) fn run(spec: Spec, o: &Options, path: &str, mut reader: Reader) -> ExitCode {
    let compat = super::compat();
    let mut out = BufWriter::with_capacity(super::OUT_BUF, io::stdout().lock());
    let mut streams = Streams::default();
    let limit = super::limits().max_flows;
    let mut fields = oxishark_core::Fields::default();
    for _ in 0..o.count.map_or(u64::MAX, u64::from) {
        let fr = match reader.next_record() {
            Ok(Some((fr, _))) => fr,
            Ok(None) => break,
            Err(e) => {
                eprintln!("oxishark: {}", super::read_error(path, &e));
                return ExitCode::from(2);
            }
        };
        oxishark_core::dissect::dissect_into(&fr, compat, &mut fields, true);
        for (src, dst, bytes) in udp_datagrams(&fr, &fields) {
            // Empty packets count for numbering but do not set the direction.
            match streams.select((src, dst), spec.number, limit) {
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
                spec.header(&mut out, Some((src, dst)))
            } else {
                Ok(())
            };
            match sink(start.and_then(|()| {
                spec.packet(
                    &mut out,
                    streams.first != Some(src),
                    bytes,
                    &mut streams.offsets,
                )
            })) {
                Sink::Ok => {}
                Sink::Closed => return ExitCode::SUCCESS,
                Sink::Failed(code) => return code,
            }
        }
    }
    let start = if streams.first.is_none() {
        spec.header(&mut out, None)
    } else {
        Ok(())
    };
    if let Sink::Failed(code) = sink(
        start
            .and_then(|()| writeln!(out, "{BAR}"))
            .and_then(|()| out.flush()),
    ) {
        return code;
    }
    super::capture_status(compat, reader.report())
}
