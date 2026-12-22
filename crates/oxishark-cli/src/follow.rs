//! Standalone UDP follow output. Keep only endpoint pairs until we find the stream.
use super::{Options, Reader, Sink, sink};
use oxishark_core::stats::{Endpoint, udp_datagrams};
use std::collections::HashSet;
use std::io::{self, Write};
use std::process::ExitCode;

const BAR: &str = "===================================================================";

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Mode {
    Raw,
    Ascii,
    Hex,
    Yaml,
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

    fn filter(self) -> String {
        match self {
            Self::Number(n) => format!("udp.stream eq {n}"),
            Self::Pair((a, p), (b, q)) => {
                let ip = if a.is_v4() { "ip" } else { "ipv6" };
                let (a, b) = (a.text(), b.text());
                let side = |src: &str, sport: u16, dst: &str, dport: u16| {
                    format!(
                        "(({ip}.src eq {src} and udp.srcport eq {sport}) and ({ip}.dst eq {dst} and udp.dstport eq {dport}))"
                    )
                };
                format!("{} or {}", side(&a, p, &b, q), side(&b, q, &a, p))
            }
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) struct Spec {
    mode: Mode,
    target: Target,
    chunks: (u32, u32),
}

fn node((addr, port): Endpoint) -> String {
    let host = addr.text();
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

// The five reference binaries interpret signed chunk bounds modulo 2^32.
fn chunk_number(text: &str) -> Option<u32> {
    let n = text.parse::<i64>().ok()?;
    u32::try_from(n.rem_euclid(1_i64 << 32)).ok()
}

impl Spec {
    pub(crate) fn parse(mode: &str, target: Target) -> Option<Self> {
        Some(Self {
            mode: match mode {
                "ascii" => Mode::Ascii,
                "raw" => Mode::Raw,
                "hex" => Mode::Hex,
                "yaml" => Mode::Yaml,
                _ => return None,
            },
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

    fn header(self, out: &mut impl Write, pair: Option<(Endpoint, Endpoint)>) -> io::Result<()> {
        let mode = match self.mode {
            Mode::Ascii => "ascii",
            Mode::Raw => "raw",
            Mode::Hex => "hex",
            Mode::Yaml => {
                writeln!(out, "peers:")?;
                for (peer, endpoint) in [pair.map(|p| p.0), pair.map(|p| p.1)]
                    .into_iter()
                    .enumerate()
                {
                    let (host, port) = endpoint
                        .map_or_else(|| (String::new(), 0), |(addr, port)| (addr.text(), port));
                    writeln!(out, "  - peer: {peer}\n    host: {host}\n    port: {port}")?;
                }
                return writeln!(out, "packets:");
            }
        };
        let (a, b) = pair.map_or_else(
            || (":0".to_owned(), ":0".to_owned()),
            |(a, b)| (node(a), node(b)),
        );
        writeln!(
            out,
            "\n{BAR}\nFollow: udp,{mode}\nFilter: {}\nNode 0: {a}\nNode 1: {b}",
            self.target.filter()
        )
    }

    fn packet(
        self,
        out: &mut impl Write,
        reverse: bool,
        bytes: &[u8],
        offsets: &mut [u64; 2],
        frame: &oxishark_core::Frame<'_>,
    ) -> io::Result<()> {
        if self.mode == Mode::Yaml {
            return yaml_packet(out, reverse, bytes, frame);
        }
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

fn yaml_packet(
    out: &mut impl Write,
    reverse: bool,
    bytes: &[u8],
    frame: &oxishark_core::Frame<'_>,
) -> io::Result<()> {
    use base64::{display::Base64Display, engine::general_purpose::STANDARD};

    // The reference converts the epoch to floating point before printing it.
    let timestamp = std::time::Duration::new(frame.ts_sec, frame.ts_nsec).as_secs_f64();
    writeln!(
        out,
        "  - packet: {}\n    peer: {}\n    timestamp: {timestamp:.9}\n    data: !!binary |",
        frame.number,
        u8::from(reverse)
    )?;
    // 57 input bytes give 76 Base64 characters, padded only on the last line.
    for line in bytes.chunks(57) {
        writeln!(out, "      {}", Base64Display::new(line, &STANDARD))?;
    }
    Ok(())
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
    chunks: u32,
}

impl Streams {
    fn select(
        &mut self,
        pair: (Endpoint, Endpoint),
        target: Target,
        limit: usize,
    ) -> io::Result<bool> {
        let Target::Number(target) = target else {
            return Ok(
                target == Target::Pair(pair.0, pair.1) || target == Target::Pair(pair.1, pair.0)
            );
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

pub(crate) fn run(spec: Spec, o: &Options, path: &str, mut reader: Reader) -> ExitCode {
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
                spec.header(&mut out, Some((src, dst)))
            } else {
                Ok(())
            };
            match sink(start.and_then(|()| {
                let reverse = streams.first != Some(src);
                streams.chunks = streams.chunks.saturating_add(1);
                if !(spec.chunks.0..=spec.chunks.1).contains(&streams.chunks) {
                    // Hidden payloads still advance their direction's hex offset.
                    let [forward, reply] = &mut streams.offsets;
                    let offset = if reverse { reply } else { forward };
                    *offset += bytes.len() as u64;
                    return Ok(());
                }
                spec.packet(&mut out, reverse, bytes, &mut streams.offsets, &fr)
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
            .and_then(|()| {
                if spec.mode == Mode::Yaml {
                    Ok(())
                } else {
                    writeln!(out, "{BAR}")
                }
            })
            .and_then(|()| out.flush()),
    ) {
        return code;
    }
    stats.finish();
    super::capture_status(compat, reader.report())
}
