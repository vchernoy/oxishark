//! `oxishark` command-line tool: a tshark-compatible front end.
//!
//! Supported so far: `-r <file|->`, `-T fields -e <field>... -E <opt=val>`, `-c N`, `-n`, `-q`, `-Q`, `-l`, and
//! `-o <pref>:FALSE` for the reassembly preferences the dissector never applies.
//! `oxishark table <file>` (internal TSV for the oracle) is kept as is.

mod args;
mod calendar;
mod completion;
mod filter;
mod flush;
mod follow;
mod hex;
mod hosts;
mod json;
mod lz4_input;
mod nrb;
mod output;
mod pdml;
#[cfg(unix)]
mod pipe;
mod radio;
mod raw;
mod reports;
mod save;
mod summary;
mod text;
mod time_fields;
mod two_pass;

use args::{Command, Options};
use oxishark_core::{CaptureReader, OpenError};
use std::io::{BufWriter, Read, Write};
use std::process::ExitCode;

const USAGE: &str = "usage: oxishark -r <file|-> [-X read_format:<reader>] [--temp-dir <dir>] [--log-level <level>] [--log-domains <list>] [--log-file <new-file>] [--disable-protocol vxlan|ntp|ssdp|mdns|llmnr|dhcp] [--enable-protocol vxlan|ntp|ssdp|mdns|llmnr|dhcp] -T fields|json|ek|pdml -e <field>... [-E header=y|n] [-E separator=<c>]\n\
       [-E occurrence=f|l|a] [-E aggregator=<c>] [-E quote=d|s|n] [-E bom=y|n] [-c N] [-d udp.port==N,dns|mdns|llmnr|dhcp|ntp|ssdp|vxlan|data]... [-n | -N n -H <hosts> | -N t] [-q|-Q] [-l] [--flush-lines N] [--flush-interval T] [-2 [-R <read filter>] | -M <packets>] [-Y <display filter>] [--reference] [--index-offset ±HH:MM]\n\
       [--disable-heuristic dns_udp] [--enable-heuristic dns_udp]\n\
       oxishark -G help|fields|protocols|ftypes|defaultprefs|currentprefs\n\
       oxishark -r <pcap|pcapng|snoop|-> [-Y <filter>] [-c N] [-F pcapng|pcap|nsecpcap|modpcap|rh6_1pcap|snoop] [-g] [--compress gzip|lz4|none] -w <new-file|-> [ -P -T fields -e <field> ]\n\
       oxishark -nr <capture> -T text|tabs [-Y <filter>] [-P -x]   (ARP, echo requests, UDP data and simple DNS queries)\n\
       oxishark -r <capture> -T jsonraw -j frame [-Y <filter>]\n\
       oxishark -r <file|-> [-Y <filter>] -x [--color] [--hexdump frames|ascii|delimit|noascii|time] [-t e|r|d|dd|a|ad|adoy|u|ud|udoy] [-u s|hms] [-S <separator>]\n\
       oxishark -G dissector-tables|dissectors|decodes|heuristic-decodes|values\n\
       oxishark --completions bash|zsh|fish\n\
       oxishark -nr <capture> -T psml [-Y <filter>]   (ARP, echo requests, UDP data and simple DNS queries)\n\
       oxishark summary <file|->   (JSON capture overview)\n\
       oxishark table <file.pcap|file.pcapng>   (TSV of all dissected fields, for the oracle)";

/// The tshark release to imitate where releases differ: `OXISHARK_COMPAT=4.0`, `=4.2`, `=4.4` or `=4.6` (the
/// default). The oracle sets it from the version of the tshark it compares against.
fn compat() -> oxishark_core::Compat {
    std::env::var("OXISHARK_COMPAT")
        .ok()
        .and_then(|v| oxishark_core::Compat::parse(&v))
        .unwrap_or_default()
}

/// Bounds of the conversation table: `OXISHARK_MAX_FLOWS`, `OXISHARK_MAX_SEGMENTS` and
/// `OXISHARK_MAX_REASM_BYTES` override the
/// defaults (0 means no bound, which is what tshark does: its memory then grows with the capture).
fn limits() -> oxishark_core::Limits {
    let get = |name: &str, default: usize| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map_or(default, |n| if n == 0 { usize::MAX } else { n })
    };
    let d = oxishark_core::Limits::default();
    oxishark_core::Limits {
        max_flows: get("OXISHARK_MAX_FLOWS", d.max_flows),
        max_segments: get("OXISHARK_MAX_SEGMENTS", d.max_segments),
        max_reasm_bytes: get("OXISHARK_MAX_REASM_BYTES", d.max_reasm_bytes),
    }
}

/// Output buffer size: rows are written to the standard output in blocks of this size.
const OUT_BUF: usize = 64 * 1024;

/// Opens the input: a file, or the standard input for `-`. The capture is read from it in chunks
/// (`CaptureReader`), never as a whole.
fn open_input(path: &str) -> Result<Box<dyn Read>, String> {
    if path == "-" {
        #[cfg(unix)]
        return pipe::reader(std::io::stdin().lock()).map_err(|e| read_error(path, &e));
        #[cfg(not(unix))]
        return Ok(Box::new(std::io::stdin().lock()));
    }
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!("The file \"{path}\" doesn't exist."));
        }
        Ok(m) if m.is_dir() => {
            return Err(format!("\"{path}\" is a directory (folder), not a file."));
        }
        _ => {}
    }
    std::fs::File::open(path)
        .and_then(|f| {
            #[cfg(unix)]
            return pipe::reader(f);
            #[cfg(not(unix))]
            Ok(Box::new(f) as Box<dyn Read>)
        })
        .map_err(|e| format!("The file \"{path}\" could not be opened: {e}."))
}

fn read_error(path: &str, e: &std::io::Error) -> String {
    if path == "-" {
        format!("Error reading the standard input: {e}")
    } else {
        format!("The file \"{path}\" could not be read: {e}.")
    }
}

/// How a compressed capture ended early, besides what the capture reader itself reports.
enum End {
    /// gzip or LZ4 data cut short: reported like a capture cut short in a record.
    CutShort(String),
    /// Corrupt compressed data (bad data, failed CRC or checksum): the frames before it are kept,
    /// and the exit code is that of a damaged capture (tshark 4.6.4 gives 14, as for a cut record).
    Corrupt(String),
}

/// A capture being read: the frames before a compression problem are kept and the problem is a
/// warning at the end, not a read error.
struct Reader {
    inner: CaptureReader<Box<dyn Read>>,
    end: Option<End>,
}

struct ReadReport {
    message: String,
    opening: bool,
}

impl Reader {
    fn next_frame(&mut self) -> std::io::Result<Option<oxishark_core::Frame<'_>>> {
        Ok(self.next_record()?.map(|(frame, _)| frame))
    }

    fn next_record(
        &mut self,
    ) -> std::io::Result<
        Option<(
            oxishark_core::Frame<'_>,
            oxishark_core::capture::RecordInfo<'_>,
        )>,
    > {
        match self.inner.next_record() {
            #[cfg(unix)]
            Err(e) if matches!(e.get_ref(), Some(cause) if cause.is::<pipe::Stopped>()) => Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                self.end = Some(End::CutShort(e.to_string()));
                Ok(None)
            }
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                self.end = Some(End::Corrupt(e.to_string()));
                Ok(None)
            }
            r => r,
        }
    }

    fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    fn output_header(&self) -> Option<(u32, u32, bool)> {
        self.inner.output_header()
    }

    /// Why reading stopped early, once `next_frame` has returned `None`.
    fn warning(&self) -> Option<&str> {
        self.inner.warning().or(match &self.end {
            Some(End::CutShort(w) | End::Corrupt(w)) => Some(w.as_str()),
            None => None,
        })
    }

    /// The message for a capture that stopped early, once `next_frame` has returned `None`.
    fn report(&self) -> Option<ReadReport> {
        if self.inner.packets_before_metadata_error().is_some() {
            return Some(ReadReport {
                message: format!(
                    "The capture file appears to be damaged or corrupt: {}.",
                    self.inner.warning()?
                ),
                opening: self.inner.metadata_opening_error(),
            });
        }
        let cut = match &self.end {
            Some(End::CutShort(w)) => Some(w.as_str()),
            _ => None,
        };
        let message = match (&self.end, self.inner.warning().or(cut)) {
            (Some(End::Corrupt(e)), _) => Some(format!(
                "The capture file appears to be damaged or corrupt: {e}."
            )),
            (_, Some(w)) => Some(format!(
                "The capture file appears to have been cut short: {w}."
            )),
            (_, None) => None,
        }?;
        Some(ReadReport {
            message,
            opening: false,
        })
    }
}

/// Ends a zstd stream quietly where it is cut short. Observed with tshark 4.6.4: a `.zst` capture cut
/// inside its second frame, where the first frame ends on a record boundary, prints the frames of the
/// first frame and exits with 0 (no truncation reported); a cut that leaves a partial record is
/// reported as a capture cut short in a record.
struct QuietZstdEnd(Box<dyn Read>);

impl Read for QuietZstdEnd {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.0.read(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(0),
            r => r,
        }
    }
}

enum OpenFailure {
    Io,
    Format,
    Damaged,
}

/// Open the capture by magic. Summary, table and capture writes retain
/// strict LZ4 diagnostics regardless of the CLI compatibility profile.
fn open_capture(path: &str, read_only: bool) -> Result<Reader, (String, OpenFailure)> {
    let src = open_input(path).map_err(|e| (e, OpenFailure::Io))?;
    decode_capture(path, read_only, src)
}

fn decode_capture(
    path: &str,
    read_only: bool,
    src: Box<dyn Read>,
) -> Result<Reader, (String, OpenFailure)> {
    use oxishark_core::compress::Compression;
    let (kind, mut src) = if read_only {
        lz4_input::reader(src, compat().legacy_cli())
    } else {
        oxishark_core::compress::reader(src)
    }
    .map_err(|e| (read_error(path, &e), OpenFailure::Io))?;
    if kind == Compression::Zstd {
        src = Box::new(QuietZstdEnd(src));
    }
    let old_lz4 = read_only && kind == Compression::Lz4 && compat() == oxishark_core::Compat::V40;
    let inner = CaptureReader::new(src).map_err(|e| match e {
        OpenError::Io(e) if old_lz4 && e.kind() == std::io::ErrorKind::InvalidData => {
            (read_error(path, &e), OpenFailure::Damaged)
        }
        OpenError::Format(e) if old_lz4 && e.0 == "truncated pcap header" => {
            (e.to_string(), OpenFailure::Damaged)
        }
        OpenError::Io(e) => (read_error(path, &e), OpenFailure::Io),
        OpenError::Format(e) => (e.to_string(), OpenFailure::Format),
    })?;
    Ok(Reader { inner, end: None })
}

/// How writing the output ended.
enum Sink {
    Ok,
    /// The reader of the pipe went away: stop quietly.
    Closed,
    Failed(ExitCode),
}

fn sink(r: std::io::Result<()>) -> Sink {
    match r {
        Ok(()) => Sink::Ok,
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Sink::Closed,
        Err(e) => {
            eprintln!("oxishark: write error: {e}");
            Sink::Failed(ExitCode::from(2))
        }
    }
}

fn table(path: &str, prefs: oxishark_core::Prefs) -> ExitCode {
    let mut reader = match open_capture(path, false) {
        Ok(r) => r,
        Err((e, OpenFailure::Format)) => {
            eprintln!("oxishark: {path}: {e}");
            return ExitCode::from(1);
        }
        Err((e, _)) => {
            eprintln!("oxishark: {e}");
            return ExitCode::from(2);
        }
    };
    if reader.is_empty() {
        // Unlike `-r`, the oracle's table has always refused an empty file.
        eprintln!("oxishark: {path}: file too short");
        return ExitCode::from(1);
    }
    let compat = compat();
    let mut flows = oxishark_core::Flows::new(prefs, oxishark_core::Limits::default());
    let mut out = BufWriter::with_capacity(OUT_BUF, std::io::stdout().lock());
    // The header is written even for a capture with no frames.
    let mut result = sink(oxishark_core::table::write_tsv_header(&mut out));
    while matches!(result, Sink::Ok) {
        match reader.next_record() {
            Ok(Some((fr, info))) => {
                let fields = oxishark_core::table::record_fields(&fr, &info, &mut flows, compat);
                result = sink(oxishark_core::table::write_tsv_row(&mut out, &fr, &fields));
            }
            Ok(None) => break,
            Err(e) => {
                let _ = out.flush();
                eprintln!("oxishark: {}", read_error(path, &e));
                return ExitCode::from(2);
            }
        }
    }
    if let Sink::Failed(code) = result {
        return code;
    }
    if matches!(result, Sink::Ok) {
        if let Sink::Failed(code) = sink(out.flush()) {
            return code;
        }
    }
    if let Some(warning) = reader.warning() {
        eprintln!("oxishark: warning: {warning}");
    }
    ExitCode::SUCCESS
}

fn cli_reader(path: &str, read_only: bool) -> Result<Reader, ExitCode> {
    opened(path, open_capture(path, read_only))
}

fn opened(path: &str, input: Result<Reader, (String, OpenFailure)>) -> Result<Reader, ExitCode> {
    match input {
        Ok(r) => Ok(r),
        Err((e, OpenFailure::Damaged)) => {
            eprintln!("oxishark: {e}");
            Err(ExitCode::from(2))
        }
        Err((e, OpenFailure::Io)) => {
            eprintln!("oxishark: {e}");
            Err(ExitCode::from(3))
        }
        Err((e, OpenFailure::Format)) => {
            let what = if path == "-" {
                "The standard input".to_string()
            } else {
                format!("The file \"{path}\"")
            };
            eprintln!(
                "oxishark: {what} isn't a capture file in a format oxishark understands ({e})."
            );
            Err(ExitCode::from(3))
        }
    }
}

fn needs_flows(o: &Options) -> bool {
    !o.stats.is_empty()
        || o.fields
            .iter()
            .any(|f| matches!(f.as_str(), "tcp" | "http") || oxishark_core::depends_on_flows(f))
}

fn uses_interface(f: &oxishark_filter::Filter) -> bool {
    oxishark_core::capture::PacketInterface::COLUMNS
        .iter()
        .any(|name| f.references_field(name))
}

/// Record fields needed before the display filter accepts a frame.
struct FilterMetadata {
    interface: bool,
    packet: bool,
}

/// How each frame is dissected: in full for the output (with the conversation table when the
/// filter or the output can depend on it), or lazily for `-Y` (issue #35, see `filter::Lazy`).
struct Dissection<'f> {
    plan: oxishark_core::dissect::FieldPlan,
    lazy: Option<filter::Lazy<'f>>,
    use_flows: bool,
    taps: bool,
    ssdp: Option<oxishark_core::hierarchy::SsdpConversations>,
    metadata: FilterMetadata,
}

impl<'f> Dissection<'f> {
    fn new(
        o: &Options,
        filter: Option<&'f oxishark_filter::Filter>,
        tables: &[StatTable],
        saving: bool,
        selectors: &[output::Selector<'_>],
    ) -> Self {
        let format = o.format.as_deref();
        let output_flows =
            needs_flows(o) || (!o.two_pass && format.is_some() && format != Some("fields"));
        // Interface IDs live in record metadata, outside packet dissection.
        // An explicit SSDP binding affects bare protocol filters on later
        // datagrams too. Observe the stream before filtering any packets.
        let track_ssdp = selectors
            .iter()
            .flatten()
            .any(|(_, spec)| spec.name == "ssdp")
            || tables.iter().any(|(stat, _)| matches!(stat, Stat::Phs(_)))
            || o.udp_ports
                .as_ref()
                .is_some_and(oxishark_core::dissect::UdpPorts::has_ssdp);
        let taps = !tables.is_empty() || track_ssdp || o.capture_dns;
        let mut filters = filter.into_iter().chain(
            tables
                .iter()
                .flat_map(|(_, filters)| filters.iter().flatten()),
        );
        let interface = filters.clone().any(uses_interface);
        let packet = filters.any(|f| {
            args::PACKET_COLUMNS
                .iter()
                .any(|name| f.references_field(name))
        });
        let lazy_filter = filter.filter(|f| {
            !o.write_names
                && filter::Lazy::applies(o, taps)
                && !interface
                && !packet
                && !time_fields::needed(f)
        });
        let use_flows = if o.two_pass || lazy_filter.is_some() {
            output_flows
        } else {
            filter.is_some() || needs_flows(o)
        };
        let plan = if track_ssdp
            || o.capture_dns
            || o.write_names
            || (filter.is_some() && lazy_filter.is_none())
        {
            oxishark_core::dissect::FieldPlan::default()
        } else {
            field_plan(format, use_flows, selectors)
        };
        let lazy = lazy_filter.map(|f| {
            filter::Lazy::new(
                f,
                plan,
                output_flows,
                format.is_some() || saving,
                format.is_some() && o.hex.is_none(),
            )
        });
        Self {
            plan,
            lazy,
            use_flows,
            taps,
            ssdp: track_ssdp.then(oxishark_core::hierarchy::SsdpConversations::default),
            metadata: FilterMetadata { interface, packet },
        }
    }

    /// Dissects `fr` into `dissected`; false if the frame is known not to pass the filter.
    fn frame(
        &self,
        fr: &oxishark_core::Frame<'_>,
        info: &oxishark_core::capture::RecordInfo<'_>,
        o: &Options,
        compat: oxishark_core::Compat,
        dissected: &mut oxishark_core::Fields,
        flows: &mut oxishark_core::Flows,
    ) -> bool {
        if let Some(lz) = &self.lazy {
            return lz.dissect(fr, info, o, compat, dissected, flows);
        }
        self.plan.extract_record(
            fr,
            compat,
            dissected,
            self.taps,
            o.udp_ports.clone(),
            Some(info),
        );
        if self.use_flows {
            if let Some(note) = flows.annotate(fr, dissected) {
                note.apply(dissected);
            }
        }
        true
    }
}

fn field_plan(
    format: Option<&str>,
    use_flows: bool,
    selectors: &[output::Selector<'_>],
) -> oxishark_core::dissect::FieldPlan {
    // A layer number counts runs of protocol names, including fields
    // outside the requested columns. Preserve those boundaries in full.
    let plain = format == Some("fields")
        && !use_flows
        && selectors.iter().flatten().all(|(_, spec)| {
            spec.nth.is_none()
                && spec.bits.is_none()
                && !matches!(
                    spec.name,
                    "udp"
                        | "eth"
                        | "icmp"
                        | "icmpv6"
                        | "ah"
                        | "esp"
                        | "dns"
                        | "mdns"
                        | "llmnr"
                        | "wlan"
                        | "radiotap"
                        | "ntp"
                )
                && !spec.endpoint
                && !oxishark_core::depends_on_flows(spec.name)
        });
    if plain {
        oxishark_core::dissect::FieldPlan::new(
            selectors.iter().flatten().map(|(_, spec)| spec.name),
        )
    } else {
        oxishark_core::dissect::FieldPlan::default()
    }
}

impl Sink {
    // A consumer like head can close the text pipe before the capture is complete.
    fn read_more(&self, saving: bool) -> bool {
        match self {
            Self::Ok => true,
            Self::Closed => saving,
            Self::Failed(_) => false,
        }
    }
}

fn write_packet(out: &mut impl Write, row: &[u8], flush: bool) -> Sink {
    match out.write_all(row) {
        Ok(()) if flush => sink(out.flush()),
        result => sink(result),
    }
}

fn prepare_output(o: &Options, reader: &mut Reader) -> std::io::Result<Option<save::Writer>> {
    let header = reader.output_header();
    if o.format.as_deref() == Some("jsonraw")
        && header.is_some_and(|(link, _, _)| !raw::supported_link(link))
    {
        return Err(std::io::Error::other("unsupported jsonraw link type"));
    }
    if o.destination.is_some()
        && header.is_none()
        && matches!(
            o.capture_format.as_deref(),
            Some("pcap" | "nsecpcap" | "modpcap" | "rh6_1pcap" | "snoop")
        )
    {
        let link = reader.inner.prepare_pcap_linktype()?;
        if !matches!(link, 1 | 101 | 113 | 228 | 229 | 276) {
            return Err(std::io::Error::other(
                "unsupported pcapng link type for conversion",
            ));
        }
        return save::open(o, Some((link, 262_144, true)));
    }
    if let (Some(path), None, None | Some("pcapng")) =
        (&o.destination, header, o.capture_format.as_deref())
    {
        let (prefix, statistics) = reader
            .inner
            .prepare_pcapng_copy_with_statistics(&o.comments)?;
        return save::copy(path, &prefix, statistics, o.compression.unwrap_or_default()).map(Some);
    }
    save::open(o, header)
}

/// One `-z` statistic being computed.
enum Stat {
    Icmp(oxishark_core::stats::IcmpSrt),
    HostList,
    Types(Box<oxishark_core::lengths::Types>),
    Dns(Box<oxishark_core::lengths::DnsTree>),
    Lengths(Box<oxishark_core::lengths::Lengths>),
    Table(oxishark_core::stats::Table),
    Io(oxishark_core::iostat::IoStat, Vec<bool>),
    Phs(oxishark_core::hierarchy::Hierarchy),
}

/// The `-z` statistics with the display filters of their columns.
type StatTable = (Stat, Vec<Option<oxishark_filter::Filter>>);

fn stat_tables(o: &Options) -> Result<Vec<StatTable>, ExitCode> {
    o.stats
        .iter()
        .map(|spec| match spec {
            args::StatArg::Icmp(src, v6) => Ok((
                Stat::Icmp(if *v6 {
                    oxishark_core::stats::IcmpSrt::ipv6(src.clone())
                } else {
                    oxishark_core::stats::IcmpSrt::new(src.clone())
                }),
                vec![filter::compile_stat_text(src.as_deref().unwrap_or(""))?],
            )),
            args::StatArg::HostList => Ok((Stat::HostList, Vec::new())),
            args::StatArg::DestinationPorts(src, v6) => Ok((
                Stat::Types(Box::new(oxishark_core::lengths::Types::destination_ports(
                    *v6,
                ))),
                vec![filter::compile_stat_text(src)?],
            )),
            args::StatArg::HopLimits(src, v6) => Ok((
                Stat::Types(Box::new(oxishark_core::lengths::Types::hop_limits(*v6))),
                vec![filter::compile_stat_text(src)?],
            )),
            args::StatArg::SourceDestination(src, v6) => Ok((
                Stat::Types(Box::new(oxishark_core::lengths::Types::source_destination(
                    *v6,
                ))),
                vec![filter::compile_stat_text(src)?],
            )),
            args::StatArg::Hosts(src, v6) => Ok((
                Stat::Types(Box::new(if *v6 {
                    oxishark_core::lengths::Types::ipv6_hosts()
                } else {
                    oxishark_core::lengths::Types::hosts()
                })),
                vec![filter::compile_stat_text(src)?],
            )),
            args::StatArg::Types(v6) => Ok((
                Stat::Types(Box::new(oxishark_core::lengths::Types::protocols(*v6))),
                Vec::new(),
            )),
            args::StatArg::DnsTree(src) => Ok((
                Stat::Dns(Box::default()),
                vec![filter::compile_stat_text(src)?],
            )),
            args::StatArg::Lengths(src) => Ok((
                Stat::Lengths(Box::default()),
                vec![filter::compile_stat_text(src)?],
            )),
            args::StatArg::Table(spec) => Ok((
                Stat::Table(oxishark_core::stats::Table::new(spec.clone())),
                vec![filter::compile_stat(spec)?],
            )),
            args::StatArg::Phs(text) => Ok((
                Stat::Phs(
                    oxishark_core::hierarchy::Hierarchy::new(text.clone())
                        .first_fragments(o.defrag.v4 == Some(false)),
                ),
                vec![filter::compile_phs(text.as_deref().unwrap_or(""))?],
            )),
            args::StatArg::Io(spec) => {
                let fs = spec
                    .columns
                    .iter()
                    .map(|c| filter::compile_io(c))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((
                    Stat::Io(oxishark_core::iostat::IoStat::new(spec.clone()), Vec::new()),
                    fs,
                ))
            }
        })
        .collect()
}

// The aggregate operand alone does not request ip.len from the dissection.
// Any filter can request it, even in another tap or a column matching no packets.
fn select_io_columns(
    tables: &mut [StatTable],
    o: &Options,
    display: Option<&oxishark_filter::Filter>,
    compat: oxishark_core::Compat,
) {
    let lengths = display
        .into_iter()
        .chain(tables.iter().flat_map(|(_, fs)| fs.iter().flatten()))
        .any(|f| f.references_field("ip.len"))
        || (!compat.legacy_cli() && o.fields.iter().any(|field| field == "ip.len"));
    for (stat, _) in tables {
        if let Stat::Io(io, active) = stat {
            active.extend(
                io.spec()
                    .columns
                    .iter()
                    .map(|c| lengths || oxishark_core::iostat::measured_field(c) != Some("ip.len")),
            );
        }
    }
}

/// Hands one frame to every statistic.
fn feed(
    tables: &mut [StatTable],
    fr: &oxishark_core::Frame<'_>,
    dissected: &oxishark_core::Fields,
    o: &Options,
    matched: &mut Vec<bool>,
    max_flows: usize,
) -> bool {
    for (stat, fs) in tables {
        let passes = || filter::passes(fr, fs.first().and_then(Option::as_ref), dissected, o);
        match stat {
            Stat::Icmp(s) => {
                if !s.add_filtered(fr, dissected, max_flows, passes()) {
                    return false;
                }
            }
            Stat::HostList => {}
            Stat::Types(t) => t.add_filtered(fr, dissected, passes()),
            Stat::Dns(t) => t.add(fr, dissected, passes()),
            Stat::Lengths(t) => t.add(fr, !dissected.io_tap_skipped() && passes()),
            Stat::Table(table) => {
                table.frame(fr);
                if passes() {
                    table.add(fr, dissected);
                }
            }
            Stat::Phs(h) => {
                if passes() {
                    h.add_frame(dissected, fr.orig_len, compat());
                }
            }
            Stat::Io(io, active) => {
                matched.clear();
                matched.extend(
                    fs.iter().zip(active.iter()).map(|(f, enabled)| {
                        *enabled && filter::passes(fr, f.as_ref(), dissected, o)
                    }),
                );
                io.add_fields(fr, dissected, matched, !dissected.io_tap_skipped());
            }
        }
    }
    true
}

/// Whether any filter or output field of the command line names a `frame` field: 4.2 and 4.4 then
/// print the `frame` line of `-z io,phs`.
fn mentions_frame(o: &Options) -> bool {
    let has = |text: &str| {
        text.match_indices("frame").any(|(at, _)| {
            let before = text[..at].chars().next_back();
            let after = text[at + 5..].chars().next();
            !before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '.')
                && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
    };
    o.display_filter.as_deref().is_some_and(has)
        || o.fields.iter().any(|f| has(f))
        || o.stats.iter().any(|s| match s {
            args::StatArg::Phs(f) | args::StatArg::Icmp(f, _) => f.as_deref().is_some_and(has),
            args::StatArg::Io(spec) => spec.columns.iter().any(|c| has(c)),
            args::StatArg::Table(t) => t.filter.as_deref().is_some_and(has),
            args::StatArg::DnsTree(_)
            | args::StatArg::Lengths(_)
            | args::StatArg::Types(_)
            | args::StatArg::DestinationPorts(..)
            | args::StatArg::HopLimits(..)
            | args::StatArg::SourceDestination(..)
            | args::StatArg::Hosts(..)
            | args::StatArg::HostList => false,
        })
}

fn capture_log(o: &Options) -> Result<(), ExitCode> {
    const MESSAGE: &str = "oxishark: [Capture INFO] Opened offline input";
    let enabled = o.log_info && o.log_capture;
    if let Some(path) = o.log_file.as_deref() {
        if o.destination.as_deref() == Some(path) {
            eprintln!("oxishark: capture and log file paths must differ");
            return Err(ExitCode::from(1));
        }
        let mut file = std::fs::File::create_new(path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                eprintln!(
                    "oxishark: Error opening file '{path}' for writing: No such file or directory.\n"
                );
            } else {
                eprintln!("oxishark: cannot create log file '{path}': {error}");
            }
            ExitCode::from(1)
        })?;
        if enabled {
            writeln!(file, "{MESSAGE}").map_err(|error| {
                eprintln!("oxishark: cannot write log file '{path}': {error}");
                ExitCode::from(1)
            })?;
        }
    }
    if enabled {
        eprintln!("{MESSAGE}");
    }
    Ok(())
}

/// Streams the capture and prints what `o` asks for, frame by frame. Exit codes follow tshark: 3 if
/// the file cannot be opened or is not a capture, 2 if it ends in the middle of a record (the
/// frames before it are still printed; 14 with the 4.6 profile).
fn run(o: &Options) -> ExitCode {
    let Some(path) = o.input.as_deref() else {
        return ExitCode::from(2);
    };
    // tshark checks the display filter before it opens the file.
    let display_filter = match filter::compile(o.display_filter.as_deref()) {
        Ok(f) => f,
        Err(code) => return code,
    };
    // tshark treats an empty input as a capture with no packets (header and BOM are still printed;
    // 14 with the 4.6 profile): `CaptureReader` accepts it and yields no frames.
    let clock = match hex::Clock::new(o.time_format.filter(|_| o.hex_time || o.text_summary())) {
        Ok(clock) => clock,
        Err(e) => {
            eprintln!("oxishark: cannot load local time zone: {e}");
            return ExitCode::from(2);
        }
    };
    let mut selection = None;
    let input = if o.two_pass {
        two_pass::scan(o, path, display_filter.as_ref()).map(|(reader, keep)| {
            selection = Some(keep);
            reader
        })
    } else {
        cli_reader(path, o.destination.is_none())
    };
    let reader = match input {
        Ok(mut reader) => {
            if o.read_format
                .is_some_and(|fmt| !fmt.matches(reader.inner.record_format()))
            {
                let source = if path == "-" {
                    "The standard input".to_owned()
                } else {
                    format!("The file \"{path}\"")
                };
                eprintln!("oxishark: {source} isn't a capture file in the requested format.");
                return ExitCode::from(if compat() == oxishark_core::Compat::V40 {
                    2
                } else {
                    3
                });
            }
            if let Err(code) = capture_log(o) {
                return code;
            }
            if o.fields.iter().any(|f| {
                args::field_spec(f, compat()).is_some_and(|s| {
                    matches!(s.name, args::IF_NAME | args::IF_DESCRIPTION | "frame")
                })
            }) {
                reader.inner.collect_interface_names(compat());
            }
            reader
        }
        Err(code) => return code,
    };
    if let Some(spec) = o.follow {
        return follow::run(spec, o, path, reader);
    }
    stream(
        o,
        path,
        reader,
        display_filter.as_ref(),
        clock,
        selection.as_ref(),
    )
}

fn preamble(out: &mut impl Write, row: &mut Vec<u8>, o: &Options) -> Sink {
    match o.format.as_deref() {
        Some("fields") if o.destination.is_none() => output::push_preamble(row, o),
        Some("psml") => text::psml_start(row),
        Some("pdml") => pdml::start(row, o.input.as_deref().unwrap_or_default()),
        _ => return Sink::Ok,
    }
    sink(out.write_all(row))
}

#[allow(clippy::too_many_lines)]
fn stream(
    o: &Options,
    path: &str,
    mut reader: Reader,
    display_filter: Option<&oxishark_filter::Filter>,
    mut clock: hex::Clock,
    selection: Option<&two_pass::Selection>,
) -> ExitCode {
    let mut capture = match prepare_output(o, &mut reader) {
        Ok(writer) => writer,
        Err(e) => {
            eprintln!("oxishark: cannot prepare output: {e}");
            return ExitCode::from(2);
        }
    };
    let mut tables = match stat_tables(o) {
        Ok(tables) => tables,
        Err(code) => return code,
    };
    let compat = compat();
    select_io_columns(&mut tables, o, display_filter, compat);
    let limits = limits();
    let mut flows = oxishark_core::Flows::new(o.prefs, limits);
    let (selectors, record_fields) = output::resolve(o, compat);
    let format = o.format.as_deref();
    let protocols: Vec<_> = args::output_protocols()
        .filter(|name| {
            selectors
                .iter()
                .flatten()
                .any(|(_, spec)| spec.name == *name && spec.nth.is_none())
        })
        .collect();
    let packet_columns = selectors
        .iter()
        .flatten()
        .any(|(_, spec)| args::PACKET_COLUMNS.contains(&spec.name));
    let comments = selectors
        .iter()
        .flatten()
        .any(|(_, spec)| spec.name == args::COMMENT);
    let filter_times = display_filter.is_some_and(time_fields::needed);
    let mut times = time_fields::Times::selected(&selectors, compat, filter_times);
    let split_lines = comments && reports::family(compat) != "4.0";
    let services = o.services.then(|| {
        if compat == oxishark_core::Compat::V40 {
            reports::Services::new()
        } else {
            reports::service_names()
        }
    });
    let summary = o.text_summary();
    let mut arp = summary.then(text::ArpHistory::default);
    let mut history = json::History::default();
    let mut dissection = Dissection::new(o, display_filter, &tables, capture.is_some(), &selectors);
    let track_udp = o.udp_fragments();
    let mut fragments = oxishark_core::stats::UdpFragments::default();
    let limit = o.count.map_or(u64::MAX, u64::from);
    let mut out = flush::Out::new(OUT_BUF, o.flush_policy(path));
    let mut row = Vec::new();
    let mut matched: Vec<bool> = Vec::new();
    let mut result = preamble(&mut out, &mut row, o);
    // With -c the reader stops before it would reach the damaged part.
    let mut dissected = oxishark_core::Fields::default();
    if protocols.contains(&"ip") || protocols.contains(&"ipv6") {
        dissected.collect_ip_labels();
    }
    // Keep dynamic labels out of filtering and out of the default path.
    let mut names = o.write_names.then(|| nrb::Names::new(o, compat));
    if o.capture_names {
        reader.inner.collect_address_names(compat, limits.max_flows);
    }
    let mut resolved = (o.capture_dns || o.capture_names).then(|| o.clone());
    let mut seen = 0u64;
    while seen < limit && result.read_more(capture.is_some()) {
        if let Some(writer) = capture.as_mut().filter(|_| !compat.legacy_cli()) {
            if let Err(error) = writer.interfaces(&mut reader.inner) {
                return save::failure(&error);
            }
        }
        match reader.next_record() {
            Ok(Some((mut fr, info))) => {
                if let Some(keep) = selection {
                    if let Some(clock) = &mut times {
                        clock.observe_origin(&fr, info.precision.is_some());
                    }
                    if !keep.contains(fr.number) {
                        continue;
                    }
                    fr.number = seen + 1;
                }
                if let Some(interval) = o.reset_count {
                    fr.number = seen % u64::from(interval) + 1;
                    if seen != 0 && fr.number == 1 {
                        eprintln!("resetting session.");
                        flows = oxishark_core::Flows::new(o.prefs, limits);
                        if let Some(ssdp) = &mut dissection.ssdp {
                            *ssdp = oxishark_core::hierarchy::SsdpConversations::default();
                        }
                    }
                }
                seen += 1;
                if let Some(opts) = resolved.as_mut().filter(|opts| opts.capture_names) {
                    if !info
                        .address_names()
                        .all(|(addr, name)| opts.hosts.learn(addr, name, limits.max_flows))
                    {
                        eprintln!("oxishark: too many captured address mappings");
                        return ExitCode::from(2);
                    }
                }
                let pos = history.observe(info);
                if let Some(times) = &mut times {
                    if o.reset_count.is_some() {
                        times.session_packet(fr.number);
                    }
                    times.observe(&fr, info.precision.is_some(), o.two_pass);
                }
                if o.hex_time || summary {
                    let precision = info
                        .precision
                        .map(|digits| o.time_precision.unwrap_or(digits));
                    clock.observe(&fr, precision, o.time_format.unwrap_or_default());
                }
                let Ok(conflict) = arp
                    .as_mut()
                    .map_or(Ok(None), |history| history.observe(&fr, limits.max_flows))
                else {
                    eprintln!("oxishark: too many ARP addresses for packet summaries");
                    return ExitCode::from(2);
                };
                // Every frame goes through the conversation table, shown or not, unless nothing
                // asked for can depend on it.
                if !dissection.frame(&fr, &info, o, compat, &mut dissected, &mut flows) {
                    continue;
                }
                if let Some(names) = &mut names {
                    if !names.observe(o, &dissected, limits.max_flows) {
                        eprintln!("oxishark: too many addresses for pcapng name resolution");
                        return ExitCode::from(2);
                    }
                }
                if track_udp && !fragments.observe(&mut dissected) {
                    eprintln!("oxishark: too many pending IPv4 UDP datagrams");
                    return ExitCode::from(2);
                }
                if dissection
                    .ssdp
                    .as_mut()
                    .is_some_and(|s| !s.observe(&mut dissected, limits.max_flows))
                {
                    eprintln!("oxishark: too many SSDP conversations");
                    return ExitCode::from(2);
                }
                if record_fields || dissection.metadata.interface {
                    info.add_fields(&mut dissected);
                }
                if dissection.metadata.packet {
                    info.add_packet_fields(&mut dissected);
                }
                if !feed(
                    &mut tables,
                    &fr,
                    &dissected,
                    o,
                    &mut matched,
                    limits.max_flows,
                ) {
                    eprintln!("oxishark: ICMP response statistics limit exceeded");
                    return ExitCode::from(2);
                }
                if let Some(clock) = times.as_ref().filter(|_| filter_times) {
                    clock.add_fields(&mut dissected);
                }
                if (format.is_some() || capture.is_some())
                    && (dissection.lazy.is_some()
                        || filter::passes(&fr, display_filter, &dissected, o))
                {
                    if let Some(clock) = &mut times {
                        if !filter_times {
                            clock.add_fields(&mut dissected);
                        }
                        if o.reset_count.is_some() && fr.number == 1 {
                            clock.accept_origin();
                        } else {
                            clock.accept();
                        }
                    }
                    if let Some(writer) = &mut capture {
                        if let Err(e) = writer.packet(&fr, info.packet_block) {
                            return save::failure(&e);
                        }
                        if format.is_none() || matches!(result, Sink::Closed) {
                            continue;
                        }
                    }
                    if !protocols.is_empty() {
                        dissected.append_ip_labels();
                        output::add_protocols(
                            &fr,
                            info,
                            &mut dissected,
                            compat,
                            &protocols,
                            services.as_ref(),
                        );
                    }
                    if packet_columns && !dissection.metadata.packet {
                        info.add_packet_fields(&mut dissected);
                    }
                    if comments && !output::add_comments(&mut dissected, info.comments, split_lines)
                    {
                        eprintln!("oxishark: too many packet comment values");
                        return ExitCode::from(2);
                    }
                    let o = resolved.as_ref().unwrap_or(o);
                    row.clear();
                    if summary {
                        let stamp = clock.summary_time(o, compat);
                        if text::packet(
                            &mut row,
                            &fr,
                            &dissected,
                            &stamp,
                            format.unwrap_or_default(),
                            conflict,
                        )
                        .is_none()
                        {
                            eprintln!("oxishark: unsupported text summary for frame {}", fr.number);
                            return ExitCode::from(2);
                        }
                        if let Some(mode) = o.hex {
                            row.push(b'\n');
                            clock.packet(&mut row, fr.data, mode, o);
                        }
                    } else if let Some(mode) = o.hex {
                        clock.packet(&mut row, fr.data, mode, o);
                    } else if format == Some("pdml") {
                        pdml::packet(&mut row, &fr, &dissected, o, &selectors);
                    } else if format == Some("fields") {
                        output::push_row(&mut row, &fr, &dissected, o, compat, &selectors);
                    } else {
                        dissected = dissected.into_structured();
                        if let Err(code) =
                            json::packet(&mut row, &fr, &dissected, o, compat, &selectors, pos)
                        {
                            return code;
                        }
                    }
                    history.displayed = Some(history.captured);
                    result = write_packet(&mut out, &row, o.line_buffered);
                }
                // Learn only after the current row, even for hidden responses.
                if let Some(opts) = resolved.as_mut().filter(|opts| opts.capture_dns) {
                    if !opts.hosts.observe(&fr, &dissected, limits.max_flows) {
                        eprintln!("oxishark: too many DNS address mappings");
                        return ExitCode::from(2);
                    }
                }
            }
            Ok(None) => break,
            Err(e) => {
                let _ = out.flush();
                eprintln!("oxishark: {}", read_error(path, &e));
                return ExitCode::from(2);
            }
        }
    }
    if let Some(writer) = capture {
        if let Err(e) = writer.finish(names, &resolved.as_ref().unwrap_or(o).hosts) {
            return save::failure(&e);
        }
    }
    match result {
        Sink::Failed(code) => return code,
        Sink::Closed => return capture_status(compat, reader.report()),
        Sink::Ok => {}
    }
    let mentions_frame = mentions_frame(o);
    let printed = history.displayed.is_some();
    finish(
        &mut out,
        resolved.as_ref().unwrap_or(o),
        printed,
        &mut tables,
        (compat, mentions_frame),
        reader.report(),
    )
}

fn finish(
    out: &mut impl Write,
    o: &Options,
    printed: bool,
    tables: &mut [StatTable],
    (compat, mentions_frame): (oxishark_core::Compat, bool),
    reader_report: Option<ReadReport>,
) -> ExitCode {
    let format = o.format.as_deref();
    if matches!(format, Some("json" | "jsonraw")) {
        if let Sink::Failed(code) = sink(out.write_all(if printed { b"\n]\n" } else { b"[]\n" })) {
            return code;
        }
    }
    if let Some(xml @ ("pdml" | "psml")) = format {
        if let Sink::Failed(code) = sink(writeln!(out, "</{xml}>")) {
            return code;
        }
    }
    let services =
        (o.services && compat != oxishark_core::Compat::V40).then(reports::service_names);
    // Statistics are printed when the capture is done, last registered first (as tshark does).
    for (stat, _) in tables.iter_mut().rev() {
        let text = match stat {
            Stat::Icmp(s) => s.render(),
            Stat::HostList => o.hosts.report(o.input.as_deref().unwrap_or("-")),
            Stat::Types(t) => t.render(compat),
            Stat::Dns(t) => {
                let Some(text) = t.render(compat) else {
                    eprintln!(
                        "oxishark: dns,tree supports only single plain UDP IN A or AAAA queries"
                    );
                    return ExitCode::from(2);
                };
                text
            }
            Stat::Lengths(t) => t.render(),
            Stat::Table(t) => t.render_with_labels(
                compat,
                |address| {
                    let numeric = address.text();
                    o.hosts.lookup(&numeric).map_or(numeric, str::to_owned)
                },
                |proto, port| {
                    services
                        .as_ref()?
                        .get(&(proto == oxishark_core::stats::Proto::Tcp, port))
                        .copied()
                },
            ),
            Stat::Io(t, _) => t.render(compat),
            Stat::Phs(t) => t.render(
                compat,
                oxishark_core::hierarchy::shows_frame(compat, mentions_frame),
            ),
        };
        if let Sink::Failed(code) = sink(out.write_all(text.as_bytes())) {
            return code;
        }
    }
    if let Sink::Failed(code) = sink(out.flush()) {
        return code;
    }
    capture_status(compat, reader_report)
}

fn capture_status(compat: oxishark_core::Compat, report: Option<ReadReport>) -> ExitCode {
    if let Some(w) = report {
        eprintln!("oxishark: {}", w.message);
        if w.opening && compat != oxishark_core::Compat::V40 {
            return ExitCode::from(3);
        }
        // 4.6 reports a damaged capture with its own exit code; 4.2 used the generic 2.
        return ExitCode::from(compat.truncated_exit_code());
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = reports::handle(&argv, compat()) {
        return code;
    }
    if let Some(code) = completion::handle(&argv) {
        return code;
    }
    if let [cmd, path, rest @ ..] = argv.as_slice() {
        if cmd == "summary" && rest.is_empty() {
            return summary::run(path);
        }
        if cmd == "table" {
            // `oxishark table <file> [-o pref:value]...`
            let mut prefs = oxishark_core::Prefs::default();
            let mut it = rest.iter();
            while let Some(a) = it.next() {
                let ok = a == "-o"
                    && it.next().is_some_and(|v| {
                        let mut defrag = args::Defrag::default();
                        args::apply_pref(&mut prefs, &mut defrag, v).is_ok()
                            && defrag.v4 != Some(true)
                            && defrag.v6.is_none()
                    });
                if !ok {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                }
            }
            return table(path, prefs);
        }
    }
    match args::parse(&argv, compat()) {
        Ok(Command::Run(o)) => run(&o),
        Ok(Command::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Command::HexHelp) => {
            println!("Usage: oxishark --hexdump <option>");
            println!("  all      Print all available data sources (frame only)");
            println!("  frames   Print original frame bytes");
            println!("  ascii    Include printable text");
            println!("  delimit  Put vertical bars around text");
            println!("  noascii  Omit text");
            if reports::family(compat()) == "4.6" {
                println!("  time     Include a timestamp before each dump");
                println!("  notime   Omit timestamps (default)");
            }
            println!("  help     Show these options");
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            println!("oxishark {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("oxishark: {}", e.message);
            if e.code == 2 && argv.is_empty() {
                eprintln!("{USAGE}");
            }
            ExitCode::from(e.code)
        }
    }
}
