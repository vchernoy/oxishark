//! `oxishark` command-line tool: a tshark-compatible front end.
//!
//! Supported so far: `-r <file|->`, live capture with `-i <interface>`,
//! `-T fields -e <field>... -E <opt=val>`, `-c N`, `-n`, `-q`, `-Q`, `-l`, and
//! `-o <pref>:FALSE` for the reassembly preferences the dissector never applies.
//! `oxishark table <file>` (internal TSV for the oracle) is kept as is. All options: `help.txt`.

mod args;
mod calendar;
mod completion;
mod filter;
mod flush;
mod follow;
mod help;
mod hex;
mod hosts;
mod json;
mod live;
mod nrb;
mod objects;
mod output;
mod ox_log;
mod pdml;
mod problems;
mod radio;
mod raw;
mod reports;
mod save;
mod summary;
mod text;
mod time_fields;
mod two_pass;

use args::{Command, Options};
use oxishark_core::dissect::FieldPlan;
use oxishark_core::options::Decoding;
use oxishark_input::{OpenFailure, ReadReport, Reader, read_error};
use std::io::{BufWriter, Read, Write};
use std::process::ExitCode;

/// The version and the commit it was built from (`build.rs`).
const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("OXISHARK_COMMIT"),
    ")"
);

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

/// Opens a capture with the input crate, imitating the tshark release chosen by `compat()`.
fn open_capture(path: &str, read_only: bool) -> Result<Reader, (String, OpenFailure)> {
    oxishark_input::open_capture(path, read_only, compat())
}

/// Decodes an opened stream with the input crate, imitating the tshark release chosen by `compat()`.
fn decode_capture(
    path: &str,
    read_only: bool,
    src: Box<dyn Read>,
) -> Result<Reader, (String, OpenFailure)> {
    oxishark_input::decode_capture(path, read_only, src, compat())
}

/// How writing the output ended.
enum Sink {
    Ok,
    /// The reader of the pipe went away: stop quietly.
    Closed,
    Failed(ExitCode),
}

/// The standard output for the packets or the capture bytes.
fn stdout(o: &Options) -> Box<dyn Write + Send> {
    if o.live.is_some() {
        oxishark_input::live_output()
    } else {
        Box::new(std::io::stdout())
    }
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

fn table(path: &str, decoding: &Decoding) -> ExitCode {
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
    let defrag = decoding.defrag;
    let mut flows = oxishark_core::Flows::new(decoding.prefs, oxishark_core::Limits::default());
    // Off unless asked for; `ip.defragment:TRUE` alone turns on both, `ipv6.defragment` is its own.
    flows.set_ip_defrag(defrag.v4 == Some(true));
    if let Some(v6) = defrag.v6 {
        flows.set_ipv6_defrag(v6);
    }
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

/// The conversation table, with IP defragmentation unless the run asked for statistics or UDP
/// follow, which do their own.
fn new_flows(o: &Options, limits: oxishark_core::Limits) -> oxishark_core::Flows {
    let mut flows = o.decoding.flows(limits);
    let run_own = (!o.stats.is_empty() && !o.phs_only()) || o.follow.is_some();
    // Statistics runs do not defragment here, but the hierarchy hides what defragmentation hides
    // (`first_fragments`) by the same preference, so a quoted whole first fragment agrees.
    if run_own {
        flows.set_ip_defrag(false);
    }
    flows
}

fn needs_flows(o: &Options) -> bool {
    !o.stats.is_empty()
        || o.fields.iter().any(|f| {
            matches!(f.as_str(), "tcp" | "http" | "ssdp") || oxishark_core::depends_on_flows(f)
        })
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
    plan: FieldPlan,
    lazy: Option<filter::Lazy<'f>>,
    use_flows: bool,
    /// What the conversation table is asked to render.
    flow_plan: FieldPlan,
    taps: bool,
    ssdp: Option<oxishark_core::hierarchy::SsdpConversations>,
    metadata: FilterMetadata,
}

impl<'f> Dissection<'f> {
    fn new(
        o: &Options,
        filter: Option<&'f oxishark_filter::Filter>,
        tables: &[StatTable],
        filtering: bool,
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
            || o.decoding
                .udp_ports
                .as_ref()
                .is_some_and(oxishark_core::dissect::UdpPorts::has_ssdp);
        let taps = !tables.is_empty() || track_ssdp || o.capture_dns || o.text_summary();
        let filters = filter.into_iter().chain(
            tables
                .iter()
                .flat_map(|(_, filters)| filters.iter().flatten()),
        );
        let interface = filters.clone().any(uses_interface);
        let packet = filters.clone().any(|f| {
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
        let use_flows = if lazy_filter.is_some() {
            output_flows
        } else if o.two_pass {
            // Without Lazy, a filter alone can need the first pass's TCP or echo answers.
            output_flows || filter.is_some_and(|f| f.needs().flows)
        } else {
            filter.is_some() || needs_flows(o) || o.text_summary()
        };
        let plan = if track_ssdp
            || o.capture_dns
            || o.write_names
            || o.udp_fragments()
            || (filter.is_some() && lazy_filter.is_none())
        {
            FieldPlan::default()
        } else {
            field_plan(format, selectors)
        };
        let lazy = lazy_filter.map(|f| {
            filter::Lazy::new(
                f,
                plan.clone(),
                output_flows,
                format.is_some() || filtering,
                format.is_some() && o.hex.is_none(),
            )
        });
        let (phs_plan, read) = read_plan(o, format, selectors, filters);
        let tapped = taps.then(|| read.clone());
        let flow_plan = tapped.clone().unwrap_or_else(|| {
            lazy.as_ref()
                .map_or_else(|| plan.clone(), filter::Lazy::flow_plan)
        });
        let plan = tapped
            .filter(|_| plan.keeps_everything() || phs_plan)
            .unwrap_or(plan);
        let (plan, flow_plan) = if o.text_summary() {
            // Without anything else that reads the packets, only what the lines need is kept.
            let alone = tables.is_empty()
                && filter.is_none()
                && !track_ssdp
                && !o.capture_dns
                && !o.write_names
                && !o.udp_fragments()
                && !o.ox_log.on();
            let plan = if alone {
                oxishark_core::info::plan()
            } else {
                read.with_lines()
            };
            (plan.clone(), plan)
        } else {
            (plan, flow_plan)
        };
        Self {
            plan,
            lazy,
            use_flows,
            flow_plan,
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
            o.decoding.udp_ports.clone(),
            Some(info),
        );
        if self.use_flows {
            if let Some(note) = flows.annotate(fr, dissected) {
                note.apply(dissected);
            }
        } else if let Some(note) = flows.defrag(fr, dissected) {
            note.apply(dissected);
        }
        true
    }
}

/// The plan for what a frame is dissected for besides the output (statistics, filters), and whether
/// it is the one of `io,phs` alone.
fn read_plan<'f>(
    o: &Options,
    format: Option<&str>,
    selectors: &[output::Selector<'_>],
    filters: impl Iterator<Item = &'f oxishark_filter::Filter>,
) -> (bool, FieldPlan) {
    // io,phs reads only protocol chains, taps and SSDP's two HTTP fields (included in every
    // selective FieldPlan); other taps read fields that no list has, except TLS and the scaled
    // window and the times of TCP (the packet list asks for its own).
    let phs_plan = o.phs_only()
        && !o.reference
        && format.is_none()
        && selectors.is_empty()
        && !o.capture_dns
        && !o.write_names
        && !o.text_summary()
        && !o.ox_log.on();
    let filters = filters.map(filter::plan);
    let plan = if phs_plan {
        filters
            .fold(FieldPlan::new(std::iter::empty()), |acc, f| acc.union(&f))
            .with_narrow_stats()
    } else {
        let shown = (format.is_some() && !o.text_summary() || !selectors.is_empty())
            .then(|| field_plan(format, selectors));
        FieldPlan::all_but_unread(filters.chain(shown))
    };
    (phs_plan, plan)
}

fn field_plan(format: Option<&str>, selectors: &[output::Selector<'_>]) -> FieldPlan {
    // A layer number counts runs of protocol names, and a protocol is shown from its fields:
    // both read fields outside the requested columns.
    let plain = format == Some("fields")
        && selectors.iter().flatten().all(|(_, spec)| {
            spec.nth.is_none()
                && (matches!(spec.name, "frame" | "ip" | "ipv6")
                    || !args::is_output_protocol(spec.name))
        });
    if !plain {
        return FieldPlan::default();
    }
    let mut names = Vec::new();
    for (_, spec) in selectors.iter().flatten() {
        if let Some((def, _)) = spec.bits {
            def.each_dependency(|name| names.push(name));
        } else {
            let (a, b) = oxishark_core::table::sources(spec.name);
            names.extend([a, b]);
        }
    }
    FieldPlan::new(names.into_iter())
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

/// Starts the statistics snapshots (SIGUSR1/SIGINFO, `--stats-interval`, `--stats-file`) and makes
/// the reader count its frames into them.
pub(crate) fn start_stats(
    o: &Options,
    reader: &mut Reader,
) -> Result<oxishark_input::Stats, ExitCode> {
    match oxishark_input::Stats::start(&o.snapshot_config()) {
        Ok(stats) => {
            reader.set_stats(stats.clone());
            Ok(stats)
        }
        Err(e) => {
            eprintln!("oxishark: cannot start statistics: {e}");
            Err(ExitCode::from(2))
        }
    }
}

fn prepare_output(o: &Options, reader: &mut Reader) -> std::io::Result<Option<save::Writer>> {
    let header = reader.output_header();
    let format = if o.live.is_some() {
        live::file_format(o, header)
    } else {
        o.capture_format.as_deref()
    };
    if o.format.as_deref() == Some("jsonraw")
        && header.is_some_and(|(link, _, _)| !raw::supported_link(link))
    {
        return Err(std::io::Error::other("unsupported jsonraw link type"));
    }
    if o.destination.is_some()
        && header.is_none()
        && matches!(
            format,
            Some("pcap" | "nsecpcap" | "modpcap" | "rh6_1pcap" | "snoop")
        )
    {
        let link = reader.inner.prepare_pcap_linktype()?;
        if !matches!(link, 1 | 101 | 113 | 228 | 229 | 276) {
            return Err(std::io::Error::other(
                "unsupported pcapng link type for conversion",
            ));
        }
        return save::open(o, Some((link, 262_144, true)), format);
    }
    if let (Some(path), None, None | Some("pcapng")) = (&o.destination, header, format) {
        let mut blocks = oxishark_core::capture::CopyBlocks::default();
        if o.live.is_some() {
            blocks.keep_all_statistics();
        }
        let sections = !compat().legacy_cli();
        let header = reader
            .inner
            .prepare_pcapng_copy(&o.comments, sections, &mut blocks)?;
        return save::copy(o, path, &header, blocks).map(Some);
    }
    save::open(o, header, format)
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
    let mut tables = stat_tables_unmarked(o)?;
    // Some tables count differently when the run has a filter anywhere.
    let filtered = o.display_filter.is_some()
        || tables
            .iter()
            .any(|(_, filters)| filters.iter().any(Option::is_some));
    for (stat, _) in &mut tables {
        if let Stat::Types(t) = stat {
            t.set_filtered(filtered);
        }
    }
    Ok(tables)
}

fn stat_tables_unmarked(o: &Options) -> Result<Vec<StatTable>, ExitCode> {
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
                        .first_fragments(o.decoding.defrag.v4 == Some(false)),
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

const IO_STAT_LIMIT: &str = "io,stat interval-column limit (20000000 displayed or 1000000 occupied cells) exceeded; choose a larger interval or fewer columns";

/// Hands one frame to every statistic. `timed`: whether the file has a time for it.
fn feed(
    tables: &mut [StatTable],
    clock: &mut oxishark_core::stats::StatClock,
    (fr, timed): (&oxishark_core::Frame<'_>, bool),
    dissected: &oxishark_core::Fields,
    o: &Options,
    matched: &mut Vec<bool>,
    max_flows: usize,
) -> Result<(), &'static str> {
    if tables.is_empty() {
        return Ok(());
    }
    let own = fr;
    let moved = clock.frame(own, timed);
    let fr = moved.as_ref().unwrap_or(own);
    for (stat, fs) in tables {
        let passes = || filter::passes(fr, fs.first().and_then(Option::as_ref), dissected, o);
        match stat {
            Stat::Icmp(s) => {
                // (a response time is the difference of the times in the file)
                if !s.add_filtered(own, dissected, max_flows, passes()) {
                    return Err("ICMP response statistics limit exceeded");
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
                    h.add_frame(dissected, fr.orig_len, dissected.compat());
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
                io.lasts(clock.span());
                if io.text_limit_exceeded() {
                    return Err(IO_STAT_LIMIT);
                }
            }
        }
    }
    Ok(())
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
    let enabled = o.log_info && o.log_capture && o.live.is_none();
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
    let path = o.input.as_deref().unwrap_or(live::NAME);
    if let Some(code) = live::files(o) {
        return code;
    }
    // tshark checks the display filter before it opens the file.
    let display_filter = match filter::compile(o.display_filter.as_deref()) {
        Ok(f) => f,
        Err(code) => return code,
    };
    // tshark treats an empty input as a capture with no packets (header and BOM are still printed;
    // 14 with the 4.6 profile): `CaptureReader` accepts it and yields no frames.
    let logs = match ox_log::Run::start(o) {
        Ok(logs) => logs,
        Err(code) => return code,
    };
    let clock = match hex::Clock::new(o.time_format.filter(|_| o.hex_time || o.text_summary())) {
        Ok(clock) => clock,
        Err(e) => return no_zone(&e),
    };
    let mut selection = None;
    let input = if o.two_pass {
        two_pass::scan(o, path, display_filter.as_ref()).map(|(reader, keep)| {
            selection = Some(keep);
            reader
        })
    } else if let Some(capture) = &o.live {
        live::open(capture)
    } else {
        cli_reader(path, o.destination.is_none())
    };
    let reader = match input {
        Ok(mut reader) => {
            // No file for a capture that did not start.
            if o.live.is_some() && o.destination.is_some() && reader.is_empty() {
                return live::end(&mut reader, 0, o).unwrap_or(ExitCode::SUCCESS);
            }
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
            // The first of two passes has applied it to the packets that the read filter keeps.
            reader.stop_at_offset(o.stop_offset.filter(|_| !o.two_pass));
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
        logs,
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

/// The exit status of `--ox-strict` when nothing else failed and analysis state was dropped.
const STATE_LOST_EXIT: u8 = 20;

/// Says on the standard error what the run could not keep (once, after the output), and turns an
/// otherwise successful exit into [`STATE_LOST_EXIT`] with `--ox-strict`. A failure of the run
/// (read, write, truncated capture) keeps its own status.
/// A reader that closed the pipe early is no failure of the run (the status stays as it is without
/// the option), so it is not turned into 20 either.
fn state_report(
    o: &Options,
    (lost, closed): (&oxishark_core::LostState, bool),
    code: ExitCode,
) -> ExitCode {
    if lost.is_empty() {
        return code;
    }
    if !o.silent {
        eprintln!("{}", state_message(lost));
    }
    if o.strict_state && !closed && code == ExitCode::SUCCESS {
        return ExitCode::from(STATE_LOST_EXIT);
    }
    code
}

/// The diagnostic line: what was dropped and which results can be incomplete. The counts are of
/// dropped items; the number of changed rows is not known.
fn state_message(lost: &oxishark_core::LostState) -> String {
    let mut parts = Vec::new();
    let mut fields = Vec::new();
    let mut advice = Vec::new();
    let mut add =
        |n: u64, (one, many): (&str, &str), affects: &'static str, raise: &'static str| {
            if n != 0 {
                parts.push(format!("{n} {}", if n == 1 { one } else { many }));
                fields.push(affects);
                if !advice.contains(&raise) {
                    advice.push(raise);
                }
            }
        };
    add(
        lost.tcp_conversations,
        ("TCP conversation", "TCP conversations"),
        "tcp.stream, tcp.seq, tcp.window_size, tcp.time_relative, tcp.time_delta, tcp.analysis.*, tcp.reassembled.* and the HTTP, DNS and TLS fields read from reassembled TCP data",
        "OXISHARK_MAX_FLOWS, OXISHARK_MAX_SEGMENTS or OXISHARK_MAX_REASM_BYTES",
    );
    add(
        lost.pending_pings,
        ("ping waiting for a reply", "pings waiting for a reply"),
        "icmp.resp_to, icmp.resptime, icmp.resp_in and icmp.no_resp",
        "OXISHARK_MAX_FLOWS",
    );
    add(
        lost.pending_dns,
        (
            "DNS query waiting for an answer",
            "DNS queries waiting for an answer",
        ),
        "dns.response_to and dns.time",
        "OXISHARK_MAX_FLOWS",
    );
    add(
        lost.udp_conversations,
        ("UDP conversation", "UDP conversations"),
        "udp.stream",
        "",
    );
    add(
        lost.ip_datagrams,
        ("unfinished IP datagram", "unfinished IP datagrams"),
        "ip.reassembled_in and the reassembled data",
        "",
    );
    let configurable: Vec<_> = advice.iter().filter(|a| !a.is_empty()).copied().collect();
    let how = if configurable.is_empty() {
        "These limits are fixed and cannot be raised".to_owned()
    } else {
        let fixed = if advice.contains(&"") {
            "; the UDP and IP fragment limits are fixed"
        } else {
            ""
        };
        format!(
            "Raise {} (0 removes a limit) and run again{fixed}",
            configurable.join(" or ")
        )
    };
    format!(
        "oxishark: warning: to stay within its memory limits oxishark forgot {}; the output is complete for what each packet shows by itself, but these fields can be incomplete or different from a run with enough room: {}. {how}; --ox-strict makes this exit with status {STATE_LOST_EXIT}.",
        parts.join(", "),
        fields.join("; ")
    )
}

#[allow(clippy::too_many_arguments)]
fn stream(
    o: &Options,
    path: &str,
    reader: Reader,
    display_filter: Option<&oxishark_filter::Filter>,
    clock: hex::Clock,
    selection: Option<&two_pass::Selection>,
    logs: Option<ox_log::Run<'_>>,
) -> ExitCode {
    let mut lost = oxishark_core::LostState::default();
    let mut closed = false;
    let code = stream_run(
        (o, path),
        reader,
        display_filter,
        clock,
        selection,
        logs,
        (&mut lost, &mut closed),
    );
    state_report(o, (&lost, closed), code)
}

fn no_zone(e: &tz::Error) -> ExitCode {
    eprintln!("oxishark: cannot load local time zone: {e}");
    ExitCode::from(2)
}

#[allow(clippy::too_many_lines)]
fn stream_run(
    (o, path): (&Options, &str),
    mut reader: Reader,
    display_filter: Option<&oxishark_filter::Filter>,
    mut clock: hex::Clock,
    selection: Option<&two_pass::Selection>,
    mut logs: Option<ox_log::Run<'_>>,
    (lost, closed): (&mut oxishark_core::LostState, &mut bool),
) -> ExitCode {
    let stats = match start_stats(o, &mut reader) {
        Ok(stats) => stats,
        Err(code) => return code,
    };
    let mut tables = match stat_tables(o) {
        Ok(tables) => tables,
        Err(code) => return code,
    };
    // Last, so that no other error leaves a file behind.
    let mut capture = match prepare_output(o, &mut reader) {
        Ok(writer) => writer,
        Err(e) => {
            return live::abandon(&mut reader, o, || save::not_prepared(o, &e));
        }
    };
    let compat = compat();
    select_io_columns(&mut tables, o, display_filter, compat);
    let limits = limits();
    let mut flows = new_flows(o, limits);
    if let Some(keep) = selection {
        flows.set_reassembled_in(std::sync::Arc::clone(&keep.reassembled));
        if let Some(echoes) = &keep.echoes {
            flows.set_echo_answers(std::sync::Arc::clone(echoes));
        }
    }
    let (selectors, record_fields) = output::resolve(o, compat);
    let mut rows = output::Rows::new(&selectors);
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
    let mut times = match time_fields::Times::selected(&selectors, compat, filter_times) {
        Ok(times) => times,
        Err(e) => return no_zone(&e),
    };
    let split_lines = comments && reports::family(compat) != "4.0";
    let services = o.services.then(|| reports::Services::for_profile(compat));
    let summary = o.text_summary();
    let mut echoes = summary.then(oxishark_core::stats::EchoHistory::default);
    let tree = display_filter.is_some()
        || tables.iter().any(|(stat, filters)| {
            matches!(stat, Stat::Phs(_) | Stat::Io(..) | Stat::HostList)
                || filters.iter().any(Option::is_some)
        });
    let mut claims = summary.then(oxishark_core::info::Claims::default);
    let mut arp = summary.then(text::ArpHistory::default);
    let mut history = json::History::default();
    // A live capture counts the frames that pass the filter, whatever else is done with them.
    let filtering = capture.is_some() || o.live.is_some();
    let mut dissection = Dissection::new(o, display_filter, &tables, filtering, &selectors);
    flows.set_plan(dissection.flow_plan.clone());
    let track_udp = o.udp_fragments();
    let mut fragments = oxishark_core::stats::UdpFragments::default();
    let mut v6_fragments = o
        .v6_fragments()
        .then(oxishark_core::StatsFragments::default);
    let limit = o.count.map_or(u64::MAX, u64::from);
    // The second pass ends with the last packet that the first one kept, or goes on to the damage
    // that the first one met and reports it (#1106).
    let limit = selection.map_or(
        limit,
        |keep| if keep.damaged { u64::MAX } else { keep.kept },
    );
    let mut out = flush::Out::new(OUT_BUF, o.flush_policy(path), stdout(o));
    let mut row = Vec::new();
    let mut matched: Vec<bool> = Vec::new();
    let mut stat_clock = oxishark_core::stats::StatClock::new(compat);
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
    // Lines of the packet list that tshark may word differently.
    let mut forgotten = false;
    let (mut listed, mut marked) = (0u64, 0u64);
    // Frames of a live capture that passed the display filter: what tshark reports as captured.
    let mut accepted = 0u64;
    let live = o.live.is_some();
    // The packets are saved as they are, without dissecting: a live capture that only saves, and
    // a file that is only copied (also used for file copies, #867).
    let copy_only = (live::only_saves(o) || live::file_only_copies(o)) && logs.is_none();
    let mut export = o
        .export_objects
        .as_ref()
        .map(|spec| objects::Export::new(spec, compat));
    while seen < limit && result.read_more(capture.is_some() || logs.is_some()) {
        if live {
            if let Err(e) = live::settle(capture.as_mut(), &reader) {
                return save::failure(&e);
            }
        }
        let blocks = capture.as_mut().map_or(Ok(()), |w| w.blocks(&mut reader));
        let next = match blocks {
            Ok(()) => reader.next_record(),
            Err(e) => Err(e),
        };
        match next {
            Ok(Some((mut fr, info))) => {
                if let Some(export) = &mut export {
                    export.frame(&fr);
                }
                if let Some(keep) = selection {
                    if let Some(clock) = &mut times {
                        clock.observe_origin(&fr, info.precision.is_some());
                    }
                    let verdict = keep.verdict(fr.number);
                    // A rejected frame counts as the one that would come next.
                    fr.number = seen + 1;
                    if verdict != two_pass::Verdict::Kept {
                        if verdict != two_pass::Verdict::Rejected {
                            let plan = FieldPlan::new(std::iter::empty());
                            let info = Some(&info);
                            plan.extract_record(&fr, compat, &mut dissected, false, None, info);
                            let shown = verdict == two_pass::Verdict::PassedOn;
                            flows.defrag_rejected(&fr, &dissected, shown);
                        }
                        continue;
                    }
                }
                if let Some(interval) = o.reset_count {
                    fr.number = seen % u64::from(interval) + 1;
                    if seen != 0 && fr.number == 1 {
                        eprintln!("resetting session.");
                        lost.add(&flows.lost());
                        flows = new_flows(o, limits);
                        flows.set_plan(dissection.flow_plan.clone());
                        if let Some(ssdp) = &mut dissection.ssdp {
                            *ssdp = oxishark_core::hierarchy::SsdpConversations::default();
                        }
                    }
                }
                seen += 1;
                if copy_only {
                    if let Err(e) = live::copy(capture.as_mut(), &fr, info.packet_block) {
                        return save::failure(&e);
                    }
                    accepted += 1;
                    continue;
                }
                if let Some(logs) = &mut logs {
                    logs.frame(&fr);
                    // Nothing else needs the frame: only logs were asked for, or the reader of the
                    // packets is gone. The filter still decides which ones the count at the end
                    // of a live capture has.
                    let idle = logs.alone || (capture.is_none() && matches!(result, Sink::Closed));
                    if idle && !(live && display_filter.is_some()) {
                        accepted += 1;
                        continue;
                    }
                }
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
                // (a full history starts again, and the lines say that they are not certain)
                let conflict = arp.as_mut().and_then(|history| {
                    history.observe(&fr, limits.max_flows).unwrap_or_else(|()| {
                        forgotten = true;
                        *history = text::ArpHistory::default();
                        None
                    })
                });
                // Every frame goes through the conversation table, shown or not, unless nothing
                // asked for can depend on it.
                if !dissection.frame(&fr, &info, o, compat, &mut dissected, &mut flows) {
                    continue;
                }
                let request = echoes.as_mut().and_then(|history| {
                    let found = history.observe(fr.number, &dissected, limits.max_flows);
                    found.unwrap_or_else(|_| {
                        forgotten = true;
                        *history = oxishark_core::stats::EchoHistory::default();
                        None
                    })
                });
                let claimed = claims.as_mut().is_some_and(|c| c.observe(&fr, &dissected));
                if let Some(names) = &mut names {
                    if !names.observe(o, &dissected, limits.max_flows) {
                        eprintln!("oxishark: too many addresses for pcapng name resolution");
                        return ExitCode::from(2);
                    }
                }
                if let Some(v6) = &mut v6_fragments {
                    v6.observe(&fr, &mut dissected);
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
                if let Err(message) = feed(
                    &mut tables,
                    &mut stat_clock,
                    (&fr, info.precision.is_some()),
                    &dissected,
                    o,
                    &mut matched,
                    limits.max_flows,
                ) {
                    eprintln!("oxishark: {message}");
                    return ExitCode::from(2);
                }
                if let Some(clock) = times.as_ref().filter(|_| filter_times) {
                    clock.add_fields(&mut dissected);
                }
                let pass = || {
                    dissection.lazy.is_some() || filter::passes(&fr, display_filter, &dissected, o)
                };
                if format.is_none() && capture.is_none() {
                    accepted += u64::from(live && pass());
                } else if pass() {
                    accepted += 1;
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
                            services,
                            o.mac_names,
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
                        let context = oxishark_core::info::Context {
                            conflict,
                            request,
                            claimed,
                            tree,
                            services: o.services,
                            forgotten,
                        };
                        let exact = text::packet(
                            &mut row,
                            &fr,
                            &dissected,
                            &stamp,
                            format.unwrap_or_default(),
                            (context, o.mac_names),
                        );
                        listed += 1;
                        marked += u64::from(!exact);
                        if let Some(mode) = o.hex {
                            row.push(b'\n');
                            clock.packet(&mut row, fr.data, mode, o);
                        }
                    } else if let Some(mode) = o.hex {
                        clock.packet(&mut row, fr.data, mode, o);
                    } else if format == Some("pdml") {
                        pdml::packet(&mut row, &fr, &dissected, o, &selectors);
                    } else if format == Some("fields") {
                        rows.push(&mut row, &fr, &dissected, o, compat);
                    } else if let Err(code) =
                        json::packet(&mut row, &fr, &dissected, o, compat, &selectors, pos)
                    {
                        return code;
                    }
                    history.displayed = Some(history.captured);
                    result = write_packet(&mut out, &row, o.line_buffered);
                    stats.add_shown();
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
                lost.add(&flows.lost());
                if let Some(v6) = &v6_fragments {
                    lost.ip_datagrams += v6.dropped();
                }
                // As tshark does, keep what was read so far as a complete file.
                if let Some(mut writer) = capture {
                    writer.end_early(&reader);
                    if let Err(e) = writer.finish(None, &o.hosts) {
                        return save::failure(&e);
                    }
                }
                return ExitCode::from(2);
            }
        }
    }
    lost.add(&flows.lost());
    if let Some(v6) = &v6_fragments {
        lost.ip_datagrams += v6.dropped();
    }
    stats.finish();
    if let Some(export) = &mut export {
        export.finish();
    }
    // Whether frames came or not, tshark's tables are printed. Logs of a capture that failed or was
    // interrupted before it began would only replace those of an earlier run.
    let counts = (seen >= limit, accepted);
    let (failure, began) = match live::finish(&mut reader, capture.as_mut(), counts, o) {
        Ok(end) => end,
        Err(e) => return save::failure(&e),
    };
    if !began && seen == 0 {
        logs = None;
    }
    if let Some(mut writer) = capture {
        if reader.report().is_some() {
            writer.end_early(&reader);
        }
        if let Err(e) = writer.finish(names, &resolved.as_ref().unwrap_or(o).hosts) {
            return save::failure(&e);
        }
    }
    match result {
        Sink::Failed(code) => return code,
        // The logs are complete all the same.
        Sink::Closed => {
            *closed = true;
            let code = capture_status(compat, reader.report());
            return match logs.map_or(Ok(()), ox_log::Run::finish) {
                Ok(()) => failure.unwrap_or(code),
                Err(failed) => failed.apply(failure.unwrap_or(code)),
            };
        }
        Sink::Ok => {}
    }
    let mentions_frame = mentions_frame(o);
    let printed = history.displayed.is_some();
    let code = finish(
        &mut out,
        resolved.as_ref().unwrap_or(o),
        printed,
        &mut tables,
        (compat, mentions_frame),
        reader.report(),
    );
    if marked > 0 && !o.silent {
        eprintln!("{}", text::note(marked, listed));
    }
    match logs.map_or(Ok(()), ox_log::Run::finish) {
        Ok(()) => failure.unwrap_or(code),
        Err(failed) => failed.apply(failure.unwrap_or(code)),
    }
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
    let services = (o.services && compat != oxishark_core::Compat::V40)
        .then(|| reports::Services::for_profile(compat));
    // Statistics are printed when the capture is done, last registered first (as tshark does).
    for (stat, _) in tables.iter_mut().rev() {
        let text = match stat {
            Stat::Icmp(s) => s.render(),
            Stat::HostList => o.hosts.report(o.input.as_deref().unwrap_or(live::NAME)),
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
                    if o.mac_names && address.is_mac() {
                        return oxishark_core::names::resolve_mac_text(&numeric);
                    }
                    o.hosts.lookup(&numeric).map_or(numeric, str::to_owned)
                },
                |proto, port| {
                    let transport = match proto {
                        oxishark_core::stats::Proto::Tcp => oxishark_core::names::Transport::Tcp,
                        oxishark_core::stats::Proto::Udp => oxishark_core::names::Transport::Udp,
                        _ => return None,
                    };
                    services?.get(transport, port)
                },
            ),
            Stat::Io(t, _) => {
                if t.text_limit_exceeded() {
                    eprintln!("oxishark: {IO_STAT_LIMIT}");
                    return ExitCode::from(2);
                }
                if let Sink::Failed(code) = sink(t.render_to(compat, out)) {
                    return code;
                }
                continue;
            }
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

pub(crate) fn capture_status(
    compat: oxishark_core::Compat,
    report: Option<ReadReport>,
) -> ExitCode {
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

/// Prints a help text; a reader that has gone (`| head`) is no error.
fn print_help(text: &str) -> ExitCode {
    match sink(std::io::stdout().write_all(text.as_bytes())) {
        Sink::Failed(code) => code,
        _ => ExitCode::SUCCESS,
    }
}

/// `oxishark summary <file|->`.
fn summary_command(args: &[String]) -> ExitCode {
    match args {
        _ if help::wanted(args) => print_help(help::SUMMARY),
        [path] => summary::run(path),
        _ => {
            eprintln!("oxishark: summary needs one capture file (see oxishark summary -h)");
            ExitCode::from(2)
        }
    }
}

/// `oxishark table <file> [-o pref:value]...`
fn table_command(args: &[String]) -> ExitCode {
    if help::wanted(args) {
        return print_help(help::TABLE);
    }
    let usage = || {
        eprintln!(
            "oxishark: table needs one capture file and takes only -o (see oxishark table -h)"
        );
        ExitCode::from(2)
    };
    let Some((path, rest)) = args.split_first() else {
        return usage();
    };
    let mut decoding = Decoding::default();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let ok = a == "-o"
            && it
                .next()
                .is_some_and(|v| decoding.set_preference(v).is_ok());
        if !ok {
            return usage();
        }
    }
    table(path, &decoding)
}

fn main() -> ExitCode {
    let argv: Result<Vec<String>, _> = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect();
    let argv = match argv {
        Ok(argv) => argv,
        Err(bad) => {
            eprintln!("oxishark: {} is not valid UTF-8", bad.to_string_lossy());
            return ExitCode::from(2);
        }
    };
    if let Some(code) = reports::handle(&argv, compat()) {
        return code;
    }
    if let Some(code) = completion::handle(&argv) {
        return code;
    }
    match argv.as_slice() {
        [] => {
            // Nothing was done, so no success for a script that calls it like this.
            eprint!("{}", help::start());
            return ExitCode::from(2);
        }
        [cmd, rest @ ..] if cmd == "summary" => return summary_command(rest),
        [cmd, rest @ ..] if cmd == "problems" => return problems::command(rest),
        [cmd, rest @ ..] if cmd == "analyze" => return problems::analyze_command(rest),
        [cmd, rest @ ..] if cmd == "table" => return table_command(rest),
        _ => {}
    }
    match args::parse(&argv, compat()) {
        Ok(Command::Run(o)) => run(&o),
        Ok(Command::Interfaces) => live::print_list(oxishark_input::list_interfaces(), 1),
        Ok(Command::LinkTypes(interfaces)) => {
            live::print_list(oxishark_input::list_link_types(&interfaces), 5)
        }
        Ok(Command::Help) => print_help(&help::options()),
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
            println!("oxishark {VERSION}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("oxishark: {}", e.message);
            ExitCode::from(e.code)
        }
    }
}

#[cfg(test)]
mod state_message_tests {
    use super::state_message;
    use oxishark_core::LostState;

    #[test]
    fn counts_agree_in_number_and_advice_follows_the_kind() {
        let one = LostState {
            tcp_conversations: 1,
            ..LostState::default()
        };
        let text = state_message(&one);
        assert!(text.contains("forgot 1 TCP conversation;"), "{text}");
        assert!(text.contains("Raise OXISHARK_MAX_FLOWS"), "{text}");
        let fixed = LostState {
            udp_conversations: 2,
            ip_datagrams: 1,
            ..LostState::default()
        };
        let text = state_message(&fixed);
        assert!(
            text.contains("2 UDP conversations, 1 unfinished IP datagram"),
            "{text}"
        );
        assert!(text.contains("limits are fixed"), "{text}");
        assert!(!text.contains("OXISHARK_MAX"), "{text}");
        let both = LostState {
            pending_pings: 1,
            udp_conversations: 1,
            ..LostState::default()
        };
        let text = state_message(&both);
        assert!(
            text.contains("Raise OXISHARK_MAX_FLOWS (0 removes"),
            "{text}"
        );
        assert!(
            text.contains("UDP and IP fragment limits are fixed"),
            "{text}"
        );
    }
}
