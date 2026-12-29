//! tshark-style command line parsing.
//!
//! Mirrors what tshark 4.2.2 accepts for the supported subset (`-r -T -e -E -c -n -q -Q -l`): clustered
//! short options (`-nq`), attached arguments (`-c5`, `-Tfields`), `--` and the same error
//! messages and exit codes (1 for bad arguments). Options tshark knows but we do not implement
//! exit with 2 so scripts can tell "wrong" from "not yet supported".

use oxishark_core::{Compat, Prefs};

/// What to put around each printed value (`-E quote=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Quote {
    /// `quote=n` (default): no quotes.
    None,
    /// `quote=d`.
    Double,
    /// `quote=s`.
    Single,
}

/// Which occurrence of a repeated field to print (`-E occurrence=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Occurrence {
    /// `f`.
    First,
    /// `l`.
    Last,
    /// `a` (default): all, joined by the aggregator.
    All,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadFormat {
    Pcap,
    Pcapng,
    Snoop,
}

impl ReadFormat {
    fn parse(value: &str) -> Result<Self, CliError> {
        match value {
            "Wireshark/tcpdump/... - pcap" => Ok(Self::Pcap),
            "Wireshark/... - pcapng" => Ok(Self::Pcapng),
            "Snoop, Shomiti/Finisar Surveyor" => Ok(Self::Snoop),
            "" | "pcap" | "pcapng" | "snoop" | "nsecpcap" => Err(bad(format!(
                "\"{value}\" isn't a valid read file format type\nUse Wireshark/tcpdump/... - pcap, Wireshark/... - pcapng or Snoop, Shomiti/Finisar Surveyor"
            ))),
            _ => Err(unsupported(format!("unsupported read format: {value}"))),
        }
    }

    pub(crate) fn matches(self, actual: oxishark_core::capture::RecordFormat) -> bool {
        use oxishark_core::capture::RecordFormat;
        matches!(
            (self, actual),
            (Self::Pcap, RecordFormat::Pcap)
                | (Self::Pcapng, RecordFormat::Pcapng { .. })
                | (Self::Snoop, RecordFormat::Snoop)
        )
    }
}

/// Parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // one bool per command-line switch
pub(crate) struct Options {
    /// Group repeated raw layers with `--no-duplicate-keys`.
    pub(crate) unique_keys: bool,
    /// Request packet coloring. Raw trees can include extra metadata.
    pub(crate) color: bool,
    pub(crate) log_file: Option<String>,
    /// `--ox-strict`: exit with status 20 when the run dropped analysis state and nothing failed.
    pub(crate) strict_state: bool,
    pub(crate) log_info: bool,
    pub(crate) services: bool,
    /// MAC address names (`-N m`, on by default as in tshark).
    pub(crate) mac_names: bool,
    pub(crate) log_capture: bool,
    pub(crate) hosts: crate::hosts::Hosts,
    pub(crate) capture_names: bool,
    pub(crate) capture_dns: bool,
    /// `-r` value; `-` means standard input.
    pub(crate) input: Option<String>,
    /// Live capture (`-i`), if no file is read.
    pub(crate) live: Option<oxishark_input::CaptureOptions>,
    /// `-a filesize:N` with `-r`: the last packet is the first one that begins at this byte of the
    /// capture or later.
    pub(crate) stop_offset: Option<u64>,
    /// `-Q`: no messages about a live capture.
    pub(crate) silent: bool,
    /// `-g` with a live capture: the group may read the file written with `-w`.
    pub(crate) group: bool,
    pub(crate) read_format: Option<ReadFormat>,
    pub(crate) hex: Option<crate::hex::Ascii>,
    pub(crate) hex_time: bool,
    pub(crate) hms: Option<bool>,
    pub(crate) time_precision: Option<u32>,
    pub(crate) time_format: Option<crate::hex::Time>,
    pub(crate) packet_separator: Option<String>,
    pub(crate) comments: Vec<String>,
    pub(crate) write_names: bool,
    pub(crate) destination: Option<String>,
    pub(crate) capture_format: Option<String>,
    pub(crate) compression: Option<crate::save::Codec>,
    /// `-T` value, validated against tshark's list of formats.
    pub(crate) format: Option<String>,
    /// Fixed offset east of UTC in seconds for the JSON/EK index date only.
    pub(crate) index_offset: Option<i32>,
    /// `-e` values in order.
    pub(crate) fields: Vec<String>,
    /// `-E header=y`.
    pub(crate) header: bool,
    /// `-E bom=y`.
    pub(crate) bom: bool,
    /// `-E separator=` (default tab).
    pub(crate) separator: u8,
    /// `-E aggregator=` (default comma).
    pub(crate) aggregator: u8,
    /// `-E quote=`.
    pub(crate) quote: Quote,
    /// `-E occurrence=`.
    pub(crate) occurrence: Occurrence,
    /// `-c`: stop after this many packets.
    pub(crate) count: Option<u32>,
    pub(crate) reset_count: Option<u32>,
    /// `-q` or `-Q` for saved captures.
    pub(crate) quiet: bool,
    pub(crate) print_packets: bool,
    /// Flush each printed packet with `-l`.
    pub(crate) line_buffered: bool,
    /// `--flush-lines`: flush stdout when this many lines are buffered.
    pub(crate) flush_lines: Option<u64>,
    /// `--flush-interval`: flush stdout when the oldest buffered output is this old.
    pub(crate) flush_interval: Option<std::time::Duration>,
    /// `--stats-interval`: print a statistics snapshot this often.
    pub(crate) stats_interval: Option<std::time::Duration>,
    /// `--stats-file`: append statistics snapshots to this file as JSON lines.
    pub(crate) stats_file: Option<std::path::PathBuf>,
    pub(crate) two_pass: bool,
    pub(crate) read_filter: Option<String>,
    /// `-Y`: display filter expression.
    pub(crate) display_filter: Option<String>,
    pub(crate) udp_ports: Option<oxishark_core::dissect::UdpPorts>,
    /// `--reference` / `--no-optimize`: evaluate the filter with the plain reference path.
    pub(crate) reference: bool,
    /// `-o tcp.analyze_sequence_numbers:` and `-o tcp.relative_sequence_numbers:`.
    pub(crate) prefs: Prefs,
    pub(crate) follow: Option<crate::follow::Spec>,
    /// `--export-objects http,<dir>`.
    pub(crate) export_objects: Option<crate::objects::Spec>,
    /// `--ox-log`, `--ox-rules`, `--ox-fingerprints`, `--ox-log-dir` and `--ox-log-format`.
    pub(crate) ox_log: crate::ox_log::Spec,
    /// `-z` statistics in the order given (tshark prints them in the reverse order).
    pub(crate) stats: Vec<StatArg>,
    pub(crate) defrag: Defrag,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            unique_keys: false,
            color: false,
            log_file: None,
            strict_state: false,
            log_info: false,
            services: false,
            mac_names: true,
            log_capture: true,
            hosts: crate::hosts::Hosts::default(),
            capture_names: false,
            capture_dns: false,
            input: None,
            live: None,
            stop_offset: None,
            silent: false,
            group: false,
            read_format: None,
            hex: None,
            hex_time: false,
            hms: None,
            time_precision: None,
            time_format: None,
            packet_separator: None,
            comments: Vec::new(),
            write_names: false,
            destination: None,
            capture_format: None,
            compression: None,
            format: None,
            index_offset: None,
            fields: Vec::new(),
            header: false,
            bom: false,
            separator: b'\t',
            aggregator: b',',
            quote: Quote::None,
            occurrence: Occurrence::All,
            count: None,
            reset_count: None,
            quiet: false,
            print_packets: false,
            line_buffered: false,
            flush_lines: None,
            flush_interval: None,
            stats_interval: None,
            stats_file: None,
            two_pass: false,
            read_filter: None,
            display_filter: None,
            udp_ports: None,
            reference: false,
            prefs: Prefs::default(),
            follow: None,
            export_objects: None,
            ox_log: crate::ox_log::Spec::default(),
            stats: Vec::new(),
            defrag: Defrag::default(),
        }
    }
}

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    /// Dissect and print.
    Run(Box<Options>),
    /// `-h` / `--help`.
    Help,
    HexHelp,
    /// `-D`: list the interfaces.
    Interfaces,
    /// `-L`: list the link-layer types of these interfaces.
    LinkTypes(Vec<oxishark_input::Interface>),
    /// `-v` / `--version`.
    Version,
}

/// A command line error: message for stderr and process exit code.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CliError {
    /// Exit code (1 = invalid arguments as in tshark, 2 = valid but not supported yet).
    pub(crate) code: u8,
    /// Text for stderr, without the program prefix.
    pub(crate) message: String,
}

fn bad(message: impl Into<String>) -> CliError {
    CliError {
        code: 1,
        message: message.into(),
    }
}

fn unsupported(message: impl Into<String>) -> CliError {
    CliError {
        code: 2,
        message: message.into(),
    }
}

/// One `-z` statistic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StatArg {
    /// ICMP echo statistics with optional filter and IPv6 selection.
    Icmp(Option<String>, bool),
    /// `plen,tree`.
    DnsTree(String),
    Lengths(String),
    /// Protocol type tree and its IPv6 selector.
    Types(bool),
    /// `hosts[,ipv4|ipv6]`.
    HostList,
    /// Address tree with a filter and IPv6 selector.
    Hosts(String, bool),
    SourceDestination(String, bool),
    HopLimits(String, bool),
    DestinationPorts(String, bool),
    /// `conv,*` and `endpoints,*`.
    Table(oxishark_core::stats::Spec),
    /// `io,stat,*`.
    Io(oxishark_core::iostat::IoSpec),
    /// `io,phs[,<filter>]`.
    Phs(Option<String>),
}

/// Short options that take an argument in tshark 4.2.
const WITH_ARG: &str = "abBcCdeEfFGHijJKMmNoOrRsStTuwWXyYz";
/// Short options without an argument in tshark 4.2 (besides `n`, `q`, `Q`, `l`, `h`, `v`).
const FLAGS: &str = "2AdGJKPSUVx";

/// Every long option. One that is missing here is refused, and the help must name each
/// (`help.rs` has the test), so a new option cannot be left out of the help.
pub(crate) const LONG: &[&str] = &[
    "autostop",
    "buffer-size",
    "capture-comment",
    "color",
    "compress",
    "disable-heuristic",
    "disable-protocol",
    "enable-heuristic",
    "enable-protocol",
    "export-objects",
    "flush-interval",
    "flush-lines",
    "help",
    "hexdump",
    "index-offset",
    "interface",
    "linktype",
    "list-data-link-types",
    "list-interfaces",
    "log-domains",
    "log-file",
    "log-level",
    "monitor-mode",
    "no-duplicate-keys",
    "no-optimize",
    "no-promiscuous-mode",
    "ox-fingerprints",
    "ox-log",
    "ox-log-dir",
    "ox-log-format",
    "ox-log-strict",
    "ox-rules",
    "ox-strict",
    "reference",
    "ring-buffer",
    "snapshot-length",
    "stats-file",
    "stats-interval",
    "temp-dir",
    "version",
];

/// `-T` formats tshark 4.2 knows.
const FORMATS: &[&str] = &[
    "fields", "ek", "json", "jsonraw", "pdml", "ps", "psml", "tabs", "text",
];

/// `-c` argument, with tshark's wording for each failure (`strtol` rules: leading blanks and a
/// sign are accepted).
fn parse_count(s: &str) -> Result<u32, CliError> {
    positive_count(s, "packet count")
}

/// `--flush-lines N` and `--flush-interval T`, with the value inline or as the next argument.
fn flush_option<'a>(
    long: &str,
    it: &mut impl Iterator<Item = &'a String>,
    opts: &mut Options,
) -> Result<Option<Command>, CliError> {
    let (name, inline) = long
        .split_once('=')
        .map_or((long, None), |(n, v)| (n, Some(v)));
    if ![
        "flush-lines",
        "flush-interval",
        "stats-interval",
        "stats-file",
    ]
    .contains(&name)
    {
        return Err(bad(format!("unrecognized option: {long}")));
    }
    let value = inline
        .or_else(|| it.next().map(String::as_str))
        .ok_or_else(|| bad(format!("option requires an argument: {name}")))?;
    match name {
        "flush-lines" => opts.flush_lines = Some(flush_lines(value)?),
        "flush-interval" => opts.flush_interval = Some(interval(value, name)?),
        "stats-interval" => opts.stats_interval = Some(interval(value, name)?),
        _ if value.is_empty() => return Err(bad("--stats-file requires a file name")),
        // Standard output is not implemented; do not create a file called "-" (#862).
        _ if value == "-" => {
            return Err(unsupported(
                "--stats-file - (standard output) is not supported yet",
            ));
        }
        _ => opts.stats_file = Some(value.into()),
    }
    Ok(None)
}

/// `--flush-lines N`: a positive number of lines.
fn flush_lines(s: &str) -> Result<u64, CliError> {
    s.parse::<u64>().ok().filter(|&n| n > 0).ok_or_else(|| {
        bad(format!(
            "--flush-lines requires a positive number, not \"{s}\""
        ))
    })
}

/// `--flush-interval T`, `--stats-interval T`: seconds (`0.2`, `1`) or milliseconds (`200ms`),
/// greater than zero.
fn interval(s: &str, option: &str) -> Result<std::time::Duration, CliError> {
    let (number, scale) = s
        .strip_suffix("ms")
        .map_or_else(|| (s.strip_suffix('s').unwrap_or(s), 1.0), |n| (n, 0.001));
    number
        .parse::<f64>()
        .ok()
        .map(|v| v * scale)
        .filter(|v| v.is_finite() && *v > 0.0 && *v <= 86_400.0)
        .map(std::time::Duration::from_secs_f64)
        .ok_or_else(|| {
            bad(format!(
                "--{option} requires a time such as 0.2, 1s or 200ms, not \"{s}\""
            ))
        })
}

impl Options {
    /// Where statistics snapshots go (the signal snapshot is always available).
    pub(crate) fn snapshot_config(&self) -> oxishark_input::SnapshotConfig {
        oxishark_input::SnapshotConfig {
            interval: self.stats_interval,
            file: self.stats_file.clone(),
        }
    }

    /// Flush rules for stdout: the options, or a short time window for a pipe, a FIFO or a live
    /// capture.
    pub(crate) fn flush_policy(&self, input: &str) -> crate::flush::Policy {
        crate::flush::Policy::resolve(
            self.flush_lines,
            self.flush_interval,
            self.line_buffered,
            self.live.is_none().then_some(input),
        )
    }
}

fn positive_count(s: &str, label: &str) -> Result<u32, CliError> {
    let t = s.trim_start();
    let (neg, digits) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad(format!(
            "The specified {label} \"{s}\" isn't a decimal number"
        )));
    }
    let value = digits.bytes().fold(0u64, |acc, b| {
        acc.saturating_mul(10).saturating_add(u64::from(b - b'0'))
    });
    if neg && value != 0 {
        return Err(bad(format!(
            "The specified {label} \"{s}\" is a negative number"
        )));
    }
    if value == 0 {
        return Err(bad(format!("The specified {label} is zero")));
    }
    match u32::try_from(value) {
        Ok(v) if i32::try_from(v).is_ok() => Ok(v),
        _ => Err(bad(format!(
            "The specified {label} \"{s}\" is too large (greater than 2147483647)"
        ))),
    }
}

/// A number that tshark reads as unsigned, for sizes and numbers of files: no sign, up to
/// 4294967295, which it calls -1 in its message.
fn unsigned_count(s: &str, label: &str) -> Result<(), CliError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad(format!(
            "The specified {label} \"{s}\" isn't a decimal number"
        )));
    }
    match s.parse::<u32>() {
        Ok(0) => Err(bad(format!("The specified {label} is zero"))),
        Ok(_) => Ok(()),
        Err(_) => Err(bad(format!(
            "The specified {label} \"{s}\" is too large (greater than -1)"
        ))),
    }
}

/// `-E name=value`, tshark's rules: only the first character of the value counts (so `header=yes`
/// is `header=y`), names and letters are case sensitive, `/t` and `/s` are escapes.
fn parse_e(opts: &mut Options, s: &str) -> Result<(), CliError> {
    let Some((name, value)) = s.split_once('=') else {
        return Err(bad(format!(
            "\"{s}\" is not a valid field output option=value pair."
        )));
    };
    let v = value.as_bytes();
    let first = v.first().copied();
    // The message names the option, not the whole pair.
    let invalid_name = || {
        bad(format!(
            "\"{name}\" is not a valid field output option=value pair."
        ))
    };
    match name {
        "header" | "bom" => {
            let on = match first {
                Some(b'y') => true,
                Some(b'n') => false,
                _ => return Err(invalid_name()),
            };
            if name == "header" {
                opts.header = on;
            } else {
                opts.bom = on;
            }
        }
        "separator" => {
            opts.separator = match (first, v.get(1)) {
                (None, _) => return Err(invalid_name()),
                (Some(b'/'), Some(b't')) => b'\t',
                (Some(b'/'), Some(b's')) => b' ',
                (Some(b'/'), _) => b'\\',
                (Some(c), _) => c,
            };
        }
        "aggregator" => {
            opts.aggregator = match (first, v.get(1)) {
                (None, _) => return Err(invalid_name()),
                (Some(b'/'), Some(b's')) => b' ',
                (Some(b'/'), _) => b'\\',
                (Some(c), _) => c,
            };
        }
        "occurrence" => {
            opts.occurrence = match first {
                Some(b'f') => Occurrence::First,
                Some(b'l') => Occurrence::Last,
                Some(b'a') => Occurrence::All,
                _ => return Err(invalid_name()),
            };
        }
        "quote" => {
            opts.quote = match first {
                Some(b'd') => Quote::Double,
                Some(b's') => Quote::Single,
                Some(b'n') => Quote::None,
                _ => return Err(invalid_name()),
            };
        }
        _ => return Err(invalid_name()),
    }
    Ok(())
}

/// Explicit settings are distinct from the defaults when checking command support.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Defrag {
    pub(crate) v4: Option<bool>,
    pub(crate) v6: Option<bool>,
}

pub(crate) fn default_preferences() -> [(&'static str, bool); 5] {
    preferences(Prefs::default(), Defrag::default())
}

/// `TShark` preference report order.
pub(crate) fn preferences(p: Prefs, defrag: Defrag) -> [(&'static str, bool); 5] {
    [
        ("ip.defragment", defrag.v4.unwrap_or(true)),
        ("ipv6.defragment", defrag.v6.unwrap_or(true)),
        ("tcp.desegment_tcp_streams", p.desegment),
        ("tcp.analyze_sequence_numbers", p.analyze),
        ("tcp.relative_sequence_numbers", p.relative),
    ]
}

/// Apply a Boolean preference. The last value for each key wins.
pub(crate) fn apply_pref(
    prefs: &mut Prefs,
    defrag: &mut Defrag,
    arg: &str,
) -> Result<(), CliError> {
    let Some((name, value)) = arg.split_once(':') else {
        return Err(bad(format!("Invalid -o flag \"{arg}\"")));
    };
    // Only a case-insensitive TRUE enables supported Boolean preferences.
    // Leading spaces are ignored, trailing spaces are significant.
    let enabled = value
        .trim_start_matches([' ', '\t'])
        .eq_ignore_ascii_case("true");
    match name {
        "tcp.analyze_sequence_numbers" => prefs.analyze = enabled,
        "tcp.relative_sequence_numbers" => prefs.relative = enabled,
        "tcp.desegment_tcp_streams" => prefs.desegment = enabled,
        "ip.defragment" => defrag.v4 = Some(enabled),
        "ipv6.defragment" => defrag.v6 = Some(enabled),
        _ => {
            return Err(unsupported(format!(
                "-o {arg}: supported Boolean preferences are {}",
                default_preferences().map(|(name, _)| name).join(", ")
            )));
        }
    }
    Ok(())
}

pub(super) fn decode_udp(opts: &mut Options, arg: &str) -> Result<(), CliError> {
    use oxishark_core::dissect::UdpProtocol;
    let invalid_rule = || {
        unsupported(
            "supported Decode As rules: udp.port==N,dns, udp.port==N,mdns, udp.port==N,llmnr, udp.port==N,dhcp, udp.port==N,ntp, udp.port==N,ssdp, udp.port==N,vxlan or udp.port==N,data",
        )
    };
    let (selector, protocol) = arg
        .strip_prefix("udp.port==")
        .and_then(|s| s.split_once(','))
        .ok_or_else(invalid_rule)?;
    let protocol = match protocol {
        "data" => UdpProtocol::Data,
        "dns" => UdpProtocol::Dns,
        "mdns" => UdpProtocol::Mdns,
        "dhcp" => UdpProtocol::Dhcp,
        "llmnr" => UdpProtocol::Llmnr,
        "ntp" => UdpProtocol::Ntp,
        "ssdp" => UdpProtocol::Ssdp,
        "vxlan" => UdpProtocol::Vxlan,
        _ => return Err(invalid_rule()),
    };
    let port = |s: &str| {
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad("expected a decimal UDP port"));
        }
        s.parse::<u16>().map_err(|_| bad("invalid UDP port"))
    };
    let invalid = || bad(format!("Invalid selector numeric range {selector:?}"));
    let (start, end) = if let Some((a, b)) = selector.split_once('-') {
        (port(a)?, port(b)?)
    } else if let Some((a, n)) = selector.split_once(':') {
        let start = port(a)?;
        let last = n
            .parse::<u32>()
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|n| u16::try_from(n).ok())
            .and_then(|n| start.checked_add(n))
            .ok_or_else(invalid)?;
        (start, last)
    } else {
        let p = port(selector)?;
        (p, p)
    };
    if end < start {
        return Err(invalid());
    }
    if let Some(ports) = &mut opts.udp_ports {
        ports.bind(start, end, protocol);
    } else {
        opts.udp_ports = Some(oxishark_core::dissect::UdpPorts::binding(
            start, end, protocol,
        ));
    }
    Ok(())
}

/// Applies one option with its argument.
#[allow(clippy::too_many_lines)]
fn apply(opts: &mut Options, c: char, arg: &str, compat: Compat) -> Result<(), CliError> {
    match c {
        'd' => decode_udp(opts, arg)?,
        'X' => {
            let value = arg
                .strip_prefix("read_format:")
                .ok_or_else(|| unsupported("only -X read_format: is supported"))?;
            if opts.read_format.is_none() {
                opts.read_format = Some(ReadFormat::parse(value)?);
            }
        }
        'w' => opts.destination = Some(arg.to_string()),
        'u' => {
            opts.hms = Some(match arg {
                "hms" => true,
                "s" => false,
                _ => {
                    return Err(bad(format!(
                        "Invalid seconds type {arg:?}; expected s or hms"
                    )));
                }
            });
        }
        't' => set_time(opts, arg, compat)?,
        'S' => opts.packet_separator = Some(arg.to_owned()),
        'W' if arg == "n" => opts.write_names = true,
        'F' => opts.capture_format = Some(arg.to_string()),
        'r' => opts.input = Some(arg.to_string()),
        'T' => {
            if !FORMATS.contains(&arg) {
                return Err(bad(format!(
                    "Invalid -T parameter \"{arg}\"; it must be one of: {}",
                    FORMATS.join(", ")
                )));
            }
            opts.format = Some(arg.to_string());
        }
        'e' => opts.fields.push(arg.to_string()),
        'E' => parse_e(opts, arg)?,
        'M' => opts.reset_count = Some(positive_count(arg, "epan reset count")?),
        'c' => opts.count = Some(parse_count(arg)?),
        'o' => apply_pref(&mut opts.prefs, &mut opts.defrag, arg)?,
        'R' => opts.read_filter = Some(arg.to_string()),
        'Y' => opts.display_filter = Some(arg.to_string()),
        'z' => {
            if let Some(rest) = arg.strip_prefix("follow,udp,") {
                return follow(opts, crate::follow::Proto::Udp, rest);
            }
            if let Some(rest) = arg.strip_prefix("follow,tcp,") {
                return follow(opts, crate::follow::Proto::Tcp, rest);
            }
            let (name, rest) = arg.split_once(',').unwrap_or((arg, ""));
            let (kind, filter) = rest.split_once(',').unwrap_or((rest, ""));
            if name == "hosts" {
                if !opts.hosts.select(arg) {
                    return Err(bad(r#"invalid "-z hosts[,ip|ipv4|ipv6]" argument"#));
                }
                opts.stats.push(StatArg::HostList);
                return Ok(());
            }
            if kind == "tree" {
                let tree = match name {
                    "ip_hosts" | "ipv6_hosts" => {
                        Some(StatArg::Hosts(filter.into(), name == "ipv6_hosts"))
                    }
                    "dests" | "ipv6_dests" => Some(StatArg::DestinationPorts(
                        filter.into(),
                        name == "ipv6_dests",
                    )),
                    "ip_ttl" | "ipv6_hop" => {
                        Some(StatArg::HopLimits(filter.into(), name == "ipv6_hop"))
                    }
                    "ip_srcdst" | "ipv6_srcdst" => Some(StatArg::SourceDestination(
                        filter.into(),
                        name == "ipv6_srcdst",
                    )),
                    "ptype" | "ipv6_ptype" if filter.is_empty() => {
                        Some(StatArg::Types(name == "ipv6_ptype"))
                    }
                    "dns" => Some(StatArg::DnsTree(filter.into())),
                    "plen" => Some(StatArg::Lengths(filter.into())),
                    _ => None,
                };
                if let Some(tree) = tree {
                    opts.stats.push(tree);
                    return Ok(());
                }
            }
            if matches!(name, "icmp" | "icmpv6") && kind == "srt" {
                let filter = rest.strip_prefix("srt,").map(str::to_string);
                opts.stats.push(StatArg::Icmp(filter, name == "icmpv6"));
                return Ok(());
            }
            if arg == "io,phs" || arg.starts_with("io,phs,") {
                let filter = arg.strip_prefix("io,phs,").map(str::to_string);
                opts.stats.push(StatArg::Phs(filter));
                return Ok(());
            }
            if let Some(io) = oxishark_core::iostat::IoSpec::parse(arg, compat) {
                match io {
                    Ok(spec) => opts.stats.push(StatArg::Io(spec)),
                    Err(e) => {
                        let code = if e == oxishark_core::iostat::SpecError::Interval
                            && compat.is_40_or_42()
                        {
                            10
                        } else {
                            1
                        };
                        return Err(CliError {
                            code,
                            message: e.message().to_string(),
                        });
                    }
                }
                return Ok(());
            }
            let Some(spec) = oxishark_core::stats::Spec::parse(arg) else {
                return Err(unsupported(format!(
                    "-z {arg}: only conv,eth|ip|ipv6|tcp|udp, endpoints,eth|ip|ipv6|tcp|udp, io,stat, io,phs, icmp,srt, icmpv6,srt, plen,tree, ptype,tree, ipv6_ptype,tree, ip_hosts,tree, ipv6_hosts,tree, ip_srcdst,tree, ipv6_srcdst,tree, ip_ttl,tree, ipv6_hop,tree, dests,tree, ipv6_dests,tree, dns,tree, hosts, follow,tcp and follow,udp are supported yet"
                )));
            };
            opts.stats.push(StatArg::Table(spec));
        }
        _ => return Err(unsupported(format!("option -{c} is not supported yet"))),
    }
    Ok(())
}

fn set_time(opts: &mut Options, arg: &str, compat: Compat) -> Result<(), CliError> {
    // A mode and a precision can be supplied independently on successive -t flags.
    let Some((mode, suffix)) = arg.split_once('.') else {
        opts.time_format = Some(parse_time(arg)?);
        return Ok(());
    };
    if compat == Compat::V40 {
        return Err(bad(format!("Invalid time stamp type \"{arg}\"")));
    }
    opts.time_format = Some(if mode.is_empty() {
        opts.time_format.unwrap_or_default()
    } else {
        parse_time(mode)?
    });
    opts.time_precision = if suffix.is_empty() {
        None
    } else {
        let digits = suffix.trim_start_matches(|c: char| c.is_ascii_whitespace());
        Some(digits.parse::<u32>().ok().filter(|n| *n <= 9 && !digits.starts_with('+'))
            .ok_or_else(|| bad(format!("Invalid .N time stamp precision \"{suffix}\"; N must be a value between 0 and 9 or absent")))?)
    };
    Ok(())
}

fn parse_time(arg: &str) -> Result<crate::hex::Time, CliError> {
    use crate::hex::Time;
    Ok(match arg {
        "e" => Time::Epoch,
        "r" => Time::Relative,
        "d" => Time::Delta,
        "dd" => Time::DisplayedDelta,
        "a" => Time::Local,
        "ad" => Time::LocalDate,
        "adoy" => Time::LocalOrdinal,
        "u" => Time::Utc,
        "ud" => Time::UtcDate,
        "udoy" => Time::UtcOrdinal,
        _ => {
            return Err(unsupported(
                "supported -t modes are e, r, d, dd, a, ad, adoy, u, ud and udoy",
            ));
        }
    })
}

fn follow(opts: &mut Options, proto: crate::follow::Proto, rest: &str) -> Result<(), CliError> {
    if opts.follow.is_some() {
        return Err(unsupported("only one follow stream is supported"));
    }
    let mut parts = rest.split(',');
    let mode = parts.next().unwrap_or_default();
    let stream = parts.next().unwrap_or_default();
    let usage = || {
        unsupported(
            "expected follow,tcp|udp,raw|ascii|hex|yaml,<number or endpoint pair>[,<chunk range>]",
        )
    };
    if oxishark_core::follow::Mode::parse(mode).is_none() && !matches!(mode, "ebcdic" | "utf-8") {
        return Err(bad("follow - Invalid display mode."));
    }
    let target = if stream.contains(':') {
        crate::follow::Target::pair(stream, parts.next().ok_or_else(usage)?).map_err(bad)?
    } else {
        if !stream.starts_with('-') && !stream.bytes().all(|b| b.is_ascii_digit())
            || stream.is_empty()
        {
            return Err(bad("follow - Invalid address."));
        }
        if !stream.bytes().all(|b| b.is_ascii_digit()) {
            return Err(usage());
        }
        crate::follow::Target::Number(stream.parse().map_err(|_| usage())?)
    };
    let mut spec = crate::follow::Spec::parse(proto, mode, target).ok_or_else(usage)?;
    if let Some(text) = parts.next() {
        spec = spec
            .with_chunks(text)
            .ok_or_else(|| bad("follow - Invalid range value."))?;
    }
    if parts.next().is_some() {
        return Err(bad("follow - Invalid range value."));
    }
    opts.follow = Some(spec);
    Ok(())
}

// DCCP labels use relative sequence numbers. MPLS labels can include special-purpose names.
// DHCP labels depend on the message type option. The exception protocols (`_ws.malformed`,
// `_ws.short`) are display-filter tests only.
pub(crate) fn output_protocols() -> impl Iterator<Item = &'static str> {
    oxishark_filter::registry::PROTOCOLS
        .iter()
        .copied()
        .filter(|p| !matches!(*p, "dccp" | "mpls" | "dhcp" | "dhcpv6") && !p.starts_with("_ws."))
}

pub(crate) fn is_output_protocol(name: &str) -> bool {
    output_protocols().any(|p| p == name)
}
pub(crate) const PACKET_COLUMNS: &[&str] = &oxishark_core::capture::RecordInfo::PACKET_COLUMNS;
pub(crate) const COMMENT: &str = "frame.comment";
pub(crate) const IF_DESCRIPTION: &str = "frame.interface_description";
pub(crate) const IF_NAME: &str = "frame.interface_name";

/// What one `-e` argument asks for.
pub(crate) struct FieldSpec<'a> {
    /// Set by the output plan for directly stored values requiring no escaping.
    pub(crate) direct_tsv: bool,
    /// Set by the output plan for a plain field whose values JSON and EK write as they are stored.
    pub(crate) direct_json: bool,
    /// The field; empty for a blank column.
    pub(crate) name: &'a str,
    /// `field#N` (4.6): only the values in the Nth protocol layer, counting from 1.
    pub(crate) nth: Option<usize>,
    pub(crate) endpoint: bool,
    pub(crate) bits: Option<(&'static oxishark_filter::registry::FieldDef, bool)>,
}

/// Reads an `-e` argument. 4.2.2 takes it literally; 4.6 ignores spaces around the name, accepts
/// an empty one (a blank column) and the `name#N` form.
pub(crate) fn field_spec(raw: &str, compat: Compat) -> Option<FieldSpec<'_>> {
    let flags = |name: &str| {
        oxishark_filter::registry::lookup(name)
            .filter(|def| def.is_header_flag())
            .map(|def| (def, super::reports::family(compat) == "4.0"))
    };
    if compat.legacy_cli() {
        let bits = flags(raw);
        return (bits.is_some()
            || crate::time_fields::NAMES.contains(&raw)
            || PACKET_COLUMNS.contains(&raw)
            || matches!(raw, IF_NAME | IF_DESCRIPTION | COMMENT)
            || is_output_protocol(raw)
            || oxishark_core::table::is_supported_field(raw))
        .then_some(FieldSpec {
            direct_tsv: false,
            direct_json: false,
            bits,
            name: raw,
            endpoint: oxishark_core::table::is_endpoint(raw),
            nth: None,
        });
    }
    let text = raw.trim();
    if text.is_empty() {
        return Some(FieldSpec {
            direct_tsv: false,
            direct_json: false,
            name: "",
            endpoint: false,
            bits: None,
            nth: None,
        });
    }
    let (name, nth) = match text.rsplit_once('#') {
        Some((name, n)) => {
            let ok = !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
            let n = n.parse::<i32>().ok().filter(|_| ok)?;
            (name.trim(), Some(usize::try_from(n).ok()?))
        }
        None => (text, None),
    };
    let bits = flags(name);
    (bits.is_some()
        || crate::time_fields::NAMES.contains(&name)
        || PACKET_COLUMNS.contains(&name)
        || matches!(name, IF_NAME | IF_DESCRIPTION | COMMENT)
        || is_output_protocol(name)
        || oxishark_core::table::is_supported_field(name))
    .then_some(FieldSpec {
        direct_tsv: false,
        direct_json: false,
        bits,
        name,
        nth,
        endpoint: oxishark_core::table::is_endpoint(name),
    })
}

fn comment<'a>(
    long: &'a str,
    it: &mut impl Iterator<Item = &'a String>,
) -> Result<String, CliError> {
    let value = long
        .strip_prefix("capture-comment=")
        .or_else(|| it.next().map(String::as_str))
        .ok_or_else(|| bad("missing --capture-comment value"))?;
    if value.len() > usize::from(u16::MAX) {
        return Err(bad("capture comment exceeds 65535 bytes"));
    }
    Ok(value.to_owned())
}

// Offline readers and writers never stage a capture in a temporary file.
// Validate the argument without creating files or changing the environment.
fn temp_dir(path: &str) -> Result<(), CliError> {
    let invalid = |reason: &str| bad(format!("Can't set temporary directory {path}: {reason}"));
    let metadata = std::fs::metadata(path).map_err(|e| {
        let message = e.to_string();
        invalid(message.split(" (os error ").next().unwrap_or(&message))
    })?;
    if !metadata.is_dir() {
        return Err(invalid("not a directory"));
    }
    #[cfg(unix)]
    let accessible = {
        use rustix::fs::{Access, access};
        access(path, Access::READ_OK | Access::WRITE_OK | Access::EXEC_OK).is_ok()
    };
    #[cfg(not(unix))]
    let accessible = !metadata.permissions().readonly();
    if !accessible {
        return Err(invalid("not a writable directory"));
    }
    Ok(())
}

fn index_offset(text: &str) -> Result<i32, CliError> {
    let invalid = || bad("--index-offset requires +HH:MM or -HH:MM, up to 23:59");
    let [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] = *text.as_bytes() else {
        return Err(invalid());
    };
    if ![h1, h2, m1, m2].iter().all(u8::is_ascii_digit) {
        return Err(invalid());
    }
    let pair = |a: u8, b: u8| i32::from(a - b'0') * 10 + i32::from(b - b'0');
    let (h, m) = (pair(h1, h2), pair(m1, m2));
    if h >= 24 || m >= 60 {
        return Err(invalid());
    }
    let seconds = h * 3600 + m * 60;
    Ok(if sign == b'-' { -seconds } else { seconds })
}

fn compression(value: &str, compat: Compat) -> Result<crate::save::Codec, CliError> {
    use crate::save::Codec;
    if compat.is_40_or_42() {
        // Older offline readers accept the option but always write plain bytes.
        return match value {
            "none" | "gzip" => Ok(Codec::Plain),
            _ => Err(bad("parameter of --compress-type can be 'none' or 'gzip'")),
        };
    }
    match value {
        "none" => Ok(Codec::Plain),
        "gzip" => Ok(Codec::Gzip),
        "lz4" => Ok(Codec::Lz4),
        "zstd" => Err(bad("Output files can't be written as zstd compressed")),
        _ => Err(bad(format!(
            "\"{value}\" isn't a valid output compression mode"
        ))),
    }
}

fn output_codec(opts: &mut Options, compat: Compat) -> Result<(), CliError> {
    if let Some(path) = &opts.destination {
        if opts.compression.is_none() && !compat.is_40_or_42() {
            // TShark uses exact lowercase suffixes, including the leading dot.
            let mode = match path.rsplit_once('.') {
                Some((_, "gz")) => "gzip",
                Some((_, "lz4")) => "lz4",
                Some((_, "zst")) => "zstd",
                _ => "none",
            };
            opts.compression = Some(compression(mode, compat)?);
        }
    } else if opts.compression.is_some() {
        return Err(unsupported("--compress requires -w"));
    }
    Ok(())
}

// The offline reader emits informational logs. User-facing errors and
// capture warnings are diagnostics and do not depend on the log threshold.
fn log_info(value: &str) -> Result<bool, CliError> {
    match value.to_ascii_lowercase().as_str() {
        "error" | "critical" | "warning" | "message" => Ok(false),
        "info" | "debug" | "noisy" => Ok(true),
        _ => Err(bad(format!("Invalid log level \"{value}\".\n"))),
    }
}

fn capture_domain(value: &str, compat: Compat) -> bool {
    let list = value.strip_prefix('!').unwrap_or(value);
    if list.is_empty() || (compat == Compat::V40 && list.trim_matches([',', ';']).is_empty()) {
        return true;
    }
    let selected = list
        .split([',', ';'])
        .any(|name| name.eq_ignore_ascii_case("Capture"));
    selected != value.starts_with('!')
}

/// `--export-objects <type>,<dir>` (the directory is everything after the first comma).
fn export_objects(value: &str, opts: &mut Options) -> Result<(), CliError> {
    let usage = || {
        let mut text = String::from(
            "\"--export-objects\" are specified as: <protocol>,<destdir>\n\
             The available export object types for the \"--export-objects\" option are:",
        );
        for name in crate::objects::TYPES {
            text.push_str("\n     ");
            text.push_str(name);
        }
        bad(text)
    };
    let (kind, dir) = value.split_once(',').ok_or_else(usage)?;
    if !crate::objects::TYPES.contains(&kind) {
        return Err(usage());
    }
    if kind != "http" {
        return Err(unsupported(format!(
            "--export-objects {kind} is not supported yet (only http)"
        )));
    }
    if opts.export_objects.is_some() {
        return Err(bad(format!(
            "\"--export-objects\" already specified protocol '{kind}'"
        )));
    }
    opts.export_objects = Some(crate::objects::Spec {
        dir: dir.to_owned(),
    });
    Ok(())
}

/// `--ox-strict`, `--ox-fingerprints`, and `--ox-log`, `--ox-rules`, `--ox-log-dir` and `--ox-log-format` with the value
/// inline or as the next argument.
fn ox_log<'a>(
    name: &str,
    inline: Option<&'a str>,
    it: &mut impl Iterator<Item = &'a String>,
    opts: &mut Options,
) -> Result<(), CliError> {
    if name == "ox-fingerprints" && inline.is_none() {
        opts.ox_log.add_fingerprints();
        return Ok(());
    }
    if name == "ox-log-strict" && inline.is_none() {
        opts.ox_log.add_strict();
        return Ok(());
    }
    if name == "ox-strict" && inline.is_none() {
        opts.strict_state = true;
        return Ok(());
    }
    let value = inline
        .or_else(|| it.next().map(String::as_str))
        .ok_or_else(|| bad(format!("option requires an argument: {name}")))?;
    opts.ox_log
        .set(name, value)
        .unwrap_or_else(|| Err(format!("unrecognized option: {name}")))
        .map_err(bad)
}

fn long_option<'a>(
    long: &'a str,
    it: &mut impl Iterator<Item = &'a String>,
    opts: &mut Options,
    temp_set: &mut bool,
    compat: Compat,
) -> Result<Option<Command>, CliError> {
    if long == "compress" || long.starts_with("compress=") {
        let value = long
            .strip_prefix("compress=")
            .or_else(|| it.next().map(String::as_str))
            .ok_or_else(|| bad("missing --compress value"))?;
        opts.compression = Some(compression(value, compat)?);
        return Ok(None);
    }
    let (name, inline) = long
        .split_once('=')
        .map_or((long, None), |(n, v)| (n, Some(v)));
    if matches!(name, "log-level" | "log-domains" | "log-file") {
        let value = inline
            .or_else(|| it.next().map(String::as_str))
            .ok_or_else(|| {
                if crate::reports::family(compat) == "4.6" {
                    bad(format!("option requires an argument: {name}"))
                } else {
                    bad(format!("Option \"--{name}\" requires a value.\n"))
                }
            })?;
        if name == "log-file" {
            if value.is_empty() && crate::reports::family(compat) != "4.6" {
                return Err(bad("Option \"--log-file\" requires a value.\n"));
            }
            if opts.log_file.replace(value.to_owned()).is_some() {
                return Err(unsupported("use only one --log-file"));
            }
        } else if name == "log-level" {
            opts.log_info = log_info(value)?;
        } else {
            opts.log_capture = capture_domain(value, compat);
        }
        return Ok(None);
    }
    if name == "export-objects" {
        let value = inline
            .or_else(|| it.next().map(String::as_str))
            .ok_or_else(|| bad("option requires an argument: export-objects"))?;
        export_objects(value, opts)?;
        return Ok(None);
    }
    if name.starts_with("ox-log") || matches!(name, "ox-rules" | "ox-fingerprints" | "ox-strict") {
        return ox_log(name, inline, it, opts).map(|()| None);
    }
    if long == "temp-dir" || long.starts_with("temp-dir=") {
        let path = long
            .strip_prefix("temp-dir=")
            .or_else(|| it.next().map(String::as_str))
            .ok_or_else(|| bad("option requires an argument: temp-dir"))?;
        if *temp_set {
            return Err(bad("--temp-dir can be set only once"));
        }
        temp_dir(path)?;
        *temp_set = true;
        return Ok(None);
    }
    if long == "capture-comment" || long.starts_with("capture-comment=") {
        opts.comments.push(comment(long, it)?);
        return Ok(None);
    }
    if long == "hexdump" || long.starts_with("hexdump=") {
        let value = long
            .strip_prefix("hexdump=")
            .or_else(|| it.next().map(String::as_str))
            .ok_or_else(|| bad("missing --hexdump option"))?;
        if value == "help" {
            return Ok(Some(Command::HexHelp));
        }
        set_hex(opts, value, compat)?;
        return Ok(None);
    }
    match long {
        "index-offset" => {
            opts.index_offset = Some(index_offset(
                it.next()
                    .ok_or_else(|| bad("missing --index-offset value"))?,
            )?);
            Ok(None)
        }
        "color" => {
            opts.color = true;
            Ok(None)
        }
        _ if long.starts_with("color=") => Err(bad("option does not take an argument: color")),
        "no-duplicate-keys" => {
            // Selected JSON fields already have unique keys and array values.
            opts.unique_keys = true;
            Ok(None)
        }
        _ if long.starts_with("flush-") || long.starts_with("stats-") => {
            flush_option(long, it, opts)
        }
        "help" => Ok(Some(Command::Help)),
        "version" => Ok(Some(Command::Version)),
        "reference" | "no-optimize" => {
            opts.reference = true;
            Ok(None)
        }
        _ => Err(bad(format!("unrecognized option: {long}"))),
    }
}

#[derive(Default)]
struct Switches<'a> {
    seen: Vec<&'a str>,
}

impl<'a> Switches<'a> {
    fn apply(
        &mut self,
        a: &'a str,
        it: &mut impl Iterator<Item = &'a String>,
        compat: Compat,
        opts: &mut Options,
    ) -> Result<bool, CliError> {
        use oxishark_core::dissect::UdpPorts;
        let (option, inline) = a.split_once('=').map_or((a, None), |(k, v)| (k, Some(v)));
        let enabled = match option {
            "--enable-protocol" | "--enable-heuristic" => true,
            "--disable-protocol" | "--disable-heuristic" => false,
            _ => return Ok(false),
        };
        let protocol = inline
            .or_else(|| it.next().map(String::as_str))
            .ok_or_else(|| bad(format!("missing {option} value")))?;
        if option.ends_with("-heuristic") {
            if protocol != "dns_udp" {
                return Err(unsupported(format!(
                    "{option} currently supports only dns_udp"
                )));
            }
            // The default is enabled. Unlike protocol switches, disabling
            // this heuristic wins in either order on every tested profile.
            if !enabled {
                opts.udp_ports
                    .get_or_insert_default()
                    .disable_dns_heuristic();
            }
            return Ok(true);
        }
        let ignored = matches!(compat, Compat::V40) && protocol.contains(',');
        for protocol in protocol.split(',') {
            let set: fn(&mut UdpPorts, bool) = match protocol {
                "vxlan" => UdpPorts::set_vxlan,
                "ntp" => UdpPorts::set_ntp,
                "ssdp" => UdpPorts::set_ssdp,
                "mdns" => UdpPorts::set_mdns,
                "dhcp" => UdpPorts::set_dhcp,
                "llmnr" => UdpPorts::set_llmnr,
                _ => {
                    return Err(unsupported(format!(
                        "{option} currently supports only vxlan, ntp, ssdp, mdns, llmnr or dhcp"
                    )));
                }
            };
            // 4.0 treats the entire comma-separated list as one unknown name.
            if ignored {
                continue;
            }
            // Disabling wins on 4.0, enabling on later releases, per protocol.
            let first = !self.seen.contains(&protocol);
            if first {
                self.seen.push(protocol);
            }
            if first || enabled != matches!(compat, Compat::V40) {
                set(opts.udp_ports.get_or_insert_default(), enabled);
            }
        }
        Ok(true)
    }
}

/// The options of a live capture as they are read. One before the first `-i` is the default for
/// all interfaces, a later one belongs to the last `-i` before it (tshark(1)).
#[derive(Default)]
struct LiveArgs<'a> {
    defaults: oxishark_input::Interface,
    interfaces: Vec<oxishark_input::Interface>,
    /// The last `-a packets:N`.
    packets: Option<u32>,
    /// The last `-a filesize:N`.
    filesize: Option<u32>,
    /// The first `-y` that is no link type.
    link_type: Option<&'a str>,
    stop: Vec<&'a str>,
    ring: Vec<&'a str>,
    group: bool,
    list_interfaces: bool,
    list_link_types: bool,
    /// Arguments after the options: a filter.
    words: Vec<&'a str>,
}

impl<'a> LiveArgs<'a> {
    fn current(&mut self) -> &mut oxishark_input::Interface {
        self.interfaces.last_mut().unwrap_or(&mut self.defaults)
    }

    fn option(&mut self, c: char, arg: &'a str, compat: Compat) -> Result<(), CliError> {
        match c {
            'i' => self.interfaces.push(oxishark_input::Interface {
                name: arg.to_owned(),
                ..Default::default()
            }),
            'f' => self.current().filter = Some(arg.to_owned()),
            's' => {
                let zero = !arg.is_empty() && arg.bytes().all(|b| b == b'0');
                self.current().snaplen = Some(if zero {
                    0
                } else {
                    positive_count(arg, "snapshot length")?
                });
            }
            'B' => self.current().buffer = Some(positive_count(arg, "buffer size")?),
            'y' => {
                if self.link_type.is_none() && !crate::live::is_link_type(arg) {
                    self.link_type = Some(arg);
                }
                self.current().link_type = Some(arg.to_owned());
            }
            'a' => {
                let (name, n) = condition(arg, "flag", 'a')?;
                self.stop_condition(name, n)
                    .map_err(|e| named(e, compat, "-a flag", name))?;
                if name != "packets" {
                    self.stop.push(arg);
                }
            }
            _ => {
                let (name, n) = condition(arg, "arg", 'b')?;
                ring_condition(name, n).map_err(|e| named(e, compat, "-b arg", name))?;
                self.ring.push(arg);
            }
        }
        Ok(())
    }

    /// `-a name:n`.
    fn stop_condition(&mut self, name: &str, n: &str) -> Result<(), Option<CliError>> {
        match name {
            "packets" => self.packets = Some(positive_count(n, "packet write count")?),
            "duration" => seconds(n, "autostop duration")?,
            "filesize" => {
                unsigned_count(n, "autostop filesize")?;
                self.filesize = n.parse().ok();
            }
            "files" => {
                positive_count(n, "autostop files")?;
            }
            _ => return Err(None),
        }
        Ok(())
    }

    fn flag(&mut self, c: char) {
        match c {
            'p' => self.current().no_promiscuous = true,
            'I' => self.current().monitor = true,
            'D' => self.list_interfaces = true,
            _ => self.list_link_types = true,
        }
    }

    /// The long names of the options. `false` if `arg` is none of them.
    fn long_option(
        &mut self,
        arg: &'a str,
        it: &mut impl Iterator<Item = &'a String>,
        compat: Compat,
    ) -> Result<bool, CliError> {
        let (name, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(n, v)| (n, Some(v)));
        let flag = match name {
            "--no-promiscuous-mode" => 'p',
            "--monitor-mode" => 'I',
            "--list-interfaces" => 'D',
            "--list-data-link-types" => 'L',
            _ => ' ',
        };
        if flag != ' ' && inline.is_none() {
            self.flag(flag);
            return Ok(true);
        }
        let option = match name {
            "--interface" => 'i',
            "--snapshot-length" => 's',
            "--buffer-size" => 'B',
            "--linktype" => 'y',
            "--autostop" => 'a',
            "--ring-buffer" => 'b',
            _ => return Ok(false),
        };
        let value = inline
            .or_else(|| it.next().map(String::as_str))
            .ok_or_else(|| {
                bad(format!(
                    "option requires an argument: {}",
                    name.trim_start_matches('-')
                ))
            })?;
        self.option(option, value, compat)?;
        Ok(true)
    }

    /// Checks the capture options and moves them to `opts`, with tshark's messages.
    fn finish(self, opts: &mut Options) -> Result<Option<Command>, CliError> {
        if self.list_interfaces {
            return Ok(Some(Command::Interfaces));
        }
        // For a file as well: the smaller one of -c and -a packets ends the run.
        opts.count = opts.count.into_iter().chain(self.packets).min();
        if opts.input.is_some() {
            // Checked although it goes unused.
            if let Some(name) = self.link_type {
                return Err(bad(format!(
                    "The specified data link type \"{name}\" isn't valid"
                )));
            }
            if self.list_link_types {
                return Err(bad("You can't specify -L and a capture file to be read."));
            }
            opts.stop_offset = self.filesize.map(u64::from);
            return self.unused().map(|()| None);
        }
        let filtered =
            self.defaults.filter.is_some() || self.interfaces.iter().any(|i| i.filter.is_some());
        if !self.words.is_empty() && filtered {
            return Err(bad(
                "A capture filter was specified both with \"-f\" and with additional command-line arguments.",
            ));
        }
        let words = Some(self.words.join(" ")).filter(|words| !words.is_empty());
        let filter = self.defaults.filter.or(words);
        let interfaces: Vec<_> = self
            .interfaces
            .into_iter()
            .map(|i| oxishark_input::Interface {
                name: i.name,
                filter: i.filter.or_else(|| filter.clone()),
                snaplen: i.snaplen.or(self.defaults.snaplen),
                link_type: i.link_type.or_else(|| self.defaults.link_type.clone()),
                buffer: i.buffer.or(self.defaults.buffer),
                no_promiscuous: i.no_promiscuous || self.defaults.no_promiscuous,
                monitor: i.monitor || self.defaults.monitor,
            })
            .collect();
        if self.list_link_types {
            return Ok(Some(Command::LinkTypes(interfaces)));
        }
        if interfaces.is_empty() {
            // `check` asks for an input, after everything else.
            return Ok(None);
        }
        let file = opts.destination.as_deref();
        let has = |list: &[&str], name: &str| {
            list.iter()
                .any(|c| c.split_once(':').is_some_and(|(n, _)| n == name))
        };
        let ring = !self.ring.is_empty();
        if file.is_none() && (has(&self.stop, "filesize") || has(&self.ring, "filesize")) {
            return Err(bad(
                "Maximum capture file size specified, but capture isn't being saved to a file.",
            ));
        }
        if ring || has(&self.stop, "files") {
            let problem = match file {
                None => "the capture isn't being saved to a file",
                Some("-") => "the capture is being written to the standard output",
                Some(_)
                    if !["filesize", "duration", "interval", "packets"]
                        .iter()
                        .any(|name| has(&self.ring, name)) =>
                {
                    "no maximum capture file size, duration, interval or packets were specified"
                }
                Some(_) => "",
            };
            if !problem.is_empty() {
                return Err(bad(format!(
                    "Multiple capture files requested, but {problem}."
                )));
            }
        }
        opts.group = self.group;
        let own = |list: Vec<&str>| list.into_iter().map(str::to_owned).collect();
        opts.live = Some(oxishark_input::CaptureOptions {
            interfaces,
            count: opts.count,
            stop: own(self.stop),
            ring: file.filter(|_| ring).map(|path| oxishark_input::RingFiles {
                path: path.to_owned(),
                conditions: own(self.ring),
                group: self.group,
                comments: opts.comments.clone(),
            }),
            pcap: matches!(opts.capture_format.as_deref(), Some("pcap" | "nsecpcap")),
            // The logs of --ox-log go on without a reader of the packets, unless they are what it
            // reads.
            follow_output: matches!(file, None | Some("-")) && !opts.ox_log.to_files(),
            silent: opts.silent,
        });
        Ok(None)
    }

    /// Options of a live capture next to `-r`: tshark ignores some and refuses the others.
    fn unused(&self) -> Result<(), CliError> {
        // The filter of an interface goes unused with the interface.
        if self.defaults.filter.is_some() {
            return Err(bad(
                "Only read filters, not capture filters, can be specified when reading a capture file.",
            ));
        }
        if !self.words.is_empty() {
            return Err(unsupported(format!(
                "unexpected argument \"{}\" (use -Y for a display filter)",
                self.words.join(" ")
            )));
        }
        let files = |c: &&str| c.starts_with("files:");
        if !self.ring.is_empty() || self.stop.iter().any(files) {
            return Err(bad(
                "Multiple capture files requested, but a capture isn't being done.",
            ));
        }
        if self.stop.iter().any(|c| c.starts_with("duration:")) {
            return Err(bad(
                "A maximum capture time was specified, but a capture isn't being done.",
            ));
        }
        Ok(())
    }
}

/// `-b name:n`. `None` is an unknown name.
fn ring_condition(name: &str, n: &str) -> Result<(), Option<CliError>> {
    match name {
        "duration" => seconds(n, "ring buffer duration")?,
        "printname" => {}
        "files" => unsigned_count(n, "number of ring buffer files")?,
        "filesize" => unsigned_count(n, "ring buffer filesize")?,
        "packets" | "interval" | "nametimenum" => {
            let label = match name {
                "packets" => "ring buffer packet count",
                "interval" => "ring buffer interval",
                _ => "file name: time before num",
            };
            positive_count(n, label)?;
        }
        _ => return Err(None),
    }
    Ok(())
}

/// The message for a wrong `-a` or `-b`. tshark 4.6 says about a wrong number both what is wrong
/// with it and that the name is unknown.
fn named(e: Option<CliError>, compat: Compat, what: &str, name: &str) -> CliError {
    let unknown = format!("Invalid or unknown {what} \"{name}\"");
    match e {
        None => bad(unknown),
        Some(mut e) => {
            if matches!(compat, Compat::V46 | Compat::V46Early) {
                e.message = format!("{}\noxishark: {unknown}", e.message);
            }
            e
        }
    }
}

/// `name:value` of `-a` and `-b`.
fn condition<'a>(arg: &'a str, what: &str, option: char) -> Result<(&'a str, &'a str), CliError> {
    arg.split_once(':')
        .filter(|(_, value)| !value.is_empty())
        .ok_or_else(|| bad(format!("Invalid or unknown -{option} {what} \"{arg}\"")))
}

/// A duration. tshark 4.2.2 also accepts `x` (as 0) and `5x`.
fn seconds(s: &str, label: &str) -> Result<(), CliError> {
    match s.parse::<f64>() {
        Ok(n) if n < 0.0 => Err(bad(format!(
            "The specified {label} \"{s}\" is a negative number"
        ))),
        Ok(n) if n.is_finite() => Ok(()),
        _ => Err(bad(format!("The specified {label} \"{s}\" isn't a number"))),
    }
}

/// Combinations that a live capture cannot have.
fn check_live(
    o: &Options,
    live: &oxishark_input::CaptureOptions,
    compat: Compat,
) -> Result<(), CliError> {
    if o.two_pass {
        return Err(bad("Live captures do not support two-pass analysis."));
    }
    if o.read_format.is_some() {
        return Err(unsupported("-X read_format: requires -r"));
    }
    if o.destination.is_none() {
        return Ok(());
    }
    if o.display_filter.is_some() {
        return Err(bad(
            "Display filters aren't supported when capturing and saving the captured packets.",
        ));
    }
    if !(matches!(o.capture_format.as_deref(), None | Some("pcapng" | "pcap"))
        || o.capture_format.as_deref() == Some("nsecpcap") && !compat.is_40_or_42())
    {
        let known = if compat.is_40_or_42() {
            ""
        } else {
            "\noxishark: The available capture file types for the \"-F\" flag are:\n\n    \
             pcap - Wireshark/tcpdump/... - pcap\n    \
             pcapng - Wireshark/... - pcapng"
        };
        return Err(bad(format!(
            "Live captures can only be saved in pcap or pcapng format.{known}"
        )));
    }
    if live.ring.is_some()
        && (o.ox_log.on()
            || o.log_file.is_some()
            || o.stats_file.is_some()
            || o.stats_interval.is_some())
    {
        return Err(unsupported(
            "-b leaves the packets to dumpcap: it cannot be combined with --ox-log, --ox-rules, --log-file, --stats-file or --stats-interval. Run oxishark -r on the finished files, or capture without -b",
        ));
    }
    let own_output = o.format.is_some()
        || o.export_objects.is_some()
        || o.write_names
        || !matches!(o.compression, None | Some(crate::save::Codec::Plain));
    if live.ring.is_some() && own_output {
        return Err(unsupported(
            "-b leaves the files to dumpcap: it cannot be combined with -T, -P, -W, --compress or --export-objects",
        ));
    }
    Ok(())
}

/// Applies `-N`: the last occurrence replaces earlier ones and `-n`. `N` (external resolvers),
/// `g` (geolocation) and `v` (VLAN names) are accepted and change nothing: no resolver,
/// database or names file is ever read. Returns whether `n` asks for addresses without `d`.
fn name_flags(opts: &mut Options, arg: &str) -> Result<bool, CliError> {
    if let Some(c) = arg.chars().find(|c| !"dgmnNtv".contains(*c)) {
        return Err(bad(format!(
            "-N specifies unknown resolving option '{c}'; valid options are:
\t'd' to enable address resolution from captured DNS packets
\t'g' to enable address geolocation information from MaxMind databases
\t'm' to enable MAC address resolution
\t'n' to enable network address resolution
\t'N' to enable using external resolvers (e.g., DNS)
\t    for network address resolution
\t't' to enable transport-layer port number resolution
\t'v' to enable VLAN IDs to names resolution"
        )));
    }
    let network = arg.contains('n');
    opts.mac_names = arg.contains('m');
    opts.services = arg.contains('t');
    opts.capture_dns = arg.contains('d');
    opts.hosts.numeric_only = opts.capture_dns && !network;
    Ok(network && !opts.capture_dns)
}

/// Refuses a long option that is not in [`LONG`].
fn listed(arg: &str) -> Result<(), CliError> {
    match arg.strip_prefix("--") {
        Some(long) if !LONG.contains(&long.split('=').next().unwrap_or_default()) => {
            Err(bad(format!("unrecognized option: {long}")))
        }
        _ => Ok(()),
    }
}

/// Parses everything after the program name.
///
/// # Errors
///
/// A [`CliError`] with tshark's exit code and (where we know it) its message.
#[allow(clippy::too_many_lines)]
pub(crate) fn parse(args: &[String], compat: Compat) -> Result<Command, CliError> {
    let mut opts = Options::default();
    let mut resolve = false;
    let mut hosts = Vec::new();
    let mut layers = Vec::new();
    let mut verbose = false;
    let mut temp_set = false;
    let mut switches = Switches::default();
    let mut live = LiveArgs::default();
    let mut it = args.iter();
    while let Some(a) = it.next().map(String::as_str) {
        if a == "--" {
            live.words.extend(it.map(String::as_str));
            break;
        }
        // The first argument that is no option ends them: the rest is a filter.
        if a == "-" || !a.starts_with('-') {
            live.words.push(a);
            live.words.extend(it.map(String::as_str));
            break;
        }
        listed(a)?;
        if live.long_option(a, &mut it, compat)? {
            continue;
        }
        if switches.apply(a, &mut it, compat, &mut opts)? {
            continue;
        }
        if let Some(long) = a.strip_prefix("--") {
            if let Some(command) = long_option(long, &mut it, &mut opts, &mut temp_set, compat)? {
                return Ok(command);
            }
            continue;
        }
        let cluster = a.trim_start_matches('-');
        for (pos, c) in cluster.char_indices() {
            if WITH_ARG.contains(c) {
                let rest = cluster.get(pos + c.len_utf8()..).unwrap_or_default();
                let arg = if rest.is_empty() {
                    it.next()
                        .ok_or_else(|| bad(format!("option requires an argument: {c}")))?
                        .as_str()
                } else {
                    rest
                };
                match c {
                    'O' => verbose = true,
                    'H' => hosts.push(arg),
                    'N' => resolve = name_flags(&mut opts, arg)?,
                    'j' | 'J' => layers.push((c, arg)),
                    'i' | 'f' | 's' | 'B' | 'y' | 'a' | 'b' => live.option(c, arg, compat)?,
                    _ => apply(&mut opts, c, arg, compat)?,
                }
                break;
            }
            match c {
                '2' => opts.two_pass = true,
                // Offline capture writes keep their private mode even with -g.
                'g' => live.group = true,
                'p' | 'I' | 'D' | 'L' => live.flag(c),
                'n' => {
                    resolve = false;
                    opts.services = false;
                    opts.mac_names = false;
                    opts.capture_dns = false;
                    opts.hosts.numeric_only = true;
                }
                'x' => {
                    opts.hex.get_or_insert_default();
                }
                'l' => opts.line_buffered = true,
                'V' => verbose = true,
                'P' => opts.print_packets = true,
                'q' => opts.quiet = true,
                'Q' => {
                    opts.quiet = true;
                    opts.silent = true;
                }
                'h' => return Ok(Command::Help),
                'v' => return Ok(Command::Version),
                _ if FLAGS.contains(c) => {
                    return Err(unsupported(format!("option -{c} is not supported yet")));
                }
                _ => return Err(bad(format!("unrecognized option: {c}"))),
            }
        }
    }
    if let Some(command) = live.finish(&mut opts)? {
        return Ok(command);
    }
    // Explicit PDML fields take precedence over verbose protocol selection.
    if verbose && opts.format.as_deref() != Some("pdml") {
        return Err(unsupported(
            "-V and -O currently require selected PDML fields",
        ));
    }
    if opts.format.is_none()
        && opts.hex.is_none()
        && opts.follow.is_none()
        && (!opts.quiet && opts.destination.is_none() || opts.print_packets)
    {
        opts.format = Some("text".to_string()); // the packet list
    }
    output_codec(&mut opts, compat)?;
    check_layers(&opts, &layers, compat)?;
    check_hex(&mut opts)?;
    check(&opts, compat)?;
    load_hosts(&mut opts, hosts, resolve, compat)?;
    Ok(Command::Run(Box::new(opts)))
}

fn load_hosts(
    opts: &mut Options,
    hosts: Vec<&str>,
    resolve: bool,
    compat: Compat,
) -> Result<(), CliError> {
    // Port names appear in protocol labels and conversation tables. Text summaries keep
    // numeric ports in Info, so -N t changes nothing there.
    if opts.services
        && opts
            .stats
            .iter()
            .any(|s| !matches!(s, StatArg::Table(_) | StatArg::HostList))
    {
        return Err(unsupported(
            "-N t currently supports only conversation, endpoint and host statistics",
        ));
    }
    let report = opts.hosts.requested();
    opts.capture_dns &= report || !opts.hosts.numeric_only;
    if opts.capture_dns
        && (!hosts.is_empty()
            || opts.stats.iter().any(|s| !matches!(s, StatArg::HostList))
            || (!report && opts.fields.is_empty())
            || (opts.destination.is_some() && !opts.write_names)
            || opts.udp_ports.is_some())
    {
        return Err(unsupported(
            "captured DNS requires selected fields or -z hosts without -H, -d or other statistics. Writing requires -W n",
        ));
    }
    opts.capture_names = (resolve || opts.capture_dns)
        && hosts.is_empty()
        && !opts.fields.is_empty()
        && opts.stats.is_empty()
        && opts.destination.is_none();
    if resolve
        && !opts.capture_names
        && (hosts.is_empty()
            || (opts.fields.is_empty() && opts.stats.is_empty())
            || opts
                .stats
                .iter()
                .any(|stat| !matches!(stat, StatArg::Table(_) | StatArg::HostList)))
    {
        return Err(unsupported(
            "-N n requires selected fields or -H with hosts or conversation/endpoint tables",
        ));
    }
    if !resolve && !opts.capture_dns && report {
        opts.hosts.numeric_only = true;
    }
    for path in hosts {
        opts.hosts
            .load(path)
            .map_err(|_| bad(format!("Can't read host entries from \"{path}\"")))?;
    }
    if (!resolve && !report) || crate::reports::family(compat) == "4.2" {
        opts.hosts.clear_names();
    }
    Ok(())
}

impl Options {
    pub(crate) fn text_summary(&self) -> bool {
        matches!(self.format.as_deref(), Some("tabs" | "text" | "psml"))
            && (self.hex.is_none() || self.print_packets)
    }
}

fn check_hex(opts: &mut Options) -> Result<(), CliError> {
    let selected = !opts.fields.is_empty()
        && matches!(
            opts.format.as_deref(),
            Some("fields" | "ek" | "json" | "pdml")
        );
    if opts.hms.is_some() && !opts.hex_time && !selected && !opts.text_summary() {
        return Err(unsupported(
            "-u requires selected fields, text summaries or --hexdump time",
        ));
    }
    if opts.time_format.is_some() && !opts.hex_time && !selected && !opts.text_summary() {
        return Err(unsupported(
            "-t requires selected fields, text summaries or --hexdump time",
        ));
    }
    if opts.hex.is_some() {
        if opts.print_packets && (opts.hex_time || opts.color) {
            return Err(unsupported(
                "summary plus hex requires uncolored output without --hexdump time",
            ));
        }
        if matches!(opts.format.as_deref(), Some("pdml" | "psml")) {
            return Err(bad(
                "Raw packet hex data can only be printed as text, PostScript, JSON, JSONRAW or EK JSON",
            ));
        }
        if opts.destination.is_some()
            || !matches!(opts.format.as_deref(), None | Some("tabs" | "text"))
        {
            return Err(unsupported("hex output requires text or tabs without -w"));
        }
        opts.format.get_or_insert_with(|| "text".to_string());
    } else if opts.packet_separator.is_some() {
        return Err(unsupported("-S currently requires -x or --hexdump"));
    }
    Ok(())
}

fn set_hex(opts: &mut Options, value: &str, compat: Compat) -> Result<(), CliError> {
    use crate::hex::Ascii;
    let mode = opts.hex.get_or_insert_default();
    match value {
        "frames" | "all" => {}
        "time" | "notime" if crate::reports::family(compat) == "4.6" => {
            opts.hex_time = value == "time";
        }
        "ascii" => *mode = Ascii::Plain,
        "delimit" => *mode = Ascii::Delimited,
        "noascii" => *mode = Ascii::Hidden,
        _ => {
            return Err(bad(format!(
                "\"{value}\" is an invalid value for --hexdump <hexoption>\nFor valid <hexoption> values enter: oxishark --hexdump help"
            )));
        }
    }
    Ok(())
}

fn check_pdml_layers(layers: &[(char, &str)], compat: Compat) -> Result<(), CliError> {
    if compat == Compat::V40 {
        for _ in layers.iter().skip(1) {
            eprintln!(
                "oxishark: -j or -J was already specified. Overwriting previous protocol filter."
            );
        }
        return Ok(());
    }
    for name in layers
        .iter()
        .flat_map(|(_, list)| list.split_ascii_whitespace())
    {
        if !oxishark_filter::registry::PROTOCOLS.contains(&name)
            && field_spec(name, compat).is_none()
        {
            return Err(bad(format!(
                "Some fields aren't valid or aren't supported yet:\n\t{name}"
            )));
        }
    }
    Ok(())
}

fn check_layers(opts: &Options, layers: &[(char, &str)], compat: Compat) -> Result<(), CliError> {
    if opts.color
        && !matches!(compat, Compat::V40)
        && matches!(opts.format.as_deref(), Some("jsonraw" | "pdml"))
    {
        return Err(unsupported(
            "--color with jsonraw or PDML requires packet coloring rules",
        ));
    }
    // tshark applies -j/-J only to full trees. An explicit -e list takes precedence.
    if opts.format.as_deref() == Some("jsonraw") {
        if layers != [('j', "frame")] {
            return Err(unsupported("jsonraw currently requires -j frame"));
        }
    } else if opts.format.as_deref() == Some("pdml") && !opts.fields.is_empty() {
        check_pdml_layers(layers, compat)?;
    } else if !layers.is_empty()
        && (opts.fields.is_empty() || !matches!(opts.format.as_deref(), Some("ek" | "json")))
    {
        return Err(unsupported(
            "layer filters require selected JSON, PDML or EK fields",
        ));
    }
    if opts.unique_keys && !matches!(opts.format.as_deref(), Some("json" | "jsonraw")) {
        return Err(bad(
            r#"--no-duplicate-keys can only be used with "-T json" and "-T jsonraw""#,
        ));
    }
    Ok(())
}

fn check_destination(o: &Options, fmt: Option<&str>) -> Result<(), CliError> {
    if o.write_names
        && (o.destination.is_none()
            || !matches!(o.capture_format.as_deref(), None | Some("pcapng")))
    {
        return Err(unsupported("-W n requires pcapng output with -w"));
    }
    if o.write_names && o.display_filter.is_some() && !crate::nrb::selects_ip(o) {
        return Err(unsupported(
            "-W n with a filter requires an IPv4 field selection",
        ));
    }
    if o.print_packets && !matches!(fmt, Some("fields" | "pdml" | "psml" | "tabs" | "text")) {
        return Err(unsupported(
            "-P currently requires fields, selected PDML fields, PSML, tabs or text",
        ));
    }
    if o.destination.is_some() {
        if !matches!(
            o.capture_format.as_deref(),
            None | Some("pcapng" | "pcap" | "nsecpcap" | "modpcap" | "rh6_1pcap" | "snoop")
        ) {
            return Err(unsupported(
                "supported capture formats: pcapng, pcap, nsecpcap, modpcap, rh6_1pcap, snoop",
            ));
        }
        if !matches!(fmt, None | Some("fields" | "text" | "tabs" | "psml")) || !o.stats.is_empty() {
            return Err(unsupported(
                "only -T fields, text, tabs or psml without -z can be combined with -w",
            ));
        }
        if fmt.is_some() && o.destination.as_deref() == Some("-") {
            return Err(unsupported(
                "cannot mix capture bytes and packet output on stdout",
            ));
        }
    } else if o.capture_format.is_some() {
        return Err(unsupported("-F requires -w"));
    }
    Ok(())
}

// Restrict fragment mode to an explicit subset. The regular display
// filter compiler still validates syntax and field names before execution.
// Some(true) needs the UDP header, Some(false) needs only IP or frame
// fields. None excludes a filter that may require application data.
fn header_filter(expr: &str) -> Option<bool> {
    let mut udp = false;
    for word in expr
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '.'))
        .filter(|word| word.starts_with(|c: char| c.is_ascii_alphabetic()))
    {
        match word.split('.').next()? {
            "udp" => udp = true,
            "ip" | "frame" | "and" | "or" | "not" | "in" | "xor" => {}
            _ => return None,
        }
    }
    Some(udp)
}

impl Options {
    /// The run shows or filters on the frame that completes the datagram of a fragment, which only
    /// a first pass can know.
    pub(crate) fn wants_reassembled_in(&self) -> bool {
        let named = |text: &str| text.contains("reassembled_in") || text.contains("reassembled.in");
        self.fields.iter().any(|name| named(name))
            || self.display_filter.as_deref().is_some_and(named)
    }

    /// The run shows or filters on the frame that ends the message of an earlier TCP segment.
    pub(crate) fn wants_tcp_reassembled_in(&self) -> bool {
        let named = |text: &str| text.contains("tcp.reassembled_in");
        self.fields.iter().any(|name| named(name))
            || self.display_filter.as_deref().is_some_and(named)
    }

    /// The run shows or filters on the reply to an echo request (`icmp.resp_in`, `icmp.no_resp`
    /// and the `icmpv6` pair), which only a first pass can know.
    pub(crate) fn wants_echo_answers(&self) -> bool {
        let named = |text: &str| {
            [
                "icmp.resp_in",
                "icmp.no_resp",
                "icmpv6.resp_in",
                "icmpv6.no_resp",
            ]
            .iter()
            .any(|name| text.contains(name))
        };
        self.fields.iter().any(|name| named(name))
            || self.display_filter.as_deref().is_some_and(named)
    }

    /// Only protocol hierarchy statistics: they follow the IP defragmentation of the frames (#659).
    pub(crate) fn phs_only(&self) -> bool {
        !self.stats.is_empty()
            && self.follow.is_none()
            && self
                .stats
                .iter()
                .all(|stat| matches!(stat, StatArg::Phs(_)))
    }

    /// Only conversation and endpoint tables of IPv6 and UDP without filters: the IPv6 fragments
    /// are counted as tshark does, from the frame that completes a datagram (#100).
    pub(crate) fn v6_fragments(&self) -> bool {
        use oxishark_core::stats::Proto;
        self.defrag.v6 != Some(false)
            && self.follow.is_none()
            && self.format.is_none()
            && self.destination.is_none()
            && self.display_filter.is_none()
            && !self.stats.is_empty()
            && self.stats.iter().all(|stat| {
                matches!(stat, StatArg::Table(t)
                    if t.filter.is_none() && matches!(t.proto, Proto::Udp | Proto::Ipv6))
            })
    }

    pub(crate) fn udp_fragments(&self) -> bool {
        use oxishark_core::stats::Proto;
        if self.defrag.v4 == Some(false)
            || self.format.is_some()
            || self.destination.is_some()
            || self.display_filter.is_some()
        {
            return false;
        }
        let mut udp = false;
        for stat in &self.stats {
            let StatArg::Table(t) = stat else {
                return false;
            };
            if !matches!(t.proto, Proto::Udp | Proto::Ip) {
                return false;
            }
            // IPv4 taps stay on their original frames, but filters on
            // either table may need the UDP header on completion.
            if let Some(expr) = &t.filter {
                let Some(needs_udp) = header_filter(expr) else {
                    return false;
                };
                udp |= needs_udp;
            }
            udp |= t.proto == Proto::Udp;
        }
        udp
    }
}

fn check_session(o: &Options) -> Result<(), CliError> {
    if o.reset_count.is_some() {
        if o.two_pass {
            return Err(bad("-2 does not support auto session reset."));
        }
        if !matches!(o.format.as_deref(), Some("fields" | "json" | "ek"))
            || o.destination.is_some()
            || !o.stats.is_empty()
            || o.capture_names
            || o.capture_dns
        {
            return Err(unsupported(
                "-M requires selected fields without statistics, capture writes or captured names",
            ));
        }
    }
    if o.read_filter.is_some() && !o.two_pass {
        return Err(bad(
            "-R without -2 is deprecated. For single-pass filtering use -Y.",
        ));
    }
    Ok(())
}

/// `ip.defragment` and `ipv6.defragment` with statistics: only what the statistics follow.
fn check_defrag_with_stats(o: &Options) -> Result<(), CliError> {
    let v6_phs = o.phs_only() && o.defrag.v6 != Some(false);
    if o.defrag.v6.is_some()
        && o.follow.is_none()
        && !o.stats.is_empty()
        && !o.v6_fragments()
        && !v6_phs
    {
        return Err(unsupported(
            "ipv6.defragment with statistics is supported for UDP follow, for unfiltered UDP and IPv6 tables and for io,phs alone",
        ));
    }
    if o.defrag.v4 == Some(true)
        && !o.stats.is_empty()
        && o.follow.is_none()
        && !o.udp_fragments()
        && !o.phs_only()
    {
        return Err(unsupported(
            "ip.defragment:TRUE with statistics requires UDP statistics with at most header filters",
        ));
    }
    Ok(())
}

/// Cross-option validation, in the order tshark reports it.
fn check(o: &Options, compat: Compat) -> Result<(), CliError> {
    check_session(o)?;
    o.ox_log.check(o).map_err(bad)?;
    if o.follow.is_some()
        && (!o.quiet
            || !o.stats.is_empty()
            || o.format.is_some()
            || o.destination.is_some()
            || o.display_filter.is_some())
    {
        return Err(unsupported("follow requires standalone -q output"));
    }
    check_defrag_with_stats(o)?;
    let fmt = o.format.as_deref();
    if o.index_offset.is_some() && !matches!(fmt, Some("json" | "ek" | "jsonraw")) {
        return Err(bad("--index-offset requires -T json, -T jsonraw or -T ek"));
    }
    let wants_fields = matches!(fmt, Some("fields" | "ek" | "json" | "pdml"));
    if !o.fields.is_empty() && !wants_fields {
        return Err(bad(
            "Output fields were specified with \"-e\", but \"-Tek, -Tfields, -Tjson or -Tpdml\" was not specified.",
        ));
    }
    if fmt == Some("fields") && o.fields.is_empty() {
        return Err(bad(
            "\"-Tfields\" was specified, but no fields were specified with \"-e\".",
        ));
    }
    let invalid: Vec<&str> = o
        .fields
        .iter()
        .map(String::as_str)
        .filter(|f| field_spec(f, compat).is_none())
        .collect();
    if !invalid.is_empty() && wants_fields {
        return Err(bad(format!(
            "Some fields aren't valid or aren't supported yet:\n\t{}",
            invalid.join("\n\t")
        )));
    }
    if !o.comments.is_empty() {
        if o.destination.is_none() {
            return Err(bad(
                "Capture comments were specified, but you aren't writing a capture file.",
            ));
        }
        if !matches!(o.capture_format.as_deref(), None | Some("pcapng")) {
            return Err(bad("--capture-comment requires pcapng output"));
        }
    }
    if o.udp_ports.is_some() && !matches!(fmt, Some("fields" | "json" | "ek" | "jsonraw" | "pdml"))
    {
        return Err(unsupported(
            "UDP dissector controls currently require -T fields, json, jsonraw, ek or pdml",
        ));
    }
    check_destination(o, fmt)?;
    match fmt {
        Some("psml") if !o.color && o.stats.is_empty() => {}
        Some("text" | "tabs") if o.hex.is_some() || !o.color => {}
        Some("fields" | "jsonraw") => {}
        Some("pdml") if !o.fields.is_empty() && o.stats.is_empty() => {}
        Some("pdml") => {
            return Err(unsupported(
                "PDML currently requires selected -e fields without statistics",
            ));
        }
        Some("json" | "ek") if !o.fields.is_empty() => {}
        Some("json" | "ek") => return Err(unsupported("JSON and EK currently require -e fields")),
        None if o.quiet || o.destination.is_some() => {}
        Some("text" | "tabs" | "psml") if o.color => {
            return Err(unsupported(
                "the list of packets has no colors yet: --color needs -x or -T fields, json or ek",
            ));
        }
        Some(other) => {
            return Err(unsupported(format!(
                "output format -T {other} is not supported yet"
            )));
        }
        None => return Err(unsupported("this combination of options has no output yet")),
    }
    if let Some(live) = &o.live {
        return check_live(o, live, compat);
    }
    if o.input.is_none() {
        return Err(unsupported(
            "no input: read a capture with -r <file> (-r - for stdin), or capture with -i <interface> (-D lists them)",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(a: &[&str]) -> Result<Command, CliError> {
        parse(
            &a.iter().map(ToString::to_string).collect::<Vec<_>>(),
            Compat::V42,
        )
    }

    #[test]
    fn v6_fragments_needs_only_unfiltered_udp_and_ipv6_tables() {
        let on = |a: &[&str]| run(a).v6_fragments();
        assert!(on(&["-r", "x", "-q", "-z", "conv,udp"]));
        assert!(on(&[
            "-r",
            "x",
            "-q",
            "-z",
            "endpoints,ipv6",
            "-z",
            "conv,udp"
        ]));
        assert!(on(&[
            "-r",
            "x",
            "-q",
            "-z",
            "conv,udp",
            "-o",
            "ipv6.defragment:TRUE"
        ]));
        assert!(!on(&["-r", "x", "-q", "-z", "conv,udp", "-z", "conv,tcp"]));
        assert!(!on(&["-r", "x", "-q", "-z", "conv,udp,ip.src==1.2.3.4"]));
        assert!(!on(&["-r", "x", "-q", "-z", "conv,udp", "-Y", "udp"]));
        assert!(!on(&["-r", "x", "-q", "-z", "io,phs"]));
        assert!(!on(&["-r", "x", "-q"]));
    }

    fn run(a: &[&str]) -> Options {
        match p(a) {
            Ok(Command::Run(o)) => *o,
            other => panic!("{a:?}: {other:?}"),
        }
    }

    #[test]
    fn statistics_in_order() {
        let o = run(&[
            "-r",
            "x.pcap",
            "-q",
            "-z",
            "conv,tcp",
            "-zendpoints,udp,udp.port==53",
        ]);
        assert_eq!(o.stats.len(), 2);
        assert!(
            matches!(&o.stats[1], StatArg::Table(t) if t.filter.as_deref() == Some("udp.port==53"))
        );
        // io,phs takes everything after the first comma as its filter.
        let o = run(&["-r", "x", "-q", "-z", "io,phs", "-z", "io,phs,a,b"]);
        assert!(matches!(&o.stats[0], StatArg::Phs(None)));
        assert!(matches!(&o.stats[1], StatArg::Phs(Some(f)) if f == "a,b"));
        // Valid in tshark but not implemented here: "not supported yet", never a panic.
        assert_eq!(
            p(&["-r", "x", "-q", "-z", "io,graph"])
                .err()
                .map(|e| e.code),
            Some(2)
        );
    }

    #[test]
    fn dccp_is_a_filter_but_has_no_conversation_label() {
        assert!(p(&["-rx", "-Tfields", "-edccp.port", "-Ydccp"]).is_ok());
        assert!(p(&["-rx", "-Tfields", "-edccp"]).is_err());
    }

    #[test]
    fn protocol_controls_require_a_supported_protocol() {
        for option in ["--disable-protocol", "--enable-protocol"] {
            for arg in [
                "",
                "dns",
                "vxlan,dns",
                "mdns,",
                ",ssdp",
                "ntp,,ssdp",
                "mdns, llmnr",
            ] {
                assert!(p(&["-rx", "-Tfields", "-eeth.src", option, arg]).is_err());
            }
            assert!(p(&["-rx", "-Tfields", "-eeth.src", option]).is_err());
            for protocol in [
                "vxlan",
                "ntp",
                "ssdp",
                "mdns",
                "llmnr",
                "mdns,llmnr",
                "ntp,ssdp,vxlan",
            ] {
                assert!(p(&["-rx", "-Tfields", "-eeth.src", option, protocol]).is_ok());
            }
        }
    }

    #[test]
    fn attached_and_clustered() {
        let o = run(&["-rx.pcap", "-Tfields", "-eframe.number", "-c2", "-nq"]);
        assert_eq!(o.input.as_deref(), Some("x.pcap"));
        assert_eq!(o.count, Some(2));
        assert!(o.quiet);
        assert_eq!(o.fields, ["frame.number"]);
    }

    #[test]
    fn count_messages() {
        assert_eq!(parse_count("+2").unwrap(), 2);
        assert_eq!(parse_count(" 02").unwrap(), 2);
        for bad_c in [
            "0",
            "-1",
            "abc",
            "1e1",
            "0x2",
            "",
            "99999999999999999999",
            "2147483648",
        ] {
            assert_eq!(parse_count(bad_c).unwrap_err().code, 1, "{bad_c}");
        }
        assert_eq!(parse_count("2147483647").unwrap(), 2_147_483_647);
    }

    #[test]
    fn e_options() {
        let o = run(&[
            "-r",
            "x",
            "-T",
            "fields",
            "-e",
            "ip.src",
            "-E",
            "separator=/s",
            "-E",
            "quote=d",
            "-E",
            "header=yes",
            "-E",
            "occurrence=l",
            "-E",
            "aggregator=;x",
        ]);
        assert_eq!((o.separator, o.aggregator), (b' ', b';'));
        assert_eq!(o.quote, Quote::Double);
        assert!(o.header);
        assert_eq!(o.occurrence, Occurrence::Last);
        // tshark 4.2.2: an unknown escape becomes a backslash; only the first byte of the rest counts.
        assert_eq!(
            run(&[
                "-r",
                "x",
                "-T",
                "fields",
                "-e",
                "ip.src",
                "-E",
                "separator=/x"
            ])
            .separator,
            b'\\'
        );
        assert_eq!(
            run(&[
                "-r",
                "x",
                "-T",
                "fields",
                "-e",
                "ip.src",
                "-E",
                "separator=/tz"
            ])
            .separator,
            b'\t'
        );
        for e in [
            "header=Y",
            "header=",
            "quote=x",
            "separator=",
            "bogus=y",
            "noeq",
            "occurrence=F",
        ] {
            assert_eq!(
                p(&["-r", "x", "-T", "fields", "-e", "ip.src", "-E", e])
                    .unwrap_err()
                    .code,
                1,
                "{e}"
            );
        }
    }

    #[test]
    fn cross_checks() {
        assert_eq!(p(&["-r", "x", "-e", "ip.src"]).unwrap_err().code, 1);
        assert_eq!(p(&["-r", "x", "-T", "fields"]).unwrap_err().code, 1);
        assert_eq!(
            p(&["-r", "x", "-T", "fields", "-e", "nosuch"])
                .unwrap_err()
                .code,
            1
        );
        assert_eq!(p(&["-r", "x", "-T", "Fields"]).unwrap_err().code, 1);
        assert_eq!(p(&["-r", "x", "-T", "json"]).unwrap_err().code, 2);
        assert_eq!(p(&["-T", "fields", "-e", "ip.src"]).unwrap_err().code, 2);
        assert_eq!(p(&["-r", "x", "-Z"]).unwrap_err().code, 1);
        assert_eq!(p(&["-r"]).unwrap_err().code, 1);
        assert!(matches!(p(&["-r", "x", "-q"]), Ok(Command::Run(_))));
        assert_eq!(p(&["-h"]), Ok(Command::Help));
        assert!(p(&["-r", "x", "-q", "-o", "ip.defragment:FALSE"]).is_ok());
        assert!(p(&["-r", "x", "-q", "-o", "ipv6.defragment:FALSE"]).is_ok());
        assert!(
            p(&[
                "-r",
                "x",
                "-q",
                "-z",
                "io,phs",
                "-o",
                "ipv6.defragment:FALSE"
            ])
            .is_err()
        );
        // The hierarchy follows the defragmentation (#659): TRUE is exact, FALSE is not.
        for pref in ["ip.defragment:TRUE", "ipv6.defragment:TRUE"] {
            assert!(p(&["-r", "x", "-q", "-z", "io,phs", "-o", pref]).is_ok());
        }
        assert!(
            p(&[
                "-r",
                "x",
                "-q",
                "-z",
                "conv,tcp",
                "-o",
                "ipv6.defragment:TRUE"
            ])
            .is_err()
        );
        assert!(
            p(&[
                "-r",
                "x",
                "-q",
                "-z",
                "io,phs",
                "-z",
                "conv,tcp",
                "-o",
                "ip.defragment:TRUE"
            ])
            .is_err()
        );
        assert_eq!(
            p(&[
                "-r",
                "x",
                "-q",
                "-z",
                "conv,tcp",
                "-o",
                "ip.defragment:TRUE"
            ])
            .unwrap_err()
            .code,
            2
        );
        let Ok(Command::Run(o)) = p(&[
            "-r",
            "x",
            "-q",
            "-o",
            "tcp.analyze_sequence_numbers:FALSE",
            "-o",
            "tcp.relative_sequence_numbers:false",
        ]) else {
            panic!("prefs");
        };
        assert!(!o.prefs.analyze && !o.prefs.relative);
        assert!(p(&["-r", "x", "-q", "-o", "tcp.relative_sequence_numbers:TRUE"]).is_ok());
        assert_eq!(p(&["-r", "x", "-q", "-o", "nonsense"]).unwrap_err().code, 1);
        assert_eq!(p(&["--version"]), Ok(Command::Version));
    }
}

#[test]
fn udp_header_filter_scope() {
    assert_eq!(
        header_filter("udp.port == 6000 && frame.number == 4"),
        Some(true)
    );
    assert_eq!(
        header_filter("ip.src == 10.0.0.1 and udp.length > 10"),
        Some(true)
    );
    assert_eq!(header_filter("not udp"), Some(true));
    assert_eq!(header_filter("ip.proto == 17"), Some(false));
    assert_eq!(header_filter("udp && dns"), None);
    assert_eq!(header_filter(r#"dns.qry.name == "example.org""#), None);
}
