//! tshark-style command line parsing.
//!
//! Mirrors what tshark 4.2.2 accepts for the supported subset (`-r -T -e -E -c -n -q -Q -l`): clustered
//! short options (`-nq`), attached arguments (`-c5`, `-Tfields`), `--` and the same error
//! messages and exit codes (1 for bad arguments). Options tshark knows but we do not implement
//! exit with 2 so scripts can tell "wrong" from "not yet supported".

use live::{LiveArgs, check_live};
use names::{load_hosts, name_flags};
use output::{compression, export_objects, flush_option, output_codec, parse_e, set_hex, set_time};
use oxishark_core::Compat;
use oxishark_core::options::{Decoding, OptionError};
pub(crate) use stats::StatArg;
#[cfg(test)]
use stats::header_filter;
use stats::stat_option;

mod live;
mod names;
mod output;
mod stats;
mod validation;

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
    /// `--reference` / `--no-optimize`: evaluate the filter with the plain reference path.
    pub(crate) reference: bool,
    /// `-d`, `-o`, `--enable-protocol` and the like.
    pub(crate) decoding: Decoding,
    pub(crate) follow: Option<crate::follow::Spec>,
    /// `--export-objects http,<dir>`.
    pub(crate) export_objects: Option<crate::objects::Spec>,
    /// `--ox-log`, `--ox-rules`, `--ox-fingerprints`, `--ox-log-dir` and `--ox-log-format`.
    pub(crate) ox_log: crate::ox_log::Spec,
    /// `-z` statistics in the order given (tshark prints them in the reverse order).
    pub(crate) stats: Vec<StatArg>,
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
            reference: false,
            decoding: Decoding::default(),
            follow: None,
            export_objects: None,
            ox_log: crate::ox_log::Spec::default(),
            stats: Vec::new(),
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

pub(crate) fn unsupported(message: impl Into<String>) -> CliError {
    CliError {
        code: 2,
        message: message.into(),
    }
}

impl From<OptionError> for CliError {
    fn from(e: OptionError) -> Self {
        match e {
            OptionError::Invalid(message) => bad(message),
            OptionError::Unsupported(message) => unsupported(message),
        }
    }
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

/// Applies one option with its argument.
#[allow(clippy::too_many_lines)]
fn apply(opts: &mut Options, c: char, arg: &str, compat: Compat) -> Result<(), CliError> {
    match c {
        'd' => opts.decoding.decode_as(arg)?,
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
        'o' => opts.decoding.set_preference(arg)?,
        'R' => opts.read_filter = Some(arg.to_string()),
        'Y' => opts.display_filter = Some(arg.to_string()),
        'z' => stat_option(opts, arg, compat)?,
        _ => return Err(unsupported(format!("option -{c} is not supported yet"))),
    }
    Ok(())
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
// `_ws.short`, `_ws.unreassembled`) are display-filter tests only.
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
            || crate::time_fields::names(compat).any(|time| time == raw)
            || crate::columns::names(compat).any(|column| column == raw)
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
    if crate::columns::names(compat).any(|column| column == name) {
        return Some(FieldSpec {
            direct_tsv: false,
            direct_json: false,
            bits: None,
            name,
            nth,
            endpoint: false,
        });
    }
    let bits = flags(name);
    (bits.is_some()
        || crate::time_fields::names(compat).any(|time| time == name)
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
        if e.kind() == std::io::ErrorKind::NotFound {
            // (Windows has words of its own for it)
            return invalid("No such file or directory");
        }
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
                opts.decoding
                    .udp_ports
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
                set(opts.decoding.udp_ports.get_or_insert_default(), enabled);
            }
        }
        Ok(true)
    }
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
    let mut named = false;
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
                    'N' => {
                        resolve = name_flags(&mut opts, arg)?;
                        named = true;
                    }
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
                    named = true;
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
    crate::columns::rename(&mut opts.fields, compat);
    validation::check_layers(&opts, &layers, compat)?;
    validation::check_hex(&mut opts)?;
    validation::check(&opts, compat)?;
    if !opts.text_summary() && opts.needs_lines() || opts.filters_columns() {
        crate::columns::check(&opts, resolve || !hosts.is_empty())?;
    }
    load_hosts(&mut opts, hosts, (resolve, named), compat)?;
    Ok(Command::Run(Box::new(opts)))
}

impl Options {
    pub(crate) fn text_summary(&self) -> bool {
        matches!(self.format.as_deref(), Some("tabs" | "text" | "psml"))
            && (self.hex.is_none() || self.print_packets)
    }

    /// The output has what the packet list shows: the list, or its columns as fields.
    pub(crate) fn shows_lines(&self) -> bool {
        self.text_summary()
            || self
                .fields
                .iter()
                .any(|name| crate::columns::is_column(name) || crate::columns::is_protocols(name))
    }

    /// The output or a filter has what the packet list shows.
    pub(crate) fn needs_lines(&self) -> bool {
        self.shows_lines() || self.filters_columns()
    }

    /// A filter names a column of the packet list.
    fn filters_columns(&self) -> bool {
        [&self.display_filter, &self.read_filter]
            .into_iter()
            .flatten()
            .any(|text| crate::columns::in_filter(text))
            || self.stats.iter().any(StatArg::filters_columns)
    }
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
}

#[cfg(test)]
mod tests;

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
