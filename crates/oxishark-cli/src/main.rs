//! `oxishark` command-line tool: a tshark-compatible front end.
//!
//! Supported so far: `-r <file|->`, `-T fields -e <field>... -E <opt=val>`, `-c N`, `-n`, `-q`, and
//! `-o <pref>:FALSE` for the reassembly preferences the dissector never applies.
//! `oxishark table <file>` (internal TSV for the oracle) is kept as is.

mod args;
mod completion;
mod filter;
mod json;
mod output;

use args::{Command, Options};
use oxishark_core::{CaptureReader, OpenError};
use std::io::{BufWriter, Read, Write};
use std::process::ExitCode;

const USAGE: &str = "usage: oxishark -r <file|-> -T fields|json|ek -e <field>... [-E header=y|n] [-E separator=<c>]\n\
       [-E occurrence=f|l|a] [-E aggregator=<c>] [-E quote=d|s|n] [-E bom=y|n] [-c N] [-n] [-q] [-Y <display filter>] [--reference] [--index-offset ±HH:MM]\n\
       oxishark --completions bash|zsh|fish\n\
       oxishark table <file.pcap|file.pcapng>   (TSV of all dissected fields, for the oracle)";

/// The tshark release to imitate where releases differ: `OXISHARK_COMPAT=4.2`, `=4.4` or `=4.6` (the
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
        .map(|f| Box::new(f) as Box<dyn Read>)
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
    /// gzip data cut short: reported like a capture cut short in a record.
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

impl Reader {
    fn next_frame(&mut self) -> std::io::Result<Option<oxishark_core::Frame<'_>>> {
        match self.inner.next_frame() {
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

    /// Why reading stopped early, once `next_frame` has returned `None`.
    fn warning(&self) -> Option<&str> {
        self.inner.warning().or(match &self.end {
            Some(End::CutShort(w) | End::Corrupt(w)) => Some(w.as_str()),
            None => None,
        })
    }

    /// The message for a capture that stopped early, once `next_frame` has returned `None`.
    fn report(&self) -> Option<String> {
        let cut = match &self.end {
            Some(End::CutShort(w)) => Some(w.as_str()),
            _ => None,
        };
        match (&self.end, self.inner.warning().or(cut)) {
            (Some(End::Corrupt(e)), _) => Some(format!(
                "The capture file appears to be damaged or corrupt: {e}."
            )),
            (_, Some(w)) => Some(format!(
                "The capture file appears to have been cut short: {w}."
            )),
            (_, None) => None,
        }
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

/// Opens `path` as a capture. `Err` carries the message and the format-error flag. A gzip or zstd
/// compressed capture is decompressed on the fly (recognised by its first bytes, not its name).
fn open_capture(path: &str) -> Result<Reader, (String, bool)> {
    let src = open_input(path).map_err(|e| (e, false))?;
    let (kind, src) =
        oxishark_core::compress::reader(src).map_err(|e| (read_error(path, &e), false))?;
    let src: Box<dyn Read> = if kind == oxishark_core::compress::Compression::Zstd {
        Box::new(QuietZstdEnd(src))
    } else {
        src
    };
    let inner = CaptureReader::new(src).map_err(|e| match e {
        OpenError::Io(e) => (read_error(path, &e), false),
        OpenError::Format(e) => (e.to_string(), true),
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
    let mut reader = match open_capture(path) {
        Ok(r) => r,
        Err((e, format)) if format => {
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
        match reader.next_frame() {
            Ok(Some(fr)) => {
                let fields = flows.dissect(&fr, compat);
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

fn cli_reader(path: &str) -> Result<Reader, ExitCode> {
    match open_capture(path) {
        Ok(r) => Ok(r),
        Err((e, false)) => {
            eprintln!("oxishark: {e}");
            Err(ExitCode::from(3))
        }
        Err((e, true)) => {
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

/// Streams the capture and prints what `o` asks for, frame by frame. Exit codes follow tshark: 3 if
/// the file cannot be opened or is not a capture, 2 if it ends in the middle of a record (the
/// frames before it are still printed; 14 with the 4.6 profile).
fn run(o: &Options) -> ExitCode {
    let Some(path) = o.input.as_deref() else {
        return ExitCode::from(2);
    };
    // tshark checks the display filter before it opens the file.
    let display_filter = match filter::compile(o) {
        Ok(f) => f,
        Err(code) => return code,
    };
    // tshark treats an empty input as a capture with no packets (header and BOM are still printed;
    // 14 with the 4.6 profile): `CaptureReader` accepts it and yields no frames.
    let mut reader = match cli_reader(path) {
        Ok(r) => r,
        Err(code) => return code,
    };
    let mut tables = Vec::with_capacity(o.stats.len());
    for spec in &o.stats {
        match filter::compile_stat(spec) {
            Ok(f) => tables.push((oxishark_core::stats::Table::new(spec.clone()), f)),
            Err(code) => return code,
        }
    }
    let compat = compat();
    let mut flows = oxishark_core::Flows::new(o.prefs, limits());
    let selectors = output::resolve(o, compat);
    let format = o.format.as_deref();
    let mut printed = false;
    let use_flows = display_filter.is_some()
        || !tables.is_empty()
        || o.fields.iter().any(|f| oxishark_core::depends_on_flows(f));
    let limit = o.count.map_or(u64::MAX, u64::from);
    let mut out = BufWriter::with_capacity(OUT_BUF, std::io::stdout().lock());
    let mut row = Vec::new();
    let mut result = Sink::Ok;
    if format == Some("fields") {
        output::push_preamble(&mut row, o);
        result = sink(out.write_all(&row));
    }
    // With -c the reader stops before it would reach the damaged part.
    let mut seen = 0u64;
    while seen < limit && matches!(result, Sink::Ok) {
        match reader.next_frame() {
            Ok(Some(fr)) => {
                seen += 1;
                // Every frame goes through the conversation table, shown or not, unless nothing
                // asked for can depend on it.
                let dissected = if use_flows {
                    flows.dissect(&fr, compat)
                } else {
                    oxishark_core::dissect::dissect_as(&fr, compat)
                };
                for (table, f) in &mut tables {
                    table.frame(&fr);
                    if filter::passes(&fr, f.as_ref(), &dissected) {
                        table.add(&fr, &dissected);
                    }
                }
                if format.is_some() && filter::passes(&fr, display_filter.as_ref(), &dissected) {
                    row.clear();
                    if format == Some("fields") {
                        output::push_row(&mut row, &fr, &dissected, o, compat, &selectors);
                    } else {
                        json::packet(
                            &mut row,
                            &fr,
                            &dissected.into_structured(),
                            o,
                            compat,
                            &selectors,
                            printed,
                        );
                    }
                    printed = true;
                    result = sink(out.write_all(&row));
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
    match result {
        Sink::Failed(code) => return code,
        Sink::Closed => return ExitCode::SUCCESS,
        Sink::Ok => {}
    }
    if format == Some("json") {
        if let Sink::Failed(code) = sink(out.write_all(if printed { b"\n]\n" } else { b"[]\n" })) {
            return code;
        }
    }
    // Statistics are printed when the capture is done, last registered first (as tshark does).
    for (table, _) in tables.iter().rev() {
        if let Sink::Failed(code) = sink(out.write_all(table.render(compat).as_bytes())) {
            return code;
        }
    }
    if let Sink::Failed(code) = sink(out.flush()) {
        return code;
    }
    if let Some(w) = reader.report() {
        eprintln!("oxishark: {w}");
        // 4.6 reports a damaged capture with its own exit code; 4.2 used the generic 2.
        return ExitCode::from(compat.truncated_exit_code());
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = completion::handle(&argv) {
        return code;
    }
    if let [cmd, path, rest @ ..] = argv.as_slice() {
        if cmd == "table" {
            // `oxishark table <file> [-o pref:value]...`
            let mut prefs = oxishark_core::Prefs::default();
            let mut it = rest.iter();
            while let Some(a) = it.next() {
                let ok = a == "-o"
                    && it
                        .next()
                        .is_some_and(|v| args::apply_pref(&mut prefs, v).is_ok());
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
