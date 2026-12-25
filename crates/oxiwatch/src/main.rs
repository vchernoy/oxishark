//! `oxiwatch -r <capture|->`: writes Zeek-style logs (`conn.log` and the protocol logs) for a capture.

use oxishark_core::Compat;
use oxishark_input::{OpenFailure, open_capture_variants, read_error};
use oxiwatch::rules::{self, Rules};
use oxiwatch::{Logs, Output, read, save};
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// The version and the commit it was built from (`build.rs`).
const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("OXISHARK_COMMIT"),
    ")"
);

const USAGE: &str =
    "usage: oxiwatch -r <capture|-> [-d <directory>] [--stdout [--log <name>]] [--json] [--checksums]
                [--fingerprints] [--rules <file>]
       oxiwatch --logs <directory> --rules <file> [-d <directory>] [--stdout] [--json]

Reads a pcap or pcapng capture (also gzip, LZ4 or zstd compressed; '-' is the standard input)
and writes Zeek-style logs in Zeek's tab-separated format: conn.log, and each protocol log
(dns.log, http.log, ...) that has rows.

  -r <capture|->     the capture to read
  -d <directory>     where to write the logs, created if missing (default: the current directory)
  --stdout           write one log to the standard output instead of files
  --log <name>       the log --stdout writes (default: conn)
  --json             write each log as JSON lines, one object per row, like Zeek with
                     LogAscii::use_json=T (no header; unset fields left out)
  --checksums        check TCP and UDP checksums, as Zeek does without -C: a packet with a
                     bad checksum is only recorded as C/c in conn.log's history (by default
                     checksums are ignored, like zeek -C, since captures taken on the sending
                     host often carry checksums the network card fills in later)
  --fingerprints     add the columns ja3, ja3s and ja4 to ssl.log, and hassh and hasshServer to
                     ssh.log (rules that name one of them switch this on)
  --rules <file>     evaluate the threshold rules in <file> on the logs and write the
                     notices to notice.log (format: docs/oxiwatch.md; may be repeated)
  --logs <directory> evaluate the rules on logs that Zeek or oxiwatch wrote there before
                     (conn.log, dns.log, ..., notice.log, tab-separated) instead of a capture,
                     and write only notice.log
  -v, --version      print the version and the commit it was built from
  -h, --help         show this help";

/// What is read.
enum Input {
    Capture(String),
    /// The logs in a directory.
    Logs(PathBuf),
}

enum Command {
    Help,
    Version,
    Run(Options),
}

#[allow(clippy::struct_excessive_bools)] // one per switch
struct Options {
    input: Input,
    dir: PathBuf,
    stdout: bool,
    log: String,
    checksums: bool,
    fingerprints: bool,
    json: bool,
    rules: Vec<PathBuf>,
}

fn parse(args: &[String]) -> Result<Command, String> {
    let mut input = None;
    let mut dir = PathBuf::from(".");
    let mut stdout = false;
    let mut checksums = false;
    let mut fingerprints = false;
    let mut json = false;
    let mut log = None;
    let mut logs = None;
    let mut rules = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "-v" | "--version" => return Ok(Command::Version),
            "-r" => input = Some(it.next().ok_or("-r needs a capture file")?.clone()),
            "-d" => dir = PathBuf::from(it.next().ok_or("-d needs a directory")?),
            "--stdout" => stdout = true,
            "--checksums" => checksums = true,
            "--fingerprints" => fingerprints = true,
            "--json" => json = true,
            "--log" => log = Some(it.next().ok_or("--log needs a log name")?.clone()),
            "--logs" => logs = Some(PathBuf::from(it.next().ok_or("--logs needs a directory")?)),
            "--rules" => rules.push(PathBuf::from(it.next().ok_or("--rules needs a file")?)),
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let input = match (input, logs) {
        (Some(_), Some(_)) => return Err("-r and --logs do not go together".into()),
        (Some(capture), None) => Input::Capture(capture),
        (None, Some(_)) if rules.is_empty() => return Err("--logs needs --rules".into()),
        (None, Some(_)) if checksums => return Err("--checksums needs a capture".into()),
        (None, Some(_)) if fingerprints => return Err("--fingerprints needs a capture".into()),
        (None, Some(dir)) => {
            let notice = rules::SPEC.path;
            if log.as_ref().is_some_and(|l| l != notice) {
                return Err("--logs writes only the log notice".into());
            }
            log = Some(notice.into());
            Input::Logs(dir)
        }
        (None, None) => return Err("no capture given (use -r <capture|->)".into()),
    };
    Ok(Command::Run(Options {
        input,
        dir,
        stdout,
        log: log.unwrap_or_else(|| "conn".into()),
        checksums,
        fingerprints,
        json,
        rules,
    }))
}

/// The logs of a capture.
fn from_capture(capture: &str, checksums: bool, fingerprints: bool) -> Result<Vec<Output>, String> {
    let mut reader = open_capture_variants(capture, true, Compat::default()).map_err(
        |(e, kind)| match kind {
            OpenFailure::Format => {
                format!("{capture}: not a capture file oxiwatch understands ({e})")
            }
            _ => e,
        },
    )?;
    let mut logs = if checksums {
        Logs::checking_checksums()
    } else {
        Logs::default()
    };
    if fingerprints {
        logs = logs.with_fingerprints();
    }
    loop {
        match reader.next_frame() {
            Ok(Some(frame)) => logs.frame(&frame),
            Ok(None) => break,
            Err(e) => return Err(read_error(capture, &e)),
        }
    }
    if let Some(r) = reader.report() {
        eprintln!("oxiwatch: warning: {}", r.message);
    }
    Ok(logs.finish())
}

/// `Err` when `notice.log` would go over the one in `logs`, the directory that the rules read. Also
/// when a link leads there.
fn keep_notices(logs: &Path, o: &Options) -> Result<(), String> {
    let own = format!("{}.log", rules::SPEC.path);
    let there = logs.join(&own);
    let same = || Some(there.canonicalize().ok()? == o.dir.join(&own).canonicalize().ok()?);
    if !o.stdout && same() == Some(true) {
        let message = "is there already: write to another directory (-d) or use --stdout";
        return Err(format!("{} {message}", there.display()));
    }
    Ok(())
}

/// Creates the output directory when it is missing.
fn make_dir(o: &Options) -> Result<(), String> {
    // Nothing to do for a directory that is there, whatever it is reached through.
    if o.dir.as_os_str().is_empty() || o.dir.is_dir() {
        return Ok(());
    }
    std::fs::create_dir_all(&o.dir)
        .map_err(|e| format!("cannot create the directory {}: {e}", o.dir.display()))?;
    // With the directory there, `..` in its path can lead to the logs that were read.
    match &o.input {
        Input::Logs(logs) => keep_notices(logs, o),
        Input::Capture(_) => Ok(()),
    }
}

/// The logs in `dir` that the rules read.
fn from_logs(dir: &Path, rules: &Rules, o: &Options) -> Result<Vec<Output>, String> {
    let names = rules.logs();
    keep_notices(dir, o)?;
    let found = read::logs(dir, &names)?;
    if found.logs.is_empty() && !names.is_empty() {
        let files: Vec<String> = names.iter().map(|n| format!("{n}.log")).collect();
        return Err(format!("{}: no {} there", dir.display(), files.join(", ")));
    }
    // Rules over alerts see those of the other rules without any file.
    for name in found.missing.iter().filter(|n| **n != rules::SPEC.path) {
        eprintln!("oxiwatch: note: no {name}.log in {}", dir.display());
    }
    for (log, column) in rules.fingerprints() {
        if found.absent.contains(&(log, column)) {
            let dir = dir.display();
            eprintln!("oxiwatch: note: {log}.log in {dir} has no column {column}");
        }
    }
    Ok(found.logs)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let o = match parse(&args) {
        Ok(Command::Run(o)) => o,
        Ok(Command::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Command::Version) => {
            println!("oxiwatch {VERSION}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("oxiwatch: {e}\n{USAGE}");
            return ExitCode::from(1);
        }
    };
    let rules = match rules::load(&o.rules) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("oxiwatch: {e}");
            return ExitCode::from(1);
        }
    };
    for note in rules.notes() {
        eprintln!("oxiwatch: note: {note}");
    }
    let opened = save::now();
    let outputs = match &o.input {
        Input::Capture(capture) => {
            let fingerprints = o.fingerprints || !rules.fingerprints().is_empty();
            from_capture(capture, o.checksums, fingerprints)
        }
        Input::Logs(dir) => from_logs(dir, &rules, &o),
    };
    let mut outputs = match outputs {
        Ok(outputs) => outputs,
        Err(e) => {
            eprintln!("oxiwatch: {e}");
            return ExitCode::from(2);
        }
    };
    if !rules.is_empty() {
        let notices = rules.notices(&outputs);
        if matches!(o.input, Input::Logs(_)) {
            outputs.clear();
        }
        if !notices.rows.is_empty() {
            outputs.push(notices);
        }
    }
    if !o.stdout && !outputs.is_empty() {
        if let Err(e) = make_dir(&o) {
            eprintln!("oxiwatch: {e}");
            return ExitCode::from(2);
        }
    }
    let result = if o.stdout {
        match outputs.iter().find(|out| out.spec.path == o.log) {
            Some(out) => out.write(
                &mut BufWriter::new(std::io::stdout().lock()),
                &opened,
                o.json,
            ),
            // A known log with no rows prints nothing; an unknown name is an error.
            None if o.log == oxiwatch::rules::SPEC.path => Ok(()),
            None if save::names().contains(&o.log.as_str()) => Ok(()),
            None => {
                eprintln!("oxiwatch: unknown log: {}", o.log);
                return ExitCode::from(1);
            }
        }
    } else {
        outputs
            .iter()
            .try_for_each(|out| out.save(&o.dir, &opened, o.json))
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("oxiwatch: write error: {e}");
            ExitCode::from(2)
        }
    }
}
