//! `oxiwatch -r <capture|->`, `oxiwatch -i <interface>`: writes Zeek-style logs (`conn.log` and the
//! protocol logs) for a capture.
mod live;

use oxishark_core::Compat;
use oxishark_input::{
    CaptureOptions, Interface, OpenFailure, Reader, list_interfaces, open_capture_variants,
    read_error,
};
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
                [--fingerprints] [--rules <file>] [--ox-log-strict] [-l]
       oxiwatch -i <interface> [-f <filter>] [-s <bytes>] [-p] [-c <n>] [-a <condition>]
                [the options of -r]
       oxiwatch -D
       oxiwatch --logs <directory> --rules <file> [-d <directory>] [--stdout] [--json] [--ox-log-strict]

Reads a pcap or pcapng capture (also gzip, LZ4 or zstd compressed; '-' is the standard input)
and writes Zeek-style logs in Zeek's tab-separated format: conn.log, and each protocol log
(dns.log, http.log, ...) that has rows.

With -i the packets come from a network interface, through an installed dumpcap or tcpdump, until
Ctrl+C. Each row is written soon after it is finished: that of a connection when Zeek would
remove it, about 6 s after it was closed, or once it has been quiet for long (UDP 2 min, TCP 6 min).

  -r <capture|->     the capture to read
  -i <interface>     capture on this interface (a name or a number of the list -D)
  -f <filter>        capture filter, such as 'tcp port 80'
  -s <bytes>         capture only so many bytes of each packet: the data after them is missing in
                     the logs
  -p                 do not use promiscuous mode
  -c <n>             stop after n packets
  -a <condition>     stop after a time, duration:<seconds> (needs dumpcap), or packets:<n>
  -D                 list the interfaces
  -l                 with -r: write each row once it is finished, too, not all of them sorted by
                     time at the end. The memory then follows the open connections
  -d <directory>     where to write the logs, created if missing (default: the current directory)
  --ox-log-strict    exit 2 instead of just warning if a log has no rows and its old file
                     remains in the output directory (ignored with --stdout)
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
                     notices to notice.log (format: docs/oxiwatch.md; may be repeated).
                     With -i and -l each notice is written as soon as the finished rows make it
                     true; a rule keeps the rows of its window for that, 64 MiB at the most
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
    /// Packets from an interface.
    Live(CaptureOptions),
}

enum Command {
    Help,
    Version,
    Interfaces,
    Run(Box<Options>),
}

#[allow(clippy::struct_excessive_bools)] // one bool per command-line switch
struct Options {
    input: Input,
    dir: PathBuf,
    stdout: bool,
    strict: bool,
    log: String,
    checksums: bool,
    fingerprints: bool,
    json: bool,
    rules: Vec<PathBuf>,
    /// Write each row once it is finished.
    live: bool,
}

impl Options {
    /// Only logs this invocation can produce. Never inspect the directory for stdout.
    fn previous_logs(&self) -> Vec<&'static str> {
        if self.stdout {
            return Vec::new();
        }
        let mut names = if matches!(self.input, Input::Logs(_)) {
            Vec::new()
        } else {
            save::names()
        };
        if !self.rules.is_empty() {
            names.push(rules::SPEC.path);
        }
        names.retain(|name| {
            let path = self.dir.join(format!("{name}.log"));
            path.symlink_metadata().is_ok()
        });
        names
    }

    /// Called only after successful writes. Read and write errors keep their own diagnostics.
    fn completed(&self, previous: &[&str], written: impl Fn(&str) -> bool) -> ExitCode {
        let mut status = ExitCode::SUCCESS;
        for &name in previous {
            if written(name) {
                continue;
            }
            let path = self.dir.join(format!("{name}.log"));
            let kind = if self.strict { "error" } else { "warning" };
            let path = path.display();
            eprintln!("oxiwatch: {kind}: {name}.log has no rows. Left {path} unchanged");
            if self.strict {
                status = ExitCode::from(2);
            }
        }
        status
    }
}

/// The options of a live capture.
#[derive(Default)]
struct LiveArgs {
    interface: Interface,
    given: Option<&'static str>,
    count: Option<u32>,
    stop: Vec<String>,
}

fn number(option: &str, value: &str) -> Result<u32, String> {
    let n = value.parse().ok().filter(|_| !value.starts_with('+'));
    n.ok_or_else(|| format!("{option}: '{value}' is not a number"))
}

impl LiveArgs {
    /// Takes `option` if it is one of them; `next` gives its value.
    fn option<'a>(
        &mut self,
        option: &str,
        mut next: impl FnMut(&str) -> Result<&'a String, String>,
    ) -> Result<bool, String> {
        let known = ["-f", "-s", "-p", "-c", "-a"];
        let Some(known) = known.into_iter().find(|k| *k == option) else {
            return Ok(false);
        };
        self.given = Some(known);
        match known {
            "-f" => self.interface.filter = Some(next("a capture filter")?.clone()),
            "-s" => self.interface.snaplen = Some(number(known, next("a number of bytes")?)?),
            "-c" => self.count = Some(count(known, next("a number of packets")?)?),
            "-a" => {
                let condition = next("duration:<seconds> or packets:<n>")?;
                match condition.split_once(':') {
                    Some(("packets", n)) => self.count = Some(count("-a packets", n)?),
                    Some(("duration", n)) if n.parse::<f64>().is_ok_and(|n| n >= 0.0) => {
                        self.stop.push(condition.clone());
                    }
                    _ => {
                        return Err(format!(
                            "-a: '{condition}' is not duration:<seconds> or packets:<n>"
                        ));
                    }
                }
            }
            _ => self.interface.no_promiscuous = true,
        }
        Ok(true)
    }
}

fn count(option: &str, value: &str) -> Result<u32, String> {
    match number(option, value)? {
        0 => Err(format!("{option}: 0 packets are none to capture")),
        n => Ok(n),
    }
}

#[allow(clippy::too_many_lines)] // one arm per option
fn parse(args: &[String]) -> Result<Command, String> {
    let mut input = None;
    let mut dir = PathBuf::from(".");
    let mut stdout = false;
    let mut strict = false;
    let mut checksums = false;
    let mut fingerprints = false;
    let mut json = false;
    let mut log = None;
    let mut logs = None;
    let mut rules = Vec::new();
    let mut live = false;
    let mut interface = None;
    let mut capture = LiveArgs::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let next = |what: &str| it.next().ok_or_else(|| format!("{a} needs {what}"));
        if capture.option(a, next)? {
            continue;
        }
        match a.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "-v" | "--version" => return Ok(Command::Version),
            "-r" => input = Some(it.next().ok_or("-r needs a capture file")?.clone()),
            "-d" => dir = PathBuf::from(it.next().ok_or("-d needs a directory")?),
            "-D" => return Ok(Command::Interfaces),
            "-l" => live = true,
            "-i" if interface.is_some() => return Err("only one -i is possible".into()),
            "-i" => interface = Some(it.next().ok_or("-i needs an interface")?.clone()),
            "--stdout" => stdout = true,
            "--ox-log-strict" => strict = true,
            "--checksums" => checksums = true,
            "--fingerprints" => fingerprints = true,
            "--json" => json = true,
            "--log" => log = Some(it.next().ok_or("--log needs a log name")?.clone()),
            "--logs" => logs = Some(PathBuf::from(it.next().ok_or("--logs needs a directory")?)),
            "--rules" => rules.push(PathBuf::from(it.next().ok_or("--rules needs a file")?)),
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let known = |log: &String| log == rules::SPEC.path || save::names().contains(&log.as_str());
    if let Some(log) = log.as_ref().filter(|log| stdout && !known(log)) {
        return Err(format!("unknown log: {log}"));
    }
    if interface.is_none() {
        if let Some(option) = capture.given {
            return Err(format!("{option} needs a live capture (-i <interface>)"));
        }
    }
    if let Some(name) = interface {
        if input.is_some() || logs.is_some() {
            return Err("-i does not go together with -r or --logs".into());
        }
        if name == "-" {
            return Err("-i needs an interface; -r - reads the standard input".into());
        }
        let log = log.unwrap_or_else(|| "conn".into());
        let input = Input::Live(CaptureOptions {
            interfaces: vec![Interface {
                name,
                ..capture.interface
            }],
            count: capture.count,
            stop: capture.stop,
            follow_output: stdout,
            ..CaptureOptions::default()
        });
        return Ok(Command::Run(Box::new(Options {
            input,
            dir,
            stdout,
            strict,
            log,
            checksums,
            fingerprints,
            json,
            rules,
            live: true,
        })));
    }
    let input = match (input, logs) {
        (Some(_), Some(_)) => return Err("-r and --logs do not go together".into()),
        (Some(capture), None) => Input::Capture(capture),
        (None, Some(_)) if rules.is_empty() => return Err("--logs needs --rules".into()),
        (None, Some(_)) if live => return Err("-l needs a capture".into()),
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
        (None, None) => {
            return Err("no capture given (use -r <capture|-> or -i <interface>)".into());
        }
    };
    Ok(Command::Run(Box::new(Options {
        input,
        dir,
        stdout,
        strict,
        log: log.unwrap_or_else(|| "conn".into()),
        checksums,
        fingerprints,
        json,
        rules,
        live,
    })))
}

fn open(capture: &str) -> Result<Reader, String> {
    open_capture_variants(capture, true, Compat::default()).map_err(|(e, kind)| match kind {
        OpenFailure::Format => {
            format!("{capture}: not a capture file oxiwatch understands ({e})")
        }
        _ => e,
    })
}

/// The logs of a capture.
fn from_capture(capture: &str, checksums: bool, fingerprints: bool) -> Result<Vec<Output>, String> {
    let mut reader = open(capture)?;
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

/// `Err` when the logs cannot be written because a file has the name of the output directory, or of
/// one above it. Creates nothing.
fn check_dir(o: &Options) -> Result<(), String> {
    let there = o.dir.ancestors().find(|dir| dir.exists());
    if o.stdout || there.is_none_or(Path::is_dir) {
        return Ok(());
    }
    make_dir(o)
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
        Input::Capture(_) | Input::Live(_) => Ok(()),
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

/// Prints the interfaces to capture on.
fn interfaces() -> ExitCode {
    use std::io::Write;
    match list_interfaces() {
        Ok(list) => match std::io::stdout().write_all(list.as_bytes()) {
            Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
                eprintln!("oxiwatch: write error: {e}");
                ExitCode::from(2)
            }
            _ => ExitCode::SUCCESS,
        },
        Err(e) => {
            eprintln!("oxiwatch: {e}");
            ExitCode::from(1)
        }
    }
}

fn args_utf8() -> Result<Vec<String>, String> {
    std::env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string()
                .map_err(|bad| format!("{} is not valid UTF-8", bad.to_string_lossy()))
        })
        .collect()
}

fn main() -> ExitCode {
    let args = match args_utf8() {
        Ok(args) => args,
        Err(msg) => {
            eprintln!("oxiwatch: {msg}");
            return ExitCode::from(1);
        }
    };
    let mut o = match parse(&args) {
        Ok(Command::Run(o)) => o,
        Ok(Command::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Command::Version) => {
            println!("oxiwatch {VERSION}");
            return ExitCode::SUCCESS;
        }
        Ok(Command::Interfaces) => return interfaces(),
        Err(e) => {
            // The whole help only for a bare `oxiwatch`; after a mistake it would hide this line.
            if args.is_empty() {
                eprintln!("oxiwatch: {e}\n{USAGE}");
            } else {
                eprintln!("oxiwatch: {e}; see oxiwatch -h");
            }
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
    o.fingerprints |= !rules.fingerprints().is_empty();
    let opened = save::now();
    let outputs = match &o.input {
        Input::Live(_) => return live::run(&o, &rules),
        Input::Capture(_) if o.live => return live::run(&o, &rules),
        // Reading a large capture takes a while: say first that its logs cannot be written.
        Input::Capture(capture) => {
            check_dir(&o).and_then(|()| from_capture(capture, o.checksums, o.fingerprints))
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
    let previous = o.previous_logs();
    // finish() always includes conn, even for an ARP-only capture. Keep the fresh
    // header on a first run, but never replace an old log with an empty one.
    outputs.retain(|out| !out.rows.is_empty() || !previous.contains(&out.spec.path));
    let result = if o.stdout {
        match outputs.iter().find(|out| out.spec.path == o.log) {
            Some(out) => out.write(
                &mut BufWriter::new(std::io::stdout().lock()),
                &opened,
                o.json,
            ),
            None => Ok(()), // no rows
        }
    } else {
        outputs
            .iter()
            .try_for_each(|out| out.save(&o.dir, &opened, o.json))
    };
    match result {
        Ok(()) => {
            let written = |name: &str| outputs.iter().any(|out| out.spec.path == name);
            o.completed(&previous, written)
        }
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("oxiwatch: write error: {e}");
            ExitCode::from(2)
        }
    }
}
