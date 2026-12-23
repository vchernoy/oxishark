//! `oxiwatch -r <capture|->`: writes Zeek-style logs (`conn.log` and the protocol logs) for a capture.

use oxishark_core::Compat;
use oxishark_input::{OpenFailure, open_capture, read_error};
use oxiwatch::{Logs, Output, log, rules::Rules, writer};
use std::io::{BufWriter, Read as _, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

/// The version and the commit it was built from (`build.rs`).
const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("OXISHARK_COMMIT"),
    ")"
);

const USAGE: &str =
    "usage: oxiwatch -r <capture|-> [-d <directory>] [--stdout [--log <name>]] [--json] [--checksums]
                [--rules <file>]

Reads a pcap or pcapng capture (also gzip, LZ4 or zstd compressed; '-' is the standard input)
and writes Zeek-style logs in Zeek's tab-separated format: conn.log, and each protocol log
(dns.log, http.log, ...) that has rows.

  -r <capture|->     the capture to read
  -d <directory>     where to write the logs (default: the current directory)
  --stdout           write one log to the standard output instead of files
  --log <name>       the log --stdout writes (default: conn)
  --json             write each log as JSON lines, one object per row, like Zeek with
                     LogAscii::use_json=T (no header; unset fields left out)
  --checksums        check TCP and UDP checksums, as Zeek does without -C: a packet with a
                     bad checksum is only recorded as C/c in conn.log's history (by default
                     checksums are ignored, like zeek -C, since captures taken on the sending
                     host often carry checksums the network card fills in later)
  --rules <file>     evaluate the threshold rules in <file> on the logs and write the
                     notices to notice.log (format: docs/oxiwatch.md; may be repeated)
  -v, --version      print the version and the commit it was built from
  -h, --help         show this help";

enum Command {
    Help,
    Version,
    Run(Options),
}

struct Options {
    input: String,
    dir: PathBuf,
    stdout: bool,
    log: String,
    checksums: bool,
    json: bool,
    rules: Vec<PathBuf>,
}

fn parse(args: &[String]) -> Result<Command, String> {
    let mut input = None;
    let mut dir = PathBuf::from(".");
    let mut stdout = false;
    let mut checksums = false;
    let mut json = false;
    let mut log = "conn".to_string();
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
            "--json" => json = true,
            "--log" => log.clone_from(it.next().ok_or("--log needs a log name")?),
            "--rules" => rules.push(PathBuf::from(it.next().ok_or("--rules needs a file")?)),
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let input = input.ok_or("no capture given (use -r <capture|->)")?;
    Ok(Command::Run(Options {
        input,
        dir,
        stdout,
        log,
        checksums,
        json,
        rules,
    }))
}

fn now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    log::stamp(secs)
}

fn write(out: &mut impl Write, o: &Output, opened: &str, json: bool) -> std::io::Result<()> {
    if json {
        writer::write_json(out, o.spec, &o.rows)?;
    } else {
        writer::write_text(out, o.spec, &o.rows, opened, now)?;
    }
    out.flush()
}

/// The largest list file that is read.
const MAX_LIST: u64 = 64 * 1024 * 1024;

/// The text of a list file of the rules (`set .. from "<path>"`).
fn load_list(path: &Path) -> Result<String, String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_LIST + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_LIST {
        return Err(format!("the file is larger than {} MiB", MAX_LIST >> 20));
    }
    String::from_utf8(bytes).map_err(|_| "the file is no UTF-8 text".into())
}

/// The rules of every `--rules` file, in order.
fn load_rules(paths: &[PathBuf]) -> Result<Rules, String> {
    let mut rules = Rules::default();
    for path in paths {
        std::fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|text| {
                let dir = path.parent().unwrap_or(Path::new(""));
                Rules::parse_with(&text, &mut |list| load_list(&dir.join(list)))
                    .map_err(|e| e.to_string())
            })
            .and_then(|r| {
                rules
                    .extend(r)
                    .map_err(|name| format!("rule {name} is in an earlier --rules file already"))
            })
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(rules)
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
    let rules = match load_rules(&o.rules) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("oxiwatch: {e}");
            return ExitCode::from(1);
        }
    };
    for note in rules.notes() {
        eprintln!("oxiwatch: note: {note}");
    }
    let opened = now();
    let mut reader = match open_capture(&o.input, true, Compat::default()) {
        Ok(r) => r,
        Err((e, OpenFailure::Format)) => {
            eprintln!(
                "oxiwatch: {}: not a capture file oxiwatch understands ({e})",
                o.input
            );
            return ExitCode::from(2);
        }
        Err((e, _)) => {
            eprintln!("oxiwatch: {e}");
            return ExitCode::from(2);
        }
    };
    let mut logs = if o.checksums {
        Logs::checking_checksums()
    } else {
        Logs::default()
    };
    loop {
        match reader.next_frame() {
            Ok(Some(frame)) => logs.frame(&frame),
            Ok(None) => break,
            Err(e) => {
                eprintln!("oxiwatch: {}", read_error(&o.input, &e));
                return ExitCode::from(2);
            }
        }
    }
    if let Some(r) = reader.report() {
        eprintln!("oxiwatch: warning: {}", r.message);
    }
    let mut outputs = logs.finish();
    if !rules.is_empty() {
        let notices = rules.notices(&outputs);
        if !notices.rows.is_empty() {
            outputs.push(notices);
        }
    }
    let result = if o.stdout {
        match outputs.iter().find(|out| out.spec.path == o.log) {
            Some(out) => write(
                &mut BufWriter::new(std::io::stdout().lock()),
                out,
                &opened,
                o.json,
            ),
            None if o.log == log::SPEC.path || o.log == oxiwatch::rules::SPEC.path => Ok(()),
            // A known log with no rows prints nothing; an unknown name is an error.
            None => {
                if oxiwatch::analyzers::specs().iter().any(|s| s.path == o.log) {
                    Ok(())
                } else {
                    eprintln!("oxiwatch: unknown log: {}", o.log);
                    return ExitCode::from(1);
                }
            }
        }
    } else {
        outputs.iter().try_for_each(|out| {
            let path = o.dir.join(format!("{}.log", out.spec.path));
            std::fs::File::create(&path)
                .and_then(|f| write(&mut BufWriter::new(f), out, &opened, o.json))
                .map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", path.display())))
        })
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
