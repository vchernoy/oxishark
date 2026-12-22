//! `oxilog -r <capture|->`: writes Zeek-style `conn.log` for a capture.

use oxishark_core::Compat;
use oxishark_input::{OpenFailure, open_capture, read_error};
use oxishark_logs::{Table, log};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage: oxilog -r <capture|-> [-d <directory>] [--stdout]

Reads a pcap or pcapng capture (also gzip, LZ4 or zstd compressed; '-' is the standard input)
and writes conn.log in Zeek's tab-separated format.

  -r <capture|->     the capture to read
  -d <directory>     where to write conn.log (default: the current directory)
  --stdout           write conn.log to the standard output instead of a file
  -h, --help         show this help";

struct Options {
    input: String,
    dir: PathBuf,
    stdout: bool,
}

fn parse(args: &[String]) -> Result<Option<Options>, String> {
    let mut input = None;
    let mut dir = PathBuf::from(".");
    let mut stdout = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => return Ok(None),
            "-r" => input = Some(it.next().ok_or("-r needs a capture file")?.clone()),
            "-d" => dir = PathBuf::from(it.next().ok_or("-d needs a directory")?),
            "--stdout" => stdout = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let input = input.ok_or("no capture given (use -r <capture|->)")?;
    Ok(Some(Options { input, dir, stdout }))
}

fn now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    log::stamp(secs)
}

fn write(out: &mut impl Write, rows: &[oxishark_logs::Conn], opened: &str) -> std::io::Result<()> {
    log::header(out, opened)?;
    for c in rows {
        log::row(out, c)?;
    }
    log::footer(out, &now())?;
    out.flush()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let o = match parse(&args) {
        Ok(Some(o)) => o,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("oxilog: {e}\n{USAGE}");
            return ExitCode::from(1);
        }
    };
    let opened = now();
    let mut reader = match open_capture(&o.input, true, Compat::default()) {
        Ok(r) => r,
        Err((e, OpenFailure::Format)) => {
            eprintln!(
                "oxilog: {}: not a capture file oxilog understands ({e})",
                o.input
            );
            return ExitCode::from(2);
        }
        Err((e, _)) => {
            eprintln!("oxilog: {e}");
            return ExitCode::from(2);
        }
    };
    let mut table = Table::default();
    loop {
        match reader.next_frame() {
            Ok(Some(frame)) => table.frame(&frame),
            Ok(None) => break,
            Err(e) => {
                eprintln!("oxilog: {}", read_error(&o.input, &e));
                return ExitCode::from(2);
            }
        }
    }
    if let Some(r) = reader.report() {
        eprintln!("oxilog: warning: {}", r.message);
    }
    let rows = table.finish();
    let result = if o.stdout {
        write(
            &mut BufWriter::new(std::io::stdout().lock()),
            &rows,
            &opened,
        )
    } else {
        let path = o.dir.join("conn.log");
        std::fs::File::create(&path)
            .and_then(|f| write(&mut BufWriter::new(f), &rows, &opened))
            .map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", path.display())))
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("oxilog: write error: {e}");
            ExitCode::from(2)
        }
    }
}
