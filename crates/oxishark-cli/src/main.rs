//! `oxishark` command-line tool: a tshark-compatible front end.
//!
//! Supported so far: `-r <file|->`, `-T fields -e <field>... -E <opt=val>`, `-c N`, `-n`, `-q`, and
//! `-o <pref>:FALSE` for the reassembly preferences the dissector never applies.
//! `oxishark table <file>` (internal TSV for the oracle) is kept as is.

mod args;
mod filter;
mod output;

use args::{Command, Options};
use std::io::{Read, Write};
use std::process::ExitCode;

const USAGE: &str = "usage: oxishark -r <file|-> -T fields -e <field>... [-E header=y|n] [-E separator=<c>]\n\
       [-E occurrence=f|l|a] [-E aggregator=<c>] [-E quote=d|s|n] [-E bom=y|n] [-c N] [-n] [-q] [-Y <display filter>] [--reference]\n\
       oxishark table <file.pcap|file.pcapng>   (TSV of all dissected fields, for the oracle)";

/// The tshark release to imitate where releases differ: `OXISHARK_COMPAT=4.2` or `=4.6` (the
/// default). The oracle sets it from the version of the tshark it compares against.
fn compat() -> oxishark_core::Compat {
    std::env::var("OXISHARK_COMPAT")
        .ok()
        .and_then(|v| oxishark_core::Compat::parse(&v))
        .unwrap_or_default()
}

fn read_input(path: &str) -> Result<Vec<u8>, String> {
    if path == "-" {
        let mut buf = Vec::new();
        std::io::stdin()
            .lock()
            .read_to_end(&mut buf)
            .map_err(|e| format!("Error reading the standard input: {e}"))?;
        return Ok(buf);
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
    std::fs::read(path).map_err(|e| format!("The file \"{path}\" could not be opened: {e}."))
}

fn table(path: &str) -> ExitCode {
    let bytes = match read_input(path) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("oxishark: {e}");
            return ExitCode::from(2);
        }
    };
    match oxishark_core::read_capture(&bytes) {
        Ok(cap) => {
            if let Some(warning) = &cap.warning {
                eprintln!("oxishark: warning: {warning}");
            }
            print!("{}", oxishark_core::table::to_tsv(&cap.frames, compat()));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("oxishark: {path}: {e}");
            ExitCode::from(1)
        }
    }
}

/// Reads the capture and prints what `o` asks for. Exit codes follow tshark: 3 if the file cannot
/// be opened or is not a capture, 2 if it ends in the middle of a record (the frames before it are
/// still printed; 14 with the 4.6 profile).
fn run(o: &Options) -> ExitCode {
    let Some(path) = o.input.as_deref() else {
        return ExitCode::from(2);
    };
    // tshark checks the display filter before it opens the file.
    let display_filter = match filter::compile(o) {
        Ok(f) => f,
        Err(code) => return code,
    };
    let bytes = match read_input(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("oxishark: {e}");
            return ExitCode::from(3);
        }
    };
    // tshark treats an empty input as a capture with no packets (header and BOM are still printed; 14 with the 4.6 profile).
    let parsed = if bytes.is_empty() {
        Ok(oxishark_core::Capture::default())
    } else {
        oxishark_core::read_capture(&bytes)
    };
    let cap = match parsed {
        Ok(c) => c,
        Err(e) => {
            let what = if path == "-" {
                "The standard input".to_string()
            } else {
                format!("The file \"{path}\"")
            };
            eprintln!(
                "oxishark: {what} isn't a capture file in a format oxishark understands ({e})."
            );
            return ExitCode::from(3);
        }
    };
    let limit = o.count.map_or(usize::MAX, |n| n as usize);
    let frames = cap.frames.get(..limit.min(cap.frames.len())).unwrap_or(&[]);
    if o.format.as_deref() == Some("fields") {
        let kept = filter::passing(frames, display_filter.as_ref(), compat());
        let rendered = output::render_fields(kept, o, compat());
        let mut stdout = std::io::stdout().lock();
        if let Err(e) = stdout.write_all(&rendered).and_then(|()| stdout.flush()) {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                eprintln!("oxishark: write error: {e}");
                return ExitCode::from(2);
            }
        }
    }
    // With -c the reader stops before it would reach the damaged part.
    if let Some(w) = &cap.warning {
        if limit > cap.frames.len() {
            eprintln!("oxishark: The capture file appears to have been cut short: {w}.");
            // 4.6 reports a damaged capture with its own exit code; 4.2 used the generic 2.
            return ExitCode::from(if compat() == oxishark_core::Compat::V42 {
                2
            } else {
                14
            });
        }
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if let [cmd, path] = argv.as_slice() {
        if cmd == "table" {
            return table(path);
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
