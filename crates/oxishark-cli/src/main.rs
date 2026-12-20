//! `oxishark` command-line tool.

use std::process::ExitCode;

const USAGE: &str =
    "usage: oxishark table <file.pcap|file.pcapng>   (TSV of dissected fields to stdout)";

fn table(path: &str) -> ExitCode {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("oxishark: cannot read {path}: {e}");
            return ExitCode::from(2);
        }
    };
    match oxishark_core::read_capture(&bytes) {
        Ok(cap) => {
            if let Some(warning) = &cap.warning {
                eprintln!("oxishark: warning: {warning}");
            }
            print!("{}", oxishark_core::table::to_tsv(&cap.frames));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("oxishark: {path}: {e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [cmd, path] = args.as_slice() {
        if cmd == "table" {
            return table(path);
        }
    }
    eprintln!("{USAGE}");
    ExitCode::from(2)
}
