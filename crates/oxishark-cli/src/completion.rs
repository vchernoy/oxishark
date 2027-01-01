//! Shell scripts and their line-oriented field lookup helpers.
use oxishark_core::options::Decoding;
use std::io::{self, Write};
use std::process::ExitCode;

/// The options here that are for users. Any other that does not begin with [`INTERNAL`] is refused, and
/// the help must name each (`help.rs` has the test).
pub(crate) const PUBLIC: &[&str] = &["--completions", "--list-fields", "--list-output-fields"];

/// How the lookups that only the completion scripts call begin.
const INTERNAL: &str = "--complete-";

pub(crate) fn handle(args: &[String]) -> Option<ExitCode> {
    let (cmd, rest) = args.split_first()?;
    if !PUBLIC.contains(&cmd.as_str()) && !cmd.starts_with(INTERNAL) {
        return None;
    }
    let mut out = io::stdout().lock();
    match cmd.as_str() {
        "--complete-reports" => complete_reports(&mut out),
        "--complete-pref" => {
            let prefix = rest.first().map_or("", String::as_str);
            for (name, _) in Decoding::default().preferences() {
                for value in ["TRUE", "FALSE"] {
                    let candidate = format!("{name}:{value}");
                    if candidate.starts_with(prefix) {
                        let _ = writeln!(out, "{candidate}");
                    }
                }
            }
        }
        "--complete-decode-as" => {
            complete_decode_as(&mut out, rest.first().map_or("", String::as_str));
        }
        "--completions" => {
            let script = match rest {
                [name] if name == "bash" => include_str!("../completions/oxishark.bash"),
                [name] if name == "zsh" => include_str!("../completions/oxishark.zsh"),
                [name] if name == "fish" => include_str!("../completions/oxishark.fish"),
                _ => {
                    eprintln!("oxishark: --completions expects bash, zsh or fish");
                    return Some(ExitCode::from(2));
                }
            };
            let _ = out.write_all(script.as_bytes());
        }
        "--list-fields" | "--list-output-fields" => {
            let (cli, rest) = match (cmd.as_str(), rest) {
                ("--list-fields", [mode, tail @ ..]) if mode == "--cli" => (true, tail),
                _ => (false, rest),
            };
            if rest.len() > 1 {
                eprintln!("oxishark: {cmd} accepts at most one prefix");
                return Some(ExitCode::from(2));
            }
            let prefix = rest.first().map_or("", String::as_str);
            let mut emit = |name: &str| {
                if name.starts_with(prefix) {
                    let _ = writeln!(out, "{name}");
                }
            };
            if cmd == "--list-fields" {
                oxishark_filter::registry::completions(|name, _, _| emit(name));
                if cli {
                    for_filters().for_each(emit);
                }
            } else {
                for def in oxishark_filter::registry::fields()
                    .iter()
                    .filter(|d| d.is_header_flag())
                {
                    emit(def.name);
                }
                for &(name, _, _) in oxishark_core::table::ENDPOINTS {
                    emit(name);
                }
                for protocol in crate::args::output_protocols() {
                    emit(protocol);
                }
                for &field in crate::args::PACKET_COLUMNS {
                    emit(field);
                }
                emit(crate::args::COMMENT);
                emit(crate::args::IF_NAME);
                emit(crate::args::IF_DESCRIPTION);
                for field in crate::time_fields::names(crate::compat()) {
                    emit(field);
                }
                for field in crate::columns::names(crate::compat()) {
                    emit(field);
                }
                for name in oxishark_core::table::COLUMNS
                    .iter()
                    .chain(oxishark_core::table::EXTRA)
                {
                    emit(name);
                }
            }
        }
        _ => return None,
    }
    Some(ExitCode::SUCCESS)
}

/// The names that only the filters of the command line know.
fn for_filters() -> impl Iterator<Item = &'static str> {
    use oxishark_filter::registry::{CAPTURE_TIMES, COLUMNS};
    let columns = COLUMNS.into_iter();
    CAPTURE_TIMES
        .into_iter()
        .chain(crate::args::PACKET_COLUMNS.iter().copied())
        .chain(columns.filter(|_| crate::compat() != oxishark_core::Compat::V40))
}

fn complete_reports(out: &mut impl Write) {
    let version = crate::reports::family(crate::compat());
    let _ = writeln!(out, "help");
    for (name, _) in crate::reports::reports(version) {
        let _ = writeln!(out, "{name}");
    }
}

fn complete_decode_as(out: &mut impl Write, prefix: &str) {
    if "udp.port==".starts_with(prefix) {
        let _ = writeln!(out, "udp.port==");
    } else {
        let selector = prefix.split(',').next().unwrap_or_default();
        for protocol in [
            "dns", "mdns", "llmnr", "dhcp", "ntp", "data", "ssdp", "vxlan",
        ] {
            let rule = format!("{selector},{protocol}");
            if rule.starts_with(prefix) && Decoding::default().decode_as(&rule).is_ok() {
                let _ = writeln!(out, "{rule}");
            }
        }
    }
}
