//! The `oxishark-mcp` program: a read-only MCP server for one folder of captures (`docs/mcp.md`).

use oxishark_mcp::files::Root;
use oxishark_mcp::pass::Limits;
use oxishark_mcp::settings::Settings;
use oxishark_mcp::{rpc, tools};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("OXISHARK_COMMIT"),
    ")"
);

const USAGE: &str = "\
usage: oxishark-mcp --root <folder> [<options>]
       oxishark-mcp --root <folder> [<options>] call <tool> [<arguments as a JSON object>]

An MCP server on the standard input and output for the packet captures (pcap, pcapng, also
compressed) in one folder and the folders below it. It only reads, and only there.

The client that starts it gets names, addresses and other content of the captures, and may pass
them on to a language model in the cloud.

  --root <folder>      the folder with the captures
  --timeout <seconds>  stop reading a capture after this time and answer with what was read (default 60)
  --max-mib <MiB>      the same after this many MiB of packets, decompressed (default 65536)
  call <tool>          answer one call and exit, for scripts and tests; without a name, list the tools
  -v, --version        print the version and the commit it was built from
  -h, --help           show this help

How the packets are decoded, the same for every call. -d and -o are those of tshark and can be given
more than once. They and --compat change the tools packets and packet, and the protocols and TCP
problems of summary; the logs, connections and alerts stay as they are.

  -d udp.port==<port>,<protocol>
                       decode a UDP port, or a range of them (5000-5010), as dns, mdns, llmnr, dhcp,
                       ntp, ssdp, vxlan or data
  -o <name>:<TRUE|FALSE>
                       set a preference: ip.defragment, ipv6.defragment, tcp.desegment_tcp_streams,
                       tcp.analyze_sequence_numbers or tcp.relative_sequence_numbers
  --compat <release>   give the fields of tshark 4.0, 4.2, 4.4 or 4.6 (default 4.6)
  --rules <file>       add the alert rules of a file to the built-in ones, for the alerts of summary
                       (docs/oxiwatch.md; can be given more than once)";

enum Command {
    Help,
    Version,
    Serve,
    Call(Option<String>, Option<String>),
}

struct Options {
    root: Option<String>,
    settings: Settings,
    rules: Vec<PathBuf>,
    limits: Limits,
    command: Command,
}

fn parse(args: &mut impl Iterator<Item = String>) -> Result<Options, String> {
    let mut o = Options {
        root: None,
        settings: Settings::default(),
        rules: Vec::new(),
        limits: Limits::default(),
        command: Command::Serve,
    };
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
        let number = |v: String| match v.parse::<u64>() {
            Ok(n) if n > 0 => Ok(n),
            _ => Err(format!("'{v}' is not a number above 0")),
        };
        match arg.as_str() {
            "-h" | "--help" => o.command = Command::Help,
            "-v" | "--version" => o.command = Command::Version,
            "--root" => o.root = Some(value()?),
            "--timeout" => o.limits.time = Duration::from_secs(number(value()?)?.min(86_400)),
            "--max-mib" => o.limits.bytes = number(value()?)?.saturating_mul(1 << 20),
            "-d" | "-o" | "--compat" => o.settings.set(&arg, &value()?)?,
            "--rules" => o.rules.push(value()?.into()),
            "call" => {
                o.command = Command::Call(args.next(), args.next());
                if let Some(more) = args.next() {
                    return Err(format!("unexpected '{more}'"));
                }
            }
            // The value of a letter can stand behind it: `-dudp.port==5300,dns`.
            _ => match arg.split_at_checked(2) {
                Some((letter @ ("-d" | "-o"), value)) => o.settings.set(letter, value)?,
                _ => return Err(format!("unknown option '{arg}'")),
            },
        }
        if matches!(o.command, Command::Help | Command::Version) {
            break;
        }
    }
    Ok(o)
}

/// Prints a text; a reader that has gone is no error.
fn print(text: &str) -> ExitCode {
    match writeln!(std::io::stdout(), "{text}") {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
            eprintln!("oxishark-mcp: write error: {e}");
            ExitCode::from(2)
        }
        _ => ExitCode::SUCCESS,
    }
}

fn call(root: &Root, o: &Options, tool: Option<&str>, arguments: Option<&str>) -> ExitCode {
    let Some(tool) = tool else {
        return print(&serde_json::Value::from(tools::list()).to_string());
    };
    let answer = serde_json::from_str(arguments.unwrap_or("{}"))
        .map_err(|e| format!("the arguments are no JSON: {e}"))
        .and_then(|arguments| tools::call(root, &o.settings, &o.limits, tool, &arguments));
    match answer {
        Ok(answer) => print(&serde_json::Value::Object(answer).to_string()),
        Err(e) => {
            eprintln!("oxishark-mcp: {e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let fail = |message: String| {
        eprintln!("oxishark-mcp: {message}");
        ExitCode::from(1)
    };
    let args: Result<Vec<String>, _> = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect();
    let args = match args {
        Ok(args) => args,
        Err(e) => return fail(format!("{} is no UTF-8", e.to_string_lossy())),
    };
    let mut o = match parse(&mut args.into_iter()) {
        Ok(o) => o,
        Err(e) => return fail(format!("{e}; see oxishark-mcp -h")),
    };
    match o.command {
        Command::Help => return print(USAGE),
        Command::Version => return print(&format!("oxishark-mcp {VERSION}")),
        Command::Serve | Command::Call(..) => {}
    }
    let Some(root) = &o.root else {
        return fail("--root is missing; see oxishark-mcp -h".to_string());
    };
    let root = match Root::new(Path::new(root)) {
        Ok(root) => root,
        Err(e) => return fail(e),
    };
    if let Err(e) = o.settings.add_rules(&o.rules) {
        return fail(format!("--rules: {e}"));
    }
    for note in o.settings.notes() {
        eprintln!("oxishark-mcp: note: {note}");
    }
    if let Command::Call(tool, arguments) = &o.command {
        return call(&root, &o, tool.as_deref(), arguments.as_deref());
    }
    eprintln!(
        "oxishark-mcp {VERSION}: reading captures in {}, read-only. What the client gets from them may go to a language model in the cloud.",
        root.path().display()
    );
    let server = rpc::Server::new(root, o.settings, o.limits);
    match rpc::serve(server, std::io::stdin().lock(), std::io::stdout()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => fail(e.to_string()),
        _ => ExitCode::SUCCESS,
    }
}
