//! The texts of `-h`, of a call without arguments and of `summary -h`.

/// `oxishark -h`: every option with an explanation, at most 80 columns wide.
const OPTIONS: &str = include_str!("help.txt");

/// `oxishark summary -h`.
pub(crate) const SUMMARY: &str = "\
usage: oxishark summary <file|->

Reads a capture (- is the standard input) once and prints one JSON object:

  capture            packets, bytes, first and last time, duration
  tcp_streams        the first 100 TCP streams: addresses, packets, bytes
  udp_conversations  the first 100 UDP conversations: the same
  events             the first 100 TCP problems, such as retransmissions, lost
                     segments and zero windows, with the number of the packet

It holds addresses and ports, but no content of the packets and no host names.
truncated is true if a list was cut at 100.

Examples:
  oxishark summary file.pcap
  oxishark summary file.pcap | jq .capture

All keys: https://github.com/vchernoy/oxishark/blob/main/docs/summary.md
";

/// oxishark problems -h.
pub(crate) const PROBLEMS: &str = "\
usage: oxishark problems <file|-> [-Y <filter>] [--group <ID>]
                          [--json | --all] [--ox-strict]

Counts distinct frames in each Problems group (malformed, TCP analysis, DNS
and HTTP errors, etc.) during one sequential capture pass. The optional -Y
display filter defines scope; TCP and other state still sees every frame.
Select one group by its ID or report all groups. The first 100 frame numbers
per group are kept, independently of the total. Groups may overlap.
The text lists the groups that found frames, and the number of the others;
--all lists those too. --json prints the versioned machine-readable report
with every group. Partial reads or dropped analysis state are marked
incomplete; separate OxiWatch notices are not run.
--ox-strict exits 20 if analysis state was dropped and reading succeeded.
Capture read/write failures keep their own status.

Examples:
  oxishark problems file.pcap
  oxishark problems file.pcap -Y dns --group nxdomain --json

Schema and scope: https://github.com/vchernoy/oxishark/blob/main/docs/cli-reference.md#problems
";

/// `oxishark table -h`. The other help does not name this command.
pub(crate) const TABLE: &str = "\
usage: oxishark table <file> [-o <preference>:<TRUE|FALSE>]...

Prints a fixed set of fields of every packet, separated by tabs. The project's
own comparison with tshark reads it, and the columns can change at any time. To
choose the fields yourself: oxishark -r <file> -T fields -e <field>
";

/// A command for live capture that can work on this system as it stands.
const LIVE: &str = if cfg!(target_os = "macos") {
    "sudo oxishark -i en0 -T fields -e ip.src -e ip.dst"
} else if cfg!(target_os = "linux") {
    // Without sudo, which often does not find a program in the home directory (#1001). Without the
    // right to capture, the error message has the command that works.
    "oxishark -i any -T fields -e ip.src -e ip.dst"
} else {
    "oxishark -i 1 -T fields -e ip.src -e ip.dst"
};

/// Whether the arguments of a subcommand ask for its help.
pub(crate) fn wanted(args: &[String]) -> bool {
    args.iter().any(|a| a == "-h" || a == "--help")
}

/// What `oxishark` without arguments prints.
pub(crate) fn start() -> String {
    format!(
        "\
oxishark {}: packet analyzer with tshark-compatible options

What is in this capture (JSON):
  oxishark summary file.pcap

Investigate this capture:
  oxishark analyze file.pcap

Find problems and related frames:
  oxishark problems file.pcap

Choose packets and fields:
  oxishark -r file.pcap -Y dns -T fields -e frame.number -e dns.qry.name

Live capture (interfaces: oxishark -D):
  {LIVE}

Zeek-style logs, one file per protocol:
  oxiwatch -r file.pcap -d logs

All options: oxishark -h    Field names: oxishark -G fields
",
        env!("CARGO_PKG_VERSION")
    )
}

/// What `oxishark -h` prints.
pub(crate) fn options() -> String {
    format!("oxishark {}\n{OPTIONS}", crate::VERSION)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{Command, LONG, parse};
    use crate::completion::PUBLIC;
    use oxishark_core::Compat;
    use std::collections::BTreeSet;

    fn try_parse(args: &[&str]) -> Result<Command, String> {
        let args: Vec<String> = args.iter().map(ToString::to_string).collect();
        parse(&args, Compat::default()).map_err(|e| e.message)
    }

    /// The options that the lines of the help begin with, such as `-i` and `--interface`.
    fn explained() -> BTreeSet<String> {
        OPTIONS
            .lines()
            .filter(|l| l.starts_with("  -"))
            .filter_map(|l| l.trim_start().split("  ").next())
            .flat_map(str::split_whitespace)
            .filter(|word| word.starts_with('-'))
            .map(|word| word.trim_end_matches(',').to_string())
            .collect()
    }

    /// Whether the parser knows this short option. `x` and `n` are values that it takes with every
    /// option that is not refused as a whole. An option that takes only certain other values needs one
    /// of them here.
    fn known(c: char) -> bool {
        // `reports::handle` reads -G before the parser.
        c == 'G'
            || ["x", "n"].iter().any(|value| {
                let refused = [
                    format!("unrecognized option: {c}"),
                    format!("option -{c} is not supported yet"),
                ];
                !matches!(try_parse(&[&format!("-{c}"), value]), Err(e) if refused.contains(&e))
            })
    }

    /// Every option that the program takes.
    fn accepted() -> BTreeSet<String> {
        let short = ('!'..='~')
            .filter(|c| *c != '-' && known(*c))
            .map(|c| format!("-{c}"));
        let long = LONG.iter().map(|name| format!("--{name}"));
        // The last one is read with -G only (`reports::handle`).
        let others = PUBLIC.iter().copied().chain(["--elastic-mapping-filter"]);
        short
            .chain(long)
            .chain(others.map(str::to_string))
            .collect()
    }

    #[test]
    fn the_help_has_exactly_the_options_of_the_program() {
        let (accepted, mut explained) = (accepted(), explained());
        // Named in the explanation of --list-fields, the only option that it goes with.
        explained.remove("--cli");
        let missing: Vec<_> = accepted.difference(&explained).collect();
        assert!(
            missing.is_empty(),
            "explain in crates/oxishark-cli/src/help.txt: {missing:?}"
        );
        let wrong: Vec<_> = explained.difference(&accepted).collect();
        assert!(wrong.is_empty(), "no such options: {wrong:?}");
        // The probe above finds options at all, and refuses some.
        assert!(known('r') && known('W') && !known('C') && !known('Z'));
    }

    /// The options that a completion script offers: the words that begin with `-` for bash and
    /// zsh, and the `-s` and `-l` of the `complete` lines for fish.
    fn offered(shell: &str) -> BTreeSet<String> {
        let script = match shell {
            "bash" => include_str!("../completions/oxishark.bash"),
            "zsh" => include_str!("../completions/oxishark.zsh"),
            _ => include_str!("../completions/oxishark.fish"),
        };
        let mut found = BTreeSet::new();
        if shell == "fish" {
            for line in script.lines().filter(|l| l.starts_with("complete ")) {
                let words: Vec<&str> = line.split_whitespace().collect();
                for pair in words.windows(2) {
                    match pair[0] {
                        "-s" => drop(found.insert(format!("-{}", pair[1]))),
                        "-l" => drop(found.insert(format!("--{}", pair[1]))),
                        _ => {}
                    }
                }
            }
        } else {
            // The line of the last case: `*) choices='-r -i ...'` or `*) compadd -- -r -i ...`.
            let list = script
                .lines()
                .find(|l| l.trim_start().starts_with("*) "))
                .unwrap_or_default();
            for word in list.replace('\'', " ").split_whitespace() {
                if word.len() >= 2 && word.starts_with('-') && word != "--" {
                    found.insert(word.to_owned());
                }
            }
        }
        found
    }

    #[test]
    fn the_completion_scripts_offer_every_option_of_the_program() {
        let accepted = accepted();
        for shell in ["bash", "zsh", "fish"] {
            let offered = offered(shell);
            // `accepted` has no option that is left out on purpose.
            let missing: Vec<_> = accepted.difference(&offered).collect();
            assert!(
                missing.is_empty(),
                "add to crates/oxishark-cli/completions/oxishark.{shell}: {missing:?}"
            );
        }
    }

    #[test]
    fn the_parser_takes_every_long_option_of_the_list() {
        for name in LONG {
            if let Err(e) = try_parse(&[&format!("--{name}"), "1"]) {
                assert!(!e.contains("unrecognized"), "--{name}: {e}");
            }
        }
        for name in ["--bogus", "--bogus=1", "--ox-log-bogus", "---q"] {
            let e = try_parse(&[name, "1"]).unwrap_err();
            assert_eq!(e, format!("unrecognized option: {}", &name[2..]));
        }
    }

    #[test]
    fn every_option_has_an_explanation() {
        let lines: Vec<&str> = OPTIONS.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if !line.starts_with("  -") {
                continue;
            }
            let own = line
                .trim_start()
                .split_once("  ")
                .map_or("", |(_, rest)| rest);
            let next = lines.get(i + 1).filter(|l| l.starts_with(&" ".repeat(25)));
            assert!(!own.trim().is_empty() || next.is_some(), "{line}");
        }
    }

    #[test]
    fn the_texts_fit_a_terminal() {
        for text in [&start(), OPTIONS, SUMMARY, TABLE] {
            assert!(text.is_ascii() && text.ends_with('\n'));
            for line in text.lines() {
                assert!(line.len() <= 80 && line.trim_end() == line, "{line:?}");
            }
        }
        assert!(!OPTIONS.contains("oxishark table"), "internal, see `TABLE`");
    }

    #[test]
    fn the_live_example_is_a_live_capture() {
        let words: Vec<&str> = LIVE
            .split(' ')
            .skip_while(|w| *w != "oxishark")
            .skip(1)
            .collect();
        assert!(matches!(try_parse(&words), Ok(Command::Run(o)) if o.live.is_some()));
        assert!(start().contains(LIVE));
    }
}
