//! The options of a live capture (`-i`, `-f`, `-s`, `-B`, `-y`, `-a`, `-b`, `-p`, `-I`, `-D`, `-L`, `-g`) as they
//! are read, and the combinations that a live capture cannot have.

use super::{CliError, Command, Options, bad, positive_count, unsigned_count, unsupported};
use oxishark_core::Compat;

/// The options of a live capture as they are read. One before the first `-i` is the default for
/// all interfaces, a later one belongs to the last `-i` before it (tshark(1)).
#[derive(Default)]
pub(super) struct LiveArgs<'a> {
    pub(super) defaults: oxishark_input::Interface,
    pub(super) interfaces: Vec<oxishark_input::Interface>,
    /// The last `-a packets:N`.
    pub(super) packets: Option<u32>,
    /// The last `-a filesize:N`.
    pub(super) filesize: Option<u32>,
    /// The first `-y` that is no link type.
    pub(super) link_type: Option<&'a str>,
    pub(super) stop: Vec<&'a str>,
    pub(super) ring: Vec<&'a str>,
    pub(super) group: bool,
    pub(super) list_interfaces: bool,
    pub(super) list_link_types: bool,
    /// Arguments after the options: a filter.
    pub(super) words: Vec<&'a str>,
}

impl<'a> LiveArgs<'a> {
    pub(super) fn current(&mut self) -> &mut oxishark_input::Interface {
        self.interfaces.last_mut().unwrap_or(&mut self.defaults)
    }

    pub(super) fn option(&mut self, c: char, arg: &'a str, compat: Compat) -> Result<(), CliError> {
        match c {
            'i' => self.interfaces.push(oxishark_input::Interface {
                name: arg.to_owned(),
                ..Default::default()
            }),
            'f' => self.current().filter = Some(arg.to_owned()),
            's' => {
                let zero = !arg.is_empty() && arg.bytes().all(|b| b == b'0');
                self.current().snaplen = Some(if zero {
                    0
                } else {
                    positive_count(arg, "snapshot length")?
                });
            }
            'B' => self.current().buffer = Some(positive_count(arg, "buffer size")?),
            'y' => {
                if self.link_type.is_none() && !crate::live::is_link_type(arg) {
                    self.link_type = Some(arg);
                }
                self.current().link_type = Some(arg.to_owned());
            }
            'a' => {
                let (name, n) = condition(arg, "flag", 'a')?;
                self.stop_condition(name, n)
                    .map_err(|e| named(e, compat, "-a flag", name))?;
                if name != "packets" {
                    self.stop.push(arg);
                }
            }
            _ => {
                let (name, n) = condition(arg, "arg", 'b')?;
                ring_condition(name, n).map_err(|e| named(e, compat, "-b arg", name))?;
                self.ring.push(arg);
            }
        }
        Ok(())
    }

    /// `-a name:n`.
    pub(super) fn stop_condition(&mut self, name: &str, n: &str) -> Result<(), Option<CliError>> {
        match name {
            "packets" => self.packets = Some(positive_count(n, "packet write count")?),
            "duration" => seconds(n, "autostop duration")?,
            "filesize" => {
                unsigned_count(n, "autostop filesize")?;
                self.filesize = n.parse().ok();
            }
            "files" => {
                positive_count(n, "autostop files")?;
            }
            _ => return Err(None),
        }
        Ok(())
    }

    pub(super) fn flag(&mut self, c: char) {
        match c {
            'p' => self.current().no_promiscuous = true,
            'I' => self.current().monitor = true,
            'D' => self.list_interfaces = true,
            _ => self.list_link_types = true,
        }
    }

    /// The long names of the options. `false` if `arg` is none of them.
    pub(super) fn long_option(
        &mut self,
        arg: &'a str,
        it: &mut impl Iterator<Item = &'a String>,
        compat: Compat,
    ) -> Result<bool, CliError> {
        let (name, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(n, v)| (n, Some(v)));
        let flag = match name {
            "--no-promiscuous-mode" => 'p',
            "--monitor-mode" => 'I',
            "--list-interfaces" => 'D',
            "--list-data-link-types" => 'L',
            _ => ' ',
        };
        if flag != ' ' && inline.is_none() {
            self.flag(flag);
            return Ok(true);
        }
        let option = match name {
            "--interface" => 'i',
            "--snapshot-length" => 's',
            "--buffer-size" => 'B',
            "--linktype" => 'y',
            "--autostop" => 'a',
            "--ring-buffer" => 'b',
            _ => return Ok(false),
        };
        let value = inline
            .or_else(|| it.next().map(String::as_str))
            .ok_or_else(|| {
                bad(format!(
                    "option requires an argument: {}",
                    name.trim_start_matches('-')
                ))
            })?;
        self.option(option, value, compat)?;
        Ok(true)
    }

    /// Checks the capture options and moves them to `opts`, with tshark's messages.
    pub(super) fn finish(self, opts: &mut Options) -> Result<Option<Command>, CliError> {
        if self.list_interfaces {
            return Ok(Some(Command::Interfaces));
        }
        // For a file as well: the smaller one of -c and -a packets ends the run.
        opts.count = opts.count.into_iter().chain(self.packets).min();
        if opts.input.is_some() {
            // Checked although it goes unused.
            if let Some(name) = self.link_type {
                return Err(bad(format!(
                    "The specified data link type \"{name}\" isn't valid"
                )));
            }
            if self.list_link_types {
                return Err(bad("You can't specify -L and a capture file to be read."));
            }
            opts.stop_offset = self.filesize.map(u64::from);
            return self.unused().map(|()| None);
        }
        let filtered =
            self.defaults.filter.is_some() || self.interfaces.iter().any(|i| i.filter.is_some());
        if !self.words.is_empty() && filtered {
            return Err(bad(
                "A capture filter was specified both with \"-f\" and with additional command-line arguments.",
            ));
        }
        let words = Some(self.words.join(" ")).filter(|words| !words.is_empty());
        let filter = self.defaults.filter.or(words);
        let interfaces: Vec<_> = self
            .interfaces
            .into_iter()
            .map(|i| oxishark_input::Interface {
                name: i.name,
                filter: i.filter.or_else(|| filter.clone()),
                snaplen: i.snaplen.or(self.defaults.snaplen),
                link_type: i.link_type.or_else(|| self.defaults.link_type.clone()),
                buffer: i.buffer.or(self.defaults.buffer),
                no_promiscuous: i.no_promiscuous || self.defaults.no_promiscuous,
                monitor: i.monitor || self.defaults.monitor,
            })
            .collect();
        if self.list_link_types {
            return Ok(Some(Command::LinkTypes(interfaces)));
        }
        if interfaces.is_empty() {
            // `check` asks for an input, after everything else.
            return Ok(None);
        }
        let file = opts.destination.as_deref();
        let has = |list: &[&str], name: &str| {
            list.iter()
                .any(|c| c.split_once(':').is_some_and(|(n, _)| n == name))
        };
        let ring = !self.ring.is_empty();
        if file.is_none() && (has(&self.stop, "filesize") || has(&self.ring, "filesize")) {
            return Err(bad(
                "Maximum capture file size specified, but capture isn't being saved to a file.",
            ));
        }
        if ring || has(&self.stop, "files") {
            let problem = match file {
                None => "the capture isn't being saved to a file",
                Some("-") => "the capture is being written to the standard output",
                Some(_)
                    if !["filesize", "duration", "interval", "packets"]
                        .iter()
                        .any(|name| has(&self.ring, name)) =>
                {
                    "no maximum capture file size, duration, interval or packets were specified"
                }
                Some(_) => "",
            };
            if !problem.is_empty() {
                return Err(bad(format!(
                    "Multiple capture files requested, but {problem}."
                )));
            }
        }
        opts.group = self.group;
        let own = |list: Vec<&str>| list.into_iter().map(str::to_owned).collect();
        opts.live = Some(oxishark_input::CaptureOptions {
            interfaces,
            count: opts.count,
            stop: own(self.stop),
            ring: file.filter(|_| ring).map(|path| oxishark_input::RingFiles {
                path: path.to_owned(),
                conditions: own(self.ring),
                group: self.group,
                comments: opts.comments.clone(),
            }),
            pcap: matches!(opts.capture_format.as_deref(), Some("pcap" | "nsecpcap")),
            // The logs of --ox-log go on without a reader of the packets, unless they are what it
            // reads.
            follow_output: matches!(file, None | Some("-")) && !opts.ox_log.to_files(),
            silent: opts.silent,
        });
        Ok(None)
    }

    /// Options of a live capture next to `-r`: tshark ignores some and refuses the others.
    pub(super) fn unused(&self) -> Result<(), CliError> {
        // The filter of an interface goes unused with the interface.
        if self.defaults.filter.is_some() {
            return Err(bad(
                "Only read filters, not capture filters, can be specified when reading a capture file.",
            ));
        }
        if !self.words.is_empty() {
            return Err(unsupported(format!(
                "unexpected argument \"{}\" (use -Y for a display filter)",
                self.words.join(" ")
            )));
        }
        let files = |c: &&str| c.starts_with("files:");
        if !self.ring.is_empty() || self.stop.iter().any(files) {
            return Err(bad(
                "Multiple capture files requested, but a capture isn't being done.",
            ));
        }
        if self.stop.iter().any(|c| c.starts_with("duration:")) {
            return Err(bad(
                "A maximum capture time was specified, but a capture isn't being done.",
            ));
        }
        Ok(())
    }
}

/// `-b name:n`. `None` is an unknown name.
pub(super) fn ring_condition(name: &str, n: &str) -> Result<(), Option<CliError>> {
    match name {
        "duration" => seconds(n, "ring buffer duration")?,
        "printname" => {}
        "files" => unsigned_count(n, "number of ring buffer files")?,
        "filesize" => unsigned_count(n, "ring buffer filesize")?,
        "packets" | "interval" | "nametimenum" => {
            let label = match name {
                "packets" => "ring buffer packet count",
                "interval" => "ring buffer interval",
                _ => "file name: time before num",
            };
            positive_count(n, label)?;
        }
        _ => return Err(None),
    }
    Ok(())
}

/// The message for a wrong `-a` or `-b`. tshark 4.6 says about a wrong number both what is wrong
/// with it and that the name is unknown.
pub(super) fn named(e: Option<CliError>, compat: Compat, what: &str, name: &str) -> CliError {
    let unknown = format!("Invalid or unknown {what} \"{name}\"");
    match e {
        None => bad(unknown),
        Some(mut e) => {
            if matches!(compat, Compat::V46 | Compat::V46Early) {
                e.message = format!("{}\noxishark: {unknown}", e.message);
            }
            e
        }
    }
}

/// `name:value` of `-a` and `-b`.
pub(super) fn condition<'a>(
    arg: &'a str,
    what: &str,
    option: char,
) -> Result<(&'a str, &'a str), CliError> {
    arg.split_once(':')
        .filter(|(_, value)| !value.is_empty())
        .ok_or_else(|| bad(format!("Invalid or unknown -{option} {what} \"{arg}\"")))
}

/// A duration. tshark 4.2.2 also accepts `x` (as 0) and `5x`.
pub(super) fn seconds(s: &str, label: &str) -> Result<(), CliError> {
    match s.parse::<f64>() {
        Ok(n) if n < 0.0 => Err(bad(format!(
            "The specified {label} \"{s}\" is a negative number"
        ))),
        Ok(n) if n.is_finite() => Ok(()),
        _ => Err(bad(format!("The specified {label} \"{s}\" isn't a number"))),
    }
}

/// Combinations that a live capture cannot have.
pub(super) fn check_live(
    o: &Options,
    live: &oxishark_input::CaptureOptions,
    compat: Compat,
) -> Result<(), CliError> {
    if o.two_pass {
        return Err(bad("Live captures do not support two-pass analysis."));
    }
    if o.read_format.is_some() {
        return Err(unsupported("-X read_format: requires -r"));
    }
    if o.destination.is_none() {
        return Ok(());
    }
    if o.display_filter.is_some() {
        return Err(bad(
            "Display filters aren't supported when capturing and saving the captured packets.",
        ));
    }
    if !(matches!(o.capture_format.as_deref(), None | Some("pcapng" | "pcap"))
        || o.capture_format.as_deref() == Some("nsecpcap") && !compat.is_40_or_42())
    {
        let known = if compat.is_40_or_42() {
            ""
        } else {
            "\noxishark: The available capture file types for the \"-F\" flag are:\n\n    \
             pcap - Wireshark/tcpdump/... - pcap\n    \
             pcapng - Wireshark/... - pcapng"
        };
        return Err(bad(format!(
            "Live captures can only be saved in pcap or pcapng format.{known}"
        )));
    }
    if live.ring.is_some()
        && (o.ox_log.on()
            || o.log_file.is_some()
            || o.stats_file.is_some()
            || o.stats_interval.is_some())
    {
        return Err(unsupported(
            "-b leaves the packets to dumpcap: it cannot be combined with --ox-log, --ox-rules, --log-file, --stats-file or --stats-interval. Run oxishark -r on the finished files, or capture without -b",
        ));
    }
    let own_output = o.format.is_some()
        || o.export_objects.is_some()
        || o.write_names
        || !matches!(o.compression, None | Some(crate::save::Codec::Plain));
    if live.ring.is_some() && own_output {
        return Err(unsupported(
            "-b leaves the files to dumpcap: it cannot be combined with -T, -P, -W, --compress or --export-objects",
        ));
    }
    Ok(())
}
