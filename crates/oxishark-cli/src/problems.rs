//! Streaming diagnostic query using the same catalog and frame matcher as Web Problems.

use oxishark_core::{Compat, Fields, Flows, LostState, Prefs, dissect::FieldPlan};
use oxishark_filter::{
    Filter,
    problems::{Problems, selector},
};
use std::io::Write as _;
use std::process::ExitCode;

mod analyze;

pub(crate) use analyze::command as analyze_command;

const EXAMPLES: usize = 100;

struct Request<'a> {
    path: &'a str,
    scope: &'a str,
    group: Option<&'a str>,
    json: bool,
    /// The text lists the checks that found nothing too.
    all: bool,
    strict: bool,
}

impl<'a> Request<'a> {
    /// Arguments deliberately use the Web scope semantics, not a second display-filter dialect.
    fn parse(args: &'a [String]) -> Result<Self, String> {
        let Some((path, rest)) = args.split_first() else {
            return Err("one capture file is required".into());
        };
        if path.starts_with('-') && path != "-" {
            return Err("the capture file must be the first argument (use - for stdin)".into());
        }
        let mut scope = None;
        let mut group = None;
        let mut json = false;
        let mut all = false;
        let mut strict = false;
        let mut rest = rest.iter();
        while let Some(arg) = rest.next() {
            match arg.as_str() {
                "-Y" if scope.is_none() => {
                    scope = Some(rest.next().ok_or("-Y requires a display filter")?.trim());
                }
                "--group" if group.is_none() => {
                    group = Some(rest.next().ok_or("--group requires a group ID")?.as_str());
                }
                "--json" if !json => json = true,
                "--all" if !all => all = true,
                "--ox-strict" if !strict => strict = true,
                _ => return Err(format!("unexpected or repeated argument {arg}")),
            }
        }
        if all && json {
            return Err("--all is for the text output: --json always has every check".into());
        }
        Ok(Self {
            path,
            scope: scope.unwrap_or_default(),
            group,
            json,
            all,
            strict,
        })
    }
}

struct ResultData {
    problems: Problems,
    frames: u64,
    scoped: u64,
    lost: LostState,
    read_status: &'static str,
}

impl ResultData {
    fn complete(&self) -> bool {
        self.read_status == "complete" && self.lost.is_empty()
    }

    fn render_json(&self, scope: &str, compat: Compat) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = write!(
            out,
            r#"{{"schema_version":"1","kind":"problems","compat":"{}","scope":"#,
            profile(compat)
        );
        super::json::string(&mut out, scope);
        let _ = write!(
            out,
            r#","capture":{{"frames":{},"scoped_frames":{},"read_status":"{}"}},"analysis_complete":{},"lost_state":{{"tcp_conversations":{},"pending_pings":{},"pending_dns":{},"udp_conversations":{},"ip_datagrams":{}}},"groups":["#,
            self.frames,
            self.scoped,
            self.read_status,
            self.complete(),
            self.lost.tcp_conversations,
            self.lost.pending_pings,
            self.lost.pending_dns,
            self.lost.udp_conversations,
            self.lost.ip_datagrams
        );
        for (i, (group, count)) in self.problems.results().enumerate() {
            if i != 0 {
                out.push(b',');
            }
            for (key, value) in [
                ("{\"id\":", group.id),
                (",\"label\":", group.label),
                (",\"severity\":", group.severity),
                (",\"summary\":", group.summary),
                (",\"filter\":", group.filter),
                (",\"selector\":", &selector(group, scope)),
            ] {
                out.extend(key.as_bytes());
                super::json::string(&mut out, value);
            }
            let _ = write!(out, r#","count":{},"frames":["#, count.frames);
            for (j, number) in count.examples.iter().enumerate() {
                if j != 0 {
                    out.push(b',');
                }
                let _ = write!(out, "{number}");
            }
            let _ = write!(
                out,
                r#"],"omitted_frames":{}}}"#,
                count.frames - count.examples.len() as u64
            );
        }
        out.extend(b"]}\n");
        out
    }

    /// The checks that found frames and the number of the others, or `all` of them.
    fn render_text(&self, scope: &str, compat: Compat, all: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = writeln!(
            out,
            "Problems ({} profile): {} of {} frames in scope\nScope: {}\nRead: {}; analysis: {}",
            profile(compat),
            self.scoped,
            self.frames,
            if scope.is_empty() {
                "all frames"
            } else {
                scope
            },
            self.read_status,
            if self.complete() {
                "complete"
            } else {
                "incomplete"
            }
        );
        if self.scoped == 0 {
            let _ = writeln!(&mut out, "No frames in scope.");
        }
        let (mut found, mut empty) = (0, 0);
        for (group, count) in self.problems.results() {
            if count.frames == 0 {
                empty += 1;
                if !all {
                    continue;
                }
            } else {
                found += 1;
            }
            let _ = writeln!(
                out,
                "{} {}: {} frames ({})\n  Selector: {}",
                group.severity,
                group.id,
                count.frames,
                group.label,
                selector(group, scope)
            );
            if !count.examples.is_empty() {
                let _ = writeln!(
                    out,
                    "  First frames: {:?} ({} omitted)",
                    count.examples,
                    count.frames - count.examples.len() as u64
                );
            }
        }
        if !all && self.scoped != 0 {
            let _ = match (found, empty) {
                (_, 0) => Ok(()),
                (0, _) => writeln!(
                    out,
                    "No problems found by {empty} checks (--all lists them)."
                ),
                (_, 1) => writeln!(out, "1 other check found nothing (--all lists it)."),
                _ => writeln!(
                    out,
                    "{empty} other checks found nothing (--all lists them)."
                ),
            };
        }
        if all || found > 1 {
            out.extend(b"Groups can overlap; these are frame counts, not a total of distinct problem frames.\n");
        }
        out
    }
}

fn profile(compat: Compat) -> &'static str {
    match compat {
        Compat::V46Early => "4.6.4",
        Compat::V46 => "4.6.10",
        _ => super::reports::family(compat),
    }
}

pub(crate) fn command(args: &[String]) -> ExitCode {
    if super::help::wanted(args) {
        return super::print_help(super::help::PROBLEMS);
    }
    let request = match Request::parse(args) {
        Ok(request) => request,
        Err(e) => {
            eprintln!("oxishark: problems: {e} (see oxishark problems -h)");
            return ExitCode::from(2);
        }
    };
    let compat = super::compat();
    // Reject an unknown group or invalid scope before opening the capture.
    let problems = match Problems::new(compat, request.group, EXAMPLES) {
        Ok(problems) => problems,
        Err(e) => {
            eprintln!("oxishark: problems: {e}");
            return ExitCode::from(2);
        }
    };
    let scope = if request.scope.is_empty() {
        None
    } else {
        let supplied = oxishark_filter::Supplied {
            packet: true,
            zone: &crate::filter::local,
            ..Default::default()
        };
        match Filter::parse_with(request.scope, compat, supplied) {
            Ok(f) => Some(f),
            Err(e) => {
                eprintln!("oxishark: problems: invalid scope: {e}");
                return ExitCode::from(4);
            }
        }
    };
    run(&request, problems, scope.as_ref(), compat, false)
}

fn run(
    request: &Request<'_>,
    problems: Problems,
    scope: Option<&Filter>,
    compat: Compat,
    analyze: bool,
) -> ExitCode {
    let mut reader = match super::cli_reader(request.path, false) {
        Ok(r) => r,
        Err(code) => return code,
    };
    let plan = FieldPlan::all_but_unread(
        scope
            .into_iter()
            .chain(problems.filters())
            .map(super::filter::plan),
    );
    let mut flows = Flows::new(Prefs::default(), super::limits());
    flows.set_ip_defrag(true);
    flows.set_plan(plan.clone());
    let mut fields = Fields::default();
    let mut data = ResultData {
        problems,
        frames: 0,
        scoped: 0,
        lost: LostState::default(),
        read_status: "complete",
    };
    let mut overview = analyze.then(analyze::Overview::default);
    let mut read_failure = None;
    loop {
        match reader.next_record() {
            Ok(Some((frame, info))) => {
                data.frames += 1;
                // Annotate *every* frame before filtering. Record flags and options must agree
                // with the Web session's frame dissection and filters.
                plan.extract_record(&frame, compat, &mut fields, false, None, Some(&info));
                let note = flows.annotate(&frame, &fields);
                if let Some(note) = &note {
                    note.apply(&mut fields);
                }
                info.interface.add_fields(&mut fields);
                info.add_packet_fields(&mut fields);
                fields.add_protocols();
                let pass = scope.is_none_or(|scope| scope.matches(&frame, &fields));
                data.scoped += u64::from(pass);
                data.problems.count(&frame, &fields, pass);
                if let Some(overview) = &mut overview {
                    overview.observe(&frame, &info, &fields);
                }
            }
            Ok(None) => break,
            Err(e) => {
                read_failure = Some(super::read_error(request.path, &e));
                break;
            }
        }
    }
    let report = reader.report();
    data.read_status = if read_failure.is_some() {
        "read_error"
    } else if report.is_some() {
        "partial"
    } else {
        "complete"
    };
    data.lost = flows.lost();
    let out = if let Some(overview) = overview {
        overview.render(&data, compat, request)
    } else if request.json {
        data.render_json(request.scope, compat)
    } else {
        // (a check that was asked for by name is listed in any case)
        data.render_text(
            request.scope,
            compat,
            request.all || request.group.is_some(),
        )
    };
    match super::sink(std::io::stdout().lock().write_all(&out)) {
        super::Sink::Failed(code) => return code,
        super::Sink::Closed => return ExitCode::SUCCESS,
        super::Sink::Ok => {}
    }
    if !data.lost.is_empty() {
        eprintln!("{}", super::state_message(&data.lost));
    }
    if let Some(e) = read_failure {
        eprintln!("oxishark: {e}");
        return ExitCode::from(2);
    }
    let code = super::capture_status(compat, report);
    if request.strict && !data.lost.is_empty() && code == ExitCode::SUCCESS {
        ExitCode::from(super::STATE_LOST_EXIT)
    } else {
        code
    }
}
