//! The end of a run: after the last frame, or after a read error.

use crate::args::Options;
use crate::{
    Sink, StatTable, capture_status, finish, flush, mentions_frame, nrb, objects, ox_log, save,
    text,
};
use oxishark_core::{Compat, Flows, LostState, StatsFragments};
use oxishark_input::{Reader, read_error};
use std::process::ExitCode;

/// Adds what the conversation table and the IPv6 fragments could not keep to the lost state.
pub(crate) fn collect_lost(
    lost: &mut LostState,
    flows: &Flows,
    v6_fragments: Option<&StatsFragments>,
) {
    lost.add(&flows.lost());
    if let Some(v6) = v6_fragments {
        lost.ip_datagrams += v6.dropped();
    }
}

/// The capture could not be read any further: says why, keeps what was read so far as a complete
/// file (as tshark does) and returns the exit status.
pub(crate) fn read_failed(
    e: &std::io::Error,
    path: &str,
    out: &mut flush::Out,
    (lost, flows, v6_fragments): (&mut LostState, &Flows, Option<&StatsFragments>),
    (reader, capture, o): (&Reader, Option<save::Writer>, &Options),
) -> ExitCode {
    use std::io::Write;
    let _ = out.flush();
    eprintln!("oxishark: {}", read_error(path, e));
    collect_lost(lost, flows, v6_fragments);
    // As tshark does, keep what was read so far as a complete file.
    if let Some(mut writer) = capture {
        writer.end_early(reader);
        if let Err(e) = writer.finish(None, &o.hosts) {
            return save::failure(&e);
        }
    }
    ExitCode::from(2)
}

/// What the run hands over for its last steps. The coordinator keeps the reader, the conversation
/// table and the exit status; the writer, the names and the logs are consumed here, as they were
/// at the end of the loop.
pub(crate) struct Ending<'a> {
    pub o: &'a Options,
    /// The options with the names that the capture taught, when it did.
    pub resolved: Option<&'a Options>,
    pub compat: Compat,
    pub reader: &'a mut Reader,
    pub capture: Option<save::Writer>,
    pub names: Option<nrb::Names>,
    pub logs: Option<ox_log::Run<'a>>,
    /// How writing the rows ended.
    pub result: Sink,
    /// Set when the reader of the pipe went away.
    pub closed: &'a mut bool,
    pub out: &'a mut flush::Out,
    pub tables: &'a mut [StatTable],
    /// The zone of the local times in the tables.
    pub zone: Option<&'a tz::TimeZone>,
    /// A row was shown.
    pub printed: bool,
    pub stats: oxishark_input::Stats,
    pub export: Option<objects::Export>,
    /// Whether the count of `-c` was reached, and the frames that passed the filters.
    pub counts: (bool, u64),
    /// The lines of the text summary, and those that tshark may word differently.
    pub listed: (u64, u64),
    /// The packets with other values, perhaps, in the columns that a filter read, and all of them.
    pub unsure: (u64, u64),
    /// Nothing was read.
    pub empty: bool,
}

/// Everything after the last frame, in the order of the run: the statistics file, the exported
/// objects, the end of a live capture, the saved file, then the tables and the summary note, then
/// the logs.
pub(crate) fn finalize(end: Ending<'_>) -> ExitCode {
    let Ending {
        o,
        resolved,
        compat,
        reader,
        capture,
        names,
        mut logs,
        result,
        closed,
        out,
        tables,
        zone,
        printed,
        stats,
        mut export,
        counts,
        listed: (listed, marked),
        unsure,
        empty,
    } = end;
    stats.finish();
    if let Some(export) = &mut export {
        export.finish();
    }
    let mut capture = capture;
    // Whether frames came or not, tshark's tables are printed. Logs of a capture that failed or was
    // interrupted before it began would only replace those of an earlier run.
    let (failure, began) = match crate::live::finish(reader, capture.as_mut(), counts, o) {
        Ok(end) => end,
        Err(e) => return save::failure(&e),
    };
    if !began && empty {
        logs = None;
    }
    if let Some(mut writer) = capture {
        if reader.report().is_some() {
            writer.end_early(reader);
        }
        if let Err(e) = writer.finish(names, &resolved.unwrap_or(o).hosts) {
            return save::failure(&e);
        }
    }
    match result {
        Sink::Failed(code) => return code,
        // The logs are complete all the same.
        Sink::Closed => {
            *closed = true;
            let code = capture_status(compat, reader.report());
            return match logs.map_or(Ok(()), ox_log::Run::finish) {
                Ok(()) => failure.unwrap_or(code),
                Err(failed) => failed.apply(failure.unwrap_or(code)),
            };
        }
        Sink::Ok => {}
    }
    let mentions_frame = mentions_frame(o);
    let code = finish(
        out,
        resolved.unwrap_or(o),
        printed,
        (tables, zone),
        (compat, mentions_frame),
        reader.report(),
    );
    if marked > 0 && !o.silent {
        eprintln!("{}", text::note(marked, listed, o.text_summary()));
    }
    if unsure.0 > 0 && !o.silent {
        eprintln!("{}", text::filter_note(unsure));
    }
    match logs.map_or(Ok(()), ox_log::Run::finish) {
        Ok(()) => failure.unwrap_or(code),
        Err(failed) => failed.apply(failure.unwrap_or(code)),
    }
}
