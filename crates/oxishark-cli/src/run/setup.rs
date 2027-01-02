//! What a run settles before its first frame: the statistics and the files, in the order of their
//! errors, and what the output asks of each frame.

use crate::args::{self, Options};
use crate::{
    StatTable, live, output, prepare_output, reports, save, start_stats, stat_tables, time_fields,
};
use oxishark_core::Compat;
use oxishark_input::Reader;
use std::process::ExitCode;

/// The statistics, the tables of `-z` and the capture file of `-w`, in the order of their errors:
/// the file comes last, so that no other error leaves one behind.
pub(crate) fn preflight(
    o: &Options,
    reader: &mut Reader,
) -> Result<(oxishark_input::Stats, Vec<StatTable>, Option<save::Writer>), ExitCode> {
    let stats = start_stats(o, reader)?;
    let tables = stat_tables(o)?;
    // Last, so that no other error leaves a file behind.
    let capture = match prepare_output(o, reader) {
        Ok(writer) => writer,
        Err(e) => {
            return Err(live::abandon(reader, o, || save::not_prepared(o, &e)));
        }
    };
    Ok((stats, tables, capture))
}

/// What the output asks of each frame; it is read from the options, the filter and the tables
/// once and never changes during the run.
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct RowPlan {
    /// The protocols that `-e` names without an occurrence.
    pub protocols: Vec<&'static str>,
    /// A packet column (`frame.interface_id`, ...) is selected.
    pub packet_columns: bool,
    /// `frame.comment` is selected.
    pub comments: bool,
    /// The display filter needs the time fields.
    pub filter_times: bool,
    /// Comments with several lines are cut at the first one.
    pub split_lines: bool,
    /// Something besides the list reads the frames (a filter, a table).
    pub tree: bool,
    pub services: Option<reports::Services>,
    /// The list is printed, or a column of it that tshark may have another value for.
    pub judged: bool,
    /// The output has `frame.protocols`.
    pub layers: bool,
    /// The zone of the machine, for PDML and for the tables with a local time.
    pub zone: Option<tz::TimeZone>,
    /// The columns of the list that the filters read.
    pub columns: crate::columns::Read,
}

impl RowPlan {
    pub(crate) fn new(
        o: &Options,
        compat: Compat,
        selectors: &[output::Selector<'_>],
        display_filter: Option<&oxishark_filter::Filter>,
        tables: &[StatTable],
    ) -> Result<Self, tz::Error> {
        let protocols: Vec<_> = args::output_protocols()
            .filter(|name| {
                selectors
                    .iter()
                    .flatten()
                    .any(|(_, spec)| spec.name == *name && spec.nth.is_none())
            })
            .collect();
        let packet_columns = selectors
            .iter()
            .flatten()
            .any(|(_, spec)| args::PACKET_COLUMNS.contains(&spec.name));
        let comments = selectors
            .iter()
            .flatten()
            .any(|(_, spec)| spec.name == args::COMMENT);
        let filter_times = display_filter.is_some_and(time_fields::needed);
        let split_lines = comments && reports::family(compat) != "4.0";
        let services = o.services.then(|| reports::Services::for_profile(compat));
        let tree = display_filter.is_some()
            || !o.fields.is_empty()
            || tables.iter().any(|(stat, filters)| {
                matches!(
                    stat,
                    crate::Stat::Phs(_) | crate::Stat::Io(..) | crate::Stat::HostList
                ) || filters.iter().any(Option::is_some)
            });
        let filters = tables
            .iter()
            .flat_map(|(_, filters)| filters.iter().flatten());
        let filters: Vec<_> = display_filter.into_iter().chain(filters).collect();
        let columns = crate::columns::Read::by(&filters);
        let local = o.format.as_deref() == Some("pdml")
            || !tables.is_empty() && o.time_format.is_some_and(crate::hex::Time::is_local);
        Ok(Self {
            zone: local.then(crate::hex::local_zone).transpose()?,
            columns,
            protocols,
            packet_columns,
            comments,
            filter_times,
            split_lines,
            tree,
            services,
            judged: o.text_summary() || o.fields.iter().any(|name| crate::columns::is_judged(name)),
            layers: o
                .fields
                .iter()
                .any(|name| crate::columns::is_protocols(name)),
        })
    }
}
