//! First pass for stateless selected fields. Keep only two bits per physical
//! record and rewind the same file handle, including for compressed input.
use crate::{Reader, args::Options, filter};
use oxishark_core::dissect::FieldPlan;
use oxishark_filter::Filter;
use std::{fs::File, io::Seek, process::ExitCode};

/// The most fragments whose completing frame the first pass remembers (about 100 MB).
const MAX_REASSEMBLED: usize = 4_000_000;

/// Remembers that the datagram of fragment `frame` is completed by frame `done`; false when the
/// table is full or cannot grow.
fn remember(
    table: &mut std::collections::HashMap<u32, u32>,
    (frame, done): (u32, u32),
    most: usize,
) -> bool {
    // A frame that is already there only changes its value (a retransmitted segment).
    if !table.contains_key(&frame) && (table.len() >= most || table.try_reserve(1).is_err()) {
        return false;
    }
    table.insert(frame, done);
    true
}

/// Remembers the completing frame `done` of every frame of `earlier`; the exit code of the error
/// when the table is full.
fn remember_all(
    table: &mut std::collections::HashMap<u32, u32>,
    earlier: impl Iterator<Item = u32>,
    done: u32,
) -> Result<(), ExitCode> {
    for frame in earlier {
        if !remember(table, (frame, done), MAX_REASSEMBLED) {
            eprintln!("oxishark: two-pass selection exceeds memory budget");
            return Err(ExitCode::from(2));
        }
    }
    Ok(())
}

/// The segments that the frame `done`, which ends a message, lists as its parts.
fn segments_of(fields: &oxishark_core::Fields, done: u32) -> impl Iterator<Item = u32> + '_ {
    fields
        .get_all("tcp.segment")
        .filter_map(|n| n.parse().ok())
        .filter(move |n| *n != done)
}

/// The verdicts of the first pass.
#[derive(Default)]
pub(super) struct Selection {
    /// Two bits for each record, in one pair of words for every 64 of them.
    records: Vec<[u64; 2]>,
    /// How many are kept.
    pub(super) kept: u64,
    /// The pass ended at a damaged or cut record.
    pub(super) damaged: bool,
    /// The frame that completes the datagram of each earlier fragment (`ip.reassembled_in`).
    pub(super) reassembled: std::sync::Arc<std::collections::HashMap<u32, u32>>,
    /// The frame of the reply to each earlier echo request (`icmp.resp_in`), when asked for.
    pub(super) echoes: Option<std::sync::Arc<std::collections::HashMap<u32, u32>>>,
}

/// What the first pass found out about a record.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
    Rejected,
    /// The read filter keeps it.
    Kept,
    /// A rejected IP fragment, whose datagram a later frame may complete.
    Fragment,
    /// A rejected IP fragment that completes a datagram which the next kept frame shows.
    PassedOn,
}

impl Selection {
    fn push(&mut self, number: u64, verdict: Verdict) -> Result<(), ExitCode> {
        if (number - 1) % 64 == 0 {
            if self.records.len() >= 2_097_152 || self.records.try_reserve(1).is_err() {
                eprintln!("oxishark: two-pass selection exceeds memory budget");
                return Err(ExitCode::from(2));
            }
            self.records.push([0; 2]);
        }
        self.set(number, verdict);
        self.kept += u64::from(verdict == Verdict::Kept);
        Ok(())
    }

    fn set(&mut self, number: u64, verdict: Verdict) {
        let bit = 1 << ((number - 1) % 64);
        let words = usize::try_from((number - 1) / 64).ok();
        if let Some([low, high]) = words.and_then(|at| self.records.get_mut(at)) {
            if matches!(verdict, Verdict::Kept | Verdict::PassedOn) {
                *low |= bit;
            }
            if matches!(verdict, Verdict::Fragment | Verdict::PassedOn) {
                *high |= bit;
            }
        }
    }

    pub(super) fn verdict(&self, number: u64) -> Verdict {
        let bit = 1 << ((number - 1) % 64);
        let words = usize::try_from((number - 1) / 64).ok();
        let [low, high] = words
            .and_then(|at| self.records.get(at))
            .map_or([false; 2], |words| words.map(|word| word & bit != 0));
        match (low, high) {
            (false, false) => Verdict::Rejected,
            (true, false) => Verdict::Kept,
            (false, true) => Verdict::Fragment,
            (true, true) => Verdict::PassedOn,
        }
    }
}

/// Whether the filter needs the conversation table for more than the flags that accurate ECN turns
/// into a counter: these follow from the packets kept, which both passes see in order.
fn tracks(filter: &Filter) -> bool {
    let needs = filter.needs();
    needs.flows && !needs.only_ecn_counter
}

fn validate(o: &Options, read: Option<&Filter>, display: Option<&Filter>) -> Result<(), ExitCode> {
    // The conversation table may run in the second pass for `tcp.reassembled_in`, when no read
    // filter makes the numbers differ from a single pass (#89).
    if read.is_some() && (o.wants_tcp_reassembled_in() || o.wants_echo_answers()) {
        eprintln!(
            "oxishark: -2 cannot combine a read filter (-R) with tcp.reassembled_in, icmp.resp_in, \
             icmp.no_resp or their icmpv6 forms; use -Y, or drop -R"
        );
        return Err(ExitCode::from(2));
    }
    let tracked = read.is_none() && (o.wants_tcp_reassembled_in() || o.wants_echo_answers());
    if !matches!(o.format.as_deref(), Some("fields" | "json" | "ek"))
        || o.destination.is_some()
        || o.hex.is_some()
        || o.capture_dns
        || o.capture_names
        || o.decoding.udp_ports.is_some()
        || !o.stats.is_empty()
        || o.fields
            .iter()
            .filter_map(|f| crate::args::field_spec(f, crate::compat()))
            .any(|s| {
                matches!(s.name, "frame" | "ssdp" | "tcp" | "http")
                    || (oxishark_core::depends_on_flows(s.name)
                        && !oxishark_core::is_ecn_counter_field(s.name)
                        && !tracked)
            })
        || (!tracked && read.into_iter().chain(display).any(tracks))
    {
        eprintln!(
            "oxishark: -2 currently requires selected fields in fields, json or ek without flow tracking"
        );
        return Err(ExitCode::from(2));
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // the first pass is one loop over the capture
pub(super) fn scan(
    o: &Options,
    path: &str,
    display: Option<&Filter>,
) -> Result<(Reader, Selection), ExitCode> {
    let read = filter::compile(o.read_filter.as_deref())?;
    validate(o, read.as_ref(), display)?;
    if path == "-" || !std::path::Path::new(path).is_file() {
        eprintln!("oxishark: -2 requires a regular file for random access");
        return Err(ExitCode::from(
            if crate::compat() == oxishark_core::Compat::V40 {
                2
            } else {
                3
            },
        ));
    }
    let failure = |e: std::io::Error| {
        eprintln!("oxishark: {}", crate::read_error(path, &e));
        ExitCode::from(3)
    };
    let mut file = File::open(path).map_err(failure)?;
    let open = |src: File| crate::opened(path, crate::decode_capture(path, true, Box::new(src)));
    let mut reader = open(file.try_clone().map_err(failure)?)?;
    let mut keep = Selection::default();
    let mut fields = oxishark_core::Fields::default();
    // Everything, and the bytes of protocols that the read filter reads.
    let plan = read.iter().fold(FieldPlan::default(), |plan, read| {
        plan.union(&filter::plan(read))
    });
    // The read filter sees reassembled IP datagrams, like the display filter of a single pass.
    let mut flows = crate::new_flows(o, crate::limits());
    let compat = crate::compat();
    let mut times = crate::time_fields::Times::selected(
        &[],
        compat,
        read.as_ref().is_some_and(crate::time_fields::needed),
    )
    .map_err(|e| crate::no_zone(&e))?;
    // Without a read filter the numbers of this pass are those of the second.
    let wants_in = read.is_none() && (o.wants_reassembled_in() || o.wants_tcp_reassembled_in());
    let wants_tcp = read.is_none() && o.wants_tcp_reassembled_in();
    let wants_echo = read.is_none() && o.wants_echo_answers();
    let wants_counter = read.as_ref().is_some_and(|f| f.needs().flows);
    let mut reassembled = std::collections::HashMap::new();
    let mut echoes = std::collections::HashMap::new();
    let mut enough = false;
    while !enough {
        let Some((mut fr, info)) = reader.next_record().map_err(failure)? else {
            break;
        };
        let physical = fr.number;
        let mut fragment = false;
        fr.number = keep.kept + 1;
        if read.is_some() || wants_in || wants_echo {
            plan.extract_record(&fr, compat, &mut fields, false, None, Some(&info));
            let noted = if wants_tcp || wants_echo || wants_counter {
                flows.annotate(&fr, &fields)
            } else {
                flows.defrag(&fr, &fields)
            };
            if let Some(note) = noted {
                fragment = !note.is_quote_cut();
                let done = u32::try_from(fr.number).unwrap_or(u32::MAX);
                if wants_in {
                    let earlier = note
                        .completed_fragments()
                        .into_iter()
                        .filter(|n| *n != done);
                    remember_all(&mut reassembled, earlier, done)?;
                }
                if wants_echo {
                    remember_all(&mut echoes, note.answered_request().into_iter(), done)?;
                }
                note.apply(&mut fields);
                if wants_tcp {
                    remember_all(&mut reassembled, segments_of(&fields, done), done)?;
                }
            }
            info.add_fields(&mut fields);
            info.add_packet_fields(&mut fields);
            fields.add_protocols();
            if let Some(clock) = &mut times {
                clock.observe(&fr, info.precision.is_some(), true);
                clock.add_fields(&mut fields);
            }
        }
        let pass = filter::passes(&fr, read.as_ref(), &fields, o);
        if let Some(clock) = &mut times {
            if pass {
                clock.accept();
            } else {
                clock.reject_candidate();
            }
        }
        let verdict = match (pass, fragment) {
            (true, _) => Verdict::Kept,
            (false, true) => Verdict::Fragment,
            (false, false) => Verdict::Rejected,
        };
        keep.push(physical, verdict)?;
        flows.defrag_verdict(physical, pass);
        // `-c` counts the packets read, but only a packet that the filter keeps ends the reading
        // (observed, #832).
        enough = pass && o.count.is_some_and(|count| physical >= u64::from(count));
        // The same holds for `-a filesize`, by where the record begins.
        let at = reader.inner.record_offset();
        enough |= pass
            && o.stop_offset
                .is_some_and(|stop| at.is_some_and(|at| at >= stop));
    }
    keep.reassembled = std::sync::Arc::new(reassembled);
    keep.echoes = wants_echo.then(|| std::sync::Arc::new(echoes));
    for record in flows.datagrams_shown_later() {
        keep.set(record, Verdict::PassedOn);
    }
    keep.damaged = reader.warning().is_some();
    drop(reader);
    file.rewind().map_err(failure)?;
    Ok((open(file)?, keep))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_table_of_completing_frames_is_bounded() {
        let mut table = std::collections::HashMap::new();
        assert!(super::remember(&mut table, (1, 3), 2));
        assert!(super::remember(&mut table, (2, 3), 2));
        assert!(!super::remember(&mut table, (4, 6), 2));
        assert_eq!(table.len(), 2);
        // At the limit a frame that is known already still gets its new value.
        assert!(super::remember(&mut table, (2, 9), 2));
        assert_eq!(table.get(&2), Some(&9));
    }
}
