//! The steps of one frame that restart the conversation table (`-M`) or decide whether the second
//! pass (`-2`) shows the frame at all.

use crate::args::Options;
use crate::{Dissection, new_flows, time_fields, two_pass};
use oxishark_core::dissect::FieldPlan;
use oxishark_core::{Compat, Fields, Flows, Frame, Limits, LostState};

/// The second pass: what the first pass decided about this frame. Returns whether the frame goes
/// on to the output; a rejected one still counts as the one that would come next, and a frame that
/// the first pass passed on (not shown) still feeds the IP defragmentation.
pub(crate) fn second_pass_keeps(
    keep: &two_pass::Selection,
    times: &mut Option<time_fields::Times>,
    (fr, info): (&mut Frame<'_>, &oxishark_core::capture::RecordInfo<'_>),
    (seen, compat): (u64, Compat),
    (dissected, flows): (&mut Fields, &mut Flows),
) -> bool {
    if let Some(clock) = times {
        clock.observe_origin(fr, info.precision.is_some());
    }
    let verdict = keep.verdict(fr.number);
    // A rejected frame counts as the one that would come next.
    fr.number = seen + 1;
    if verdict != two_pass::Verdict::Kept {
        if verdict != two_pass::Verdict::Rejected {
            let plan = FieldPlan::new(std::iter::empty());
            let info = Some(info);
            plan.extract_record(fr, compat, dissected, false, None, info);
            let shown = verdict == two_pass::Verdict::PassedOn;
            flows.defrag_rejected(fr, dissected, shown);
        }
        return false;
    }
    true
}

/// `-M`: numbers the frame within its session and, at the first frame of the next session, says
/// so and starts the conversation table (and the SSDP conversations) again, keeping what the
/// old one lost.
pub(crate) fn number_in_session(
    o: &Options,
    interval: u32,
    fr: &mut Frame<'_>,
    seen: u64,
    (lost, flows, dissection): (&mut LostState, &mut Flows, &mut Dissection<'_>),
    limits: Limits,
) {
    fr.number = seen % u64::from(interval) + 1;
    if seen != 0 && fr.number == 1 {
        eprintln!("resetting session.");
        lost.add(&flows.lost());
        *flows = new_flows(o, limits);
        flows.set_plan(dissection.flow_plan.clone());
        if let Some(ssdp) = &mut dissection.ssdp {
            *ssdp = oxishark_core::hierarchy::SsdpConversations::default();
        }
    }
}
