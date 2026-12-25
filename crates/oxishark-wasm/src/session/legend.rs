//! Frame counts for a few fixed filters (the legend chips of the page, issue #231), taken while the
//! capture is indexed: the frame is dissected then anyway, so counting costs only the evaluation of
//! the filters on fields already in hand, not another pass over the capture.

use super::Session;
use oxishark_core::dissect::{FieldPlan, Fields};
use oxishark_filter::Filter;
use wasm_bindgen::prelude::wasm_bindgen;

/// The filters to count and how many frames passed each so far.
pub(super) struct Counter {
    filters: Vec<Filter>,
    counts: Vec<u32>,
    /// What a frame that is indexed must be dissected for: the summary, and the filters.
    pub(super) plan: FieldPlan,
    pub(super) interface: bool,
    pub(super) packet: bool,
}

impl Default for Counter {
    fn default() -> Self {
        Self {
            filters: Vec::new(),
            counts: Vec::new(),
            plan: indexing(&[]),
            interface: false,
            packet: false,
        }
    }
}

/// The plan for the summary of a frame, which has nothing of certificates, and these filters.
fn indexing(filters: &[Filter]) -> FieldPlan {
    let filters = filters.iter().map(super::plan_of);
    FieldPlan::all_but_unread(filters.chain([FieldPlan::without_certificates()]))
}

impl Counter {
    /// Counts the frame with this number and (final) fields for every filter.
    pub(super) fn add(&mut self, number: u64, fields: &Fields) {
        for (f, n) in self.filters.iter().zip(&mut self.counts) {
            if f.matches(number, fields) {
                *n += 1;
            }
        }
    }
}

#[wasm_bindgen]
impl Session {
    /// Sets the filters (one per line) whose frames are counted while frames are indexed; call it
    /// before the first chunk is pushed. Returns false (and counts nothing) when one of them does not parse.
    pub fn set_count_filters(&mut self, filters: &str) -> bool {
        let parsed: Result<Vec<Filter>, _> =
            filters.lines().map(crate::session::parse_filter).collect();
        let Ok(filters) = parsed else {
            return false;
        };
        self.store.counter = Counter {
            counts: vec![0; filters.len()],
            plan: indexing(&filters),
            interface: filters.iter().any(|f| {
                super::PacketInterface::COLUMNS
                    .iter()
                    .any(|name| f.references_field(name))
            }),
            packet: filters.iter().any(|f| {
                oxishark_core::capture::RecordInfo::PACKET_COLUMNS
                    .iter()
                    .any(|name| f.references_field(name))
            }),
            filters,
        };
        true
    }

    /// How many frames of the whole capture passed each filter of [`Session::set_count_filters`].
    #[must_use]
    pub fn filter_counts(&self) -> Vec<u32> {
        self.store.counter.counts.clone()
    }
}
