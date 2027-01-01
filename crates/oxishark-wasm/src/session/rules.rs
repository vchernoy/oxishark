//! The user's coloring rules of the page (issue #233): an ordered list of display filters, each
//! with a color chosen on the page. The first enabled rule that a frame passes gives the frame's
//! color, ahead of the built-in protocol colors; a rule never hides a row.
//!
//! Two uses, both without disturbing the display filter and its scan:
//!  - the colors of the rows being drawn ([`Session::rule_colors`]): the page asks for the rows of the
//!    visible window anyway, so the cost is the number of rules times the number of visible rows;
//!  - the count of frames each rule matches in the whole capture, taken in small steps the page can
//!    interleave with other messages and drop at any time ([`Session::count_begin`] and friends).

use super::{Session, Store, error_json, from_js, plan_of};
use crate::summary::{Need, resolve};
use oxishark_core::Frame;
use oxishark_core::dissect::FieldPlan;
use oxishark_filter::Filter;
use wasm_bindgen::prelude::wasm_bindgen;

/// The color index of a row that no rule colors.
const NO_COLOR: u8 = u8::MAX;

/// A rule that parsed.
struct Rule {
    filter: Filter,
    plan: FieldPlan,
    needed: Vec<Need>,
    known: Vec<&'static str>,
    enabled: bool,
}

/// A count pass over a range of frames for one rule.
struct CountJob {
    rule: usize,
    /// Frames the summaries could not decide, ascending.
    pending: Vec<u32>,
    done: usize,
    hits: u32,
}

/// The rules (a rule that does not parse is `None` and never matches) and the count pass in progress.
#[derive(Default)]
pub(super) struct RuleSet {
    rules: Vec<Option<Rule>>,
    job: Option<CountJob>,
}

/// Parses one display filter per line of `text`: the filters that parsed (`None` for the others) and a
/// JSON array with one entry per line, `{"ok":true}` or the error object of [`Session::set_filter`].
fn parse_rules(text: &str) -> (Vec<Option<Filter>>, String) {
    let mut out = String::from("[");
    let mut filters = Vec::new();
    for (k, line) in text.lines().enumerate() {
        if k > 0 {
            out.push(',');
        }
        match crate::session::parse_filter(line) {
            Ok(f) => {
                filters.push(Some(f));
                out.push_str("{\"ok\":true}");
            }
            Err(e) => {
                filters.push(None);
                out.push_str(&error_json(&e, line));
            }
        }
    }
    out.push(']');
    (filters, out)
}

/// The JSON of [`crate::check_filters`].
pub(crate) fn check_json(text: &str) -> String {
    parse_rules(text).1
}

impl Session {
    /// The index of the first enabled rule that frame `fr` (index `i`) passes.
    fn first_rule(&self, i: usize, fr: &Frame<'_>) -> u8 {
        if self.rules.rules.iter().flatten().all(|r| !r.enabled) {
            return NO_COLOR;
        }
        // All the fields, as the table cells and the details get them, and what else the rules read.
        let rules = self.rules.rules.iter().flatten().filter(|r| r.enabled);
        let plan = rules.fold(FieldPlan::default(), |plan, r| plan.union(&r.plan));
        let fields = self.store.fields_with(&plan, i, fr);
        for (k, rule) in self.rules.rules.iter().enumerate() {
            if let Some(r) = rule.as_ref().filter(|r| r.enabled) {
                if r.filter.matches(fr, &fields) {
                    return u8::try_from(k).unwrap_or(NO_COLOR);
                }
            }
        }
        NO_COLOR
    }

    /// The frame for a count step: from memory, or from `bytes` (read from `base` of the spool).
    fn count_frame<'a>(&'a self, i: usize, bytes: &'a [u8], base: u64) -> Option<Frame<'a>> {
        if self.store.spool.is_some() {
            self.store.frame_in(i, bytes, base)
        } else {
            self.store.frame(i)
        }
    }

    /// Settles the pending frames of the count job that lie in `bytes`; returns how many.
    fn count_settle(&mut self, bytes: &[u8], base: u64) -> usize {
        let Some(mut job) = self.rules.job.take() else {
            return 0;
        };
        let mut settled = 0;
        if let Some(Some(r)) = self.rules.rules.get(job.rule) {
            while let Some(&i) = job.pending.get(job.done) {
                let Some(fr) = self.count_frame(i as usize, bytes, base) else {
                    break;
                };
                if self.pass_with(&r.filter, &r.plan, i as usize, &fr) {
                    job.hits += 1;
                }
                job.done += 1;
                settled += 1;
            }
        }
        self.rules.job = Some(job);
        settled
    }
}

#[wasm_bindgen]
impl Session {
    /// Sets the rules, one display filter per line of `text`; `enabled[k]` is 1 when rule `k` is on.
    /// Replaces the earlier rules and drops a count pass in progress. Returns what
    /// [`crate::check_filters`] returns for `text` (a rule that does not parse never matches).
    pub fn set_rules(&mut self, text: &str, enabled: &[u8]) -> String {
        let (filters, out) = parse_rules(text);
        let rules = filters
            .into_iter()
            .enumerate()
            .map(|(k, f)| {
                f.map(|filter| {
                    let (needed, known) = resolve(&filter.field_names());
                    Rule {
                        plan: plan_of(&filter),
                        filter,
                        needed,
                        known,
                        enabled: enabled.get(k).is_none_or(|&b| b != 0),
                    }
                })
            })
            .collect();
        self.rules = RuleSet { rules, job: None };
        out
    }

    /// Per frame of `indices` (memory mode), the index of the first enabled rule it passes, or 255.
    #[must_use]
    pub fn rule_colors(&self, indices: &[u32]) -> Vec<u8> {
        indices
            .iter()
            .filter_map(|&i| {
                let fr = self.store.frame(i as usize)?;
                Some(self.first_rule(i as usize, &fr))
            })
            .collect()
    }

    /// Like [`Session::rule_colors`] in spooled mode: `blob` holds the bytes of the known frames of
    /// `indices` back to back (see [`Session::locate`]).
    #[must_use]
    pub fn rule_colors_bytes(&self, indices: &[u32], blob: &[u8]) -> Vec<u8> {
        let mut at = 0usize;
        let mut out = Vec::with_capacity(indices.len());
        for &i in indices {
            let Some(m) = self.store.metas.get(i as usize) else {
                continue;
            };
            let end = at + m.len as usize;
            let data = blob.get(at..end);
            at = end;
            let Some(data) = data else {
                continue;
            };
            let fr = Store::with_data(i as usize, m, data);
            out.push(self.first_rule(i as usize, &fr));
        }
        out
    }

    /// Starts counting the frames `[start, start + count)` that rule `rule` matches: the summaries
    /// settle what they can now; returns how many frames are left to dissect (0 for a rule that is
    /// off or did not parse). Then, until [`Session::count_plan`] says `[0, 0, 0]`, read the planned
    /// bytes from the spool (memory mode: just call [`Session::count_pending`] once) and pass them to
    /// [`Session::count_pending`]; finally [`Session::count_take`] gives the number of matches.
    pub fn count_begin(&mut self, rule: u32, start: u32, count: u32) -> u32 {
        self.rules.job = None;
        let k = rule as usize;
        let Some(Some(r)) = self
            .rules
            .rules
            .get(k)
            .filter(|r| r.as_ref().is_some_and(|r| r.enabled))
        else {
            return 0;
        };
        let end = (start as usize)
            .saturating_add(count as usize)
            .min(self.store.len());
        let mut job = CountJob {
            rule: k,
            pending: Vec::new(),
            done: 0,
            hits: 0,
        };
        for i in (start as usize)..end {
            match self.verdict_with(&r.filter, &r.needed, &r.known, i) {
                Some(true) => job.hits += 1,
                Some(false) => {}
                None => job.pending.push(u32::try_from(i).unwrap_or(u32::MAX)),
            }
        }
        let left = job.pending.len();
        self.rules.job = Some(job);
        u32::try_from(left).unwrap_or(u32::MAX)
    }

    /// Spooled mode: `[offset, bytes, n]` of the next run of frames [`Session::count_begin`] left
    /// undecided, at most `max_bytes` (one frame at least); `[0, 0, 0]` when none are left.
    #[must_use]
    pub fn count_plan(&self, max_bytes: u32) -> Vec<f64> {
        match &self.rules.job {
            Some(job) => self
                .plan_run(&job.pending, job.done, max_bytes as usize)
                .to_vec(),
            None => vec![0.0, 0.0, 0.0],
        }
    }

    /// Dissects the undecided frames whose bytes lie in `bytes` (spooled mode: read from `base` of
    /// the stream; memory mode: ignored, all are settled); returns how many were settled.
    pub fn count_pending(&mut self, bytes: &[u8], base: f64) -> u32 {
        u32::try_from(self.count_settle(bytes, from_js(base))).unwrap_or(u32::MAX)
    }

    /// The number of matches of the count pass [`Session::count_begin`] started; ends the pass.
    pub fn count_take(&mut self) -> u32 {
        self.rules.job.take().map_or(0, |j| j.hits)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::capture;
    use super::*;

    #[test]
    fn colors_and_counts() {
        let mut s = Session::from_bytes(&capture()).unwrap();
        let res = s.set_rules(
            "udp.dstport == 53\nudp\nnosuch.field\nudp.dstport == 9",
            &[1, 1, 1, 0],
        );
        assert!(
            res.starts_with(r#"[{"ok":true},{"ok":true},{"ok":false"#),
            "{res}"
        );
        assert!(res.ends_with(r#"{"ok":true}]"#), "{res}");
        // Rule 0 wins over rule 1 for frame 0; rule 3 is off.
        assert_eq!(s.rule_colors(&[0, 1]), vec![0, 1]);
        for (rule, want) in [(0, 1), (1, 2), (2, 0), (3, 0)] {
            let left = s.count_begin(rule, 0, 10);
            if left > 0 {
                assert_eq!(s.count_pending(&[], 0.0) as usize, left as usize);
            }
            assert_eq!(s.count_take(), want, "rule {rule}");
        }
        // The bytes of a protocol, which are no field.
        s.set_rules(
            "udp[2:2] == 00:09\nudp contains \"a\" or len(udp) == 8",
            &[1, 1],
        );
        assert_eq!(s.rule_colors(&[0, 1]), vec![1, 0]);
        s.set_rules("", &[]);
        assert_eq!(s.rule_colors(&[0, 1]), vec![NO_COLOR, NO_COLOR]);
    }
}
