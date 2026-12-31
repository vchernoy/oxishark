//! Shared CLI and Web Problems catalog: an expert-info style summary. Each group is a display filter (TCP analysis
//! flags, malformed and cut frames, bad ICMP checksums, DNS error codes, HTTP 4xx/5xx); one pass
//! counts the frames that match it, among those that pass the page's display filter, so a group's
//! count is the number of frames its filter shows. A click on a group applies its filter.
//!
//! Severities follow tshark's expert levels (Error, Warning, Note) where `tshark -z expert` reports
//! the condition (observed output); the summaries are the texts it prints. DNS and HTTP errors are
//! not expert items in tshark: their groups are oxishark's own.

use crate::Filter;
use oxishark_core::{Compat, Fields, Frame};

/// One group: id, label, severity, summary, display filter.
pub struct Group {
    /// Stable group ID for callers.
    pub id: &'static str,
    /// Human-readable condition label.
    pub label: &'static str,
    /// Expert-style severity label.
    pub severity: &'static str,
    /// Explanation of the condition.
    pub summary: &'static str,
    /// Canonical display filter for this condition.
    pub filter: &'static str,
}

const fn group(
    id: &'static str,
    label: &'static str,
    severity: &'static str,
    summary: &'static str,
    filter: &'static str,
) -> Group {
    Group {
        id,
        label,
        severity,
        summary,
        filter,
    }
}

/// The groups, most severe first. A frame can hold several messages, and a filter tests each
/// condition against any of them: one set has to say which values count, not a pair of comparisons.
pub const GROUPS: &[Group] = &[
    group(
        "malformed",
        "Malformed frames",
        "Error",
        "The packet triggered a malformed-data error or exception",
        "_ws.malformed",
    ),
    group(
        "short",
        "Frames cut by the capture length",
        "Warning",
        "The capture ended before the packet did (snapshot length)",
        "_ws.short",
    ),
    group(
        "checksum",
        "Bad ICMP checksums",
        "Warning",
        "Bad checksum",
        "icmp.checksum.status == 0 || icmpv6.checksum.status == 0",
    ),
    group(
        "lost",
        "Lost segments",
        "Warning",
        "Previous segment(s) not captured (common at capture start)",
        "tcp.analysis.lost_segment",
    ),
    group(
        "ack-lost",
        "ACKed segments not captured",
        "Warning",
        "ACKed segment that wasn't captured (common at capture start)",
        "tcp.analysis.ack_lost_segment",
    ),
    group(
        "out-of-order",
        "Out-of-order segments",
        "Warning",
        "This frame is a (suspected) out-of-order segment",
        "tcp.analysis.out_of_order",
    ),
    group(
        "zero-window",
        "Zero window",
        "Warning",
        "TCP Zero Window segment",
        "tcp.analysis.zero_window",
    ),
    group(
        "window-full",
        "Window full",
        "Warning",
        "TCP window specified by the receiver is now completely full",
        "tcp.analysis.window_full",
    ),
    group(
        "rst",
        "Connection resets (RST)",
        "Warning",
        "Connection reset (RST)",
        "tcp.flags.reset == 1",
    ),
    group(
        "servfail",
        "DNS server failures (SERVFAIL)",
        "Warning",
        "DNS response code 2: server failure",
        "dns.flags.rcode == 2",
    ),
    group(
        "http-5xx",
        "HTTP server errors (5xx)",
        "Warning",
        "HTTP response with a 5xx status code",
        "http.response.code in {500..599}",
    ),
    group(
        "retransmission",
        "Retransmissions",
        "Note",
        "This frame is a (suspected) retransmission",
        "tcp.analysis.retransmission",
    ),
    group(
        "fast-retransmission",
        "Fast retransmissions",
        "Note",
        "This frame is a (suspected) fast retransmission",
        "tcp.analysis.fast_retransmission",
    ),
    group(
        "spurious-retransmission",
        "Spurious retransmissions",
        "Note",
        "This frame is a (suspected) spurious retransmission",
        "tcp.analysis.spurious_retransmission",
    ),
    group(
        "duplicate-ack",
        "Duplicate ACKs",
        "Note",
        "Duplicate ACK",
        "tcp.analysis.duplicate_ack",
    ),
    group(
        "keep-alive",
        "Keep-alives",
        "Note",
        "This frame is a (suspected) keep-alive",
        "tcp.analysis.keep_alive",
    ),
    group(
        "nxdomain",
        "DNS names not found (NXDOMAIN)",
        "Note",
        "DNS response code 3: no such name",
        "dns.flags.rcode == 3",
    ),
    group(
        "dns-error",
        "Other DNS errors",
        "Note",
        "DNS response code other than 0, 2 and 3 (format error, refused, ...)",
        "dns.flags.rcode in {1, 4..15}",
    ),
    group(
        "http-4xx",
        "HTTP client errors (4xx)",
        "Note",
        "HTTP response with a 4xx status code",
        "http.response.code in {400..499}",
    ),
];

/// Count of distinct matching frames and a bounded list of representative frame numbers.
#[derive(Default)]
pub struct Count {
    /// Every matching frame (not events within the frame).
    pub frames: u64,
    /// The first matching frame numbers, up to the requested cap.
    pub examples: Vec<u64>,
}

/// A Problems pass, shared by CLI and WASM.
pub struct Problems {
    groups: Vec<&'static Group>,
    filters: Vec<Filter>,
    counts: Vec<Count>,
    example_limit: usize,
}

impl Problems {
    /// Compile all groups, or just the selected ID; `example_limit` controls sample storage,
    /// not the number of matches counted. Pass 0 when only counts are needed.
    ///
    /// # Errors
    /// The selected group ID was not known or a canonical filter could not be compiled.
    pub fn new(compat: Compat, group: Option<&str>, example_limit: usize) -> Result<Self, String> {
        let groups: Vec<_> = GROUPS
            .iter()
            .filter(|g| group.is_none_or(|id| id == g.id))
            .collect();
        if groups.is_empty() {
            return Err(format!(
                "unknown Problems group: {}",
                group.unwrap_or_default()
            ));
        }
        let filters = groups
            .iter()
            .map(|g| {
                Filter::parse_with_options(g.filter, compat)
                    .map_err(|e| format!("{}: {}", g.filter, e.message))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let counts = groups.iter().map(|_| Count::default()).collect();
        Ok(Self {
            groups,
            filters,
            counts,
            example_limit,
        })
    }

    /// The filters whose field requirements must be covered by the dissection plan.
    #[must_use]
    pub fn filters(&self) -> &[Filter] {
        &self.filters
    }

    /// Counts one dissected frame in the scope. Groups can overlap; their counts are not additive.
    pub fn count(&mut self, frame: &Frame<'_>, fields: &Fields, pass: bool) {
        if !pass {
            return;
        }
        for (filter, count) in self.filters.iter().zip(&mut self.counts) {
            if filter.matches(frame, fields) {
                count.frames += 1;
                if count.examples.len() < self.example_limit {
                    count.examples.push(frame.number);
                }
            }
        }
    }

    /// The complete ordered set of selected groups and their results.
    pub fn results(&self) -> impl Iterator<Item = (&'static Group, &Count)> {
        self.groups.iter().copied().zip(&self.counts)
    }
}

/// Reproduce the exact scoped selector used by the Web Problems table.
#[must_use]
pub fn selector(group: &Group, scope: &str) -> String {
    let scope = scope.trim();
    if scope.is_empty() {
        group.filter.to_owned()
    } else {
        format!("({scope}) && ({})", group.filter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn representatives_are_bounded_not_counts_and_group_selection_is_exact() {
        let mut p = Problems::new(Compat::default(), Some("rst"), 100).unwrap();
        let mut fields = Fields::default();
        fields.0.push(("tcp.flags", "0x0004".to_owned()));
        for number in 1..=1002 {
            p.count(&crate::empty_frame(number), &fields, number != 2);
        }
        let mut results = p.results();
        let (group, count) = results.next().unwrap();
        assert_eq!(group.id, "rst");
        assert_eq!(count.frames, 1001);
        assert_eq!(count.examples.len(), 100);
        assert_eq!(count.examples.first(), Some(&1));
        assert_eq!(count.examples.last(), Some(&101));
        assert!(results.next().is_none());
        assert_eq!(
            selector(group, " frame.number > 2 "),
            "(frame.number > 2) && (tcp.flags.reset == 1)"
        );
        assert!(Problems::new(Compat::default(), Some("unknown"), 100).is_err());
    }
}
