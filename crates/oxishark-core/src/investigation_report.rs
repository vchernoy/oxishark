//! Minimal, read-only investigation report (issues #989, #882 and #983).
//!
//! This is an allowlist, not a scrubber for raw exports. Adapters must construct
//! this projection from a single consistent analysis scope. The renderer has no
//! capture, packet rows, filter expression, paths, identifiers or free text to
//! leak. More report sections require separate typed projections and review.

use crate::Compat;

pub mod aliases;

/// Schema version for the minimal report projection and its HTML representation.
pub const SCHEMA_VERSION: u32 = 1;

/// Which packets were used to compute the projected metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// All observed packets in the input.
    WholeCapture,
    /// Packets matching an applied filter; the expression is omitted.
    MatchingFrames,
}

impl Scope {
    fn label(self) -> &'static str {
        match self {
            Self::WholeCapture => "Whole capture",
            Self::MatchingFrames => "Matching frames (expression omitted)",
        }
    }
}

/// Whether a stage produced complete evidence. Unknown is never treated as complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coverage {
    /// The stage completed without known loss.
    Complete,
    /// The input ended early, an analysis limit was hit, or evidence was lost.
    Incomplete,
    /// Completeness could not be established.
    Unknown,
}

impl Coverage {
    fn label(self) -> &'static str {
        match self {
            Self::Complete => "Complete",
            Self::Incomplete => "Incomplete",
            Self::Unknown => "Unknown",
        }
    }
}

/// The only metrics accepted by the minimal packet report.
///
/// All values are for the observed packet scope; if a metric cannot be computed
/// reliably, use `None`, not zero. Byte counts and duration are integer quantities
/// so the renderer never rounds large values or needs absolute timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketOverview {
    /// Number of observed frames in scope.
    pub frames: Option<u64>,
    /// Sum of captured lengths in bytes.
    pub captured_bytes: Option<u64>,
    /// Sum of reported original lengths in bytes.
    pub reported_bytes: Option<u64>,
    /// Maximum minus minimum observed timestamp in scope, in nanoseconds.
    pub duration_ns: Option<u64>,
}

/// Versioned minimal projection shared by native and browser report producers.
///
/// No raw data, arbitrary labels, or user-controlled strings are accepted.
/// Completeness indicators describe the input and analysis separately, even
/// when observed numeric metrics are available for incomplete evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinimalPacketReport {
    /// Compatibility profile of the engine that produced the metrics.
    pub compat: Compat,
    /// Scope of all metrics.
    pub scope: Scope,
    /// Completeness of the capture read.
    pub input_coverage: Coverage,
    /// Completeness of analysis, including any state loss.
    pub analysis_coverage: Coverage,
    /// Only the permitted aggregate numbers.
    pub overview: PacketOverview,
}

fn metric(value: Option<u64>) -> String {
    value.map_or_else(|| String::from("Unavailable"), |number| number.to_string())
}

fn profile(compat: Compat) -> &'static str {
    match compat {
        Compat::V40 => "4.0",
        Compat::V42 => "4.2",
        Compat::V44 => "4.4",
        Compat::V46Early => "4.6.0–4.6.9",
        Compat::V46 => "4.6.10+",
    }
}

impl MinimalPacketReport {
    /// Render the minimal projection as standalone static HTML.
    ///
    /// The only interpolations are numbers, the build-time Cargo package
    /// version and fixed labels. No network resources, active links, embedded
    /// raw JSON, scripting or packet navigation. Observed partial metrics are
    /// labeled as such; this renderer does not claim independent verification.
    #[must_use]
    pub fn to_html(self) -> String {
        format!(
            concat!(
                "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n",
                "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n",
                "<meta http-equiv=\"Content-Security-Policy\" ",
                "content=\"default-src 'none'; base-uri 'none'; form-action 'none'\">\n",
                "<meta name=\"oxishark-report-schema\" content=\"{}\">\n",
                "<title>OxiShark investigation report</title></head><body>\n",
                "<main><h1>OxiShark investigation report</h1>\n",
                "<p>Read-only packet overview. Original packets are unavailable.</p>\n",
                "<dl><dt>Engine version</dt><dd>{}</dd>\n",
                "<dt>Compatibility profile</dt><dd>{}</dd>\n",
                "<dt>Scope</dt><dd>{}</dd>\n",
                "<dt>Input coverage</dt><dd>{}</dd>\n",
                "<dt>Analysis coverage</dt><dd>{}</dd></dl>\n",
                "<h2>Observed metrics</h2>\n",
                "<p>Metrics may be partial when either coverage indicator is not complete. ",
                "Unavailable is not zero.</p>\n",
                "<dl><dt>Frames</dt><dd>{}</dd>\n",
                "<dt>Captured bytes</dt><dd>{}</dd>\n",
                "<dt>Reported bytes</dt><dd>{}</dd>\n",
                "<dt>Timestamp span (ns)</dt><dd>{}</dd></dl>\n",
                "<h2>Disclosure and omissions</h2>\n",
                "<p>Minimal aggregate policy. Capture names and paths, raw packets, payloads, ",
                "rows, identifiers, exact timestamps, filter expressions, rule details, ",
                "alerts and other sections are omitted. No packet navigation or reanalysis. ",
                "Even aggregates may reveal characteristics of the input.</p>\n",
                "</main></body></html>\n",
            ),
            SCHEMA_VERSION,
            env!("CARGO_PKG_VERSION"),
            profile(self.compat),
            self.scope.label(),
            self.input_coverage.label(),
            self.analysis_coverage.label(),
            metric(self.overview.frames),
            metric(self.overview.captured_bytes),
            metric(self.overview.reported_bytes),
            metric(self.overview.duration_ns),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> MinimalPacketReport {
        MinimalPacketReport {
            compat: Compat::V46Early,
            scope: Scope::MatchingFrames,
            input_coverage: Coverage::Incomplete,
            analysis_coverage: Coverage::Unknown,
            overview: PacketOverview {
                frames: Some(0),
                captured_bytes: Some(u64::MAX),
                reported_bytes: None,
                duration_ns: Some(123),
            },
        }
    }

    #[test]
    fn explicit_scope_coverage_and_exact_numbers() {
        let html = example().to_html();
        for fragment in [
            "name=\"oxishark-report-schema\" content=\"1\"",
            "<dt>Compatibility profile</dt><dd>4.6.0–4.6.9</dd>",
            "<dt>Scope</dt><dd>Matching frames (expression omitted)</dd>",
            "<dt>Input coverage</dt><dd>Incomplete</dd>",
            "<dt>Analysis coverage</dt><dd>Unknown</dd>",
            "<dt>Frames</dt><dd>0</dd>",
            "<dt>Captured bytes</dt><dd>18446744073709551615</dd>",
            "<dt>Reported bytes</dt><dd>Unavailable</dd>",
            "<dt>Timestamp span (ns)</dt><dd>123</dd>",
            "Even aggregates may reveal characteristics of the input.",
        ] {
            assert!(html.contains(fragment), "{fragment}");
        }
        let mut complete = example();
        complete.scope = Scope::WholeCapture;
        complete.input_coverage = Coverage::Complete;
        complete.analysis_coverage = Coverage::Complete;
        let html = complete.to_html();
        assert!(html.contains("<dt>Scope</dt><dd>Whole capture</dd>"));
        assert_eq!(html.matches("<dd>Complete</dd>").count(), 2);
    }

    #[test]
    fn deterministic_static_document_without_active_resources() {
        let html = example().to_html();
        assert_eq!(html, example().to_html());
        assert!(html.contains("default-src 'none'; base-uri 'none'; form-action 'none'"));
        assert!(html.contains("Original packets are unavailable"));
        assert!(html.contains("rule details"));
        for forbidden in [
            "<script",
            "<iframe",
            "<object",
            "<link",
            "<img",
            "<form",
            "http:",
            "https:",
            "src=",
            "href=",
            "data-",
            "application/json",
            "file://",
        ] {
            assert!(!html.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn compatibility_profiles_are_fixed_labels() {
        for (compat, expected) in [
            (Compat::V40, "4.0"),
            (Compat::V42, "4.2"),
            (Compat::V44, "4.4"),
            (Compat::V46Early, "4.6.0–4.6.9"),
            (Compat::V46, "4.6.10+"),
        ] {
            let html = MinimalPacketReport {
                compat,
                ..example()
            }
            .to_html();
            assert!(html.contains(&format!(
                "<dt>Compatibility profile</dt><dd>{expected}</dd>"
            )));
        }
    }
}
