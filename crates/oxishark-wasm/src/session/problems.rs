//! The Problems tab: an expert-info style summary. Each group is a display filter (TCP analysis
//! flags, malformed and cut frames, bad ICMP checksums, DNS error codes, HTTP 4xx/5xx); one pass
//! counts the frames that match it, among those that pass the page's display filter, so a group's
//! count is the number of frames its filter shows. A click on a group applies its filter.
//!
//! Severities follow tshark's expert levels (Error, Warning, Note) where `tshark -z expert` reports
//! the condition (observed output); the summaries are the texts it prints. DNS and HTTP errors are
//! not expert items in tshark: their groups are oxishark's own.

use crate::push_json_str;
use oxishark_core::{Compat, Frame, dissect::Fields};
use oxishark_filter::{Filter, problems::Problems as SharedProblems};
use std::fmt::Write as _;

#[cfg(test)]
use oxishark_filter::problems::GROUPS;

/// The existing Web payload, using the common catalog and matcher.
pub(super) struct Problems(SharedProblems);

impl Problems {
    pub(super) fn new() -> Result<Self, String> {
        SharedProblems::new(Compat::default(), None, 0).map(Self)
    }

    pub(super) fn filters(&self) -> &[Filter] {
        self.0.filters()
    }

    pub(super) fn count(&mut self, fr: &Frame<'_>, fields: &Fields, pass: bool) {
        self.0.count(fr.number, fields, pass);
    }

    /// JSON kind problems, groups with id, label, severity, summary, filter, count.
    pub(super) fn push_result(&self, out: &mut String) {
        out.push_str("\"kind\":\"problems\",\"groups\":[");
        for (k, (g, n)) in self.0.results().enumerate() {
            if k > 0 {
                out.push(',');
            }
            for (key, value) in [
                ("{\"id\":", g.id),
                (",\"label\":", g.label),
                (",\"severity\":", g.severity),
                (",\"summary\":", g.summary),
                (",\"filter\":", g.filter),
            ] {
                out.push_str(key);
                push_json_str(out, value);
            }
            let _ = write!(out, ",\"count\":{}}}", n.frames);
        }
        out.push(']');
    }
}

#[cfg(test)]
mod tests {
    use super::super::Session;
    use super::GROUPS;

    /// Frames that `filter` shows in the packet list.
    fn shown(s: &mut Session, filter: &str) -> u64 {
        let r = s.set_filter(filter);
        assert!(r.starts_with("{\"ok\":true"), "{filter}: {r}");
        s.scan(0, s.frames()).len() as u64
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn problems(s: &mut Session, filter: &str) -> String {
        assert!(
            s.stats_begin("problems", filter)
                .starts_with("{\"ok\":true")
        );
        while s.stats_progress()[2] as u8 == 0 {
            assert!(s.stats_step(50) > 0);
        }
        s.stats_result()
    }

    #[test]
    fn malformed_frames_are_found() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/examples/bad.pcap");
        let bytes = std::fs::read(path).unwrap_or_default();
        let mut s = Session::from_bytes(&bytes).unwrap_or_else(|_| unreachable!());
        assert!(problems(&mut s, "").contains("\"filter\":\"_ws.malformed\",\"count\":74}"));
        // IPv6 version, VLAN length and both UDP length errors in bad.pcap (#726).
        let filter = "_ws.malformed && frame.number >= 108 && frame.number <= 111";
        for indexed in [true, false] {
            s.set_summary(indexed);
            assert!(s.set_filter(filter).contains("\"ok\":true"));
            assert_eq!(s.scan(0, s.frames()), [107, 108, 109, 110]);
        }
        assert_eq!(shown(&mut s, "_ws.malformed && tcp"), 11);
    }

    #[test]
    fn malformed_idp_matches_in_the_index_and_full_scan() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/synthetic/link_fields.pcap");
        let bytes = std::fs::read(path).unwrap();
        let mut s = Session::from_bytes(&bytes).unwrap();
        // Limit the scope to IDP so other LLC exceptions can be fixed independently.
        for indexed in [true, false] {
            s.set_summary(indexed);
            let filter = "eth.type == 0x0600 && _ws.malformed";
            assert!(s.set_filter(filter).contains("\"ok\":true"));
            assert_eq!(s.scan(0, s.frames()), [13]);
        }
        let result = problems(&mut s, "eth.type == 0x0600");
        assert!(result.contains("\"filter\":\"_ws.malformed\",\"count\":1}"));
    }

    #[test]
    fn ipv6_udp_length_errors_match_in_the_index_and_full_scan() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/synthetic/edge_seed100.pcap");
        let bytes = std::fs::read(path).unwrap();
        let mut s = Session::from_bytes(&bytes).unwrap();
        // Six invalid lengths and the zero-length IPv6 control in frame 91.
        let scope = "frame.number in {79, 83, 85, 87, 89, 91, 99}";
        let filter = format!("{scope} && _ws.malformed");
        for indexed in [true, false] {
            s.set_summary(indexed);
            assert!(s.set_filter(&filter).contains("\"ok\":true"));
            assert_eq!(s.scan(0, s.frames()), [78, 82, 84, 86, 88, 98]);
        }
        let result = problems(&mut s, scope);
        assert!(result.contains("\"filter\":\"_ws.malformed\",\"count\":6}"));
    }

    #[test]
    fn sack_option_boundary_matches_in_the_index_and_full_scan() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/synthetic/edge_seed100.pcap");
        let bytes = std::fs::read(path).unwrap();
        let mut s = Session::from_bytes(&bytes).unwrap();
        let scope = "frame.number >= 676 && frame.number <= 682";
        for indexed in [true, false] {
            s.set_summary(indexed);
            let filter = format!("{scope} && _ws.short");
            assert!(s.set_filter(&filter).contains("\"ok\":true"));
            assert_eq!(s.scan(0, s.frames()), [675, 676, 677, 678]);
            let filter = format!("{scope} && _ws.malformed");
            assert!(s.set_filter(&filter).contains("\"ok\":true"));
            assert_eq!(s.scan(0, s.frames()), [679, 680, 681]);
        }
        let result = problems(&mut s, scope);
        assert!(result.contains("\"filter\":\"_ws.short\",\"count\":4}"));
        assert!(result.contains("\"filter\":\"_ws.malformed\",\"count\":3}"));
    }

    #[test]
    fn short_icmp_quotes_match_in_the_index_and_full_scan() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/synthetic/edge_seed100.pcap");
        let bytes = std::fs::read(path).unwrap();
        let mut s = Session::from_bytes(&bytes).unwrap();
        let scope = "(frame.number >= 918 && frame.number <= 945) || \
                     (frame.number >= 994 && frame.number <= 1041)";
        let filter = format!("({scope}) && _ws.short");
        let cuts: Vec<u32> = (917..945).chain(993..1041).collect();
        for indexed in [true, false] {
            s.set_summary(indexed);
            assert!(s.set_filter(&filter).contains("\"ok\":true"));
            assert_eq!(s.scan(0, s.frames()), cuts);
        }
        let result = problems(&mut s, scope);
        assert!(result.contains("\"filter\":\"_ws.short\",\"count\":76}"));
    }

    #[test]
    fn icmp_lengths_past_the_end_match_in_the_index_and_full_scan() {
        // Raw IPv4: an error with 140 bytes behind its header, by the length of the quote (in words).
        let mut file = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        file.extend([0xff, 0xff, 0, 0, 228, 0, 0, 0]);
        let lengths = [0, 35, 36, 255];
        // The UDP header in the quote, whose length can be bad itself (#869).
        let frames = [3, 5, 11, 12, 8]
            .iter()
            .flat_map(|k| lengths.map(|l| (*k, l, 72)))
            .chain([(3, 0, 7), (3, 0, 8), (8, 0, 7), (3, 0, 200)]);
        for (kind, length, udp) in frames {
            let mut packet = vec![0x45, 0, 0, 168, 0, 1, 0, 0, 64, 1, 0, 0, 192, 0, 2, 1];
            packet.extend([192, 0, 2, 2, kind, 0, 0, 0, 0, length, 0, 0]);
            packet.extend([0x45, 0, 0, 92, 0, 1, 0, 0, 1, 17, 0, 0, 192, 0, 2, 2]);
            packet.extend([192, 0, 2, 1, 0xef, 0x32, 0xea, 0x60, 0, udp]);
            packet.resize(168, 0);
            file.extend([1, 0, 0, 0, 0, 0, 0, 0, 168, 0, 0, 0, 168, 0, 0, 0]);
            file.extend(packet);
        }
        let mut s = Session::from_bytes(&file).unwrap();
        for indexed in [true, false] {
            s.set_summary(indexed);
            assert!(s.set_filter("_ws.malformed").contains("\"ok\":true"));
            assert_eq!(s.scan(0, s.frames()), [2, 3, 6, 7, 10, 11, 14, 15, 20]);
            assert!(s.set_filter("!_ws.malformed").contains("\"ok\":true"));
            assert_eq!(s.scan(0, s.frames()).len(), 15);
        }
        assert!(problems(&mut s, "").contains("\"filter\":\"_ws.malformed\",\"count\":9}"));
    }

    #[test]
    fn radiotap_exceptions_match_in_the_index_and_full_scan() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/synthetic/radiotap.pcap");
        let bytes = std::fs::read(path).unwrap();
        let mut s = Session::from_bytes(&bytes).unwrap();
        let cuts: Vec<u32> = (14..47).collect();
        for indexed in [true, false] {
            s.set_summary(indexed);
            assert!(s.set_filter("_ws.malformed").contains("\"ok\":true"));
            // Zero-based indices for the beacon and four invalid Radiotap lengths.
            assert_eq!(s.scan(0, s.frames()), [11, 47, 48, 49, 50]);
            assert!(s.set_filter("_ws.short").contains("\"ok\":true"));
            assert_eq!(s.scan(0, s.frames()), cuts);
        }
        let result = problems(&mut s, "");
        assert!(result.contains("\"filter\":\"_ws.malformed\",\"count\":5}"));
        assert!(result.contains("\"filter\":\"_ws.short\",\"count\":33}"));
    }

    #[test]
    fn cooked_llc_exceptions_match_in_the_index_and_full_scan() {
        use std::path::Path;

        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/synthetic");
        for (name, frames) in [("sll.pcap", 29), ("sll2.pcap", 33)] {
            let bytes = std::fs::read(root.join(name)).unwrap();
            let mut s = Session::from_bytes(&bytes).unwrap();
            assert_eq!(s.frames(), frames);
            // Frame 10 lacks LLC on the wire. From frame 13 the snapshot cuts an IP packet.
            let cuts: Vec<u32> = (12..frames).collect();
            for indexed in [true, false] {
                s.set_summary(indexed);
                assert!(s.set_filter("_ws.malformed").contains("\"ok\":true"));
                assert_eq!(s.scan(0, frames), [9], "{name}");
                assert!(s.set_filter("_ws.short").contains("\"ok\":true"));
                assert_eq!(s.scan(0, frames), cuts, "{name}");
            }
            assert!(problems(&mut s, "").contains("\"filter\":\"_ws.malformed\",\"count\":1}"));
        }
    }

    #[test]
    fn bogus_ipv6_versions_match_in_the_index_and_full_scan() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/synthetic/rawip_229.pcap");
        let bytes = std::fs::read(path).unwrap();
        let mut s = Session::from_bytes(&bytes).unwrap();
        for indexed in [true, false] {
            s.set_summary(indexed);
            assert!(s.set_filter("_ws.malformed").contains("\"ok\":true"));
            assert_eq!(s.scan(0, s.frames()), [3, 4, 5, 6]);
            assert_eq!(shown(&mut s, "_ws.short"), 0);
        }
        assert!(problems(&mut s, "").contains("\"filter\":\"_ws.malformed\",\"count\":4}"));
    }

    #[test]
    fn counts_equal_the_frames_each_filter_shows() {
        for name in [
            "retransmission.pcap",
            "teardown.pcap",
            "bad.pcap",
            "nxdomain.pcap",
        ] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../web/examples")
                .join(name);
            let bytes = std::fs::read(path).unwrap_or_default();
            let mut s = Session::from_bytes(&bytes).unwrap_or_else(|_| unreachable!());
            for page in ["", "tcp"] {
                let got = problems(&mut s, page);
                assert!(
                    got.starts_with("{\"ok\":true,\"kind\":\"problems\""),
                    "{got}"
                );
                for g in GROUPS {
                    let filter = if page.is_empty() {
                        g.filter.to_owned()
                    } else {
                        format!("({page}) && ({})", g.filter)
                    };
                    let want = shown(&mut s, &filter);
                    let needle = format!("\"filter\":\"{}\",\"count\":{want}}}", g.filter);
                    assert!(
                        got.contains(&needle),
                        "{name} {filter}: want {want} in {got}"
                    );
                }
            }
        }
    }

    /// The browser shows the frames the CLI prints for the same filter (issue #726: the CLI
    /// used to skip the conversation table when only `-e frame.number` was asked for). The
    /// rows are what tshark 4.6.4 prints for this file: frame 50, with half the length of a
    /// message captured, included (#659).
    #[test]
    fn exceptions_agree_with_the_cli_on_dns_over_tcp() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/synthetic/dns_tcp_retrans.pcap");
        let bytes = std::fs::read(path).unwrap_or_default();
        let mut s = Session::from_bytes(&bytes).unwrap_or_else(|_| unreachable!());
        for (filter, want) in [
            ("_ws.short", vec![41, 43, 45, 47, 49, 50, 52]),
            ("_ws.malformed", vec![37]),
        ] {
            assert!(s.set_filter(filter).starts_with("{\"ok\":true"));
            assert_eq!(s.scan(0, s.frames()), want, "{filter}");
        }
    }
}
