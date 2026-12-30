//! The Problems tab: an expert-info style summary. Each group is a display filter (TCP analysis
//! flags, malformed and cut frames, bad ICMP checksums, DNS error codes, HTTP 4xx/5xx); one pass
//! counts the frames that match it, among those that pass the page's display filter, so a group's
//! count is the number of frames its filter shows. A click on a group applies its filter.
//!
//! Severities follow tshark's expert levels (Error, Warning, Note) where `tshark -z expert` reports
//! the condition (observed output); the summaries are the texts it prints. DNS and HTTP errors are
//! not expert items in tshark: their groups are oxishark's own.

use crate::push_json_str;
use oxishark_core::Frame;
use oxishark_core::dissect::Fields;
use oxishark_filter::Filter;
use std::fmt::Write as _;

/// One group: id, label, severity, summary, display filter.
pub(super) struct Group {
    pub(super) id: &'static str,
    pub(super) label: &'static str,
    pub(super) severity: &'static str,
    pub(super) summary: &'static str,
    pub(super) filter: &'static str,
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

/// The groups, most severe first.
pub(super) const GROUPS: &[Group] = &[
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
        "http.response.code >= 500 && http.response.code <= 599",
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
        "dns.flags.rcode != 0 && dns.flags.rcode != 2 && dns.flags.rcode != 3",
    ),
    group(
        "http-4xx",
        "HTTP client errors (4xx)",
        "Note",
        "HTTP response with a 4xx status code",
        "http.response.code >= 400 && http.response.code <= 499",
    ),
];

/// A Problems pass: the compiled filter of every group and its count.
pub(super) struct Problems {
    pub(super) filters: Vec<Filter>,
    counts: Vec<u64>,
}

impl Problems {
    /// Compiles the groups' filters (they are fixed and known to parse).
    pub(super) fn new() -> Result<Self, String> {
        let filters = GROUPS
            .iter()
            .map(|g| {
                super::parse_filter(g.filter).map_err(|e| format!("{}: {}", g.filter, e.message))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            counts: vec![0; filters.len()],
            filters,
        })
    }

    /// Counts frame `fr` (`pass`: it matches the page's display filter).
    pub(super) fn count(&mut self, fr: &Frame<'_>, fields: &Fields, pass: bool) {
        if !pass {
            return;
        }
        for (f, n) in self.filters.iter().zip(self.counts.iter_mut()) {
            if f.matches(fr.number, fields) {
                *n += 1;
            }
        }
    }

    /// `"kind":"problems","groups":[{id,label,severity,summary,filter,count},..]`.
    pub(super) fn push_result(&self, out: &mut String) {
        out.push_str("\"kind\":\"problems\",\"groups\":[");
        for (k, (g, n)) in GROUPS.iter().zip(&self.counts).enumerate() {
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
            let _ = write!(out, ",\"count\":{n}}}");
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
        for (kind, length) in [3, 5, 11, 12, 8]
            .iter()
            .flat_map(|k| lengths.map(|l| (*k, l)))
        {
            let mut packet = vec![0x45, 0, 0, 168, 0, 1, 0, 0, 64, 1, 0, 0, 192, 0, 2, 1];
            packet.extend([192, 0, 2, 2, kind, 0, 0, 0, 0, length, 0, 0]);
            packet.extend([0x45, 0, 0, 92, 0, 1, 0, 0, 1, 17, 0, 0, 192, 0, 2, 2]);
            packet.resize(168, 0);
            file.extend([1, 0, 0, 0, 0, 0, 0, 0, 168, 0, 0, 0, 168, 0, 0, 0]);
            file.extend(packet);
        }
        let mut s = Session::from_bytes(&file).unwrap();
        for indexed in [true, false] {
            s.set_summary(indexed);
            assert!(s.set_filter("_ws.malformed").contains("\"ok\":true"));
            assert_eq!(s.scan(0, s.frames()), [2, 3, 6, 7, 10, 11, 14, 15]);
            assert!(s.set_filter("!_ws.malformed").contains("\"ok\":true"));
            assert_eq!(s.scan(0, s.frames()).len(), 12);
        }
        assert!(problems(&mut s, "").contains("\"filter\":\"_ws.malformed\",\"count\":8}"));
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
