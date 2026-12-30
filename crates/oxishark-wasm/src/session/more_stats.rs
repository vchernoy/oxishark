//! The "More statistics" tab: the CLI's other `-z` statistics (`dns,tree`, `icmp,srt`,
//! `icmpv6,srt`, `hosts` and the IPv4/IPv6 trees of `plen`, `ptype`, `ip_hosts`, `ip_srcdst`,
//! `dests`, `ip_ttl`), counted by the same core code as the CLI, so the text the page shows is
//! the text `oxishark -r <capture> -q -z <statistic>[,<filter>]` prints.
//!
//! [`More`] is one such statistic inside a pass of `stats_run`: it parses the spec, counts each
//! frame and renders the CLI text at the end.

use crate::push_json_str;
use oxishark_core::Frame;
use oxishark_core::dissect::{Compat, Fields};
use oxishark_core::lengths::{DnsTree, Lengths, Types};
use oxishark_core::stats::IcmpSrt;
use std::cell::RefCell;
use std::collections::HashMap;
use std::net::IpAddr;

/// The statistics of the tab: the spec the page sends (the `-z` argument without a filter) and
/// whether a display filter restricts it (`ptype,tree` and `hosts` take none).
pub(super) const SPECS: &[(&str, bool)] = &[
    ("dns,tree", true),
    ("icmp,srt", true),
    ("icmpv6,srt", true),
    ("hosts", false),
    ("plen,tree", true),
    ("ptype,tree", false),
    ("ipv6_ptype,tree", false),
    ("ip_hosts,tree", true),
    ("ipv6_hosts,tree", true),
    ("ip_srcdst,tree", true),
    ("ipv6_srcdst,tree", true),
    ("dests,tree", true),
    ("ipv6_dests,tree", true),
    ("ip_ttl,tree", true),
    ("ipv6_hop,tree", true),
];

enum Kind {
    // `render` sorts the timings in place, and the result is read through `&self`.
    Icmp(RefCell<IcmpSrt>),
    Types(Box<Types>),
    Dns(Box<DnsTree>),
    Lengths(Box<Lengths>),
    /// Names of DNS answers and the capture's name for the header.
    Hosts(HashMap<IpAddr, String>, String),
}

/// One statistic of the tab being counted.
pub(super) struct More {
    name: &'static str,
    kind: Kind,
    /// Whether the pass's display filter restricts the counted frames.
    filtered: bool,
    limit: usize,
}

impl More {
    /// The statistic of `spec` (`hosts;<capture name>` for `hosts`), or `None` when `spec` is
    /// not one of [`SPECS`]. `filter` is the display filter text (empty for none).
    pub(super) fn parse(spec: &str, filter: &str) -> Option<Self> {
        let (spec, source) = spec.split_once(';').unwrap_or((spec, ""));
        let &(name, takes_filter) = SPECS.iter().find(|(s, _)| *s == spec)?;
        let filtered = takes_filter && !filter.is_empty();
        let text = filtered.then(|| filter.to_owned());
        let kind = match name {
            "dns,tree" => Kind::Dns(Box::default()),
            "icmp,srt" => Kind::Icmp(RefCell::new(IcmpSrt::new(text))),
            "icmpv6,srt" => Kind::Icmp(RefCell::new(IcmpSrt::ipv6(text))),
            "hosts" => Kind::Hosts(HashMap::new(), source.to_owned()),
            "plen,tree" => Kind::Lengths(Box::default()),
            "ptype,tree" => Kind::Types(Box::new(Types::protocols(false))),
            "ipv6_ptype,tree" => Kind::Types(Box::new(Types::protocols(true))),
            "ip_hosts,tree" => Kind::Types(Box::new(Types::hosts())),
            "ipv6_hosts,tree" => Kind::Types(Box::new(Types::ipv6_hosts())),
            "ip_srcdst,tree" => Kind::Types(Box::new(Types::source_destination(false))),
            "ipv6_srcdst,tree" => Kind::Types(Box::new(Types::source_destination(true))),
            "dests,tree" => Kind::Types(Box::new(Types::destination_ports(false))),
            "ipv6_dests,tree" => Kind::Types(Box::new(Types::destination_ports(true))),
            "ip_ttl,tree" => Kind::Types(Box::new(Types::hop_limits(false))),
            _ => Kind::Types(Box::new(Types::hop_limits(true))),
        };
        Some(Self {
            name,
            kind,
            filtered,
            limit: oxishark_core::Limits::default().max_flows,
        })
    }

    /// Counts frame `fr` with its fields; `own`: the same with the time in the file, `pass`:
    /// whether it matches the display filter. An error stops the pass.
    pub(super) fn count(
        &mut self,
        (own, fr): (&Frame<'_>, &Frame<'_>),
        fields: &Fields,
        pass: bool,
    ) -> Result<(), String> {
        let pass = pass || !self.filtered;
        match &mut self.kind {
            Kind::Icmp(s) => {
                // (a response time is the difference of the times in the file)
                if !s.get_mut().add_filtered(own, fields, self.limit, pass) {
                    return Err("too many unanswered ICMP echo requests".to_owned());
                }
            }
            Kind::Types(t) => t.add_filtered(fr, fields, pass),
            Kind::Dns(t) => t.add(fr, fields, pass),
            Kind::Lengths(t) => t.add(fr, !fields.io_tap_skipped() && pass),
            Kind::Hosts(names, _) => {
                if !oxishark_core::stats::learn_dns_names(names, fr, fields, self.limit) {
                    return Err("too many DNS address mappings".to_owned());
                }
            }
        }
        Ok(())
    }

    /// The text the CLI prints for this statistic, or why it cannot be shown.
    pub(super) fn text(&self) -> Result<String, String> {
        let compat = Compat::default();
        Ok(match &self.kind {
            Kind::Icmp(s) => s.borrow_mut().render(),
            Kind::Types(t) => t.render(compat),
            Kind::Dns(t) => t.render(compat).ok_or_else(|| {
                "dns,tree supports only single plain UDP IN A or AAAA queries".to_owned()
            })?,
            Kind::Lengths(t) => t.render(),
            Kind::Hosts(names, source) => {
                oxishark_core::stats::hosts_report(source, names, true, true)
            }
        })
    }

    /// `"kind":"text","stat":..,"filtered":..,"text":..` for the page, or the error's text.
    pub(super) fn push_result(&self, out: &mut String) -> Result<(), String> {
        let text = self.text()?;
        out.push_str("\"kind\":\"text\",\"stat\":");
        push_json_str(out, self.name);
        out.push_str(if self.filtered {
            ",\"filtered\":true,\"text\":"
        } else {
            ",\"filtered\":false,\"text\":"
        });
        push_json_str(out, &text);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::Session;
    use super::SPECS;

    /// Runs a pass in memory mode to the end and returns `stats_result`.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn run(s: &mut Session, spec: &str, filter: &str) -> String {
        assert!(s.stats_begin(spec, filter).starts_with("{\"ok\":true"));
        while s.stats_progress()[2] as u8 == 0 {
            assert!(s.stats_step(5) > 0);
        }
        s.stats_result()
    }

    fn session(name: &str) -> Session {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../web/examples")
            .join(name);
        let bytes = std::fs::read(path).unwrap_or_default();
        Session::from_bytes(&bytes).unwrap_or_else(|_| unreachable!())
    }

    #[test]
    fn every_statistic_renders_the_cli_text() {
        let mut s = session("varied.pcap");
        for (spec, _) in SPECS {
            let got = run(&mut s, spec, "");
            if *spec == "dns,tree" {
                // The CLI refuses this capture's queries (TXT and SRV ones) the same way.
                assert!(got.contains("single plain UDP"), "{got}");
                continue;
            }
            assert!(
                got.starts_with("{\"ok\":true,\"kind\":\"text\""),
                "{spec}: {got}"
            );
            assert!(got.contains(&format!("\"stat\":\"{spec}\"")), "{got}");
        }
        let plen = run(&mut s, "plen,tree", "");
        assert!(plen.contains("Packet Lengths     531 "), "{plen}");
        let icmp = run(&mut s, "icmp,srt", "");
        assert!(icmp.contains("20        20        0"), "{icmp}");
    }

    #[test]
    fn filters_apply_where_the_cli_takes_them() {
        let mut s = session("varied.pcap");
        let all = run(&mut s, "ip_hosts,tree", "");
        let tcp = run(&mut s, "ip_hosts,tree", "tcp");
        assert_ne!(all, tcp);
        assert!(tcp.contains("\"filtered\":true"));
        let icmp = run(&mut s, "icmp,srt", "icmp.type == 0");
        assert!(icmp.contains("Filter: icmp.type == 0"), "{icmp}");
        // `ptype,tree` takes no filter: the page's filter does not change it.
        let ptype = run(&mut s, "ptype,tree", "tcp");
        assert_eq!(ptype, run(&mut s, "ptype,tree", ""));
        assert!(ptype.contains("\"filtered\":false"));
    }

    #[test]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn spooled_equals_memory() {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/examples/varied.pcap"),
        )
        .unwrap_or_default();
        let mut whole = session("varied.pcap");
        let mut spooled = Session::spooled();
        assert!(spooled.push(&bytes).is_ok());
        let mut stream = spooled.take_spool();
        assert!(spooled.finish().is_ok());
        stream.extend(spooled.take_spool());
        for (spec, filter) in [
            ("plen,tree", "frame.len > 60"),
            ("ip_srcdst,tree", "tcp"),
            ("icmp,srt", "icmp"),
            ("dests,tree", ""),
        ] {
            let want = run(&mut whole, spec, filter);
            assert!(want.starts_with("{\"ok\":true"), "{want}");
            assert!(
                spooled
                    .stats_begin(spec, filter)
                    .starts_with("{\"ok\":true")
            );
            while spooled.stats_progress()[2] as u8 == 0 {
                if spooled.stats_skip(50) > 0 {
                    continue;
                }
                let plan = spooled.stats_plan(4000, 30);
                let (off, n) = (plan[0] as usize, plan[1] as usize);
                let piece = stream.get(off..off + n).unwrap_or_default();
                assert!(spooled.stats_step_bytes(piece, plan[0]) >= 1);
            }
            assert_eq!(spooled.stats_result(), want, "{spec} spooled");
        }
    }

    #[test]
    fn hosts_names_the_capture_and_learns_from_answers() {
        let mut s = session("nxdomain.pcap");
        let got = run(&mut s, "hosts;nxdomain.pcap", "");
        assert!(
            got.contains("gathered from nxdomain.pcap\\n\\n93.184.216.34\\twww.example.com\\n"),
            "{got}"
        );
    }
}
