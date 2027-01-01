//! `-z` statistics, and what the run needs to know about them.

use super::{CliError, Options, bad, follow, unsupported};
use oxishark_core::Compat;

/// One `-z` statistic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StatArg {
    /// ICMP echo statistics with optional filter and IPv6 selection.
    Icmp(Option<String>, bool),
    /// `plen,tree`.
    DnsTree(String),
    Lengths(String),
    /// Protocol type tree and its IPv6 selector.
    Types(bool),
    /// `hosts[,ipv4|ipv6]`.
    HostList,
    /// Address tree with a filter and IPv6 selector.
    Hosts(String, bool),
    SourceDestination(String, bool),
    HopLimits(String, bool),
    DestinationPorts(String, bool),
    /// `conv,*` and `endpoints,*`.
    Table(oxishark_core::stats::Spec),
    /// `io,stat,*`.
    Io(oxishark_core::iostat::IoSpec),
    /// `io,phs[,<filter>]`.
    Phs(Option<String>),
}

impl StatArg {
    /// Its filter names a column of the packet list.
    pub(super) fn filters_columns(&self) -> bool {
        let named = crate::columns::in_filter;
        match self {
            Self::Types(_) | Self::HostList => false,
            Self::Icmp(text, _) | Self::Phs(text) => text.as_deref().is_some_and(named),
            Self::DnsTree(text)
            | Self::Lengths(text)
            | Self::Hosts(text, _)
            | Self::SourceDestination(text, _)
            | Self::HopLimits(text, _)
            | Self::DestinationPorts(text, _) => named(text),
            Self::Table(spec) => spec.filter.as_deref().is_some_and(named),
            Self::Io(spec) => spec.columns.iter().any(|text| named(text)),
        }
    }
}

/// `-z`: one statistic (or `follow`).
pub(super) fn stat_option(opts: &mut Options, arg: &str, compat: Compat) -> Result<(), CliError> {
    if let Some(rest) = arg.strip_prefix("follow,udp,") {
        return follow(opts, crate::follow::Proto::Udp, rest);
    }
    if let Some(rest) = arg.strip_prefix("follow,tcp,") {
        return follow(opts, crate::follow::Proto::Tcp, rest);
    }
    let (name, rest) = arg.split_once(',').unwrap_or((arg, ""));
    let (kind, filter) = rest.split_once(',').unwrap_or((rest, ""));
    if name == "hosts" {
        if !opts.hosts.select(arg) {
            return Err(bad(r#"invalid "-z hosts[,ip|ipv4|ipv6]" argument"#));
        }
        opts.stats.push(StatArg::HostList);
        return Ok(());
    }
    if kind == "tree" {
        let tree = match name {
            "ip_hosts" | "ipv6_hosts" => Some(StatArg::Hosts(filter.into(), name == "ipv6_hosts")),
            "dests" | "ipv6_dests" => Some(StatArg::DestinationPorts(
                filter.into(),
                name == "ipv6_dests",
            )),
            "ip_ttl" | "ipv6_hop" => Some(StatArg::HopLimits(filter.into(), name == "ipv6_hop")),
            "ip_srcdst" | "ipv6_srcdst" => Some(StatArg::SourceDestination(
                filter.into(),
                name == "ipv6_srcdst",
            )),
            "ptype" | "ipv6_ptype" if filter.is_empty() => {
                Some(StatArg::Types(name == "ipv6_ptype"))
            }
            "dns" => Some(StatArg::DnsTree(filter.into())),
            "plen" => Some(StatArg::Lengths(filter.into())),
            _ => None,
        };
        if let Some(tree) = tree {
            opts.stats.push(tree);
            return Ok(());
        }
    }
    if matches!(name, "icmp" | "icmpv6") && kind == "srt" {
        let filter = rest.strip_prefix("srt,").map(str::to_string);
        opts.stats.push(StatArg::Icmp(filter, name == "icmpv6"));
        return Ok(());
    }
    if arg == "io,phs" || arg.starts_with("io,phs,") {
        let filter = arg.strip_prefix("io,phs,").map(str::to_string);
        opts.stats.push(StatArg::Phs(filter));
        return Ok(());
    }
    if let Some(io) = oxishark_core::iostat::IoSpec::parse(arg, compat) {
        match io {
            Ok(spec) => opts.stats.push(StatArg::Io(spec)),
            Err(e) => {
                let code =
                    if e == oxishark_core::iostat::SpecError::Interval && compat.is_40_or_42() {
                        10
                    } else {
                        1
                    };
                return Err(CliError {
                    code,
                    message: e.message().to_string(),
                });
            }
        }
        return Ok(());
    }
    let Some(spec) = oxishark_core::stats::Spec::parse(arg) else {
        return Err(unsupported(format!(
            "-z {arg}: only conv,eth|ip|ipv6|tcp|udp, endpoints,eth|ip|ipv6|tcp|udp, io,stat, io,phs, icmp,srt, icmpv6,srt, plen,tree, ptype,tree, ipv6_ptype,tree, ip_hosts,tree, ipv6_hosts,tree, ip_srcdst,tree, ipv6_srcdst,tree, ip_ttl,tree, ipv6_hop,tree, dests,tree, ipv6_dests,tree, dns,tree, hosts, follow,tcp and follow,udp are supported yet"
        )));
    };
    opts.stats.push(StatArg::Table(spec));
    Ok(())
}

impl Options {
    /// Only statistics that read protocol chains (`io,phs`) or the records of DNS (`hosts`): they
    /// follow the IP defragmentation of the frames (#659).
    pub(crate) fn narrow_stats(&self) -> bool {
        !self.stats.is_empty()
            && self.follow.is_none()
            && self
                .stats
                .iter()
                .all(|stat| matches!(stat, StatArg::Phs(_) | StatArg::HostList))
    }

    /// Only conversation and endpoint tables of IPv6 and UDP without filters: the IPv6 fragments
    /// are counted as tshark does, from the frame that completes a datagram (#100).
    pub(crate) fn v6_fragments(&self) -> bool {
        use oxishark_core::stats::Proto;
        self.decoding.defrag.v6 != Some(false)
            && self.follow.is_none()
            && self.format.is_none()
            && self.destination.is_none()
            && self.display_filter.is_none()
            && !self.stats.is_empty()
            && self.stats.iter().all(|stat| {
                matches!(stat, StatArg::Table(t)
                    if t.filter.is_none() && matches!(t.proto, Proto::Udp | Proto::Ipv6))
            })
    }

    pub(crate) fn udp_fragments(&self) -> bool {
        use oxishark_core::stats::Proto;
        if self.decoding.defrag.v4 == Some(false)
            || self.format.is_some()
            || self.destination.is_some()
            || self.display_filter.is_some()
        {
            return false;
        }
        let mut udp = false;
        for stat in &self.stats {
            let StatArg::Table(t) = stat else {
                return false;
            };
            if !matches!(t.proto, Proto::Udp | Proto::Ip) {
                return false;
            }
            // IPv4 taps stay on their original frames, but filters on
            // either table may need the UDP header on completion.
            if let Some(expr) = &t.filter {
                let Some(needs_udp) = header_filter(expr) else {
                    return false;
                };
                udp |= needs_udp;
            }
            udp |= t.proto == Proto::Udp;
        }
        udp
    }
}

// Restrict fragment mode to an explicit subset. The regular display
// filter compiler still validates syntax and field names before execution.
// Some(true) needs the UDP header, Some(false) needs only IP or frame
// fields. None excludes a filter that may require application data.
pub(super) fn header_filter(expr: &str) -> Option<bool> {
    let mut udp = false;
    for word in expr
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '.'))
        .filter(|word| word.starts_with(|c: char| c.is_ascii_alphabetic()))
    {
        match word.split('.').next()? {
            "udp" => udp = true,
            "ip" | "frame" | "and" | "or" | "not" | "in" | "xor" => {}
            _ => return None,
        }
    }
    Some(udp)
}
