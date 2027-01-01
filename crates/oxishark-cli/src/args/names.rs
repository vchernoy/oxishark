//! `-N` (name resolution) and `-H` (host files), and what they ask of the other options.

use super::{CliError, Options, StatArg, bad, unsupported};
use oxishark_core::Compat;

/// Applies `-N`: the last occurrence replaces earlier ones and `-n`. `N` (external resolvers),
/// `g` (geolocation) and `v` (VLAN names) are accepted and change nothing: no resolver,
/// database or names file is ever read. Returns whether `n` asks for addresses without `d`.
pub(super) fn name_flags(opts: &mut Options, arg: &str) -> Result<bool, CliError> {
    if let Some(c) = arg.chars().find(|c| !"dgmnNtv".contains(*c)) {
        return Err(bad(format!(
            "-N specifies unknown resolving option '{c}'; valid options are:
\t'd' to enable address resolution from captured DNS packets
\t'g' to enable address geolocation information from MaxMind databases
\t'm' to enable MAC address resolution
\t'n' to enable network address resolution
\t'N' to enable using external resolvers (e.g., DNS)
\t    for network address resolution
\t't' to enable transport-layer port number resolution
\t'v' to enable VLAN IDs to names resolution"
        )));
    }
    let network = arg.contains('n');
    opts.mac_names = arg.contains('m');
    opts.services = arg.contains('t');
    opts.capture_dns = arg.contains('d');
    opts.hosts.numeric_only = opts.capture_dns && !network;
    Ok(network && !opts.capture_dns)
}

/// Reads the hosts files and checks what the other options allow. `resolve`: `-N n` without `d`;
/// `named`: `-N` or `-n` says what to resolve.
pub(super) fn load_hosts(
    opts: &mut Options,
    hosts: Vec<&str>,
    (resolve, named): (bool, bool),
    compat: Compat,
) -> Result<(), CliError> {
    // Port names appear in protocol labels and conversation tables. Text summaries keep
    // numeric ports in Info, so -N t changes nothing there.
    if opts.services
        && opts
            .stats
            .iter()
            .any(|s| !matches!(s, StatArg::Table(_) | StatArg::HostList))
    {
        return Err(unsupported(
            "-N t currently supports only conversation, endpoint and host statistics",
        ));
    }
    let report = opts.hosts.requested();
    opts.capture_dns &= report || !opts.hosts.numeric_only;
    if report && !named {
        // tshark reads the names of the capture unless it is told what to resolve (#1486).
        opts.capture_dns = true;
        opts.hosts.numeric_only = true;
    }
    // A list of names alone changes no address of the other output.
    if opts.capture_dns
        && !opts.hosts.numeric_only
        && (!hosts.is_empty()
            || opts.stats.iter().any(|s| !matches!(s, StatArg::HostList))
            || (!report && opts.fields.is_empty())
            || (opts.destination.is_some() && !opts.write_names)
            || opts.decoding.udp_ports.is_some())
    {
        return Err(unsupported(
            "captured DNS requires selected fields or -z hosts without -H, -d or other statistics. Writing requires -W n",
        ));
    }
    opts.capture_names = (resolve || opts.capture_dns)
        && hosts.is_empty()
        && !opts.fields.is_empty()
        && opts.stats.is_empty()
        && opts.destination.is_none();
    if resolve
        && !opts.capture_names
        && (hosts.is_empty()
            || (opts.fields.is_empty() && opts.stats.is_empty())
            || opts
                .stats
                .iter()
                .any(|stat| !matches!(stat, StatArg::Table(_) | StatArg::HostList)))
    {
        return Err(unsupported(
            "-N n requires selected fields or -H with hosts or conversation/endpoint tables",
        ));
    }
    if !resolve && !opts.capture_dns && report {
        opts.hosts.numeric_only = true;
    }
    for path in hosts {
        opts.hosts
            .load(path, compat)
            .map_err(|_| bad(format!("Can't read host entries from \"{path}\"")))?;
    }
    if (!resolve && !report) || crate::reports::family(compat) == "4.2" {
        opts.hosts.clear_names();
    }
    Ok(())
}
