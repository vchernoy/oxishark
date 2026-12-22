//! `-z hosts`: addresses with the names that A and AAAA answers in the capture gave them (what
//! `-N d -z hosts` prints). The CLI also keeps names from hosts files in the same map; the browser
//! learns only from the capture.

use crate::capture::Frame;
use crate::dissect::Fields;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::hash::BuildHasher;
use std::net::IpAddr;

/// The address records of the DNS answers (UDP port 53 as source or destination) that frame
/// carries, in the order of the message.
#[must_use]
pub fn dns_answer_names(frame: &Frame<'_>, fields: &Fields) -> Vec<(IpAddr, String)> {
    let mut out = Vec::new();
    for ((_, port), _, data) in super::udp_datagrams(frame, fields) {
        if port == 53 {
            out.extend(crate::dns_addresses(data));
        }
    }
    out
}

/// Records the names of frame's DNS answers in `names`, the later name of an address winning.
/// False (and nothing more recorded) once `names` holds `limit` addresses and a new one comes.
pub fn learn_dns_names<S: BuildHasher>(
    names: &mut HashMap<IpAddr, String, S>,
    frame: &Frame<'_>,
    fields: &Fields,
    limit: usize,
) -> bool {
    for (addr, owner) in dns_answer_names(frame, fields) {
        if names.len() >= limit && !names.contains_key(&addr) {
            return false;
        }
        names.insert(addr, owner);
    }
    true
}

/// The text of `-z hosts`: a header naming `source` (the capture), then one `address<TAB>name`
/// line per known address of the selected families, in address order.
#[must_use]
pub fn hosts_report<S: BuildHasher>(
    source: &str,
    names: &HashMap<IpAddr, String, S>,
    v4: bool,
    v6: bool,
) -> String {
    let mut out = format!("# TShark hosts output\n#\n# Host data gathered from {source}\n\n");
    let mut rows: Vec<_> = names
        .iter()
        .filter(|(ip, _)| if ip.is_ipv4() { v4 } else { v6 })
        .collect();
    rows.sort_unstable_by_key(|(ip, _)| **ip);
    for (ip, name) in rows {
        let _ = writeln!(out, "{ip}\t{name}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_orders_and_selects_families() {
        let mut names = HashMap::new();
        names.insert(
            "10.0.0.2".parse().unwrap_or(IpAddr::from([0; 4])),
            "b".to_owned(),
        );
        names.insert(
            "10.0.0.1".parse().unwrap_or(IpAddr::from([0; 4])),
            "a".to_owned(),
        );
        names.insert(
            "::1".parse().unwrap_or(IpAddr::from([0; 4])),
            "six".to_owned(),
        );
        let head = "# TShark hosts output\n#\n# Host data gathered from x.pcap\n\n";
        assert_eq!(
            hosts_report("x.pcap", &names, true, true),
            format!("{head}10.0.0.1\ta\n10.0.0.2\tb\n::1\tsix\n")
        );
        assert_eq!(
            hosts_report("x.pcap", &names, false, true),
            format!("{head}::1\tsix\n")
        );
    }
}
