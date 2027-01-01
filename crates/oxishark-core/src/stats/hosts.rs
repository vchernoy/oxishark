//! `-z hosts`: addresses with the names that DNS records in the capture gave them. The CLI also
//! keeps names from hosts files in the same map; the browser learns only from the capture.

use crate::dissect::{Compat, Fields};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::hash::BuildHasher;
use std::net::IpAddr;

/// The fields of a resource record that [`dns_answer_names`] reads.
pub const DNS_NAME_FIELDS: [&str; 5] = [
    "dns.resp.name",
    "dns.resp.class",
    "dns.a",
    "dns.aaaa",
    "dns.ptr.domain_name",
];

/// The addresses that the resource records of a dissected frame name, in wire order: `A` and `AAAA`
/// records and, since 4.2, `PTR` records of a whole address. As with tshark the records of every DNS
/// message count, on any transport and port, in a query as in a response.
#[must_use]
pub fn dns_answer_names(fields: &Fields) -> Vec<(IpAddr, String)> {
    let compat = fields.compat();
    let mut out = Vec::new();
    let (mut owner, mut internet) = ("", false);
    // The fields are in wire order: the owner and the class of a record stand before its data.
    for (name, value) in &fields.0 {
        let (addr, host) = match *name {
            "dns.resp.name" => {
                (owner, internet) = (value.as_str(), false);
                continue;
            }
            "dns.resp.class" => {
                // (the top bit is the cache-flush flag of mDNS)
                internet = matches!(value.as_str(), "0x0001" | "0x8001");
                continue;
            }
            "dns.a" | "dns.aaaa" => (value.parse().ok(), owner),
            "dns.ptr.domain_name" if compat != Compat::V40 => {
                (reverse_address(owner), value.as_str())
            }
            _ => continue,
        };
        if let Some(addr) = addr.filter(|_| internet) {
            out.push((addr, held(host, compat).to_owned()));
        }
    }
    out
}

/// What tshark keeps of a name: 63 bytes before 4.6, whole since.
fn held(name: &str, compat: Compat) -> &str {
    const KEPT: usize = 63;
    if matches!(compat, Compat::V46 | Compat::V46Early) || name.len() <= KEPT {
        return name;
    }
    let end = (0..=KEPT).rev().find(|end| name.is_char_boundary(*end));
    name.get(..end.unwrap_or_default()).unwrap_or_default()
}

/// The address that a name below `in-addr.arpa` or `ip6.arpa` spells out in full.
fn reverse_address(name: &str) -> Option<IpAddr> {
    let name = name.to_ascii_lowercase();
    if let Some(rest) = name.strip_suffix(".in-addr.arpa") {
        let mut labels: Vec<&str> = rest.split('.').collect();
        labels.reverse();
        // (the parser takes four decimal numbers up to 255 without leading zeros)
        return labels.join(".").parse().ok().map(IpAddr::V4);
    }
    let labels: Vec<&str> = name.strip_suffix(".ip6.arpa")?.split('.').collect();
    if labels.len() != 32 || labels.iter().any(|label| label.len() != 1) {
        return None;
    }
    let digits: String = labels.into_iter().rev().collect();
    let value = u128::from_str_radix(&digits, 16).ok()?;
    Some(IpAddr::V6(value.into()))
}

/// Records the names of a frame's DNS records in `names`, the later name of an address winning.
/// False (and nothing more recorded) once `names` holds `limit` addresses and a new one comes.
pub fn learn_dns_names<S: BuildHasher>(
    names: &mut HashMap<IpAddr, String, S>,
    fields: &Fields,
    limit: usize,
) -> bool {
    dns_answer_names(fields)
        .into_iter()
        .all(|(addr, owner)| learn_name(names, addr, owner, limit))
}

/// Gives `addr` a name from the capture: false if `names` is full. As with tshark the same name in
/// other letter case leaves the one that is there (resolvers mix the case of their queries).
pub fn learn_name<S: BuildHasher>(
    names: &mut HashMap<IpAddr, String, S>,
    addr: IpAddr,
    name: String,
    limit: usize,
) -> bool {
    let full = names.len() >= limit;
    match names.get_mut(&addr) {
        Some(known) if known.eq_ignore_ascii_case(&name) => {}
        Some(known) => *known = name,
        None if full => return false,
        None => {
            names.insert(addr, name);
        }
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

    fn names(rows: &[(&'static str, &str)], compat: Compat) -> Vec<String> {
        let mut fields = Fields::default();
        fields.1 = compat;
        for (name, value) in rows {
            fields.0.push((name, (*value).to_owned()));
        }
        let text = |(ip, name): (IpAddr, String)| format!("{ip} {name}");
        dns_answer_names(&fields).into_iter().map(text).collect()
    }

    /// The names of an address, of a reverse zone and of nothing (#1486).
    #[test]
    fn records_that_name_an_address() {
        let a = [
            ("dns.resp.name", "a.test"),
            ("dns.resp.class", "0x0001"),
            ("dns.a", "192.0.2.1"),
            ("dns.resp.name", "b.test"),
            ("dns.resp.class", "0x0003"),
            ("dns.aaaa", "2001:db8::1"),
            ("dns.resp.name", "c.test"),
            ("dns.resp.class", "0x8001"),
            ("dns.aaaa", "2001:db8::2"),
        ];
        for compat in [Compat::V40, Compat::V42, Compat::V46] {
            assert_eq!(
                names(&a, compat),
                ["192.0.2.1 a.test", "2001:db8::2 c.test"]
            );
        }
        let ptr = |owner| {
            [
                ("dns.resp.name", owner),
                ("dns.resp.class", "0x0001"),
                ("dns.ptr.domain_name", "p.test"),
            ]
        };
        let owner = "1.2.0.192.IN-ADDR.arpa";
        assert_eq!(names(&ptr(owner), Compat::V42), ["192.0.2.1 p.test"]);
        assert_eq!(names(&ptr(owner), Compat::V40), [""; 0]);
        let six = format!("1.{}8.b.d.0.1.0.0.2.ip6.arpa", "0.".repeat(23));
        assert_eq!(names(&ptr(&six), Compat::V46), ["2001:db8::1 p.test"]);
        for other in [
            "2.0.192.in-addr.arpa",
            "9.1.2.0.192.in-addr.arpa",
            "01.2.0.192.in-addr.arpa",
            "256.2.0.192.in-addr.arpa",
            "1.0/25.2.0.192.in-addr.arpa",
            "1.0.0.ip6.arpa",
            "1.2.0.192.test",
        ] {
            assert_eq!(names(&ptr(other), Compat::V46), [""; 0], "{other}");
        }
    }

    /// The last name wins, unless only its letter case is new; a full table takes no new address.
    #[test]
    fn learning_keeps_the_first_spelling() {
        let mut known: HashMap<IpAddr, String> = HashMap::new();
        let (one, two) = (IpAddr::from([192, 0, 2, 1]), IpAddr::from([192, 0, 2, 2]));
        for (name, kept) in [
            ("a.test", "a.test"),
            ("A.TEST", "a.test"),
            ("b.test", "b.test"),
        ] {
            assert!(learn_name(&mut known, one, name.to_owned(), 1));
            assert_eq!(known.get(&one).map(String::as_str), Some(kept));
        }
        assert!(!learn_name(&mut known, two, "c.test".to_owned(), 1));
        assert_eq!(known.len(), 1);
    }

    /// Before 4.6 a name has room for 63 bytes.
    #[test]
    fn long_names_by_release() {
        let long = format!("{}.{}", "x".repeat(60), "é".repeat(30));
        let rows = [
            ("dns.resp.name", long.as_str()),
            ("dns.resp.class", "0x0001"),
            ("dns.a", "192.0.2.1"),
        ];
        assert_eq!(names(&rows, Compat::V46), [format!("192.0.2.1 {long}")]);
        let kept = format!("192.0.2.1 {}.é", "x".repeat(60));
        assert_eq!(names(&rows, Compat::V44), [kept]);
    }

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
