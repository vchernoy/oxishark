//! Explicit hosts files or captured DNS records. No resolver, system configuration or network access.
use oxishark_core::Compat;
use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead};
use std::net::IpAddr;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Hosts {
    names: HashMap<IpAddr, String>,
    /// Addresses of hosts files: since 4.4 no DNS record renames them.
    fixed: HashSet<IpAddr>,
    families: Option<(bool, bool)>,
    pub(crate) numeric_only: bool,
}

impl Hosts {
    // Repeated -z hosts reports all use the last address-family selection.
    pub(crate) fn select(&mut self, arg: &str) -> bool {
        let mut both = (arg == "hosts", arg == "hosts");
        for family in arg.split(',').skip(1) {
            match family {
                "ip" | "ipv4" => both.0 = true,
                "ipv6" => both.1 = true,
                _ => return false,
            }
        }
        self.families = Some(both);
        true
    }

    pub(crate) fn requested(&self) -> bool {
        self.families.is_some()
    }

    pub(crate) fn clear_names(&mut self) {
        self.names = HashMap::new();
        self.fixed = HashSet::new();
    }

    pub(crate) fn report(&self, path: &str) -> String {
        let (v4, v6) = self.families.unwrap_or_default();
        oxishark_core::stats::hosts_report(path, &self.names, v4, v6)
    }

    pub(crate) fn load(&mut self, path: &str, compat: Compat) -> io::Result<()> {
        let file = std::fs::File::open(path)?;
        for line in io::BufReader::new(file).lines() {
            let line = line?;
            let mut parts = line
                .split_once('#')
                .map_or(line.as_str(), |(s, _)| s)
                .split_ascii_whitespace();
            if let (Some(addr), Some(name)) = (
                parts.next().and_then(|s| s.parse::<IpAddr>().ok()),
                parts.next(),
            ) {
                self.names.insert(addr, name.to_owned());
                if compat != Compat::V40 {
                    self.fixed.insert(addr);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn learn(&mut self, addr: IpAddr, name: &str, limit: usize) -> bool {
        if self.names.len() >= limit && !self.names.contains_key(&addr) {
            return false;
        }
        self.names.insert(addr, name.to_owned());
        true
    }

    pub(crate) fn observe(&mut self, fields: &oxishark_core::Fields, limit: usize) -> bool {
        oxishark_core::stats::dns_answer_names(fields)
            .into_iter()
            .filter(|(addr, _)| !self.fixed.contains(addr))
            .all(|(addr, name)| {
                oxishark_core::stats::learn_name(&mut self.names, addr, name, limit)
            })
    }

    /// The fields that show a name instead of an address, whenever one was learned (the names come
    /// from the capture while it is read, so this does not depend on what is known now).
    pub(crate) fn is_name_field(name: &str) -> bool {
        matches!(
            name,
            "ip.host"
                | "ip.src_host"
                | "ip.dst_host"
                | "ipv6.host"
                | "ipv6.src_host"
                | "ipv6.dst_host"
        )
    }

    pub(crate) fn applies(&self, name: &str) -> bool {
        !self.numeric_only && !self.names.is_empty() && Self::is_name_field(name)
    }

    pub(crate) fn lookup(&self, text: &str) -> Option<&str> {
        if self.numeric_only || self.names.is_empty() {
            return None;
        }
        self.by_address(&text.parse::<IpAddr>().ok()?)
    }

    pub(crate) fn by_address(&self, addr: &IpAddr) -> Option<&str> {
        self.names.get(addr).map(String::as_str)
    }
}
