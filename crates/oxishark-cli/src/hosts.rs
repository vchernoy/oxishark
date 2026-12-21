//! Explicit hosts files or captured DNS records. No resolver, system configuration or network access.
use std::collections::HashMap;
use std::io::{self, BufRead};
use std::net::IpAddr;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Hosts {
    names: HashMap<IpAddr, String>,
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
    }

    pub(crate) fn report(&self, path: &str) -> String {
        use std::fmt::Write as _;
        let (v4, v6) = self.families.unwrap_or_default();
        let mut out = format!("# TShark hosts output\n#\n# Host data gathered from {path}\n\n");
        let mut rows: Vec<_> = self
            .names
            .iter()
            .filter(|(ip, _)| if ip.is_ipv4() { v4 } else { v6 })
            .collect();
        rows.sort_unstable_by_key(|(ip, _)| **ip);
        for (ip, name) in rows {
            let _ = writeln!(out, "{ip}\t{name}");
        }
        out
    }

    pub(crate) fn load(&mut self, path: &str) -> io::Result<()> {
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

    pub(crate) fn observe(
        &mut self,
        frame: &oxishark_core::Frame<'_>,
        fields: &oxishark_core::Fields,
        limit: usize,
    ) -> bool {
        for ((_, port), _, data) in oxishark_core::stats::udp_datagrams(frame, fields) {
            if port != 53 {
                continue;
            }
            for (addr, owner) in oxishark_core::dns_addresses(data) {
                if self.names.len() >= limit && !self.names.contains_key(&addr) {
                    return false;
                }
                self.names.insert(addr, owner);
            }
        }
        true
    }

    pub(crate) fn applies(&self, name: &str) -> bool {
        !self.numeric_only
            && !self.names.is_empty()
            && matches!(
                name,
                "ip.host"
                    | "ip.src_host"
                    | "ip.dst_host"
                    | "ipv6.host"
                    | "ipv6.src_host"
                    | "ipv6.dst_host"
            )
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
