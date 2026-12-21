//! Explicit hosts files or captured DNS records. No resolver, system configuration or network access.
use std::collections::HashMap;
use std::io::{self, BufRead};
use std::net::IpAddr;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Hosts {
    names: HashMap<IpAddr, String>,
}

impl Hosts {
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
        !self.names.is_empty()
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
        if self.names.is_empty() {
            return None;
        }
        self.names
            .get(&text.parse::<IpAddr>().ok()?)
            .map(String::as_str)
    }
}
