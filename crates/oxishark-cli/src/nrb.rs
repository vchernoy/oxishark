//! Resolve encountered addresses at EOF so later DNS answers can label earlier packets.
use crate::args::Options;
use oxishark_core::{Compat, Fields};
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::net::IpAddr;

pub(crate) struct Names {
    ipv4: bool,
    used: BTreeSet<IpAddr>,
}

pub(crate) fn selects_ip(opts: &Options) -> bool {
    opts.fields
        .iter()
        .any(|s| s == "ip" || s.starts_with("ip."))
}

impl Names {
    pub(crate) fn new(opts: &Options, compat: Compat) -> Self {
        Self {
            ipv4: selects_ip(opts)
                || compat == Compat::V40
                || (opts.capture_dns && compat.is_40_or_42()),
            used: BTreeSet::new(),
        }
    }

    pub(crate) fn observe(&mut self, opts: &Options, fields: &Fields, limit: usize) -> bool {
        for &(name, ref value) in &fields.0 {
            if matches!(name, "ipv6.src" | "ipv6.dst")
                || (self.ipv4 && matches!(name, "ip.src" | "ip.dst"))
            {
                // Only captured DNS can introduce new mappings later.
                if !opts.capture_dns && opts.hosts.lookup(value).is_none() {
                    continue;
                }
                if let Ok(ip) = value.parse::<IpAddr>() {
                    if opts.capture_dns && self.used.len() >= limit && !self.used.contains(&ip) {
                        return false;
                    }
                    self.used.insert(ip);
                }
            }
        }
        true
    }

    pub(crate) fn write(
        self,
        out: &mut impl Write,
        le: bool,
        hosts: &crate::hosts::Hosts,
    ) -> io::Result<()> {
        let short = |n: u16| if le { n.to_le_bytes() } else { n.to_be_bytes() };
        let mut records = Vec::new();
        for ip in self.used {
            let Some(host) = hosts.by_address(&ip) else {
                continue;
            };
            let (kind, size) = if ip.is_ipv4() { (1, 4) } else { (2, 16) };
            let length = u16::try_from(host.len() + size + 1)
                .map_err(|_| io::Error::other("pcapng host name too long"))?;
            if host.as_bytes().contains(&0) {
                return Err(io::Error::other("NUL in pcapng host name"));
            }
            if records.len() + usize::from(length) + 24 > 1 << 20 {
                block(out, le, &records)?;
                records.clear();
            }
            records.extend(short(kind));
            records.extend(short(length));
            match ip {
                IpAddr::V4(a) => records.extend(a.octets()),
                IpAddr::V6(a) => records.extend(a.octets()),
            }
            records.extend(host.as_bytes());
            records.resize((records.len() + 1).next_multiple_of(4), 0);
        }
        if !records.is_empty() {
            block(out, le, &records)?;
        }
        Ok(())
    }
}

fn block(out: &mut impl Write, le: bool, records: &[u8]) -> io::Result<()> {
    let word = |n: u32| if le { n.to_le_bytes() } else { n.to_be_bytes() };
    let length = u32::try_from(records.len() + 16)
        .map_err(|_| io::Error::other("oversized name resolution block"))?;
    out.write_all(&word(4))?;
    out.write_all(&word(length))?;
    out.write_all(records)?;
    out.write_all(&[0; 4])?;
    out.write_all(&word(length))
}
