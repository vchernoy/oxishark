//! Name resolution for the page's "Resolve names" View setting (#705): MAC vendor and port
//! names from the tables in `oxishark_core::names` (the CLI's `-N m` and `-N t`), and IP
//! names learned from the DNS answers in the capture (`-N nd`).
//!
//! Unlike the CLI, which labels only the packets after an answer, the page learns every
//! answer of the capture first, in one pass like a statistics pass: [`Session::names_begin`],
//! then [`Session::names_skip`] and [`Session::names_step`] (memory mode) or
//! [`Session::names_plan`] and [`Session::names_step_bytes`] (spooled mode) until
//! [`Session::names_progress`] says it is done. A later answer for the same address replaces
//! the earlier name, as in the CLI.

use super::{Session, from_js, js_num};
use crate::summary::{Need, resolve};
use oxishark_core::dissect::FieldPlan;
use oxishark_core::names::{Transport, mac_name, parse_mac, service_name};
use oxishark_filter::Filter;
use std::collections::HashMap;
use std::net::IpAddr;
use wasm_bindgen::prelude::wasm_bindgen;

/// Most addresses kept from DNS answers.
const MAX_NAMES: usize = 100_000;

/// The names learned from the capture and the pass in progress.
#[derive(Default)]
pub(super) struct Names {
    hosts: HashMap<IpAddr, String>,
    pass: Option<Pass>,
    /// The pass ran to the end.
    complete: bool,
}

pub(super) struct Pass {
    /// Frames that can hold an answer (`udp.srcport == 53`), to skip the rest from the index.
    filter: Filter,
    needed: Vec<Need>,
    known: Vec<&'static str>,
    next: usize,
    total: usize,
}

impl Session {
    /// The index says frame `next` holds no DNS answer.
    fn names_skippable(&self, pass: &Pass) -> bool {
        self.use_summary
            && self.verdict_for(pass.next, &pass.filter, &pass.needed, &pass.known) == Some(false)
    }

    fn learn(&mut self, limit: usize, bytes: Option<(&[u8], u64)>) -> usize {
        let Some(mut pass) = self.names.pass.take() else {
            return 0;
        };
        let mut done = 0;
        while done < limit && pass.next < pass.total {
            if !self.names_skippable(&pass) {
                let fr = match bytes {
                    None => self.store.frame(pass.next),
                    Some((b, base)) => self.store.frame_in(pass.next, b, base),
                };
                let Some(fr) = fr else { break };
                let fields =
                    self.store
                        .dissect_record(&FieldPlan::all_but_unread([]), pass.next, &fr, true);
                for ((_, port), _, data) in oxishark_core::stats::udp_datagrams(&fr, &fields) {
                    if port != 53 {
                        continue;
                    }
                    for (addr, owner) in oxishark_core::dns_addresses(data) {
                        if self.names.hosts.len() < MAX_NAMES
                            || self.names.hosts.contains_key(&addr)
                        {
                            self.names.hosts.insert(addr, owner);
                        }
                    }
                }
            }
            pass.next += 1;
            done += 1;
        }
        if pass.next >= pass.total {
            self.names.complete = true;
        } else {
            self.names.pass = Some(pass);
        }
        done
    }
}

#[wasm_bindgen]
impl Session {
    /// Starts learning IP names from the capture's DNS answers (again from the start when a
    /// pass is under way); returns the number of frames. A finished pass is kept: then this
    /// returns 0 and there is nothing to do.
    pub fn names_begin(&mut self) -> u32 {
        if self.names.complete {
            return 0;
        }
        let Ok(filter) = crate::session::parse_filter("udp.srcport == 53") else {
            return 0;
        };
        let (needed, known) = resolve(&filter.field_names());
        let total = self.store.len();
        self.names.hosts.clear();
        self.names.pass = Some(Pass {
            filter,
            needed,
            known,
            next: 0,
            total,
        });
        u32::try_from(total).unwrap_or(u32::MAX)
    }

    /// Drops the pass in progress (the names learned so far stay).
    pub fn names_cancel(&mut self) {
        self.names.pass = None;
    }

    /// Memory mode: looks at up to `budget` frames; returns how many.
    pub fn names_step(&mut self, budget: u32) -> u32 {
        u32::try_from(self.learn(budget as usize, None)).unwrap_or(u32::MAX)
    }

    /// Passes over up to `budget` consecutive frames that the index shows hold no DNS answer,
    /// before a spool read is planned. Returns how many.
    pub fn names_skip(&mut self, budget: u32) -> u32 {
        let Some(mut pass) = self.names.pass.take() else {
            return 0;
        };
        let mut skipped = 0;
        while skipped < budget && pass.next < pass.total && self.names_skippable(&pass) {
            pass.next += 1;
            skipped += 1;
        }
        if pass.next >= pass.total {
            self.names.complete = true;
        } else {
            self.names.pass = Some(pass);
        }
        skipped
    }

    /// Spooled mode: `[offset, bytes, n]`, the next frames of the pass that fit `max_bytes` of
    /// the spooled stream (one at least), at most `max_frames`; `[0, 0, 0]` when none are left.
    #[must_use]
    pub fn names_plan(&self, max_bytes: u32, max_frames: u32) -> Vec<f64> {
        let Some(pass) = self.names.pass.as_ref() else {
            return vec![0.0, 0.0, 0.0];
        };
        let left = pass.total.saturating_sub(pass.next);
        self.plan_range(pass.next, left.min(max_frames as usize), max_bytes as usize)
            .to_vec()
    }

    /// Spooled mode: learns from the frames whose bytes are in `bytes` (read at `base` of the
    /// stream, as planned by [`Session::names_plan`]); returns how many.
    pub fn names_step_bytes(&mut self, bytes: &[u8], base: f64) -> u32 {
        let done = self.learn(usize::MAX, Some((bytes, from_js(base))));
        u32::try_from(done).unwrap_or(u32::MAX)
    }

    /// `[done, total, state]`: state 0 running, 1 done, 3 none.
    #[must_use]
    pub fn names_progress(&self) -> Vec<f64> {
        let total = js_num(self.store.len() as u64);
        match (&self.names.pass, self.names.complete) {
            (_, true) => vec![total, total, 1.0],
            (Some(p), false) => vec![js_num(p.next as u64), js_num(p.total as u64), 0.0],
            (None, false) => vec![0.0, total, 3.0],
        }
    }

    /// The name a DNS answer of the capture gave the IP address `text`, or an empty text.
    #[must_use]
    pub fn host_name(&self, text: &str) -> String {
        text.parse::<IpAddr>()
            .ok()
            .and_then(|addr| self.names.hosts.get(&addr).cloned())
            .unwrap_or_default()
    }
}

/// The resolved name of a MAC address (`Broadcast`, `IPv4mcast_fb`, `VMware_ab:cd:ef`), or an
/// empty text when it has none.
#[wasm_bindgen]
#[must_use]
pub fn resolve_mac(text: &str) -> String {
    parse_mac(text).and_then(mac_name).unwrap_or_default()
}

/// The IANA service name of a `tcp`, `udp`, `sctp` or `dccp` port, or an empty text.
#[wasm_bindgen]
#[must_use]
pub fn resolve_port(transport: &str, port: u32) -> String {
    let transport = match transport {
        "tcp" => Transport::Tcp,
        "udp" => Transport::Udp,
        "sctp" => Transport::Sctp,
        "dccp" => Transport::Dccp,
        _ => return String::new(),
    };
    u16::try_from(port)
        .ok()
        .and_then(|p| service_name(transport, p))
        .unwrap_or_default()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn learns_names_from_the_dns_answers() {
        let data = include_bytes!("../../../../corpus/synthetic/dns_basic.pcap");
        let mut s = Session::from_bytes(data).unwrap();
        let state = |s: &Session| s.names_progress()[2].to_string();
        assert_eq!(state(&s), "3");
        let total = s.names_begin();
        assert!(total > 0);
        let mut steps = 0;
        while state(&s) == "0" {
            s.names_skip(1);
            s.names_step(1);
            steps += 1;
            assert!(steps <= total, "the pass does not end");
        }
        assert_eq!(s.host_name("93.184.216.34"), "example.com");
        assert_eq!(s.host_name("10.0.0.1"), "");
        assert_eq!(s.host_name("not an address"), "");
        // A finished pass is kept.
        assert_eq!(s.names_begin(), 0);
        assert_eq!(s.host_name("93.184.216.34"), "example.com");
    }

    #[test]
    fn mac_and_port_names() {
        assert_eq!(resolve_mac("ff:ff:ff:ff:ff:ff"), "Broadcast");
        assert_eq!(resolve_mac("00:50:56:ab:cd:ef"), "VMware_ab:cd:ef");
        assert_eq!(resolve_mac("aa:bb:cc:00:00:01"), "");
        assert_eq!(resolve_port("udp", 53), "domain");
        assert_eq!(resolve_port("tcp", 8080), "http-alt");
        assert_eq!(resolve_port("tcp", 65000), "");
        assert_eq!(resolve_port("icmp", 8), "");
        assert_eq!(resolve_port("tcp", 70_000), "");
    }
}
