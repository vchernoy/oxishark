//! The protocol logs. Each lives in its own file; add one line to [`all`] for a new log.
use crate::analyzer::Analyzer;
use crate::writer::LogSpec;

mod dhcp;
mod dns;
pub(crate) mod files;
mod ftp;
mod http;
mod ntp;
mod ssh;
mod ssl;
mod text;

/// The fingerprint columns of `ssl.log` and `ssh.log`, which are only there on request: Zeek has them
/// from packages, and these are the names those give them.
pub const FINGERPRINTS: [&str; 5] = ["ja3", "ja3s", "ja4", "hassh", "hasshServer"];

/// One instance of every protocol analyzer, in the order their logs are written, with the columns of
/// [`FINGERPRINTS`] when `fingerprints` is set.
#[must_use]
#[allow(clippy::vec_init_then_push)]
pub fn all(fingerprints: bool) -> Vec<Box<dyn Analyzer>> {
    #[allow(unused_mut)]
    let mut list: Vec<Box<dyn Analyzer>> = Vec::new();
    // One line per log, e.g. `list.push(Box::new(dns::Dns::default()));`
    list.push(Box::new(dns::Dns::default()));
    list.push(Box::new(http::Http::default()));
    list.push(Box::new(ssl::Ssl::new(fingerprints)));
    list.push(Box::new(ssh::Ssh::new(fingerprints)));
    list.push(Box::new(dhcp::Dhcp::default()));
    list.push(Box::new(ntp::Ntp::standard()));
    list.push(Box::new(ntp::Ntp::control()));
    list.push(Box::new(ntp::Ntp::private()));
    list.push(Box::new(ftp::Ftp::default()));
    list
}

/// Every protocol log `oxiwatch` can write (all but `conn.log` and `notice.log`), in the order
/// they are written.
#[must_use]
pub fn specs() -> Vec<&'static LogSpec> {
    specs_of(false)
}

/// [`specs`] with the columns of [`FINGERPRINTS`]: what rules can name.
#[must_use]
pub fn specs_with_fingerprints() -> Vec<&'static LogSpec> {
    specs_of(true)
}

fn specs_of(fingerprints: bool) -> Vec<&'static LogSpec> {
    all(fingerprints)
        .iter()
        .flat_map(|a| std::iter::once(a.spec()).chain(a.other_specs()))
        .chain([&files::SPEC])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{http::Http, ssh::Ssh, ssl::Ssl};
    use crate::analyzer::{Analyzer, Clock, Ctx};
    use crate::conn::{Table, tests::segment};
    use crate::packet::{TCP_ACK, TCP_SYN};
    use oxishark_core::{Fields, Frame};
    use std::cell::Cell;
    use std::fmt::Debug;

    /// What the analyzer holds after the SYN of a connection to `port`, and after the SYN-ACK.
    fn held(mut a: impl Analyzer + Debug, port: u16) -> [String; 2] {
        let (client, server) = (([10, 0, 0, 1], 4000), ([10, 0, 0, 2], port));
        let mut table = Table::default();
        [
            segment(1, client, server, TCP_SYN, 7),
            segment(2, server, client, TCP_SYN | TCP_ACK, 500),
        ]
        .map(|packet| {
            a.packet(&Ctx {
                frame: &Frame {
                    number: packet.frame,
                    ts_sec: 0,
                    ts_nsec: 0,
                    orig_len: 0,
                    linktype: 1,
                    data: &[],
                },
                fields: &Fields::default(),
                conn: &table.add(&packet),
                packet: &packet,
                clock: Clock::default(),
                streaming: false,
                keep: Cell::new(false),
            });
            format!("{a:?}")
        })
    }

    #[test]
    fn a_syn_alone_takes_no_memory() {
        fn check<A: Analyzer + Debug>(new: fn() -> A) {
            let empty = format!("{:?}", new());
            for port in [22, 80, 443, 9999] {
                let [syn, answered] = held(new(), port);
                assert_eq!(syn, empty);
                assert_ne!(answered, empty);
            }
        }
        check(Http::default);
        check(|| Ssl::new(false));
        check(|| Ssh::new(false));
    }
}
