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

/// One instance of every protocol analyzer, in the order their logs are written.
#[must_use]
#[allow(clippy::vec_init_then_push)]
pub fn all() -> Vec<Box<dyn Analyzer>> {
    #[allow(unused_mut)]
    let mut list: Vec<Box<dyn Analyzer>> = Vec::new();
    // One line per log, e.g. `list.push(Box::new(dns::Dns::default()));`
    list.push(Box::new(dns::Dns::default()));
    list.push(Box::new(http::Http::default()));
    list.push(Box::new(ssl::Ssl::default()));
    list.push(Box::new(ssh::Ssh::default()));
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
    all()
        .iter()
        .flat_map(|a| std::iter::once(a.spec()).chain(a.other_specs()))
        .chain([&files::SPEC])
        .collect()
}
