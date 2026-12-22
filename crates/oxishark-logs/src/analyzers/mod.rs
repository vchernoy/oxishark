//! The protocol logs. Each lives in its own file; add one line to [`all`] for a new log.
use crate::analyzer::Analyzer;

mod http;

/// One instance of every protocol analyzer, in the order their logs are written.
#[must_use]
#[allow(clippy::vec_init_then_push)] // one `push` line per log keeps merges apart
pub fn all() -> Vec<Box<dyn Analyzer>> {
    #[allow(unused_mut)]
    let mut list: Vec<Box<dyn Analyzer>> = Vec::new();
    // One line per log, e.g. `list.push(Box::new(dns::Dns::default()));`
    list.push(Box::new(http::Http::default()));
    list
}
