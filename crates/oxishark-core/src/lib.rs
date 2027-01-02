//! Capture readers and packet dissectors for `OxiShark`.
//!
//! **API stability.** The Rust API is experimental and may change between 0.x minor releases.
//!
//! Use [`read_capture`] for a small in-memory capture or [`CaptureReader`] for streaming.
//! Check [`Capture::warning`] or [`CaptureReader::warning`] after reading for an early stop.
//!
//! Safe Rust only. Every read is bounds-checked and returns `Option`; a short or malformed
//! packet yields the fields that could be read before the data ran out, never a panic.

pub mod capture;
#[cfg(feature = "compression")]
pub mod compress;
mod dhcp;
pub mod dissect;
mod dns;
mod dns_data;
mod dns_match;
mod dns_opt;
mod dns_rr;
mod dns_sec;
mod dns_svcb;
pub mod fingerprint;
pub mod flow;
pub mod follow;
mod hart;
pub mod hierarchy;
mod http;
pub mod info;
pub mod investigation_report;
pub mod iostat;
mod ipdefrag;
pub mod layers;
pub mod lengths;
mod llc;
pub mod names;
pub mod nametable;
mod note;
mod ntp;
pub mod objects;
pub mod options;
pub mod overview;
mod ports;
mod protoports;
mod reasm;
pub mod save;
pub mod stats;
pub mod table;
mod text;
mod tls;
mod tls_handshake;
mod tls_hash;
mod tls_ja;
mod tls_reasm;
mod udpconv;
mod x509;

pub use capture::{
    Capture, CaptureError, CaptureReader, ChunkParser, Frame, OpenError, Poll, read_capture,
};
pub use dissect::{Compat, Fields, dissect, dissect_as};
pub use dns::dns_addresses;
pub use flow::{
    Annotation, Flows, Limits, LostState, Prefs, depends_on_flows, is_ecn_counter_field,
};
pub use ipdefrag::StatsFragments;
pub use note::{DnsNote, Fragment, LightNote, Note};
