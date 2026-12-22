//! `oxilog`: Zeek-style logs from pcap/pcapng captures, built on `oxishark-core`.
//!
//! The first log is `conn.log`: one row per connection, with its endpoints, duration, byte and
//! packet counts, `conn_state` and `history`. Captures are read through `oxishark-input`, the same
//! way the `oxishark` CLI reads them (files, standard input, FIFOs, gzip/LZ4/zstd).

mod conn;
pub mod log;
mod packet;

pub use conn::{Conn, Proto, Table};
use oxishark_core::{Compat, Fields, Frame, dissect_as};

impl Table {
    /// Adds one captured frame; frames without an IP packet are ignored.
    pub fn frame(&mut self, frame: &Frame<'_>) {
        let fields = dissect_as(frame, Compat::default());
        self.frame_fields(frame, &fields);
    }

    /// Adds one frame that the caller has already dissected (the browser dissects every frame
    /// once for its own tables).
    pub fn frame_fields(&mut self, frame: &Frame<'_>, fields: &Fields) {
        if let Some(p) = packet::extract(frame, fields) {
            self.add(&p);
        }
    }
}
