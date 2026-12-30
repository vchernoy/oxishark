//! Common connection metric definitions for the CLI and browser overview.

use crate::{Conn, Proto};

/// Totals from completed `OxiWatch` connection rows, not packet counts.
#[derive(Default)]
pub struct ConnectionCounts {
    /// Number of connection rows, including non-TCP protocols.
    pub connections: usize,
    /// Number of TCP connection rows.
    pub tcp_connections: usize,
    /// TCP states S0, REJ and RSTOS0 (not proof of network loss).
    pub failed_attempts: usize,
}

impl ConnectionCounts {
    /// Count finished connection rows, without relying on a sample.
    #[must_use]
    pub fn from_conns(conns: &[Conn]) -> Self {
        let mut counts = Self::default();
        for conn in conns {
            counts.connections += 1;
            if conn.proto == Proto::Tcp {
                counts.tcp_connections += 1;
                counts.failed_attempts +=
                    usize::from(matches!(conn.state, "S0" | "REJ" | "RSTOS0"));
            }
        }
        counts
    }
}
