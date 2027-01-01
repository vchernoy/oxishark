//! Common connection metric definitions for the CLI and browser overview.

use crate::{Conn, Finished, Proto, log};

/// Totals from completed `OxiWatch` connection rows, not packet counts.
#[derive(Debug, Default, PartialEq, Eq)]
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
            counts.add(conn.proto == Proto::Tcp, conn.state);
        }
        counts
    }

    /// Counts a row that a [`crate::Stream`] gave away, if it is one of `conn.log`: the same totals
    /// for a capture of any length, without keeping its connections.
    pub fn observe(&mut self, row: &Finished) {
        if row.spec.path != log::SPEC.path {
            return;
        }
        let cell = |name| {
            let at = log::SPEC
                .fields
                .iter()
                .position(|(field, _)| *field == name);
            at.and_then(|at| row.row.get(at)).unwrap_or_default()
        };
        self.add(cell("proto") == Proto::Tcp.name(), cell("conn_state"));
    }

    fn add(&mut self, tcp: bool, state: &str) {
        self.connections += 1;
        if tcp {
            self.tcp_connections += 1;
            self.failed_attempts += usize::from(matches!(state, "S0" | "REJ" | "RSTOS0"));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::ConnectionCounts;
    use crate::{Logs, Stream};
    use oxishark_core::capture::CaptureReader;

    #[test]
    fn rows_given_away_have_the_totals_of_the_kept_ones() {
        let examples = concat!(env!("CARGO_MANIFEST_DIR"), "/../../web/examples");
        let mut failed = 0;
        for name in ["nxdomain", "portscan", "reassembly", "teardown", "varied"] {
            let bytes = std::fs::read(format!("{examples}/{name}.pcap")).unwrap();
            let mut reader = CaptureReader::new(bytes.as_slice()).unwrap();
            let (mut logs, mut stream) = (Logs::default(), Stream::new(false));
            let mut counts = ConnectionCounts::default();
            while let Some((frame, _)) = reader.next_record().unwrap() {
                logs.frame(&frame);
                stream.frame(&frame);
                stream.finished().for_each(|row| counts.observe(&row));
            }
            stream.end();
            stream.finished().for_each(|row| counts.observe(&row));
            let (conns, _) = logs.finish_with_conns();
            assert_eq!(counts, ConnectionCounts::from_conns(&conns), "{name}");
            assert!(counts.connections > 0, "{name}");
            failed += counts.failed_attempts;
        }
        assert!(failed > 0);
    }
}
