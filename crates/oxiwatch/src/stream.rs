//! The logs of a capture that has not ended yet: each row is given away once it is finished,
//! instead of all of them sorted at the end.
//!
//! Every row of every log passes [`Stream::finished`], in the order in which the rows were finished.
//! What works on rows while packets arrive belongs there.
use crate::analyzer::Analyzer;
use crate::rules::micros;
use crate::writer::{LogSpec, Row, ascii_cell};
use crate::{Logs, Output, Table, analyzers, log, packet, writer};
use oxishark_core::{Fields, Frame};

/// A row that will not change any more.
#[derive(Debug, Clone)]
pub struct Finished {
    /// Its log.
    pub spec: &'static LogSpec,
    /// Its cells.
    pub row: Row,
    /// The order among rows of one log and time in a file ([`in_file_order`]): the number of the
    /// connection it belongs to, or the place of the analyzer for `files.log`.
    order: u64,
}

impl Finished {
    /// A row that comes from no packet, such as an alert.
    #[must_use]
    pub fn new(spec: &'static LogSpec, row: Row) -> Self {
        Self {
            spec,
            row,
            order: 0,
        }
    }

    fn time(&self) -> Option<i64> {
        micros(&ascii_cell("time", self.row.get(0)?))
    }
}

/// The logs of a capture that is being read, row by row. The rows are those of [`Logs::finish`].
/// What they are and the order in which they come depend on the packets alone, except after
/// [`Stream::idle`]. The memory follows the open connections.
pub struct Stream {
    logs: Logs,
    /// The time of the latest frame.
    latest: u64,
}

impl Stream {
    /// `checksums`: as [`Logs::checking_checksums`].
    #[must_use]
    pub fn new(checksums: bool) -> Self {
        let mut table = if checksums {
            Table::checking_checksums()
        } else {
            Table::default()
        };
        table.give_rows_away();
        Self {
            logs: Logs {
                finished: Some(Vec::new()),
                ..Logs::with(table)
            },
            latest: 0,
        }
    }

    /// As [`Logs::with_fingerprints`].
    #[must_use]
    pub fn with_fingerprints(mut self) -> Self {
        self.logs = self.logs.with_fingerprints();
        self
    }

    /// Adds one captured frame.
    pub fn frame(&mut self, frame: &Frame<'_>) {
        self.latest = packet::time(frame);
        self.logs.frame(frame);
    }

    /// Adds one frame that the caller has already dissected, as [`Logs::frame_fields`].
    pub fn frame_fields(&mut self, frame: &Frame<'_>, fields: &Fields) {
        self.latest = packet::time(frame);
        self.logs.frame_fields(frame, fields);
    }

    /// How many connections are open: what the memory follows.
    #[must_use]
    pub fn open_connections(&self) -> usize {
        self.logs.conn.open()
    }

    /// The time of the latest frame, in nanoseconds since the Unix epoch, 0 before the first one. A
    /// clock that was set back makes it earlier than that of the frames before.
    #[must_use]
    pub fn latest(&self) -> u64 {
        self.latest
    }

    /// Nothing has arrived for a while, and packets from before `now` will not come any more:
    /// finishes the rows that the next packet would finish first. Only for a live capture: a pause
    /// says nothing about the times in a file. `timed_out` in `files.log` may differ from the same
    /// packets read from a file, as those do not tell how long it was quiet after the last one.
    pub fn idle(&mut self, now: u64) {
        if now > self.latest {
            let logs = &mut self.logs;
            logs.before = logs.now;
            logs.conn.idle(now);
            logs.ended(logs.now.max(now));
        }
    }

    /// The capture is over: finishes all other rows.
    pub fn end(&mut self) {
        let logs = &mut self.logs;
        logs.before = logs.now;
        logs.conn.end_all(logs.now);
        logs.ended(logs.now);
        logs.collect_with(0, false, |a| a.finish());
    }

    /// Takes the rows finished since the last call, in the order in which they were finished.
    pub fn finished(&mut self) -> std::vec::Drain<'_, Finished> {
        self.logs.finished.get_or_insert_default().drain(..)
    }

    /// Whether [`Stream::finished`] has rows.
    #[must_use]
    pub fn has_finished(&self) -> bool {
        self.logs.finished.as_ref().is_some_and(|f| !f.is_empty())
    }
}

impl Logs {
    /// A packet can finish an HTTP row before its connection ends. Keep the connection
    /// number for ties in file order, but only take the connection itself at the end.
    pub(crate) fn collect(&mut self, index: u64, ended: bool) {
        self.collect_with(index, ended, |a| a.finished());
    }

    fn collect_with(
        &mut self,
        index: u64,
        ended: bool,
        take: impl Fn(&mut dyn Analyzer) -> Vec<Row>,
    ) {
        let Some(out) = &mut self.finished else {
            return;
        };
        // Nearly always there is nothing: this runs for every packet.
        let mut add = |spec, order, rows: Vec<Row>| {
            if !rows.is_empty() {
                out.extend(rows.into_iter().map(|row| Finished { spec, row, order }));
            }
        };
        if ended {
            if let Some(conn) = self.conn.take(index) {
                let row = log::row_in(&mut writer::Builder::default(), &conn);
                add(&log::SPEC, index, vec![row]);
            }
        }
        for (place, a) in (0..).zip(&mut self.analyzers) {
            let rows = take(a.as_mut());
            if !rows.is_empty() {
                add(a.spec(), index, rows);
            }
            for Output { spec, rows } in a.finish_others() {
                add(spec, 0, rows);
            }
            let files = a.finish_files();
            if !files.is_empty() {
                let files = files.into_iter().map(|(_, row)| row).collect();
                add(&analyzers::files::SPEC, place, files);
            }
        }
    }
}

/// Puts the rows of one log in the order that they have in the log of a capture that was read to its
/// end ([`Logs::finish`]).
pub fn in_file_order(rows: &mut [Finished]) {
    // Sorting keeps the order in which rows of one time came.
    match rows.first().map(|r| r.spec.path) {
        None => {}
        Some("dns" | "ssh") => {
            rows.sort_by(|a, b| (a.time(), &a.row).cmp(&(b.time(), &b.row)));
        }
        Some("conn" | "http" | "ssl" | "files") => {
            rows.sort_by_cached_key(|r| (r.time(), r.order));
        }
        _ => rows.sort_by_cached_key(Finished::time),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::Sweep;

    const SECOND: u64 = 1_000_000_000;

    /// A UDP packet from 10.0.0.1:`sport` to 10.0.0.2:`dport`.
    fn udp(stream: &mut Stream, at: u64, sport: u16, dport: u16, payload: &[u8]) {
        udp_to(|f| stream.frame(f), at, sport, dport, payload);
    }

    fn udp_to(mut to: impl FnMut(&Frame<'_>), at: u64, sport: u16, dport: u16, payload: &[u8]) {
        let mut data = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0];
        let len = u16::try_from(payload.len()).unwrap();
        data.extend((28 + len).to_be_bytes());
        data.extend([0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        for field in [sport, dport, 8 + len, 0] {
            data.extend(field.to_be_bytes());
        }
        data.extend(payload);
        to(&Frame {
            number: 1,
            ts_sec: at / SECOND,
            ts_nsec: u32::try_from(at % SECOND).unwrap(),
            orig_len: u32::try_from(data.len()).unwrap(),
            linktype: 1,
            data: &data,
        });
    }

    fn names(stream: &mut Stream) -> Vec<&'static str> {
        stream.finished().map(|f| f.spec.path).collect()
    }

    #[test]
    fn memory_follows_the_open_connections() {
        let mut stream = Stream::new(false);
        let mut rows = 0;
        for i in 0..5000_u16 {
            udp(&mut stream, u64::from(i) * SECOND, i, 9999, b"data");
            rows += names(&mut stream).len();
        }
        // Those of the last two minutes, and what the sweep of every 10 s leaves.
        assert!(stream.logs.conn.places_used() <= 131, "{rows}");
        assert!(rows >= 5000 - 131);
        stream.end();
        assert_eq!(rows + names(&mut stream).len(), 5000);
        assert_eq!(stream.logs.len(), 5000);
    }

    #[test]
    fn silence_ends_a_quiet_connection() {
        let mut stream = Stream::new(false);
        stream.idle(SECOND);
        udp(&mut stream, 1000 * SECOND, 1, 9999, b"data");
        stream.idle(1119 * SECOND);
        assert_eq!(names(&mut stream), [] as [&str; 0]);
        stream.idle(1130 * SECOND);
        assert_eq!(names(&mut stream), ["conn"]);
        // The clock of the logs is still that of the packets.
        assert_eq!(stream.logs.now, 1000 * SECOND);
        stream.end();
        assert!(!stream.has_finished());
    }

    /// On port 137 the end of any message completes the row, and the reply writes it once more: the
    /// first of the two does not have the answer, in a file neither.
    #[test]
    fn a_dns_row_written_twice() {
        let query = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x01a\0\0\x01\0\x01";
        let status = b"\0\x01\x90\0\0\0\0\0\0\0\0\0";
        let mut reply = query.to_vec();
        reply[2] = 0x81;
        reply[7] = 1;
        reply.extend(b"\xc0\x0c\0\x01\0\x01\0\0\0\x05\0\x04\x01\x02\x03\x04");
        let mut logs = Logs::default();
        for (at, message) in [&query[..], status, &reply].into_iter().enumerate() {
            udp_to(|f| logs.frame(f), at as u64, 1000, 137, message);
        }
        let logs = logs.finish();
        let dns = logs.iter().find(|l| l.spec.path == "dns").unwrap();
        let column = dns.spec.fields.iter().position(|(n, _)| *n == "answers");
        let answers = dns.rows.iter().map(|r| r.get(column.unwrap()).unwrap());
        assert_eq!(answers.collect::<Vec<_>>(), ["-", "1.2.3.4"]);
    }

    /// Packets with a wrong time, one at a time or for some seconds: quiet connections still end in
    /// time, and busy ones stay whole, as in a file.
    #[test]
    fn wrong_times_change_nothing() {
        const START: u64 = 1_700_000_000 * SECOND;
        const FAR: u64 = 300_000_000 * SECOND;
        // At the very start, one at a time, again and again, nine seconds long.
        for wrong in [0..1, 5..6, 500..501, 400..409] {
            for (back, every) in [(false, 1000), (false, 20), (true, 1000), (true, 20)] {
                let mut stream = Stream::new(false);
                let mut logs = Logs::default();
                let mut rows = Vec::new();
                let (mut most, mut ahead) = (0, 0);
                for i in 0..2000_u64 {
                    let right = START + i * SECOND;
                    let single = i % every == 7 && every < 1000;
                    let at = match wrong.contains(&i) || single {
                        true if back => right - FAR,
                        true => right + FAR,
                        false => right,
                    };
                    // Its connection is as quiet as the others only when its time has come.
                    ahead += usize::from(at > right);
                    // One that stays, and one that is new; a wrong time only on the latter.
                    let busy = (at == right).then_some(1);
                    for port in busy.into_iter().chain([1000 + u16::try_from(i).unwrap()]) {
                        udp(&mut stream, at, port, 9999, b"data");
                        udp_to(|f| logs.frame(f), at, port, 9999, b"data");
                    }
                    rows.extend(stream.finished());
                    most = most.max(stream.logs.conn.open() - ahead);
                }
                let case = format!("{wrong:?} {back} {every}");
                assert!(most <= 150, "{case}: {most} open");
                stream.end();
                rows.extend(stream.finished());
                in_file_order(&mut rows);
                let whole = logs.finish();
                let want: Vec<_> = whole[0].rows.iter().collect();
                let got: Vec<_> = rows.iter().map(|r| &r.row).collect();
                assert_eq!(got.len(), want.len(), "{case}");
                assert!(got == want, "{case}");
            }
        }
    }

    /// Repeated records without a timestamp must not stall the streaming sweep.
    #[test]
    fn zero_times_do_not_hold_back_quiet_connections() {
        const START: u64 = 1_700_000_000 * SECOND;
        for every in [1, 5, 10] {
            let mut stream = Stream::new(false);
            let mut logs = Logs::default();
            let mut rows = Vec::new();
            for i in 0..2000_u16 {
                let at = START + u64::from(i) * SECOND;
                // One busy connection, one new timed connection, and (regularly) one
                // distinct connection whose record has no capture timestamp.
                for (ts, port) in [(at, 1), (at, 1000 + i)]
                    .into_iter()
                    .chain((i % every == 0).then_some((0, 5000 + i)))
                {
                    udp(&mut stream, ts, port, 9999, b"data");
                    udp_to(|f| logs.frame(f), ts, port, 9999, b"data");
                    rows.extend(stream.finished());
                }
            }
            assert!(stream.logs.conn.places_used() <= 150, "every {every}");
            assert!(rows.len() >= 1850, "every {every}");
            stream.end();
            rows.extend(stream.finished());
            in_file_order(&mut rows);
            let whole = logs.finish();
            let want: Vec<_> = whole[0].rows.iter().collect();
            let got: Vec<_> = rows.iter().map(|r| &r.row).collect();
            assert_eq!(got.len(), want.len(), "every {every}");
            assert!(got == want, "every {every}");
        }
    }

    /// Times that jump back and forth do not cost a look at every connection for each packet.
    #[test]
    fn jumping_times_are_cheap() {
        let mut sweep = Sweep::default();
        let mut looks = 0;
        for i in 0..100_000_u64 {
            let hour = 3600 * SECOND * (1 + i / 2 % 2);
            looks += u32::from(sweep.at(hour + i * 11 * SECOND, 16_000).is_some());
        }
        assert!((100..1000).contains(&looks), "{looks}");
    }

    /// The row of a DNS query does not wait for the end of the connection.
    #[test]
    fn a_dns_row_comes_with_the_answer() {
        let mut stream = Stream::new(false);
        let query = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x01a\0\0\x01\0\x01";
        let mut reply = query.to_vec();
        reply[2] = 0x81;
        for (i, at) in [10, 12].into_iter().enumerate() {
            udp(&mut stream, at * SECOND, 1000, 53, query);
            assert!(!stream.has_finished(), "{i}");
            // Not a reply, as it goes the same way: the script takes it for one all the same.
            udp(&mut stream, (at + 1) * SECOND, 1000, 53, &reply);
            assert_eq!(names(&mut stream), ["dns"], "{i}");
        }
        stream.end();
        assert_eq!(names(&mut stream), ["conn"]);
    }
}
