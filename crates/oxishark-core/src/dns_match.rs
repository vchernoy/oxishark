//! DNS requests and responses across frames: tshark pairs a response with the request of the same
//! transaction id in the same conversation (`dns.response_to`, `dns.time`), and flags a request
//! repeated before its response, a response repeated after the first one, and a response nobody
//! asked for. The dissector notes each message ([`Tx`]); the conversation table calls
//! [`Pairs::observe`] with the frames in file order.

use std::collections::HashMap;

use crate::capture::Frame;
use crate::flow::Addr;
use crate::{Compat, Fields};

/// One DNS message of a frame, as the dissector saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tx {
    pub(crate) id: u16,
    /// The query/response bit of the flags.
    pub(crate) response: bool,
    /// The dissection reached the end of the message: only then are the fields shown, while the
    /// state is kept for a message that was cut or malformed as well.
    pub(crate) shown: bool,
}

/// A request repeated sooner than this after the first one is a retransmission.
const RETRANSMIT_NS: i64 = 5_000_000_000;

/// The two ends of a conversation and whether it is TCP.
pub(crate) type Conv = (Ends, bool);

pub(crate) type Ends = ((Addr, u16), (Addr, u16));

/// What is known of one transaction.
#[derive(Debug, Clone, Copy)]
struct Entry {
    request: u32,
    nanos: i64,
    /// The first response, once there is one.
    response: Option<u32>,
}

/// What a message has to do with the ones before it: numbers only, rendered when the fields are
/// asked for, so that an index can keep one per frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Match {
    /// The first response to the request in frame `request`, `nanos` later.
    Answer { request: u32, nanos: i64 },
    /// A response repeated after the first one, in frame `first`.
    RepeatedResponse { first: u32 },
    /// A response nobody asked for.
    Unsolicited,
    /// A request repeated before its response; the first one is in frame `request`.
    RepeatedRequest { request: u32 },
}

impl Match {
    /// Adds the fields the plan of `f` keeps.
    pub(crate) fn apply(self, f: &mut Fields) {
        let on = truth(f.compat());
        let mut add = |name: &'static str, value: &dyn Fn() -> String| {
            if f.wants(name) {
                f.0.push((name, value()));
            }
        };
        match self {
            Self::Answer { request, nanos } => {
                add("dns.response_to", &|| request.to_string());
                add("dns.time", &|| time(nanos));
            }
            Self::RepeatedResponse { first } => {
                add("dns.retransmission", &|| on.into());
                add("dns.retransmit_response_in", &|| first.to_string());
                add("dns.retransmit_response", &|| "1".into());
            }
            Self::Unsolicited => add("dns.unsolicited", &|| on.into()),
            Self::RepeatedRequest { request } => {
                add("dns.retransmission", &|| on.into());
                add("dns.retransmit_request_in", &|| request.to_string());
                add("dns.retransmit_request", &|| "1".into());
            }
        }
    }
}

/// The transactions seen, by conversation and id.
#[derive(Debug, Default)]
pub(crate) struct Pairs {
    map: HashMap<(Ends, bool, u16), Entry>,
    max: usize,
    /// Queries still waiting for an answer that were dropped because of the limit.
    dropped: u64,
}

/// A flag the way `-T fields` prints it: 4.0 writes 1.
fn truth(compat: Compat) -> &'static str {
    if compat == Compat::V40 { "1" } else { "True" }
}

impl Pairs {
    pub(crate) fn new(max: usize) -> Self {
        Self {
            map: HashMap::new(),
            max: max.max(1),
            dropped: 0,
        }
    }

    /// Queries without an answer that were dropped so far to stay within the limit.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped
    }

    /// What the messages of a frame get from the ones before it, in message order.
    pub(crate) fn observe(
        &mut self,
        fr: &Frame<'_>,
        (txs, f): (&[Tx], &Fields),
        (ends, tcp): Conv,
    ) -> Vec<Match> {
        let mut out = Vec::new();
        let frame = u32::try_from(fr.number).unwrap_or(u32::MAX);
        let nanos = i64::try_from(fr.ts_sec)
            .unwrap_or(i64::MAX / 2_000_000_000)
            .saturating_mul(1_000_000_000)
            .saturating_add(i64::from(fr.ts_nsec));
        let llmnr = f.compat().is_46() && f.chain().contains(&"llmnr");
        for tx in txs {
            if self.map.len() >= self.max {
                self.dropped += self.map.values().filter(|e| e.response.is_none()).count() as u64;
                self.map.clear();
            }
            // Both directions share a conversation. In LLMNR (4.6) the conversation is the asker's
            // address and port with the server's port: the server's address is any, so an answer
            // to the asker matches a query sent to the group, wherever it comes from.
            let ends = if llmnr {
                let (client, server) = if tx.response { (ends.1, ends.0) } else { ends };
                (client, (Addr::default(), server.1))
            } else if ends.0 <= ends.1 {
                ends
            } else {
                (ends.1, ends.0)
            };
            let key = (ends, tcp, tx.id);
            let shown = tx.shown;
            let entry = self.map.get_mut(&key);
            if tx.response {
                match entry {
                    Some(e) if e.response.is_none() => {
                        e.response = Some(frame);
                        if shown {
                            out.push(Match::Answer {
                                request: e.request,
                                nanos: nanos - e.nanos,
                            });
                        }
                    }
                    Some(e) => {
                        if shown {
                            let first = e.response.unwrap_or(0);
                            out.push(Match::RepeatedResponse { first });
                        }
                    }
                    None => {
                        if shown {
                            out.push(Match::Unsolicited);
                        }
                    }
                }
            } else {
                // A request repeated within five seconds of the first one is a retransmission; a
                // later one starts a new transaction.
                match entry {
                    Some(e) if e.response.is_none() && nanos - e.nanos < RETRANSMIT_NS => {
                        if shown {
                            out.push(Match::RepeatedRequest { request: e.request });
                        }
                    }
                    _ => {
                        self.map.insert(
                            key,
                            Entry {
                                request: frame,
                                nanos,
                                response: None,
                            },
                        );
                    }
                }
            }
        }
        out
    }
}

/// `secs.nanos` as tshark prints a time difference.
fn time(ns: i64) -> String {
    let sign = if ns < 0 { "-" } else { "" };
    let a = ns.unsigned_abs();
    format!("{sign}{}.{:09}", a / 1_000_000_000, a % 1_000_000_000)
}

#[cfg(test)]
mod tests {
    use super::time;

    #[test]
    fn time_has_nine_digits() {
        assert_eq!(time(250_000_000), "0.250000000");
        assert_eq!(time(-1), "-0.000000001");
        assert_eq!(time(3_600_123_457_000), "3600.123457000");
    }
}
