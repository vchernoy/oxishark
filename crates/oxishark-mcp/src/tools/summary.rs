//! `summary`.

use super::args::Args;
use super::{Answer, log, utc};
use crate::answer::{BYTES, CELL, Table, begin};
use crate::files::Root;
use crate::pass::{Limits, Pass};
use crate::settings::{Decoder, Settings};
use crate::text::visible;
use oxishark_core::Compat;
use oxishark_core::hierarchy::Hierarchy;
use oxiwatch::rules::{self, Rules};
use oxiwatch::{Conn, Logs, Output};
use serde_json::{Map, Value, json};

/// Rows of each table of the summary.
const PROTOCOLS: usize = 40;
const CONNECTIONS: usize = 10;
const ALERTS: usize = 20;

/// What the sequence analysis finds, as `tcp.analysis.<name>`.
const PROBLEMS: [&str; 7] = [
    "tcp.analysis.retransmission",
    "tcp.analysis.fast_retransmission",
    "tcp.analysis.spurious_retransmission",
    "tcp.analysis.out_of_order",
    "tcp.analysis.lost_segment",
    "tcp.analysis.duplicate_ack",
    "tcp.analysis.zero_window",
];

pub(super) fn input() -> Value {
    json!({
        "type": "object",
        "properties": {"capture": {"type": "string", "description": "name from list_captures"}},
        "required": ["capture"],
        "additionalProperties": false
    })
}

/// The totals of the frames.
#[derive(Default)]
struct Totals {
    frames: u64,
    wire: u64,
    captured: u64,
    /// Earliest and latest time, in nanoseconds since 1970.
    times: Option<(u64, u64)>,
    problems: [u64; PROBLEMS.len()],
}

impl Totals {
    fn write(&self) -> Value {
        let mut m = Map::new();
        m.insert("packets".into(), self.frames.into());
        m.insert("bytes".into(), self.wire.into());
        if self.captured < self.wire {
            m.insert("bytes_captured".into(), self.captured.into());
        }
        if let Some((first, last)) = self.times {
            let second = 1_000_000_000;
            m.insert("first_packet".into(), utc(first / second).into());
            m.insert("last_packet".into(), utc(last / second).into());
            let text = oxiwatch::log::seconds(last - first);
            m.insert("seconds".into(), text.parse::<f64>().unwrap_or(0.0).into());
        }
        Value::Object(m)
    }
}

/// A table inside the summary: `{"columns": [..], "rows": [..]}`, and `"more": true` when it has more
/// rows than are shown.
/// The columns `msg` and `sub` of alerts can name what the packets say.
fn table_of(columns: &[&str], rows: impl Iterator<Item = Vec<Value>>, most: usize) -> Value {
    let columns = columns.iter().map(|c| (*c).to_owned()).collect();
    let mut table = Table::new(columns, most, BYTES.1 / 8, CELL);
    let mut more = false;
    for row in rows {
        if !table.push(row) {
            more = true;
            break;
        }
    }
    let mut m = Map::new();
    if more {
        m.insert("more".into(), true.into());
    }
    table.into_answer(&mut m, |c| matches!(c, "msg" | "sub"));
    Value::Object(m)
}

/// Protocols as they lie in each other: `eth/ip/tcp/http`.
fn protocols(hierarchy: &Hierarchy, compat: Compat) -> Value {
    let mut path: Vec<String> = Vec::new();
    let mut rows = Vec::new();
    hierarchy.visit(compat, false, |level, name, frames, bytes| {
        path.truncate(level);
        path.push(name.to_owned());
        if level < 16 {
            rows.push(vec![path.join("/").into(), frames.into(), bytes.into()]);
        }
    });
    table_of(
        &["protocol", "packets", "bytes"],
        rows.into_iter(),
        PROTOCOLS,
    )
}

fn connections(mut conns: Vec<&Conn>) -> Value {
    let bytes = |c: &Conn| c.ip_bytes.iter().sum::<u64>();
    conns.sort_by_key(|c| std::cmp::Reverse(bytes(c)));
    let row = |c: &Conn| {
        let end = |(host, port): (std::net::IpAddr, u16)| match host {
            std::net::IpAddr::V6(_) => format!("[{host}]:{port}"),
            std::net::IpAddr::V4(_) => format!("{host}:{port}"),
        };
        let packets: u64 = c.pkts.iter().sum();
        vec![
            c.uid.to_string().into(),
            end(c.orig).into(),
            end(c.resp).into(),
            c.proto.name().into(),
            c.service.into(),
            c.state.into(),
            packets.into(),
            bytes(c).into(),
        ]
    };
    let columns = [
        "uid",
        "from",
        "to",
        "proto",
        "service",
        "conn_state",
        "packets",
        "ip_bytes",
    ];
    table_of(&columns, conns.into_iter().map(row), CONNECTIONS)
}

/// What a model must know before it tells a person about an alert of a built-in rule.
const LOW_THRESHOLDS: &str = "These alerts are of built-in rules with low thresholds, made for short captures \
(more than 5 ports, 5 failed connections or 2 unknown names in a minute): places to look at, not proof of an attack or a fault. \
Check the rows and packets behind them. The person who starts the server can give other rules with --rules.";

/// The notices of the rules.
fn alerts(rules: &Rules, outputs: &[Output]) -> Value {
    let notices = rules.notices(outputs);
    let columns = ["ts", "note", "src", "dst", "msg", "sub"];
    let row = |row| {
        let row = log::values(&rules::SPEC, row);
        columns
            .iter()
            .map(|c| row.get(*c).cloned().unwrap_or_default())
            .collect()
    };
    let mut table = table_of(&columns, notices.rows.iter().map(row), ALERTS);
    let note = rules::SPEC.fields.iter().position(|(c, _)| *c == "note");
    let mut names = notices.rows.iter().filter_map(|row| row.get(note?));
    let low = names.any(|name| rules.is_builtin(name));
    if let Value::Object(m) = &mut table {
        m.insert("total".into(), notices.rows.len().into());
        if low {
            m.insert("low_thresholds".into(), LOW_THRESHOLDS.into());
        }
    }
    table
}

pub(super) fn call(root: &Root, settings: &Settings, limits: &Limits, args: &Args<'_>) -> Answer {
    let opened = root.open(args.needed("capture")?)?;
    let (name, size) = (opened.name.clone(), opened.size);
    let mut pass = Pass::new(opened, limits)?;
    let compat = settings.compat;
    // Collect the statistics facts that `Hierarchy::add_frame` (`-z io,phs`) expects (#1315).
    let mut decoder = Decoder::for_summary(settings);
    let whole = settings.decoding.defrag.v4 == Some(false);
    let mut hierarchy = Hierarchy::new(None).first_fragments(whole);
    let mut logs = Logs::default();
    if !settings.rules.fingerprints().is_empty() {
        logs = logs.with_fingerprints();
    }
    let mut totals = Totals::default();
    while let Some((frame, info)) = pass.next_frame()? {
        logs.frame(&frame);
        let fields = decoder.frame(&frame, &info);
        hierarchy.add_frame(&fields, frame.orig_len, compat);
        for (count, name) in totals.problems.iter_mut().zip(PROBLEMS) {
            *count += u64::from(fields.get(name).is_some());
        }
        totals.frames += 1;
        totals.wire += u64::from(frame.orig_len);
        totals.captured += frame.data.len() as u64;
        if info.precision.is_some() {
            let at = frame
                .ts_sec
                .saturating_mul(1_000_000_000)
                .saturating_add(u64::from(frame.ts_nsec));
            let (first, last) = totals.times.get_or_insert((at, at));
            *first = at.min(*first);
            *last = at.max(*last);
        }
        pass.connections(logs.len());
    }
    pass.wanted()?;
    let (conns, outputs) = logs.finish_with_conns();
    pass.wanted()?;
    let mut answer = begin(pass.problem().as_deref(), None);
    answer.insert("capture".into(), json!({"name": name, "file_bytes": size}));
    answer.insert("totals".into(), totals.write());
    answer.insert("protocols".into(), protocols(&hierarchy, compat));
    let rows: Map<String, Value> = outputs
        .iter()
        .map(|o| (o.spec.path.to_owned(), o.rows.len().into()))
        .collect();
    answer.insert("log_rows".into(), rows.into());
    answer.insert(
        "largest_connections".into(),
        connections(conns.iter().collect()),
    );
    let problems: Map<String, Value> = PROBLEMS
        .iter()
        .zip(totals.problems)
        .filter(|(_, n)| *n > 0)
        .map(|(name, n)| ((*name).to_owned(), n.into()))
        .collect();
    answer.insert("tcp_problems".into(), problems.into());
    answer.insert("alerts".into(), alerts(&settings.rules, &outputs));
    if decoder.evicted() > 0 {
        let forgotten = decoder.evicted().into();
        answer.insert("forgotten_conversations".into(), forgotten);
    }
    if !settings.given.is_empty() {
        // They can leave a part of the answer empty.
        let options = settings.given.iter().map(|o| visible(o).into()).collect();
        answer.insert("options".into(), Value::Array(options));
    }
    Ok(answer)
}
