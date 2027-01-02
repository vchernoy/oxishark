//! `packets` and `packet`: decoded fields of frames.

use super::Answer;
use super::args::{Args, quoted, schema};
use crate::answer::{CELL, Cursor, LONG_CELL, Table, begin, within};
use crate::files::Root;
use crate::pass::{Limits, Pass};
use crate::settings::{Decoder, Settings};
use crate::text::{head, visible};
use oxishark_core::capture::{PacketInterface, RecordInfo};
use oxishark_core::table::{self, field_values, is_supported_field};
use oxishark_core::{Compat, Fields, Frame};
use oxishark_filter::Filter;
use oxishark_filter::registry::{self, CAPTURE_TIMES};
use oxishark_filter::value::{FieldType, Value as Bit};
use serde_json::{Value, json};

/// The protocols of a frame, from the outside to the inside: `eth:ip:tcp:http`.
const PROTOCOLS: &str = "protocols";

/// The columns of `packets` when none are asked for; those that are unset on a page are left out.
const USUAL: [&str; 13] = [
    "frame.number",
    "frame.time_relative",
    "ip.src",
    "ipv6.src",
    "tcp.srcport",
    "udp.srcport",
    "ip.dst",
    "ipv6.dst",
    "tcp.dstport",
    "udp.dstport",
    PROTOCOLS,
    "frame.len",
    "tcp.stream",
];

pub(super) fn input() -> Value {
    schema(
        json!({
            "filter": {"type": "string", "description": "display filter, such as: tcp.port == 443 && tls.handshake.type == 1; http.response.code >= 400; dns; tcp.analysis.retransmission; frame.number in {20..40}; frame.time >= \"2023-11-14 22:13:20\" (UTC). Default: all packets. tcp.analysis.retransmission includes the fast and spurious ones. ssh and ftp are only in the logs"},
            "fields": {"type": "array", "items": {"type": "string"}, "description": "Wireshark field names, such as http.request.uri; protocols gives eth:ip:tcp:http. A list has the outer header's value first, such as ip.src of an ICMP error. Default: number, time, addresses, ports, protocols, length, tcp.stream"},
            "count": {"type": "boolean", "description": "also give matched, the number of packets that the filter selects from the cursor on; reads the whole file"},
        }),
        &[],
    )
}

pub(super) fn one_input() -> Value {
    schema(
        json!({
            "frame": {"type": "integer", "minimum": 1, "description": "frame.number"},
            "names": {"type": "string", "description": "only fields whose name contains this, such as tls.handshake"},
        }),
        &["frame"],
    )
}

/// Reads frames the way `oxishark -Y .. -T fields` does: in file order, through the table of
/// conversations.
struct Dissector {
    decoder: Decoder,
    compat: Compat,
    /// Times in nanoseconds: of the first frame, the frame before and the last one that was selected.
    first: Option<i128>,
    before: Option<i128>,
    selected: Option<i128>,
}

impl Dissector {
    fn new(settings: &Settings, filter: Option<&Filter>) -> Self {
        let decoder = Decoder::new(settings);
        Self {
            decoder: match filter {
                Some(filter) => decoder.for_filter(filter),
                None => decoder,
            },
            compat: settings.compat,
            first: None,
            before: None,
            selected: None,
        }
    }

    /// The fields of the next frame, and its time.
    fn frame(&mut self, frame: &Frame<'_>, info: RecordInfo<'_>) -> (Fields, Option<i128>) {
        let mut fields = self.decoder.frame(frame, &info);
        info.add_packet_fields(&mut fields);
        let now = info
            .precision
            .map(|_| i128::from(frame.ts_sec) * 1_000_000_000 + i128::from(frame.ts_nsec));
        // tshark 4.0 takes a frame without a time as one at 0.
        let known = now.or((self.compat == Compat::V40).then_some(0));
        self.first = self.first.or(known);
        if let Some(now) = now {
            let since = [self.before, self.selected, self.first];
            // Before 4.6 the first frame is 0 seconds behind itself.
            let new = matches!(self.compat, Compat::V46 | Compat::V46Early);
            let none = (!new).then_some(now);
            for (name, since) in CAPTURE_TIMES.into_iter().zip(since) {
                if let Some(since) = since.or(none) {
                    let sign = if now < since { "-" } else { "" };
                    let n = (now - since).unsigned_abs();
                    let text = format!("{sign}{}.{:09}", n / 1_000_000_000, n % 1_000_000_000);
                    fields.0.push((name, text));
                }
            }
        }
        self.before = known;
        (fields, known)
    }
}

/// Whether `packets` can show a field.
fn is_field(name: &str) -> bool {
    name == PROTOCOLS
        || CAPTURE_TIMES.contains(&name)
        || RecordInfo::PACKET_COLUMNS.contains(&name)
        || PacketInterface::COLUMNS.contains(&name)
        || registry::lookup(name).is_some_and(registry::FieldDef::is_header_flag)
        || is_supported_field(name)
}

/// Whether a field holds text or bytes that the sender wrote.
fn is_text(name: &str) -> bool {
    registry::lookup(name).is_some_and(|f| matches!(f.ty, FieldType::Str | FieldType::Bytes))
        && !name.starts_with("frame.")
}

/// Field names that look like `name`.
fn similar(name: &str) -> Vec<&'static str> {
    let wanted = name.to_ascii_lowercase();
    let last = wanted.rsplit(['.', '_']).next().unwrap_or(&wanted);
    let layer = wanted.split_inclusive('.').next().unwrap_or(&wanted);
    let mut found: Vec<(usize, &str)> = Vec::new();
    registry::completions(|field, kind, _| {
        let near = distance(&wanted, field);
        let shares = last.len() > 2 && field.contains(last);
        let score = match (field.starts_with(layer), shares) {
            _ if near <= 2 => near,
            (true, true) => 3,
            (true, false) => 4,
            (false, true) => 5,
            (false, false) => return,
        };
        if kind != "protocol" {
            found.push((score, field));
        }
    });
    found.sort_by_key(|(score, field)| (*score, field.len()));
    found.into_iter().map(|(_, f)| f).take(8).collect()
}

/// How many letters have to be changed, added or taken out to make one word of the other; two
/// neighbours that changed places count once. 9 when the lengths differ too much.
fn distance(a: &str, b: &str) -> usize {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len().abs_diff(b.len()) > 2 {
        return 9;
    }
    let mut before: Vec<usize> = Vec::new();
    let mut line: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.iter().enumerate() {
        let mut next = vec![i + 1];
        for (j, y) in b.iter().enumerate() {
            let at = |line: &[usize], j: usize| line.get(j).copied().unwrap_or(9);
            let mut best = (at(&line, j) + usize::from(x != y))
                .min(at(&line, j + 1) + 1)
                .min(at(&next, j) + 1);
            let crossed = i > 0 && j > 0 && a.get(i - 1) == Some(y) && b.get(j - 1) == Some(x);
            if crossed {
                best = best.min(at(&before, j - 1) + 1);
            }
            next.push(best);
        }
        before = std::mem::replace(&mut line, next);
    }
    line.last().copied().unwrap_or(9)
}

/// The message for a name that is no field.
fn no_field(name: &str) -> String {
    let near = similar(name);
    let hint = if near.is_empty() {
        "the tool packet shows the fields of a packet".to_owned()
    } else {
        format!("similar: {}", near.join(", "))
    };
    format!("no field {}; {hint}", quoted(name))
}

/// A value as JSON: a number when the field is one and it is written in decimal, true or false when
/// it is a flag (tshark 4.0 writes 1 and 0 for them).
fn json_value(name: &str, text: &str, compat: Compat) -> Value {
    let old = compat == Compat::V40;
    match (registry::lookup(name).map(|f| f.ty), text) {
        (Some(FieldType::Bool), "True") => return true.into(),
        (Some(FieldType::Bool), "False") => return false.into(),
        (Some(FieldType::Bool), "1") if old => return true.into(),
        (Some(FieldType::Bool), "0") if old => return false.into(),
        (Some(FieldType::Uint(_) | FieldType::Int8), _) => {
            if let Some(n) = text.parse::<i64>().ok().filter(|n| n.to_string() == text) {
                return n.into();
            }
        }
        (Some(FieldType::Double), _) => {
            if let Ok(n) = text.parse::<i64>() {
                return n.into();
            }
            if let Some(n) = text.parse::<f64>().ok().filter(|n| n.is_finite()) {
                return n.into();
            }
        }
        _ => {}
    }
    text.into()
}

/// The names of all fields that a packet can have, each flag of a header behind the field that has it.
fn all_fields() -> Vec<&'static str> {
    let mut flags = Vec::new();
    registry::completions(|field, _, _| {
        if registry::lookup(field).is_some_and(registry::FieldDef::is_header_flag) {
            flags.push(field);
        }
    });
    let mut names = vec![PROTOCOLS];
    for name in table::COLUMNS.iter().copied() {
        names.push(name);
        let of = |f: &&str| {
            f.strip_prefix(name)
                .is_some_and(|rest| rest.starts_with('.'))
        };
        names.extend(flags.iter().copied().filter(of));
        flags.retain(|f| !of(f));
    }
    names.extend(flags);
    names.extend(CAPTURE_TIMES);
    names.extend(RecordInfo::PACKET_COLUMNS);
    let mut seen = std::collections::HashSet::new();
    names.retain(|n| seen.insert(*n));
    names
}

/// The values of a field in a frame: none, one, or a list.
fn cell(frame: &Frame<'_>, fields: &Fields, name: &str) -> Value {
    if name == PROTOCOLS {
        return fields.chain().join(":").into();
    }
    let flag = registry::lookup(name).filter(|f| f.is_header_flag());
    let mut values: Vec<Value> = if let Some(flag) = flag {
        let value = |v| match v {
            Bit::Uint(n) => n.into(),
            Bit::Bool(b) => b.into(),
            _ => Value::Null,
        };
        flag.values(frame.number, fields)
            .into_iter()
            .map(value)
            .collect()
    } else {
        let mut values = field_values(frame, fields, name);
        if matches!(
            name,
            "eth.src_resolved" | "eth.dst_resolved" | "eth.addr_resolved"
        ) {
            for value in &mut values {
                if let Some(resolved) =
                    oxishark_core::names::parse_mac(value).and_then(oxishark_core::names::mac_name)
                {
                    *value = resolved;
                }
            }
        }
        let compat = fields.compat();
        values.iter().map(|v| json_value(name, v, compat)).collect()
    };
    match values.len() {
        0 => Value::Null,
        1 => values.pop().unwrap_or_default(),
        _ => Value::Array(values),
    }
}

pub(super) fn call(root: &Root, settings: &Settings, limits: &Limits, args: &Args<'_>) -> Answer {
    let opened = root.open(args.needed("capture")?)?;
    let text = args.text("filter")?.unwrap_or_default().trim();
    let filter = if text.is_empty() {
        None
    } else {
        let parsed = Filter::parse_with_record(text, settings.compat);
        Some(parsed.map_err(|e| filter_error(text, &e.to_string()))?)
    };
    let mut fields = args.list("fields")?;
    if let Some(unknown) = fields.iter().find(|f| !is_field(f)) {
        return Err(no_field(unknown));
    }
    let usual = fields.is_empty();
    if usual {
        fields = USUAL.to_vec();
    }
    let count = args.flag("count")?;
    let (limit, bytes) = args.bounds()?;
    let cursor = Cursor::new(&settings.asked(&["packets", text]), &opened.stamp);
    let after = cursor.read(args.text("cursor")?)?;

    let mut pass = Pass::new(opened, limits)?;
    let mut dissector = Dissector::new(settings, filter.as_ref());
    let names = fields.iter().map(|f| (*f).to_owned()).collect();
    let mut table = Table::new(names, limit, bytes.saturating_sub(500), CELL);
    let (mut matched, mut last, mut more) = (0_u64, after, false);
    while let Some((frame, info)) = pass.next_frame()? {
        let (dissected, time) = dissector.frame(&frame, info);
        if !filter
            .as_ref()
            .is_none_or(|f| f.matches(&frame, &dissected))
        {
            continue;
        }
        dissector.selected = time;
        if frame.number <= after {
            continue;
        }
        matched += 1;
        if more {
            continue;
        }
        let row = fields.iter().map(|f| cell(&frame, &dissected, f)).collect();
        if table.push(row) {
            last = frame.number;
        } else {
            more = true;
            if !count {
                break;
            }
        }
    }
    let next = more.then(|| cursor.text(last));
    let mut answer = begin(pass.problem().as_deref(), next);
    if count {
        answer.insert("matched".into(), matched.into());
    }
    if usual {
        table.drop_unset(|_| false);
    }
    table.into_answer(&mut answer, is_text);
    within(answer, bytes)
}

/// The message for a filter that is not understood, with the names that an unknown one looks like.
fn filter_error(filter: &str, error: &str) -> String {
    let words = filter.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '.' | '_' | '-'));
    let unknown = words
        .filter(|w| w.contains('.') && w.starts_with(|c: char| c.is_ascii_alphabetic()))
        .find(|w| error.contains(&format!("\"{w}\"")) && registry::lookup(w).is_none());
    let near = unknown.map(similar).unwrap_or_default();
    let hint = if near.is_empty() {
        String::new()
    } else {
        format!("; similar: {}", near.join(", "))
    };
    format!("filter: {}{hint}", visible(head(error, 500)))
}

pub(super) fn one(root: &Root, settings: &Settings, limits: &Limits, args: &Args<'_>) -> Answer {
    let opened = root.open(args.needed("capture")?)?;
    let number = args.number("frame")?.ok_or("frame is missing")?;
    let part = args.text("names")?.unwrap_or_default().to_ascii_lowercase();
    let (limit, bytes) = args.bounds()?;
    let asked = number.to_string();
    let cursor = Cursor::new(&settings.asked(&["packet", &asked, &part]), &opened.stamp);
    let from = usize::try_from(cursor.read(args.text("cursor")?)?).unwrap_or(usize::MAX);

    let mut pass = Pass::new(opened, limits)?;
    let mut dissector = Dissector::new(settings, None);
    let mut frames = 0;
    while let Some((frame, info)) = pass.next_frame()? {
        frames = frame.number;
        let (dissected, _) = dissector.frame(&frame, info);
        if frame.number != number {
            continue;
        }
        let names = all_fields().into_iter().filter(|n| n.contains(&part));
        let columns = vec!["field".to_owned(), "value".to_owned()];
        let mut table = Table::new(columns, limit, bytes.saturating_sub(500), LONG_CELL);
        let (mut at, mut more) = (0, false);
        for name in names {
            let value = cell(&frame, &dissected, name);
            if value.is_null() {
                continue;
            }
            if at >= from && !table.push(vec![name.into(), value]) {
                more = true;
                break;
            }
            at += 1;
        }
        let next = more.then(|| cursor.text(at as u64));
        let mut answer = begin(None, next);
        answer.insert("frame".into(), number.into());
        table.into_answer(&mut answer, |c| c == "value");
        return within(answer, bytes);
    }
    Err(match pass.problem() {
        Some(problem) => format!("frame {number} was not reached: {problem}"),
        None => format!("no frame {number}: the capture has {frames}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_look_alike() {
        assert_eq!(similar("http.hots").first(), Some(&"http.host"));
        assert!(similar("dns.query.name").contains(&"dns.qry.name"));
        assert!(similar("http.status_code").contains(&"http.response.code"));
        assert_eq!(similar("zzzzzz"), Vec::<&str>::new());
        assert_eq!(
            (
                distance("abc", "acb"),
                distance("abc", "abcd"),
                distance("a", "abcd")
            ),
            (1, 1, 9)
        );
    }

    #[test]
    fn numbers_and_texts() {
        let value = |name, text| json_value(name, text, Compat::default());
        assert_eq!(value("tcp.dstport", "80"), json!(80));
        assert_eq!(value("tcp.flags", "0x0002"), json!("0x0002"));
        assert_eq!(value("http.request", "True"), json!(true));
        assert_eq!(value("http.request", "1"), json!("1"));
        assert_eq!(value("http.host", "True"), json!("True"));
        assert_eq!(value("icmp.resptime", "33.3"), json!(33.3));
        assert_eq!(value("icmp.resptime", "-2"), json!(-2));
        assert_eq!(value("icmpv6.resptime", "1e-06"), json!(0.000_001));
        assert_eq!(value("ip.src", "10.0.0.1"), json!("10.0.0.1"));
        let old = |name, text| json_value(name, text, Compat::V40);
        assert_eq!(old("http.request", "1"), json!(true));
        assert_eq!(old("http.request", "0"), json!(false));
        assert_eq!(old("tcp.dstport", "1"), json!(1));
    }
}
