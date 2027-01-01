//! The names of the values of a field: `ip.proto == TCP`, `tcp.flags.syn == "Set"`.
//!
//! [`TABLE`] has what `tshark -G values` prints for the fields that oxishark knows, with the
//! releases that print a row in front of it (`*` for all). `docs/tshark-behaviour.md` describes
//! what each release does with a name.

use crate::registry::FieldDef;
use crate::value::{FieldType, Value};
use oxishark_core::Compat;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

/// The rows of `-G values` with their releases, separated by `|`; `\s` is a space at the end.
pub const TABLE: &str = include_str!("values.txt");

/// One row: the first and the last value, and their name.
type Row = (u64, u64, Box<str>);

/// What tshark registers for a field once: its names and whether it writes the values in hex.
#[derive(Debug, Clone, Default)]
struct Registered {
    rows: Vec<Row>,
    hex: bool,
}

/// How a release writes the values of a field: with their names.
#[derive(Debug, Clone)]
pub struct Names {
    table: Arc<Registered>,
    /// What stands for a value without a name.
    rest: Unnamed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unnamed {
    Missing,
    Decimal,
    /// With this number of digits.
    Hex(usize),
}

/// The values that a literal stands for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Found {
    One(u64),
    /// Several, or what depends on the frame: the name itself is compared.
    Several,
    Unknown,
}

/// A row of the table without the field: its releases, its kind and the rest.
type Line = (&'static str, &'static str, &'static str);

/// The rows of every field.
fn lines(field: &str) -> &'static [Line] {
    static INDEX: OnceLock<HashMap<&str, Vec<Line>>> = OnceLock::new();
    let index = INDEX.get_or_init(|| {
        let mut all: HashMap<&str, Vec<Line>> = HashMap::new();
        for line in TABLE.lines() {
            let mut parts = line.splitn(4, '|');
            if let (Some(releases), Some(kind @ ("V" | "R" | "T")), Some(field), Some(rest)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            {
                all.entry(field).or_default().push((releases, kind, rest));
            }
        }
        all
    });
    index.get(field).map_or(&[], Vec::as_slice)
}

/// Whether a row with these releases is one of the release `compat`.
fn is_for(releases: &str, compat: Compat) -> bool {
    let mine: &[&str] = match compat {
        Compat::V40 => &["*", "4.0"],
        Compat::V42 => &["*", "4.2"],
        Compat::V44 => &["*", "4.4"],
        Compat::V46Early => &["*", "4.6", "4.6.4"],
        Compat::V46 => &["*", "4.6", "4.6.10"],
    };
    releases.split(',').any(|r| mine.contains(&r))
}

fn number(text: &str) -> Option<u64> {
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// The values of a row: one, a range, or for a flag both.
fn rows(kind: &str, rest: &str) -> Vec<Row> {
    let name = |text: &str| text.replace("\\s", " ").into_boxed_str();
    let parts: Vec<&str> = rest.splitn(if kind == "R" { 3 } else { 2 }, '|').collect();
    match (kind, parts.as_slice()) {
        ("V", [n, text]) => number(n).map(|n| (n, n, name(text))).into_iter().collect(),
        ("R", [lo, hi, text]) => number(lo)
            .zip(number(hi))
            .map(|(lo, hi)| (lo, hi, name(text)))
            .into_iter()
            .collect(),
        ("T", [yes, no]) => vec![(1, 1, name(yes)), (0, 0, name(no))],
        _ => Vec::new(),
    }
}

/// What tshark registers for `field`, one after the other: a row for a value that there is
/// already begins the next one.
fn registered(field: &str, compat: Compat) -> Vec<Registered> {
    let mut all: Vec<Registered> = Vec::new();
    if field == "wlan.fc.subtype" {
        // (the first one, for the usual frames, has no names)
        all.push(Registered::default());
    }
    for &(releases, kind, rest) in lines(field) {
        if !is_for(releases, compat) {
            continue;
        }
        let rows = rows(kind, rest);
        let same = |r: &Row| rows.iter().any(|(lo, hi, _)| (*lo, *hi) == (r.0, r.1));
        let hex = rest.starts_with("0x");
        match all.last_mut() {
            Some(last) if !last.rows.is_empty() && !last.rows.iter().any(same) => {
                last.rows.extend(rows);
                last.hex |= hex;
            }
            _ => all.push(Registered { rows, hex }),
        }
    }
    all
}

impl Registered {
    /// The value with this name, in any letter case.
    fn find(&self, name: &str) -> Found {
        let mut found = Found::Unknown;
        for (lo, hi, text) in &self.rows {
            if !text.eq_ignore_ascii_case(name) {
                continue;
            }
            found = match found {
                Found::Unknown if lo == hi => Found::One(*lo),
                Found::One(n) if n == *lo && n == *hi => Found::One(n),
                _ => return Found::Several,
            };
        }
        found
    }

    /// The first value with this name.
    fn first(&self, name: &str) -> Found {
        let row = self.rows.iter().find(|r| r.2.eq_ignore_ascii_case(name));
        row.map_or(Found::Unknown, |r| Found::One(r.0))
    }
}

impl Names {
    /// The names that the values of `field` are written with; `None` if it has none.
    pub(crate) fn of(field: &FieldDef, compat: Compat) -> Option<Self> {
        let mut all = registered(field.name, compat);
        let own = match (compat, field.name) {
            _ if all.is_empty() => return None,
            (Compat::V46Early | Compat::V46, "vlan.priority") => 1,
            (Compat::V46Early | Compat::V46, _) => 0,
            // (up to 4.4 the last one counts for every frame, and no text of a flag is known)
            _ => all.len() - 1,
        };
        let mut table = if own < all.len() {
            all.swap_remove(own)
        } else {
            Registered::default()
        };
        if compat == Compat::V44 && field.ty == FieldType::Bool {
            table.rows.clear();
        }
        let rest = match (compat, field.ty) {
            (Compat::V46Early | Compat::V46, FieldType::Uint(bits)) if table.hex => {
                Unnamed::Hex(bits.div_ceil(4) as usize)
            }
            (Compat::V46Early | Compat::V46, _) => Unnamed::Decimal,
            _ => Unnamed::Missing,
        };
        Some(Self {
            table: Arc::new(table),
            rest,
        })
    }

    /// The text of a value; `None` if it has none.
    pub(crate) fn text(&self, value: &Value) -> Option<String> {
        let n = match value {
            Value::Uint(n) => *n,
            Value::Bool(b) => u64::from(*b),
            _ => return None,
        };
        let mut rows = self.table.rows.iter();
        if let Some((.., name)) = rows.find(|(lo, hi, _)| (*lo..=*hi).contains(&n)) {
            return Some(name.to_string());
        }
        match self.rest {
            Unnamed::Missing => None,
            Unnamed::Decimal => Some(n.to_string()),
            Unnamed::Hex(digits) => Some(format!("0x{n:0digits$x}")),
        }
    }
}

/// What the literal `name` stands for next to `field`; `None` if the field has no names.
///
/// tshark registers a few fields more than once, each time with other names (`vlan.priority` five
/// times). Up to 4.4 a text in quotes is looked up in the first of these tables and a word in the
/// last one. 4.6 takes all of them, and if they do not agree, the name that the frame shows.
pub(crate) fn find(field: &FieldDef, compat: Compat, quoted: bool, name: &str) -> Option<Found> {
    let mut all = registered(field.name, compat);
    if all.is_empty() && field.ty == FieldType::Bool {
        let rows = rows("T", "True|False");
        all.push(Registered { rows, hex: false });
    }
    let mut tables = match compat {
        Compat::V46Early | Compat::V46 => all.as_slice(),
        _ if quoted => all.get(..1)?,
        _ => all.last().map(std::slice::from_ref)?,
    }
    .iter();
    if compat.is_40_or_42() {
        // (a field with names for ranges takes none)
        let table = tables
            .next()
            .filter(|t| t.rows.iter().all(|r| r.0 == r.1))?;
        return (!table.rows.is_empty()).then(|| table.first(name));
    }
    let first = tables.next()?.find(name);
    let (mut same, mut known) = (true, first != Found::Unknown);
    for table in tables {
        let found = table.find(name);
        known |= found != Found::Unknown;
        same &= found == first;
    }
    Some(match first {
        _ if !known => Found::Unknown,
        first if same => first,
        _ => Found::Several,
    })
}

/// The texts of a flag for an error message: `"Set" or "Not set"`.
pub(crate) fn choices(field: &FieldDef, compat: Compat) -> String {
    let first = registered(field.name, compat).into_iter().next();
    let rows = first.map_or_else(|| rows("T", "True|False"), |t| t.rows);
    let names: Vec<String> = rows.iter().map(|r| format!("\"{}\"", r.2)).collect();
    names.join(" or ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::lookup;

    fn one(field: &str, compat: Compat, name: &str) -> Option<Found> {
        find(lookup(field).unwrap(), compat, true, name)
    }

    fn text(field: &str, compat: Compat, value: &Value) -> Option<String> {
        Names::of(lookup(field).unwrap(), compat)
            .unwrap()
            .text(value)
    }

    #[test]
    fn every_row_can_be_read() {
        for line in TABLE.lines() {
            let parts: Vec<&str> = line.splitn(4, '|').collect();
            let [_, kind, _, rest] = parts[..] else {
                panic!("{line}");
            };
            assert!(
                matches!(kind, "E" | "U") || !rows(kind, rest).is_empty(),
                "{line}"
            );
        }
    }

    #[test]
    fn names_to_values() {
        assert_eq!(one("ip.proto", Compat::V46, "udp"), Some(Found::One(17)));
        assert_eq!(one("ip.proto", Compat::V46, "ud"), Some(Found::Unknown));
        assert_eq!(one("ip.ttl", Compat::V46, "udp"), None);
        assert_eq!(
            one("tcp.flags.syn", Compat::V42, "not set"),
            Some(Found::One(0))
        );
        // A release has its own names.
        let aaaa = |compat| one("dns.qry.type", compat, "AAAA");
        assert_eq!(aaaa(Compat::V40), Some(Found::Unknown));
        assert_eq!(aaaa(Compat::V42), Some(Found::One(28)));
        // Several values: the first one up to 4.2, from 4.4 on the name.
        let reserved = |compat| one("arp.opcode", compat, "reserved");
        assert_eq!(reserved(Compat::V42), Some(Found::One(0)));
        assert_eq!(reserved(Compat::V44), Some(Found::Several));
        // A range.
        let errors = |compat| one("dns.opt.ext_error.info_code", compat, "unassigned");
        assert_eq!(errors(Compat::V42), None);
        assert_eq!(errors(Compat::V44), Some(Found::Several));
    }

    #[test]
    fn fields_with_several_tables() {
        let priority = lookup("vlan.priority").unwrap();
        let of = |compat, quoted, name| find(priority, compat, quoted, name);
        for compat in [Compat::V40, Compat::V42, Compat::V44] {
            assert_eq!(of(compat, true, "Background"), Some(Found::One(1)));
            assert_eq!(of(compat, false, "Background"), Some(Found::Unknown));
        }
        assert_eq!(of(Compat::V46, true, "Background"), Some(Found::Several));
        assert_eq!(
            of(Compat::V46, true, "Network Control"),
            Some(Found::One(7))
        );
        let two = Value::Uint(2);
        assert_eq!(
            text("vlan.priority", Compat::V46, &two).as_deref(),
            Some("Excellent Effort")
        );
        assert_eq!(
            text("vlan.priority", Compat::V44, &two).as_deref(),
            Some("Critical Applications, Drop Eligible")
        );
    }

    #[test]
    fn values_to_names() {
        let n = Value::Uint;
        let of = |field, compat, v: Value| text(field, compat, &v);
        assert_eq!(of("ip.proto", Compat::V46, n(6)).as_deref(), Some("TCP"));
        assert_eq!(of("arp.opcode", Compat::V44, n(77)), None);
        assert_eq!(of("arp.opcode", Compat::V46, n(77)).as_deref(), Some("77"));
        assert_eq!(
            of("eth.type", Compat::V46, n(0x1234)).as_deref(),
            Some("0x1234")
        );
        assert_eq!(
            of("igmp.type", Compat::V46, n(0xf)).as_deref(),
            Some("0x0f")
        );
        let syn = |compat| of("tcp.flags.syn", compat, Value::Bool(true));
        assert_eq!(syn(Compat::V46).as_deref(), Some("Set"));
        assert_eq!(syn(Compat::V44), None);
        assert_eq!(
            of("dns.opt.ext_error.info_code", Compat::V46, n(40)).as_deref(),
            Some("Unassigned")
        );
    }
}
