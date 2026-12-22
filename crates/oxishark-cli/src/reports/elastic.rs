//! Project the local field glossary onto the nested Elasticsearch mapping.
use super::{finish, selected_rows};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::process::ExitCode;

fn kind(version: &str, name: &str, ty: &str) -> Option<&'static str> {
    Some(match ty {
        "FT_INT8" if version == "4.6" => "byte",
        "FT_UINT64" if version == "4.6" => "unsigned long",
        "FT_ABSOLUTE_TIME" if version == "4.6" => "date_nanos",
        "FT_RELATIVE_TIME" if version == "4.6" => "double",
        "FT_DOUBLE" if version == "4.6" => "double",
        "FT_DOUBLE" => "float",
        "FT_BOOLEAN" => "boolean",
        "FT_BYTES" if version != "4.6" => "byte",
        "FT_IPv4" | "FT_IPv6" => "ip",
        "FT_ABSOLUTE_TIME" | "FT_RELATIVE_TIME" => "date",
        // Both WLAN subfields map to integer despite their byte-wide glossary type.
        "FT_UINT8" if matches!(name, "wlan.fc.type" | "wlan.fc.subtype") => "integer",
        // Observed: a 16-bit glossary type that tshark maps to short (a one-byte length on the wire).
        "FT_UINT16" if name == "tls.handshake.session_id_length" => "short",
        "FT_INT8" | "FT_UINT8" => "short",
        "FT_UINT16" | "FT_UINT24" | "FT_INT32" => "integer",
        "FT_UINT32" | "FT_UINT64" | "FT_FRAMENUM" => "long",
        _ => return None,
    })
}

pub(super) fn write(out: &mut impl Write, version: &str, filter: Option<&str>) -> io::Result<()> {
    let mut groups = BTreeMap::<_, BTreeMap<_, _>>::new();
    for row in selected_rows(version, include_str!("../fields.txt")) {
        let mut cols = row.split('|');
        if cols.next() != Some("F") {
            continue;
        }
        let (Some(name), Some(ty), Some(protocol)) = (cols.nth(1), cols.next(), cols.next()) else {
            continue;
        };
        if filter.is_some_and(|list| !list.split(',').any(|p| p == protocol)) {
            continue;
        }
        if let Some(mapped) = kind(version, name, ty) {
            // Keys come exclusively from the embedded glossary.
            let key = format!("{}_{}", protocol.replace('.', "_"), name.replace('.', "_"));
            groups.entry(protocol).or_default().insert(key, mapped);
        }
    }
    writeln!(out, "{{")?;
    if version == "4.6" {
        writeln!(out, r#"  "index_patterns": ["packets-*"],"#)?;
    }
    out.write_all(
        br#"  "settings": {"index.mapping.total_fields.limit": 1000000},
  "mappings": {
"#,
    )?;
    if version != "4.6" {
        writeln!(out, r#"    "dynamic": false,"#)?;
    }
    out.write_all(
        br#"    "properties": {
      "timestamp": {"type": "date"},
      "layers": {"properties": {"#,
    )?;
    for (i, (protocol, fields)) in groups.into_iter().enumerate() {
        if i != 0 {
            write!(out, ",")?;
        }
        write!(out, "\n        \"{protocol}\": {{\"properties\": {{")?;
        for (n, (key, ty)) in fields.into_iter().enumerate() {
            if n != 0 {
                write!(out, ",")?;
            }
            write!(out, "\n          \"{key}\": {{\"type\": \"{ty}\"}}")?;
        }
        out.write_all(b"\n        }}")?;
    }
    out.write_all(b"\n      }}\n    }\n  }\n}\n")
}

pub(super) fn filtered(args: &[String], version: &str) -> Option<ExitCode> {
    let mut report = false;
    let mut protocols = None;
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if let Some(rest) = flag.strip_prefix("-G") {
            let name = if rest.is_empty() { it.next()? } else { rest };
            if name != "elastic-mapping" || report {
                return None;
            }
            if version != "4.6" && (!rest.is_empty() || protocols.is_some()) {
                eprintln!("oxishark: -G only valid as first option");
                return Some(ExitCode::from(1));
            }
            report = true;
        } else {
            if protocols.is_some() {
                return None;
            }
            protocols = Some(if flag == "--elastic-mapping-filter" {
                it.next()?
            } else {
                flag.strip_prefix("--elastic-mapping-filter=")?
            });
        }
    }
    if !report || protocols.is_none() {
        return None;
    }
    let mut out = io::stdout().lock();
    Some(finish(write(&mut out, version, protocols), &mut out))
}
