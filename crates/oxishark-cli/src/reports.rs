//! Reference metadata observed with the tshark binaries (see docs/tshark-behaviour.md).
//! fields.txt, values.txt, decodes.txt and ftypes.txt use pipes to preserve empty trailing columns. Each row begins
//! with its release families or "*" for all releases.
use oxishark_core::{Compat, table};
use std::io::{self, Write};
use std::process::ExitCode;

pub(crate) fn family(compat: Compat) -> &'static str {
    match compat {
        // The 4.0 and 4.2 dissection profiles coincide but the reports differ.
        Compat::V42
            if std::env::var("OXISHARK_COMPAT")
                .is_ok_and(|v| v.trim().split('.').take(2).eq(["4", "0"])) =>
        {
            "4.0"
        }
        Compat::V42 => "4.2",
        Compat::V44 => "4.4",
        Compat::V46Early | Compat::V46 => "4.6",
    }
}

fn listed(name: &str) -> bool {
    table::is_supported_field(name)
        || oxishark_filter::registry::lookup(name)
            .is_some_and(oxishark_filter::registry::FieldDef::is_header_flag)
}

fn versioned(out: &mut impl Write, version: &str, rows: &str) -> io::Result<()> {
    for line in rows.lines() {
        let Some((versions, row)) = line.split_once('|') else {
            continue;
        };
        if versions != "*" && !versions.split(',').any(|v| v == version) {
            continue;
        }
        if row.starts_with("F|") && !row.split('|').nth(2).is_some_and(listed) {
            continue;
        }
        // Both enum metadata and individual values carry the field in column two.
        if (row.starts_with("V|") || row.starts_with("E|") || row.starts_with("T|"))
            && !row.split('|').nth(1).is_some_and(listed)
        {
            continue;
        }
        // Preserve a trailing space observed in the PPP glossary.
        let row = row.replace(r"\s", " ");
        writeln!(out, "{}", row.replace('|', "\t"))?;
    }
    Ok(())
}

fn protocols(out: &mut impl Write, version: &str) -> io::Result<()> {
    for row in include_str!("protocols.tsv").lines() {
        if version == "4.0" {
            writeln!(
                out,
                "{}",
                row.split('\t').take(3).collect::<Vec<_>>().join("\t")
            )?;
        } else {
            writeln!(out, "{row}")?;
        }
    }
    Ok(())
}

pub(crate) fn handle(args: &[String], compat: Compat) -> Option<ExitCode> {
    let name = match args {
        [flag, value] if flag == "-G" => value.as_str(),
        [flag] => flag.strip_prefix("-G")?,
        _ => return None,
    };
    let version = family(compat);
    let mut out = io::stdout().lock();
    let result = match name {
        "defaultprefs" => {
            crate::args::preference_defaults()
                .into_iter()
                .try_for_each(|(name, enabled)| {
                    let value = if enabled { "TRUE" } else { "FALSE" };
                    writeln!(out, "#{name}: {value}")
                })
        }
        "fields" => versioned(&mut out, version, include_str!("fields.txt")),
        "values" => versioned(&mut out, version, include_str!("values.txt")),
        "ftypes" => versioned(&mut out, version, include_str!("ftypes.txt")),
        "dissector-tables" => out.write_all(include_bytes!("tables.tsv")),
        "decodes" => versioned(&mut out, version, include_str!("decodes.txt")),
        "protocols" => protocols(&mut out, version),
        _ => return None,
    };
    Some(match super::sink(result.and_then(|()| out.flush())) {
        super::Sink::Failed(code) => code,
        _ => ExitCode::SUCCESS,
    })
}
