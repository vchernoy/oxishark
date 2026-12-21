//! Reference metadata observed with the tshark binaries (see docs/tshark-behaviour.md).
//! The versioned reports use pipes to preserve empty trailing columns. Each row begins
//! with its release families or "*" for all releases.
use oxishark_core::{Compat, Prefs, table};
use std::io::{self, Write};
use std::process::ExitCode;

pub(crate) fn family(compat: Compat) -> &'static str {
    match compat {
        Compat::V40 => "4.0",
        Compat::V42 => "4.2",
        Compat::V44 => "4.4",
        Compat::V46Early | Compat::V46 => "4.6",
    }
}

fn listed(name: &str) -> bool {
    if crate::args::PACKET_COLUMNS.contains(&name) {
        return true;
    }
    matches!(
        name,
        crate::args::IF_NAME | crate::args::IF_DESCRIPTION | crate::args::COMMENT
    ) || crate::time_fields::NAMES.contains(&name)
        || table::is_supported_field(name)
        || oxishark_filter::registry::lookup(name)
            .is_some_and(oxishark_filter::registry::FieldDef::is_header_flag)
}

fn selected_rows<'a>(version: &'a str, rows: &'a str) -> impl Iterator<Item = &'a str> {
    rows.lines().filter_map(move |line| {
        let (versions, row) = line.split_once('|')?;
        if versions != "*" && !versions.split(',').any(|v| v == version) {
            return None;
        }
        if row.starts_with("F|") && !row.split('|').nth(2).is_some_and(listed) {
            return None;
        }
        // Both enum metadata and individual values carry the field in column two.
        if (row.starts_with("V|")
            || row.starts_with("E|")
            || row.starts_with("T|")
            || row.starts_with("R|"))
            && !row.split('|').nth(1).is_some_and(listed)
        {
            return None;
        }
        Some(row)
    })
}

fn versioned(out: &mut impl Write, version: &str, rows: &str) -> io::Result<()> {
    for row in selected_rows(version, rows) {
        // Preserve a trailing space observed in the PPP glossary.
        let row = row.replace(r"\s", " ");
        writeln!(out, "{}", row.replace('|', "\t"))?;
    }
    Ok(())
}

fn field_prefix(version: &str, prefix: &str, attached: bool) -> ExitCode {
    if attached && version != "4.6" {
        eprintln!("oxishark: -G only valid as first option");
        return ExitCode::from(1);
    }
    if !matches!(version, "4.4" | "4.6") {
        eprintln!(
            r#"oxishark: Invalid "fields,{prefix}" option for -G flag, enter -G help for more help."#
        );
        return ExitCode::from(1);
    }
    let mut matches = selected_rows(version, include_str!("fields.txt"))
        .filter_map(|row| {
            let mut columns = row.split('|').skip(1);
            let label = columns.next()?;
            let name = columns.next()?;
            name.starts_with(prefix).then_some((name, label))
        })
        .peekable();
    if matches.peek().is_none() {
        eprintln!(r#"oxishark: No field or protocol begins with "{prefix}""#);
        return ExitCode::from(1);
    }
    let mut out = io::stdout().lock();
    let result = matches.try_for_each(|(name, label)| writeln!(out, "{name}\t{label}"));
    finish(result, &mut out)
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

fn print_preferences(out: &mut impl Write, prefs: Prefs, defrag: bool) -> io::Result<()> {
    let defaults = crate::args::preferences(Prefs::default(), true);
    for ((name, enabled), (_, default)) in crate::args::preferences(prefs, defrag)
        .into_iter()
        .zip(defaults)
    {
        let prefix = if enabled == default { "#" } else { "" };
        let value = if enabled { "TRUE" } else { "FALSE" };
        writeln!(out, "{prefix}{name}: {value}")?;
    }
    Ok(())
}

/// Recognize only the report and preference flags. Leave capture invocations
/// and unrelated reports to their usual parsers.
fn preference_report(args: &[String], version: &str) -> Option<ExitCode> {
    let mut report = None;
    let mut overrides = Vec::new();
    let mut it = args.iter().map(String::as_str);
    while let Some(flag) = it.next() {
        if let Some(rest) = flag.strip_prefix("-G") {
            let name = if rest.is_empty() { it.next()? } else { rest };
            if !matches!(name, "defaultprefs" | "currentprefs") || report.is_some() {
                return None;
            }
            if version != "4.6" && (flag != "-G" || !overrides.is_empty()) {
                eprintln!("oxishark: -G only valid as first option");
                return Some(ExitCode::from(1));
            }
            report = Some(name);
            if version != "4.6" {
                // Earlier releases print the report before reading trailing options.
                break;
            }
        } else {
            let rest = flag.strip_prefix("-o")?;
            overrides.push(if rest.is_empty() { it.next()? } else { rest });
        }
    }
    let name = report?;
    let mut prefs = Prefs::default();
    let mut defrag = true;
    for value in overrides {
        match crate::args::apply_pref(&mut prefs, value) {
            Ok(Some(value)) => defrag = value,
            Ok(None) => {}
            Err(err) => {
                eprintln!("oxishark: {}", err.message);
                return Some(ExitCode::from(err.code));
            }
        }
    }
    if name == "defaultprefs" {
        prefs = Prefs::default();
        defrag = true;
    }
    let mut out = io::stdout().lock();
    Some(finish(print_preferences(&mut out, prefs, defrag), &mut out))
}

fn finish(result: io::Result<()>, out: &mut impl Write) -> ExitCode {
    match super::sink(result.and_then(|()| out.flush())) {
        super::Sink::Failed(code) => code,
        _ => ExitCode::SUCCESS,
    }
}

pub(crate) fn handle(args: &[String], compat: Compat) -> Option<ExitCode> {
    let version = family(compat);
    if let Some(code) = preference_report(args, version) {
        return Some(code);
    }
    let name = match args {
        [flag, value] if flag == "-G" => value.as_str(),
        [flag] => flag.strip_prefix("-G")?,
        _ => return None,
    };
    if let Some(prefix) = name.strip_prefix("fields,") {
        return Some(field_prefix(version, prefix, args.len() == 1));
    }
    let mut out = io::stdout().lock();
    let result = match name {
        "fields" => versioned(&mut out, version, include_str!("fields.txt")),
        "values" => versioned(&mut out, version, include_str!("values.txt")),
        "ftypes" => versioned(&mut out, version, include_str!("ftypes.txt")),
        "dissectors" if args.len() == 1 && version != "4.6" => {
            eprintln!("oxishark: -G only valid as first option");
            return Some(ExitCode::from(1));
        }
        "dissectors" if version == "4.0" => {
            eprintln!(
                r#"oxishark: Invalid "dissectors" option for -G flag, enter -G help for more help."#
            );
            return Some(ExitCode::from(1));
        }
        "dissectors" => versioned(&mut out, version, include_str!("dissectors.txt")),
        "dissector-tables" => out.write_all(include_bytes!("tables.tsv")),
        "heuristic-decodes" => versioned(&mut out, version, include_str!("heuristics.txt")),
        "decodes" => versioned(&mut out, version, include_str!("decodes.txt")),
        "protocols" => protocols(&mut out, version),
        _ => return None,
    };
    Some(finish(result, &mut out))
}
