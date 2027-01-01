//! Reference metadata observed with the tshark binaries (see docs/tshark-behaviour.md).
//! The versioned reports use pipes to preserve empty trailing columns. Each row begins
//! with its release families or "*" for all releases.
mod elastic;
use crate::args::CliError;
use oxishark_core::options::Decoding;
use oxishark_core::{Compat, table};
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

/// The release inside a family that a row can be limited to: `4.6.4` stands for 4.6.0 to 4.6.9 (what
/// Ubuntu 26.04 ships) and `4.6.10` for 4.6.10 and newer. A row marked `4.6` is for both.
fn release(compat: Compat) -> &'static str {
    match compat {
        Compat::V46Early => "4.6.4",
        Compat::V46 => "4.6.10",
        _ => "",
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
        || crate::columns::is_column(name)
        || table::is_supported_field(name)
        || oxishark_filter::registry::lookup(name)
            .is_some_and(oxishark_filter::registry::FieldDef::is_header_flag)
}

fn selected_rows<'a>(version: &'a str, rows: &'a str) -> impl Iterator<Item = &'a str> {
    // Once for all the rows: it reads the environment.
    let release = release(crate::compat());
    rows.lines().filter_map(move |line| {
        let (versions, row) = line.split_once('|')?;
        if versions != "*"
            && !versions
                .split(',')
                .any(|v| v == version || (!release.is_empty() && v == release))
        {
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

/// Port names for `-N t` (IANA registry, `oxishark_core::names`). The 4.0 profile keeps the
/// numbers: its labels repeat the port in both places.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Services {
    /// Nothing for numbers only.
    names: Option<oxishark_core::Compat>,
}

impl Services {
    /// Numbers only: a label that always shows the number twice.
    pub(crate) const NONE: Self = Self { names: None };

    pub(crate) fn for_profile(compat: oxishark_core::Compat) -> Self {
        Self {
            names: Some(compat).filter(|compat| *compat != oxishark_core::Compat::V40),
        }
    }

    pub(crate) fn get(
        self,
        transport: oxishark_core::names::Transport,
        port: u16,
    ) -> Option<&'static str> {
        self.names
            .and_then(|compat| oxishark_core::names::service_name_in(compat, transport, port))
    }
}

fn column_formats(out: &mut impl Write, version: &str) -> io::Result<()> {
    for row in selected_rows(version, include_str!("column-formats.txt")) {
        let mut cells = row.split('|');
        if let (Some(code), Some(label), Some(field)) = (cells.next(), cells.next(), cells.next()) {
            if version == "4.6" {
                let prefix = if field.is_empty() { "" } else { "_ws.col." };
                writeln!(out, "{code}\t{label:35}\t{prefix}{field}")?;
            } else {
                writeln!(out, "{code}\t{label}")?;
            }
        }
    }
    Ok(())
}

fn field_count(out: &mut impl Write, version: &str) -> io::Result<()> {
    // The glossary is embedded once for all profiles. No heap table or
    // spare slots are allocated. Each active key has exactly one row.
    let glossary = include_str!("fields.txt");
    let mut total = 0usize;
    let mut protocols = 0usize;
    for row in selected_rows(version, glossary) {
        total += 1;
        protocols += usize::from(row.starts_with("P|"));
    }
    writeln!(out, "There are {total} header fields registered, of which:")?;
    writeln!(out, "\t0 are deregistered")?;
    writeln!(out, "\t{protocols} are protocols")?;
    writeln!(out, "\t0 have the same name as another field\n")?;
    writeln!(out, "0 fields were pre-allocated.\n")?;
    writeln!(out, "The header field table consumes 0 KiB of memory.")?;
    writeln!(
        out,
        "The fields themselves consume {} KiB of memory.",
        glossary.len() / 1024
    )
}

fn field_prefix(version: &str, prefix: &str) -> ExitCode {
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
        // A row that not every release has starts with those that do, and a bar. Only the
        // families are compared here: this report has no row for a single release of a family.
        let row = match row.split_once('|') {
            Some((versions, _)) if !versions.split(',').any(|v| v == version) => continue,
            Some((_, row)) => row,
            None => row,
        };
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

fn print_preferences(out: &mut impl Write, decoding: &Decoding) -> io::Result<()> {
    let defaults = Decoding::default().preferences();
    for ((name, enabled), (_, default)) in decoding.preferences().into_iter().zip(defaults) {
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
    let mut decoding = Decoding::default();
    for value in overrides {
        if let Err(err) = decoding.set_preference(value).map_err(CliError::from) {
            eprintln!("oxishark: {}", err.message);
            return Some(ExitCode::from(err.code));
        }
    }
    if name == "defaultprefs" {
        decoding = Decoding::default();
    }
    let mut out = io::stdout().lock();
    Some(finish(print_preferences(&mut out, &decoding), &mut out))
}

fn finish(result: io::Result<()>, out: &mut impl Write) -> ExitCode {
    match super::sink(result.and_then(|()| out.flush())) {
        super::Sink::Failed(code) => code,
        _ => ExitCode::SUCCESS,
    }
}

pub(crate) fn reports(version: &str) -> impl Iterator<Item = (&'static str, &'static str)> {
    [
        ("column-formats", "Reference column format codes"),
        ("decodes", "Protocol bindings by selector"),
        ("dissector-tables", "Selector types and table properties"),
        ("dissectors", "Named dissectors"),
        (
            "elastic-mapping",
            "Elasticsearch mapping for mapped glossary fields",
        ),
        ("fieldcount", "Local field and protocol counts"),
        ("fields", "Field glossary"),
        ("ftypes", "Field types and widths"),
        ("heuristic-decodes", "Heuristic registrations"),
        ("plugins", "Loaded plugins"),
        ("protocols", "Protocol names and filter keys"),
        ("services", "Service names for listed transport bindings"),
        ("values", "Labels for field values"),
        ("currentprefs", "Current preference values"),
        ("defaultprefs", "Default preference values"),
    ]
    .into_iter()
    .filter(move |(name, _)| version != "4.0" || !matches!(*name, "dissectors" | "services"))
}

fn help(out: &mut impl Write, version: &str) -> io::Result<()> {
    writeln!(
        out,
        "OxiShark {} (profile {version})\n\nUsage: oxishark -G <report>\n",
        env!("CARGO_PKG_VERSION")
    )?;
    for (name, description) in reports(version) {
        writeln!(out, "  -G {name:22}{description}")?;
    }
    if matches!(version, "4.4" | "4.6") {
        writeln!(
            out,
            "\nUse -G fields,<prefix> to list matching field names and labels."
        )?;
    }
    Ok(())
}

pub(crate) fn handle(args: &[String], compat: Compat) -> Option<ExitCode> {
    let version = family(compat);
    if let Some(code) =
        elastic::filtered(args, version).or_else(|| preference_report(args, version))
    {
        return Some(code);
    }
    let mut out = io::stdout().lock();
    let name = match args {
        [flag, value] if flag == "-G" => value.as_str(),
        [flag, value, trailing]
            if flag == "-G" && matches!(value.as_str(), "help" | "?") && trailing == "-n" =>
        {
            value.as_str()
        }
        [flag] if flag == "-G" => {
            if version == "4.6" {
                eprintln!("oxishark: option requires an argument: G");
                let _ = finish(help(&mut out, version), &mut out);
                return Some(ExitCode::from(1));
            }
            if version == "4.4" {
                eprintln!(
                    "-G with no argument is deprecated and will removed in a future version.\nGenerating fields glossary."
                );
            }
            "fields"
        }
        [flag] => {
            let name = flag.strip_prefix("-G")?;
            if version != "4.6" {
                eprintln!("oxishark: -G only valid as first option");
                return Some(ExitCode::from(1));
            }
            name
        }
        _ => return None,
    };
    if let Some(prefix) = name.strip_prefix("fields,") {
        return Some(field_prefix(version, prefix));
    }
    let result = match name {
        "help" | "?" => help(&mut out, version),
        "column-formats" => column_formats(&mut out, version),
        // This build loads no plugins. Never enumerate another program's files.
        "plugins" => Ok(()),
        "fieldcount" => field_count(&mut out, version),
        "fields" => versioned(&mut out, version, include_str!("fields.txt")),
        "values" => versioned(&mut out, version, oxishark_filter::names::TABLE),
        "ftypes" => versioned(&mut out, version, include_str!("ftypes.txt")),
        "dissectors" if version != "4.0" => {
            versioned(&mut out, version, include_str!("dissectors.txt"))
        }
        "dissector-tables" => out.write_all(include_bytes!("tables.tsv")),
        "heuristic-decodes" => versioned(&mut out, version, include_str!("heuristics.txt")),
        "decodes" => versioned(&mut out, version, include_str!("decodes.txt")),
        "protocols" => protocols(&mut out, version),
        "elastic-mapping" => elastic::write(&mut out, version, None),
        "services" if version != "4.0" => {
            versioned(&mut out, version, include_str!("services.txt"))
        }
        "enterprises" | "folders" | "manuf" => {
            eprintln!("oxishark: unsupported report {name}, see -G help");
            return Some(ExitCode::from(2));
        }
        _ => {
            eprintln!(
                r#"oxishark: Invalid "{name}" option for -G flag, enter -G help for more help."#
            );
            return Some(ExitCode::from(1));
        }
    };
    Some(finish(result, &mut out))
}

#[cfg(test)]
mod tests {
    /// The first column of the data files: `*`, or families and releases separated by commas.
    /// A row with any other word would never be selected (and would be dropped without a word).
    #[test]
    fn every_first_column_is_a_star_a_family_or_a_release() {
        const TOKENS: &[&str] = &["4.0", "4.2", "4.4", "4.6", "4.6.4", "4.6.10"];
        let files: [(&str, &str); 9] = [
            ("column-formats.txt", include_str!("column-formats.txt")),
            ("decodes.txt", include_str!("decodes.txt")),
            ("dissectors.txt", include_str!("dissectors.txt")),
            ("fields.txt", include_str!("fields.txt")),
            ("ftypes.txt", include_str!("ftypes.txt")),
            ("heuristics.txt", include_str!("heuristics.txt")),
            ("services.txt", include_str!("services.txt")),
            ("protocols.tsv", include_str!("protocols.tsv")),
            ("names::TABLE", oxishark_filter::names::TABLE),
        ];
        for (name, text) in files {
            for (number, line) in text.lines().enumerate() {
                // A row of protocols.tsv that every release has has no first column.
                let Some((versions, _)) = line.split_once('|') else {
                    assert_eq!(
                        name,
                        "protocols.tsv",
                        "{name}:{}: no bar: {line}",
                        number + 1
                    );
                    continue;
                };
                let ok =
                    versions == "*" || versions.split(',').all(|token| TOKENS.contains(&token));
                assert!(
                    ok,
                    "{name}:{}: unknown release token in {versions:?}",
                    number + 1
                );
            }
        }
    }
}
