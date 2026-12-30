//! Strict input for a selection of complete files or snapshots, without a filesystem.
//! The directory reader can tolerate a partial last row in a growing log. Here it
//! would silently drop evidence, so validate the whole file before projecting it.

use super::{EMPTY, LogSpec, Output, UNSET, log, rules, specs};

const FILE_BYTES: usize = 8 * 1024 * 1024;
const LINE_BYTES: usize = 64 * 1024;
const ROWS: usize = 50_000;
const COLUMNS: usize = 128;

/// One selected log in its original row order.
pub struct Imported {
    /// Rows in the same canonical layout as [`crate::read::log()`]. Missing columns project to `-`.
    pub output: Output,
    /// Original names and types, including extensions omitted from the projection.
    /// Check presence here to distinguish a missing column from an unset cell.
    pub columns: Vec<(String, String)>,
    /// One-based input line for each output row, before sorting or filtering.
    pub lines: Vec<usize>,
    /// Whether the file ended with a `#close` directive. A snapshot may lack one.
    pub closed: bool,
}

/// Import 1–16 default Zeek TSV files in selection order, identified by `#path`.
/// The caller can pair each result with the original bytes by position. No files
/// are opened and no rules are run. Values other than `ts` remain opaque text.
///
/// # Errors
/// Reject the whole selection on an unknown or duplicate log, invalid header,
/// incompatible known type, malformed row or exceeded limit. Limits are `8 MiB` per
/// file, `16 MiB` and 50,000 rows total, `64 KiB` per line and 128 columns per log.
pub fn import(files: &[&[u8]]) -> Result<Vec<Imported>, String> {
    select(files, false, |meta, bytes| {
        let output = log(meta.spec.ok_or("unsupported #path")?, bytes)?;
        if output.rows.len() != meta.lines.len() {
            return Err("projection lost source rows".into());
        }
        Ok(Imported {
            output,
            columns: meta.columns,
            lines: meta.lines,
            closed: meta.closed,
        })
    })
}

/// Source metadata only. No projected rows or rule input.
pub struct ViewerLog<'a> {
    /// Original validated Zeek identifier, independent of the filename.
    pub path: &'a str,
    /// A registered schema, or None for a generic external log.
    pub spec: Option<&'static LogSpec>,
    /// Original field names and types in source order.
    pub columns: Vec<(String, String)>,
    /// One-based source line of each row.
    pub lines: Vec<usize>,
    /// Whether a closing directive was present.
    pub closed: bool,
}

/// Inspect a viewer selection with the same bounds as [`import`]. Unknown
/// schemas are display-only and their non-time columns remain opaque.
///
/// # Errors
/// Reject the entire selection for unsafe or duplicate paths, malformed
/// input, incompatible known types or exceeded limits.
pub fn inspect_selection<'a>(files: &[&'a [u8]]) -> Result<Vec<ViewerLog<'a>>, String> {
    select(files, true, |meta, _| Ok(meta))
}

fn select<'a, T>(
    files: &[&'a [u8]],
    generic: bool,
    finish: impl Fn(ViewerLog<'a>, &'a [u8]) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    if !(1..=16).contains(&files.len()) {
        return Err("select 1 to 16 logs".into());
    }
    let mut remaining = 2 * FILE_BYTES;
    for (index, file) in files.iter().enumerate() {
        if file.len() > FILE_BYTES || file.len() > remaining {
            return Err(format!(
                "file {}: limit 8 MiB each, 16 MiB total",
                index + 1
            ));
        }
        remaining -= file.len();
    }

    let registry = specs();
    let mut logs = Vec::new();
    let mut paths = Vec::new();
    let mut rows = ROWS;
    for (index, file) in files.iter().enumerate() {
        let number = index + 1;
        let context = |e: String| format!("file {number}: {e}");
        let selected = parse(file, &registry, rows, generic).map_err(context)?;
        let path = selected.path;
        if paths.contains(&path) {
            return Err(format!("file {number}: duplicate log {path}"));
        }
        rows -= selected.lines.len();
        paths.push(path);
        logs.push(finish(selected, file).map_err(context)?);
    }
    Ok(logs)
}

fn directive<'a>(line: &'a str, name: &str) -> Result<&'a str, String> {
    line.strip_prefix(name)
        .and_then(|s| s.strip_prefix('\t'))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("expected {name}"))
}

fn stamp(line: &str, name: &str) -> Result<(), String> {
    if directive(line, name)?.contains('\t') {
        return Err(format!("extra cells in {name}"));
    }
    Ok(())
}

fn schema(
    spec: Option<&LogSpec>,
    fields: &str,
    types: &str,
) -> Result<Vec<(String, String)>, String> {
    let mut columns: Vec<(String, String)> = Vec::new();
    let mut kinds = types.split('\t');
    for name in fields.split('\t') {
        if columns.len() == COLUMNS {
            return Err("more than 128 columns".into());
        }
        let kind = kinds.next().ok_or("too few types")?;
        if name.is_empty() || kind.is_empty() || name.contains(char::is_whitespace) {
            return Err("invalid column name or empty type".into());
        }
        if columns.iter().any(|(n, _)| n == name) {
            return Err(format!("duplicate column {name}"));
        }
        let known = spec.and_then(|s| s.fields.iter().find(|(n, _)| *n == name));
        if known.is_some_and(|(_, expected)| kind != *expected)
            || (spec.is_none() && name == "ts" && kind != "time")
        {
            return Err(format!("wrong type for {name}"));
        }
        columns.push((name.to_owned(), kind.to_owned()));
    }
    if kinds.next().is_some() {
        return Err("too many types".into());
    }
    Ok(columns)
}

fn validate_row(line: &str, width: usize, time: usize) -> Result<(), String> {
    let mut cells = line.split('\t');
    let ts = cells.nth(time).ok_or("missing ts")?;
    if time + 1 + cells.count() != width {
        return Err("row width differs from #fields".into());
    }
    // The rule clock reads only six fractional digits. Check the rest too.
    let invalid = |f: &str| f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit());
    if rules::micros(ts).is_none() || ts.split_once('.').is_some_and(|(_, f)| invalid(f)) {
        return Err("invalid ts".into());
    }
    Ok(())
}

fn parse<'a>(
    bytes: &'a [u8],
    registry: &[&'static LogSpec],
    limit: usize,
    generic: bool,
) -> Result<ViewerLog<'a>, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| format!("expected UTF-8: {e}"))?;
    for (index, line) in text.lines().enumerate() {
        if line.len() > LINE_BYTES || line.contains(['\r', '\0']) {
            return Err(format!(
                "line {}: too long or contains CR or NUL",
                index + 1
            ));
        }
    }
    let mut input = text.lines().enumerate().peekable();
    for expected in [
        "#separator \\x09",
        "#set_separator\t,",
        &format!("#empty_field\t{EMPTY}"),
        &format!("#unset_field\t{UNSET}"),
    ] {
        let (index, line) = input.next().ok_or("incomplete log header")?;
        if line != expected {
            return Err(format!("line {}: expected {expected}", index + 1));
        }
    }
    let path = directive(input.next().map_or("", |(_, line)| line), "#path")?;
    let spec = registry.iter().copied().find(|s| s.path == path);
    if spec.is_none() {
        if !generic {
            return Err("unsupported #path".into());
        }
        if path.starts_with('.')
            || path.ends_with('.')
            || path.contains("..")
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err("unsafe #path".into());
        }
    }
    if let Some((_, line)) = input.next_if(|(_, line)| line.starts_with("#open")) {
        stamp(line, "#open")?;
    }
    let (index, names) = input.next().ok_or("missing #fields")?;
    let (_, kinds) = input.next().ok_or("missing #types")?;
    let fields = directive(names, "#fields")?;
    let types = directive(kinds, "#types")?;
    let header_error = |e: String| format!("header at line {}: {e}", index + 1);
    let columns = schema(spec, fields, types).map_err(header_error)?;
    let time = columns.iter().position(|(n, _)| n == "ts").ok_or("no ts")?;

    let mut lines = Vec::new();
    let mut closed = false;
    for (index, line) in input {
        let number = index + 1;
        if closed {
            return Err(format!("line {number}: data after #close"));
        }
        if line.starts_with('#') {
            stamp(line, "#close").map_err(|e| format!("line {number}: {e}"))?;
            closed = true;
            continue;
        }
        if lines.len() == limit {
            return Err(format!("line {number}: more than {ROWS} rows in selection"));
        }
        validate_row(line, columns.len(), time).map_err(|e| format!("line {number}: {e}"))?;
        lines.push(number);
    }
    Ok(ViewerLog {
        path,
        spec,
        columns,
        lines,
        closed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer;

    const DNS: &str = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n\
                       #unset_field\t-\n#path\tdns\n#open\tx\n#fields\tquery\tts\textra\n\
                       #types\tstring\ttime\tcount\n";

    #[test]
    fn matches_directory_projection_and_preserves_source() {
        let rows = "example.org\t1.500000\t7\n-\t2.000000\t8";
        let text = format!("{DNS}{rows}").replace('\n', "\r\n");
        let conn = DNS.replace("#path\tdns", "#path\tconn");
        let logs = import(&[text.as_bytes(), conn.as_bytes()]).unwrap();
        let dns = &logs[0];
        let spec = dns.output.spec;
        assert_eq!(spec.path, "dns");
        assert_eq!(dns.lines, [9, 10]);
        assert!(!dns.closed);
        assert_eq!(dns.columns[0].0, "query");
        assert_eq!(dns.columns[2].0, "extra");
        assert!(!dns.columns.iter().any(|(name, _)| name == "uid"));
        assert_eq!(dns.output.rows, log(spec, text.as_bytes()).unwrap().rows);
        assert_eq!(dns.output.rows[0].get(9), Some("example.org"));
        assert_eq!(dns.output.rows[1].get(9), Some("-"));
        assert_eq!(logs[1].output.spec.path, "conn");
        assert_eq!(logs[1].output.rows, [] as [writer::Row; 0]);

        let saved = writer::text(spec, &dns.output.rows, "start", "end");
        let copy = import(&[saved.as_bytes()]).unwrap();
        assert!(copy[0].closed);
        let projected = log(spec, saved.as_bytes()).unwrap();
        assert_eq!(copy[0].output.rows, projected.rows);
        assert_eq!(copy[0].output.rows, dns.output.rows);
    }

    #[test]
    fn rejects_the_selection_on_one_bad_file() {
        let good = DNS.as_bytes();
        assert!(import(&[]).is_err());
        assert!(import(&[good; 17]).is_err());
        assert!(import(&[good, good]).is_err());
        for bad in [
            DNS.replace("\\x09", ","),
            DNS.replace("#path\tdns", "#path\t../dns"),
            DNS.replace("extra", "query"),
            DNS.replace("ts", "timestamp"),
            DNS.replace("time", "string"),
            DNS.replace("\tcount", ""),
            DNS.replace("#types", "#fields"),
            format!("{DNS}#close\tx\n1\t2\t3\n"),
            format!("{DNS}a\tNaN\t0"),
            format!("{DNS}a\t1.123456x\t0"),
            format!("{DNS}a\t1\t0\t4"),
            format!("{DNS}a\t1"),
        ] {
            assert!(import(&[bad.as_bytes()]).is_err(), "{bad}");
        }
        let tail = format!("{DNS}a\t1\t0\nb\t2");
        let files = [good, tail.as_bytes()];
        let error = import(&files).err().unwrap();
        assert!(error.starts_with("file 2: line 10:"), "{error}");
        let mut invalid = good.to_vec();
        invalid.push(0xff);
        assert!(import(&[&invalid]).is_err());
    }

    #[test]
    fn accepts_exactly_the_column_limit() {
        let spec = &crate::log::SPEC;
        let names: Vec<_> = (1..COLUMNS).map(|i| format!("extra{i}")).collect();
        let fields = format!("ts\t{}", names.join("\t"));
        let types = format!("time{}", "\tcount".repeat(names.len()));
        assert_eq!(schema(Some(spec), &fields, &types).unwrap().len(), COLUMNS);
        let wider = format!("{fields}\tmore");
        assert!(schema(Some(spec), &wider, &format!("{types}\tcount")).is_err());
    }

    #[test]
    fn bounds_the_selection_before_projection() {
        let row = "a\t1\t0\n";
        let data = format!("{DNS}{}", row.repeat(ROWS));
        let logs = import(&[data.as_bytes()]).unwrap();
        assert_eq!(logs[0].lines.len(), ROWS);
        let other = format!("{}{row}", DNS.replace("#path\tdns", "#path\tconn"));
        assert!(import(&[data.as_bytes(), other.as_bytes()]).is_err());

        let long = "x".repeat(LINE_BYTES - 4);
        let full = format!("{DNS}{long}\t1\t0");
        let over = format!("{full}0");
        assert!(import(&[full.as_bytes()]).is_ok());
        assert!(import(&[over.as_bytes()]).is_err());
        let huge = vec![0; FILE_BYTES + 1];
        assert!(import(&[&huge]).err().unwrap().contains("8 MiB"));
        let half = &huge[..FILE_BYTES];
        let error = import(&[half, half, b"x"]).err().unwrap();
        assert!(error.contains("16 MiB"));
    }

    #[test]
    fn generic_is_viewer_only_and_keeps_source_positions() {
        let q = format!(
            "{}abc\t2\t1\nxyz\t1\t2\n#close\tx",
            DNS.replace("dns", "quic")
        );
        let conn = DNS.replace("dns", "conn");
        let other = q.replace("quic", "custom-1.test");
        let (q, c, d) = (q.as_bytes(), conn.as_bytes(), DNS.as_bytes());
        for files in [[q, c, d], [c, q, d]] {
            assert!(import(&files).err().unwrap().contains("unsupported #path"));
            let logs = inspect_selection(&files).unwrap();
            for (file, log) in files.iter().zip(logs) {
                if *file == q {
                    assert_eq!(log.path, "quic");
                    assert!(log.spec.is_none() && log.closed);
                    assert_eq!(log.lines, [9, 10]);
                    assert_eq!(log.columns[0].0, "query");
                } else {
                    assert!(log.spec.is_some());
                }
            }
        }
        assert!(
            inspect_selection(&[q, other.as_bytes()])
                .unwrap()
                .iter()
                .all(|l| l.spec.is_none())
        );
        assert!(inspect_selection(&[q, d, q]).is_err());
        assert!(inspect_selection(&[q, DNS.replace("string", "count").as_bytes()]).is_err());
    }

    #[test]
    fn generic_cannot_bypass_structure_or_selection_limits() {
        let q = DNS.replace("dns", "quic");
        let row = "a\t1\t0\n";
        for bad in [
            q.replace("quic", "../dns"),
            q.replace("quic", "sub/log"),
            q.replace("quic", "a\\b"),
            q.replace("quic", "a\tb"),
            q.replace("time", "string"),
            q.replace("ts", "timestamp"),
            q.replace("extra", "query"),
            q.replace("\tcount", ""),
            q.replace("\\x09", ","),
            format!("{q}#path\tquic"),
            format!("{q}a\t1"),
            format!("{q}a\t1.123456x\t0"),
            format!("{q}{}\t1\t0", "a".repeat(LINE_BYTES)),
            q.replace(
                "extra",
                &(0..127)
                    .map(|i| format!("x{i}"))
                    .collect::<Vec<_>>()
                    .join("\t"),
            )
            .replace("count", &["count"; 127].join("\t")),
        ] {
            assert!(inspect_selection(&[DNS.as_bytes(), bad.as_bytes()]).is_err());
        }
        assert!(inspect_selection(&[&[q.as_bytes(), &[0xff]].concat()]).is_err());
        let full = format!("{q}{}", row.repeat(ROWS));
        assert_eq!(
            inspect_selection(&[full.as_bytes()]).unwrap()[0]
                .lines
                .len(),
            ROWS
        );
        assert!(inspect_selection(&[full.as_bytes(), format!("{DNS}{row}").as_bytes()]).is_err());
        let huge = vec![0; FILE_BYTES + 1];
        assert!(inspect_selection(&[&huge]).err().unwrap().contains("8 MiB"));
        let half = &huge[..FILE_BYTES];
        assert!(
            inspect_selection(&[half, half, b"x"])
                .err()
                .unwrap()
                .contains("16 MiB")
        );
        assert!(
            inspect_selection(&[q.as_bytes(); 17])
                .err()
                .unwrap()
                .contains("16 logs")
        );
    }
}
