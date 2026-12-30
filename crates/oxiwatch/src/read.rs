//! Reading logs that Zeek or `oxiwatch` wrote before, for the rules (`oxiwatch --logs <dir>`).

use crate::analyzers::FINGERPRINTS;
use crate::writer::{Builder, EMPTY, LogSpec, UNSET};
use crate::{Output, analyzers, log, rules};
use std::io::{self, BufRead, BufReader};
use std::path::Path;

mod selected;
pub use selected::{Imported, ViewerLog, import, inspect_selection};

fn specs() -> Vec<&'static LogSpec> {
    [&log::SPEC, &rules::SPEC]
        .into_iter()
        .chain(analyzers::specs_with_fingerprints())
        .collect()
}

/// The columns of a file, from its `#fields` line: for each column of the log its place there.
type Places = Vec<Option<usize>>;

/// What a header line says. `Err` when the file is not written in the way that Zeek does by default.
fn header(line: &str, spec: &LogSpec) -> Result<Option<(Places, usize)>, String> {
    let (key, value) = line.split_once(['\t', ' ']).unwrap_or((line, ""));
    let expected = match key {
        "#separator" => "\\x09",
        "#set_separator" => ",",
        "#empty_field" => EMPTY,
        "#unset_field" => UNSET,
        "#path" => spec.path,
        "#fields" => {
            let names: Vec<&str> = value.split('\t').collect();
            let place = |(name, _): &(&str, &str)| names.iter().position(|n| n == name);
            let places: Places = spec.fields.iter().map(place).collect();
            if places.first().is_none_or(Option::is_none) {
                return Err("the #fields line has no ts".into());
            }
            return Ok(Some((places, names.len())));
        }
        _ => return Ok(None),
    };
    if value == expected {
        Ok(None)
    } else {
        Err(format!("{key} is '{value}', not '{expected}'"))
    }
}

/// Reads a log in Zeek's tab-separated format. Columns are found by name: those that `spec` does
/// not have are left out, and those that the file does not have are unset.
///
/// # Errors
/// With the line: a file that cannot be read or is no such log.
pub fn log(spec: &'static LogSpec, from: impl BufRead) -> Result<Output, String> {
    read_log(spec, from).map(|(log, _)| log)
}

/// [`log`], and the places of its columns in the last `#fields` line (none without such a line).
fn read_log(spec: &'static LogSpec, mut from: impl BufRead) -> Result<(Output, Places), String> {
    let mut rows = Vec::new();
    let mut places: Option<(Places, usize)> = None;
    let mut bytes = Vec::new();
    for at in 1_usize.. {
        bytes.clear();
        let err = |m: String| format!("line {at}: {m}");
        if from
            .read_until(b'\n', &mut bytes)
            .map_err(|e| err(e.to_string()))?
            == 0
        {
            break;
        }
        let line = String::from_utf8_lossy(&bytes);
        let line = line.trim_end_matches(['\n', '\r']);
        if line.starts_with('#') {
            if let Some(found) = header(line, spec).map_err(err)? {
                places = Some(found);
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        let Some((places, count)) = &places else {
            let what = if line.starts_with('{') {
                "JSON logs are not read, only Zeek's tab-separated ones"
            } else {
                "no #fields line before the first row"
            };
            return Err(err(what.into()));
        };
        let mut row = Builder::with_capacity(line.len());
        let cells: Vec<&str> = line.split('\t').collect();
        if cells.len() != *count {
            if !bytes.ends_with(b"\n") {
                // The last line of a log that is still being written.
                break;
            }
            let found = cells.len();
            return Err(err(format!("{found} columns, not {count} as in #fields")));
        }
        let ts = places.first().and_then(|p| cells.get((*p)?));
        if let Some(ts) = ts.filter(|ts| **ts != UNSET && rules::micros(ts).is_none()) {
            return Err(err(format!("ts '{ts}' is no time in seconds")));
        }
        for place in places {
            row.cell(place.and_then(|i| cells.get(i)).unwrap_or(&UNSET));
        }
        rows.push(row.row());
    }
    let places = places.map_or_else(Vec::new, |(places, _)| places);
    Ok((Output { spec, rows }, places))
}

/// The logs of a directory.
#[derive(Default)]
pub struct Found<'a> {
    /// Those that have a file.
    pub logs: Vec<Output>,
    /// The names of those without one.
    pub missing: Vec<&'a str>,
    /// The fingerprint columns ([`FINGERPRINTS`]) that a file does not have, as (log, column).
    pub absent: Vec<(&'static str, &'static str)>,
}

/// Reads `<name>.log` in `dir` for each of `names`, as far as the files are there.
///
/// # Errors
/// With the path: a file that cannot be read or is no log of that name.
pub fn logs<'a>(dir: &Path, names: &[&'a str]) -> Result<Found<'a>, String> {
    let mut found = Found::default();
    let specs = specs();
    for name in names {
        let path = dir.join(format!("{name}.log"));
        let Some(spec) = specs.iter().find(|s| s.path == *name) else {
            continue;
        };
        match std::fs::File::open(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => found.missing.push(*name),
            file => {
                let read = file.map_err(|e| e.to_string());
                let read = read.and_then(|f| read_log(spec, BufReader::new(f)));
                let (log, places) = read.map_err(|e| format!("{}: {e}", path.display()))?;
                found.logs.push(log);
                let columns = spec.fields.iter().zip(places);
                let absent = columns.filter(|((c, _), p)| p.is_none() && FINGERPRINTS.contains(c));
                found
                    .absent
                    .extend(absent.map(|((c, _), _)| (spec.path, *c)));
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Result<Vec<Vec<String>>, String> {
        let o = log(&rules::SPEC, text.as_bytes())?;
        Ok(o.rows
            .iter()
            .map(|r| r.cells().map(str::to_owned).collect())
            .collect())
    }

    #[test]
    fn columns_by_name() {
        let text = "#separator \\x09\n#set_separator\t,\n#path\tnotice\n\
                    #fields\tnote\tts\textra\n#types\tenum\ttime\tcount\nA::B\t1.5\t7\r\n\n\
                    #close\tx\n#fields\tts\tnote\n2\tC::D";
        let rows = read(text).unwrap();
        let pick = |r: &Vec<String>| (r[0].clone(), r[10].clone(), r[1].clone(), r.len());
        let cells = |a: &str, b: &str| (a.to_owned(), b.to_owned(), "-".to_owned(), 26);
        let got: Vec<_> = rows.iter().map(pick).collect();
        assert_eq!(got, [cells("1.5", "A::B"), cells("2", "C::D")]);
        assert_eq!(read(""), Ok(vec![]));
        // The last line is not complete yet.
        assert_eq!(read("#fields\tts\tnote\n1\tA::B\n2").unwrap().len(), 1);
    }

    #[test]
    fn other_files() {
        for (text, want) in [
            ("{\"ts\":1}", "line 1: JSON"),
            ("1\t2", "line 1: no #fields"),
            ("#path\tconn", "line 1: #path is 'conn', not 'notice'"),
            ("#separator ,", "line 1: #separator is ','"),
            ("#fields\tnote", "line 1: the #fields line has no ts"),
            ("#fields\tts\tnote\n1\t2\n1\n", "line 3: 1 columns, not 2"),
            ("#fields\tts\n2026-12-23T01:02:03Z\n", "line 2: ts '2026"),
            ("#fields\tts\n9300000000000\n", "line 2: ts '93"),
        ] {
            let e = read(text).unwrap_err();
            assert!(e.starts_with(want), "{text}: {e}");
        }
    }
}
