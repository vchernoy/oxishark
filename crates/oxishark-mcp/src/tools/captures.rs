//! `list_captures`.

use super::Answer;
use super::args::Args;
use crate::answer::{BYTES, CELL, Cursor, ROWS, Table, begin};
use crate::files::Root;
use crate::pass::Limits;
use crate::settings::Settings;
use serde_json::{Value, json};

pub(super) fn input() -> Value {
    json!({
        "type": "object",
        "properties": {"cursor": {"type": "string", "description": "next_cursor of the answer before"}},
        "additionalProperties": false
    })
}

pub(super) fn call(root: &Root, _: &Settings, _: &Limits, args: &Args<'_>) -> Answer {
    let listing = root.list();
    let names: Vec<&str> = listing.found.iter().map(|f| f.name.as_str()).collect();
    let cursor = Cursor::new(&names, "");
    let from = cursor.read(args.text("cursor")?)?;
    let columns = ["capture", "size", "format", "modified"].map(String::from);
    let mut table = Table::new(columns.into(), ROWS.1, BYTES.0, 4 * CELL);
    let skip = usize::try_from(from).unwrap_or(usize::MAX);
    for f in listing.found.iter().skip(skip) {
        let modified = super::utc(f.modified);
        if !table.push(vec![
            f.name.as_str().into(),
            f.size.into(),
            f.format.into(),
            modified.into(),
        ]) {
            break;
        }
    }
    let end = skip.saturating_add(table.len());
    let next = (end < names.len()).then(|| cursor.text(end as u64));
    let problem = listing
        .partial
        .then_some("the folder has more files or levels than the server looks at");
    let mut answer = begin(problem, next);
    answer.insert("captures".into(), names.len().into());
    table.into_answer(&mut answer, |_| false);
    Ok(answer)
}
