//! Writing finished logs, to files named as Zeek names them or to any writer.

use crate::{Output, analyzers, log, writer};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// The names of the logs that a capture can give: `conn` first, then the protocol logs.
#[must_use]
pub fn names() -> Vec<&'static str> {
    std::iter::once(log::SPEC.path)
        .chain(analyzers::specs().iter().map(|s| s.path))
        .collect()
}

/// The current time as Zeek writes it in `#open` and `#close`.
#[must_use]
pub fn now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    log::stamp(secs)
}

impl Output {
    /// Writes the log as JSON lines, or in Zeek's tab-separated format with `opened` as its start.
    ///
    /// # Errors
    /// What `out` gives.
    pub fn write(&self, out: &mut impl Write, opened: &str, json: bool) -> io::Result<()> {
        if json {
            writer::write_json(out, self.spec, &self.rows)?;
        } else {
            writer::write_text(out, self.spec, &self.rows, opened, now)?;
        }
        out.flush()
    }

    /// Writes the log to `<name>.log` in `dir`, over a file that is there. Creates `dir` when it
    /// is missing.
    ///
    /// # Errors
    /// When the file cannot be created or written; the message has its path.
    pub fn save(&self, dir: &Path, opened: &str, json: bool) -> io::Result<()> {
        let path = dir.join(format!("{}.log", self.spec.path));
        std::fs::create_dir_all(dir)
            .and_then(|()| std::fs::File::create(&path))
            .and_then(|f| self.write(&mut BufWriter::new(f), opened, json))
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
    }
}
