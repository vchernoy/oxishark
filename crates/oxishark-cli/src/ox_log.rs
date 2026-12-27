//! `--ox-log <names|all>`: Zeek-style logs (the `oxiwatch` crate's) of the frames that the run reads,
//! next to its tshark-compatible output. The logs dissect each frame on their own, so no option of
//! the packet output (`-Y`, `-d`, `-o`, `-e`) changes them and they change nothing of it.
//! `--ox-rules <file>` adds notice.log, the alerts of the rules in the file.

use crate::Sink;
use crate::args::Options;
use oxiwatch::rules::{self, Rules};
use oxiwatch::{Logs, save};
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// What `--ox-log`, `--ox-rules`, `--ox-fingerprints`, `--ox-log-dir` and `--ox-log-format` ask for.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Spec {
    /// The logs to write; `None` until `--ox-log` was given.
    names: Option<Vec<&'static str>>,
    /// The files of `--ox-rules`, in order.
    rules: Vec<PathBuf>,
    dir: Option<PathBuf>,
    json: Option<bool>,
    /// `--ox-fingerprints`.
    fingerprints: bool,
    /// `--ox-log-strict`: a requested log without rows, whose file is there from an earlier run, fails the run.
    strict: bool,
}

impl Spec {
    /// One `--ox-log...` option without its dashes; `None` when it is not one of them.
    pub(crate) fn set(&mut self, option: &str, value: &str) -> Option<Result<(), String>> {
        Some(match option {
            "ox-log" => self.add(value),
            "ox-rules" if value.is_empty() => Err("--ox-rules requires a file".into()),
            "ox-rules" => {
                self.rules.push(value.into());
                Ok(())
            }
            "ox-log-dir" if value.is_empty() => Err("--ox-log-dir requires a directory".into()),
            "ox-log-dir" => {
                self.dir = Some(value.into());
                Ok(())
            }
            "ox-log-format" => match value {
                "tsv" | "json" => {
                    self.json = Some(value == "json");
                    Ok(())
                }
                _ => Err(format!(
                    "\"{value}\" is not a format for --ox-log-format: use tsv or json"
                )),
            },
            _ => return None,
        })
    }

    /// `--ox-fingerprints`: the columns that `oxiwatch --fingerprints` adds.
    pub(crate) fn add_fingerprints(&mut self) {
        self.fingerprints = true;
    }

    /// `--ox-log-strict`.
    pub(crate) fn add_strict(&mut self) {
        self.strict = true;
    }

    fn add(&mut self, value: &str) -> Result<(), String> {
        let known = save::names();
        let names = self.names.get_or_insert_with(Vec::new);
        for name in value.split(',') {
            if name == "all" {
                names.clone_from(&known);
            } else if let Some(name) = known.iter().find(|k| **k == name) {
                if !names.contains(name) {
                    names.push(name);
                }
            } else if name == rules::SPEC.path {
                return Err("notice.log needs no --ox-log: --ox-rules <file> writes it".into());
            } else {
                return Err(format!(
                    "\"{name}\" is not a log for --ox-log: use all or some of {}",
                    known.join(",")
                ));
            }
        }
        Ok(())
    }

    /// Whether logs are asked for.
    pub(crate) fn on(&self) -> bool {
        self.names.is_some() || !self.rules.is_empty()
    }

    /// The names of the logs to write.
    fn written(&self) -> impl Iterator<Item = &'static str> + '_ {
        let notice = (!self.rules.is_empty()).then_some(rules::SPEC.path);
        self.names.iter().flatten().copied().chain(notice)
    }

    /// The run writes log files.
    pub(crate) fn to_files(&self) -> bool {
        self.on() && !self.to_stdout()
    }

    /// The logs go to the standard output.
    fn to_stdout(&self) -> bool {
        self.dir.as_deref() == Some(Path::new("-"))
    }

    /// Where the log files go.
    fn dir(&self) -> &Path {
        self.dir.as_deref().unwrap_or(Path::new("."))
    }

    /// What is wrong with the options as a whole.
    pub(crate) fn check(&self, o: &Options) -> Result<(), &'static str> {
        if !self.on() {
            return if *self == Self::default() {
                Ok(())
            } else if self.fingerprints {
                Err("--ox-fingerprints requires --ox-log or --ox-rules")
            } else {
                Err(
                    "--ox-log-dir, --ox-log-format and --ox-log-strict require --ox-log or --ox-rules",
                )
            };
        }
        if o.follow.is_some() {
            return Err("--ox-log and --ox-rules cannot be combined with -z follow");
        }
        if self.to_stdout() && (!o.quiet || o.format.is_some() || o.destination.is_some()) {
            return Err("--ox-log-dir - requires -q, and no -T, -x or -w");
        }
        Ok(())
    }
}

/// The file that `path` names, also when it does not exist yet.
fn place(path: &Path) -> Option<PathBuf> {
    path.canonicalize().ok().or_else(|| {
        let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
        let dir = dir.unwrap_or(Path::new(".")).canonicalize().ok()?;
        Some(dir.join(path.file_name()?))
    })
}

/// Why [`Run::finish`] failed.
pub(crate) enum Failure {
    /// The logs could not be written and nothing else was asked for: this exit code.
    Write(ExitCode),
    /// `--ox-log-strict` and a stale file. It does not hide the other failures of the run.
    Stale,
}

impl Failure {
    /// The exit code of the run, whose own status without this failure is `base`.
    pub(crate) fn apply(self, base: ExitCode) -> ExitCode {
        match self {
            Self::Write(code) => code,
            Self::Stale if base == ExitCode::SUCCESS => ExitCode::from(2),
            Self::Stale => base,
        }
    }
}

/// The logs of a run. Dropped without [`Run::finish`], as the run failed before its end, it says that
/// there are none. The packets of a live capture do not come again, so its log files are written.
pub(crate) struct Run<'a> {
    options: &'a Options,
    spec: &'a Spec,
    logs: Option<Box<Logs>>,
    rules: Rules,
    /// Whether a frame has come.
    begun: bool,
    opened: String,
    /// Nothing but the logs was asked for: failing to write them is the run's failure.
    pub(crate) alone: bool,
}

impl Drop for Run<'_> {
    fn drop(&mut self) {
        if !self.begun || self.logs.is_none() {
            return;
        }
        if self.options.live.is_some() && self.spec.to_files() {
            let _ = self.write();
        } else {
            eprintln!("oxishark: no logs written: the run stopped early");
        }
    }
}

impl<'a> Run<'a> {
    /// Starts the logs that the options ask for, if any.
    pub(crate) fn start(o: &'a Options) -> Result<Option<Self>, ExitCode> {
        let spec = &o.ox_log;
        if !spec.on() {
            return Ok(None);
        }
        let rules = rules::load(&spec.rules).map_err(|e| {
            eprintln!("oxishark: --ox-rules: {e}");
            ExitCode::from(1)
        })?;
        for note in rules.notes() {
            eprintln!("oxishark: note: {note}");
        }
        if !spec.to_stdout() {
            let dir = spec.dir();
            // A directory that is not there is made, as `oxiwatch -d` does; a file is no directory.
            if !dir.is_dir() {
                if dir.symlink_metadata().is_ok() {
                    eprintln!("oxishark: --ox-log-dir: {} is no directory", dir.display());
                    return Err(ExitCode::from(1));
                }
                if let Err(e) = std::fs::create_dir_all(dir) {
                    eprintln!(
                        "oxishark: --ox-log-dir: cannot create the directory {}: {e}",
                        dir.display()
                    );
                    return Err(ExitCode::from(1));
                }
            }
            let used: Vec<PathBuf> = [&o.input, &o.destination, &o.log_file]
                .into_iter()
                .flatten()
                .map(Path::new)
                .chain(o.stats_file.as_deref())
                .chain(rules.files().iter().map(PathBuf::as_path))
                .filter_map(place)
                .collect();
            for name in spec.written() {
                let log = dir.join(format!("{name}.log"));
                if place(&log).is_some_and(|p| used.contains(&p)) {
                    eprintln!(
                        "oxishark: the logs would replace {}, which this run uses",
                        log.display()
                    );
                    return Err(ExitCode::from(1));
                }
            }
        }
        let mut logs = Logs::default();
        if spec.fingerprints || !rules.fingerprints().is_empty() {
            logs = logs.with_fingerprints();
        }
        Ok(Some(Self {
            options: o,
            spec,
            logs: Some(Box::new(logs)),
            rules,
            begun: false,
            opened: save::now(),
            alone: o.format.is_none()
                && o.destination.is_none()
                && o.stats.is_empty()
                && o.export_objects.is_none(),
        }))
    }

    /// One frame of the capture.
    pub(crate) fn frame(&mut self, frame: &oxishark_core::Frame<'_>) {
        self.begun = true;
        if let Some(logs) = &mut self.logs {
            logs.frame(frame);
        }
    }

    /// Writes the logs that have rows. `Err` when that failed and the run's exit code has to say so.
    pub(crate) fn finish(mut self) -> Result<(), Failure> {
        self.write()
    }

    fn write(&mut self) -> Result<(), Failure> {
        let names: Vec<_> = self.spec.written().collect();
        let json = self.spec.json == Some(true);
        let mut outputs = self.logs.take().map_or_else(Vec::new, |l| l.finish());
        if !self.rules.is_empty() {
            let notices = self.rules.notices(&outputs);
            if !notices.rows.is_empty() {
                outputs.push(notices);
            }
        }
        let mut chosen = outputs.iter().filter(|o| names.contains(&o.spec.path));
        if self.spec.to_stdout() {
            // A signal must still end a live capture when nobody reads.
            let mut out = BufWriter::new(crate::stdout(self.options));
            let written = chosen.try_for_each(|o| o.write(&mut out, &self.opened, json));
            return match crate::sink(written) {
                Sink::Failed(code) => Err(Failure::Write(code)),
                Sink::Ok | Sink::Closed => Ok(()),
            };
        }
        let mut result = Ok(());
        let mut empty: Vec<&str> = names.clone();
        // Logs::finish includes conn even for an ARP-only capture. Keep its empty
        // stdout representation above, but never truncate a file for zero rows.
        for log in chosen.filter(|log| !log.rows.is_empty()) {
            empty.retain(|n| *n != log.spec.path);
            if let Err(e) = log.save(self.spec.dir(), &self.opened, json) {
                let kind = if self.alone { "" } else { "warning: " };
                eprintln!("oxishark: {kind}cannot write a log: {e}");
                if self.alone {
                    result = Err(Failure::Write(ExitCode::from(2)));
                }
            }
        }
        let stale = self.stale(&empty);
        if stale && result.is_ok() {
            result = Err(Failure::Stale);
        }
        result
    }

    /// Says which requested logs have no rows in this run although their file is in the directory, an
    /// older one that is left as it is. `true` when `--ox-log-strict` makes that a failure.
    fn stale(&self, empty: &[&str]) -> bool {
        let dir = self.spec.dir();
        let mut found = false;
        for name in empty {
            let path = dir.join(format!("{name}.log"));
            if path.symlink_metadata().is_err() {
                continue;
            }
            found = true;
            let kind = if self.spec.strict { "error" } else { "warning" };
            let what = if path.is_dir() {
                "is a directory and is left as it is"
            } else {
                "is from an earlier run and is left as it is"
            };
            eprintln!(
                "oxishark: {kind}: {name}.log has no rows in this run and was not written; {} {what}",
                path.display()
            );
        }
        found && self.spec.strict
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options() {
        let mut spec = Spec::default();
        assert!(spec.set("ox-logs", "all").is_none());
        for (option, value) in [
            ("ox-log", "conn,"),
            ("ox-log", "CONN"),
            ("ox-log", "notice"),
            ("ox-rules", ""),
            ("ox-log-dir", ""),
            ("ox-log-format", "xml"),
        ] {
            assert!(Spec::default().set(option, value).unwrap().is_err());
        }
        spec.set("ox-log", "dns,conn,dns").unwrap().unwrap();
        assert_eq!(spec.names.as_deref(), Some(&["dns", "conn"][..]));
        spec.set("ox-log", "all").unwrap().unwrap();
        assert_eq!(spec.names, Some(save::names()));
        let mut spec = Spec::default();
        spec.set("ox-rules", "a.rules").unwrap().unwrap();
        assert!(spec.on() && spec.written().eq(["notice"]));
    }

    #[test]
    fn completions_have_every_log_and_option() {
        let all = format!("all {}", save::names().join(" "));
        let options = ["log", "rules", "fingerprints", "log-dir", "log-format"];
        for script in [
            include_str!("../completions/oxishark.bash"),
            include_str!("../completions/oxishark.zsh"),
            include_str!("../completions/oxishark.fish"),
        ] {
            assert!(script.contains(&all), "{all}");
            for option in options {
                let given = [format!("--ox-{option} "), format!("-l ox-{option}")];
                assert!(given.iter().any(|o| script.contains(o)), "{option}");
            }
        }
    }
}
