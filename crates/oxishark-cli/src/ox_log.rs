//! `--ox-log <names|all>`: Zeek-style logs (the `oxiwatch` crate's) of the frames that the run reads,
//! next to its tshark-compatible output. The logs dissect each frame on their own, so no option of
//! the packet output (`-Y`, `-d`, `-o`, `-e`) changes them and they change nothing of it.

use crate::Sink;
use crate::args::Options;
use oxiwatch::{Logs, save};
use std::io::{self, BufWriter};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// What `--ox-log`, `--ox-log-dir` and `--ox-log-format` ask for.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Spec {
    /// The logs to write; `None` until `--ox-log` was given.
    names: Option<Vec<&'static str>>,
    dir: Option<PathBuf>,
    json: Option<bool>,
}

impl Spec {
    /// One `--ox-log...` option without its dashes; `None` when it is not one of them.
    pub(crate) fn set(&mut self, option: &str, value: &str) -> Option<Result<(), String>> {
        Some(match option {
            "ox-log" => self.add(value),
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
        self.names.is_some()
    }

    /// The logs go to the standard output.
    fn to_stdout(&self) -> bool {
        self.dir.as_deref() == Some(Path::new("-"))
    }

    /// What is wrong with the options as a whole.
    pub(crate) fn check(&self, o: &Options) -> Result<(), &'static str> {
        if !self.on() {
            return if *self == Self::default() {
                Ok(())
            } else {
                Err("--ox-log-dir and --ox-log-format require --ox-log")
            };
        }
        if o.follow.is_some() {
            return Err("--ox-log cannot be combined with -z follow");
        }
        if self.to_stdout() && (!o.quiet || o.format.is_some() || o.destination.is_some()) {
            return Err("--ox-log-dir - requires -q, and no -T, -x or -w");
        }
        Ok(())
    }
}

/// The logs of a run.
pub(crate) struct Run<'a> {
    spec: &'a Spec,
    logs: Box<Logs>,
    opened: String,
    /// Nothing but the logs was asked for: failing to write them is the run's failure.
    pub(crate) alone: bool,
}

impl<'a> Run<'a> {
    /// Starts the logs that the options ask for, if any.
    pub(crate) fn start(o: &'a Options) -> Result<Option<Self>, ExitCode> {
        let spec = &o.ox_log;
        if !spec.on() {
            return Ok(None);
        }
        if let Some(dir) = spec.dir.as_deref().filter(|_| !spec.to_stdout()) {
            if !dir.is_dir() {
                eprintln!("oxishark: --ox-log-dir: {} is no directory", dir.display());
                return Err(ExitCode::from(1));
            }
        }
        Ok(Some(Self {
            spec,
            logs: Box::default(),
            opened: save::now(),
            alone: o.format.is_none()
                && o.destination.is_none()
                && o.stats.is_empty()
                && o.export_objects.is_none(),
        }))
    }

    /// One frame of the capture.
    pub(crate) fn frame(&mut self, frame: &oxishark_core::Frame<'_>) {
        self.logs.frame(frame);
    }

    /// Writes the logs that have rows. `Err` when that failed and the run's exit code has to say so.
    pub(crate) fn finish(self) -> Result<(), ExitCode> {
        let names = self.spec.names.as_deref().unwrap_or_default();
        let json = self.spec.json == Some(true);
        let dir = self.spec.dir.as_deref().unwrap_or(Path::new("."));
        let stdout = self.spec.to_stdout();
        let outputs = self.logs.finish();
        let mut chosen = outputs.iter().filter(|o| names.contains(&o.spec.path));
        let written: io::Result<()> = if stdout {
            let mut out = BufWriter::new(io::stdout().lock());
            chosen.try_for_each(|o| o.write(&mut out, &self.opened, json))
        } else {
            chosen.try_for_each(|o| o.save(dir, &self.opened, json))
        };
        if stdout {
            return match crate::sink(written) {
                Sink::Failed(code) => Err(code),
                Sink::Ok | Sink::Closed => Ok(()),
            };
        }
        let Err(e) = written else {
            return Ok(());
        };
        if self.alone {
            eprintln!("oxishark: cannot write logs: {e}");
            return Err(ExitCode::from(2));
        }
        eprintln!("oxishark: warning: cannot write logs: {e}");
        Ok(())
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
            ("ox-log-dir", ""),
            ("ox-log-format", "xml"),
        ] {
            assert!(Spec::default().set(option, value).unwrap().is_err());
        }
        spec.set("ox-log", "dns,conn,dns").unwrap().unwrap();
        assert_eq!(spec.names.as_deref(), Some(&["dns", "conn"][..]));
        spec.set("ox-log", "all").unwrap().unwrap();
        assert_eq!(spec.names, Some(save::names()));
    }

    #[test]
    fn completions_have_every_log() {
        let all = format!("all {}", save::names().join(" "));
        for script in [
            include_str!("../completions/oxishark.bash"),
            include_str!("../completions/oxishark.zsh"),
            include_str!("../completions/oxishark.fish"),
        ] {
            assert!(script.contains(&all), "{all}");
        }
    }
}
