//! `-i` and `-l`: writes the rows as they are finished, instead of all of them at the end.
use super::{Input, Options, make_dir};
use oxishark_input::{CaptureEnd, Reader, live_output, open_live, read_error};
use oxiwatch::rules::{self, Rules};
use oxiwatch::writer::{Lines, LogSpec};
use oxiwatch::{Finished, Output, Stream, analyzers, in_file_order, log, save};
use std::fs::File;
use std::io::{self, BufWriter, ErrorKind, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

/// How long a finished row may wait to be written out, together with others.
const FLUSH: Duration = Duration::from_millis(200);
/// How often time goes on while no packet arrives.
const TICK: Duration = Duration::from_secs(1);
/// How long a packet may take from the interface to this program, at the most.
const DELIVERY: Duration = Duration::from_secs(1);

/// A log that has been begun.
struct Open {
    lines: Lines<'static>,
    out: BufWriter<Box<dyn Write>>,
    path: Option<PathBuf>,
}

impl Open {
    fn tell<T>(&self, result: io::Result<T>) -> io::Result<T> {
        result.map_err(|e| match &self.path {
            Some(path) => io::Error::new(e.kind(), format!("{}: {e}", path.display())),
            None => e,
        })
    }
}

/// The logs of a run.
struct Logs<'a> {
    options: &'a Options,
    open: Vec<Open>,
    /// When the oldest row came that has not been written out.
    waiting: Option<Instant>,
    /// The frames read.
    frames: u64,
    /// The logs that the rules read, and their rows: rules are evaluated at the end.
    read: Vec<&'static str>,
    kept: Vec<Finished>,
}

impl Logs<'_> {
    /// The place of a log in `open`, begun if it was not yet. `None` for one that is not written.
    fn begin(&mut self, spec: &'static LogSpec) -> io::Result<Option<usize>> {
        let o = self.options;
        if o.stdout && o.log != spec.path {
            return Ok(None);
        }
        let path = |l: &Open| l.lines.spec().path == spec.path;
        if let Some(at) = self.open.iter().position(path) {
            return Ok(Some(at));
        }
        let (out, path): (Box<dyn Write>, _) = if o.stdout {
            let live = matches!(o.input, Input::Live(_));
            // A signal has to end a live capture also when nobody reads, but it ends the reading of a
            // file by itself.
            let out: Box<dyn Write> = if live {
                live_output()
            } else {
                Box::new(io::stdout())
            };
            (out, None)
        } else {
            let path = o.dir.join(format!("{}.log", spec.path));
            let file = File::create(&path);
            let file =
                file.map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
            (Box::new(file), Some(path))
        };
        let mut log = Open {
            lines: Lines::new(spec, o.json),
            out: BufWriter::new(out),
            path,
        };
        let head = log.lines.head(&mut log.out, &save::now());
        log.tell(head)?;
        self.waiting.get_or_insert_with(Instant::now);
        self.open.push(log);
        Ok(Some(self.open.len() - 1))
    }

    /// Every finished row passes here once.
    fn row(&mut self, finished: Finished) -> io::Result<()> {
        if let Some(log) = self
            .begin(finished.spec)?
            .and_then(|at| self.open.get_mut(at))
        {
            let written = log.lines.row(&mut log.out, &finished.row);
            log.tell(written)?;
            self.waiting.get_or_insert_with(Instant::now);
        }
        if self.read.contains(&finished.spec.path) {
            self.kept.push(finished);
        }
        Ok(())
    }

    /// Takes the finished rows of `stream`.
    fn take(&mut self, stream: &mut Stream) -> io::Result<()> {
        let finished = stream.has_finished();
        if finished {
            stream.finished().try_for_each(|row| self.row(row))?;
        }
        // Under load nothing else would write them out. The clock is not read for every frame.
        let look = finished || self.frames % 256 == 0;
        if look && self.waiting.is_some_and(|since| since.elapsed() >= FLUSH) {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.waiting = None;
        self.open.iter_mut().try_for_each(|log| {
            let flushed = log.out.flush();
            log.tell(flushed)
        })
    }

    /// Ends every log, `notice.log` of the rules included.
    fn end(&mut self, rules: &Rules) -> io::Result<()> {
        for log in &mut self.open {
            let ended = log.lines.end(&mut log.out, save::now);
            log.tell(ended)?;
        }
        self.flush()?;
        if rules.is_empty() {
            return Ok(());
        }
        let mut rows = std::mem::take(&mut self.kept);
        let mut read: Vec<Output> = Vec::new();
        let specs = if self.options.fingerprints {
            analyzers::specs_with_fingerprints()
        } else {
            analyzers::specs()
        };
        for spec in std::iter::once(&log::SPEC).chain(specs) {
            let (mut its, others): (Vec<_>, Vec<_>) =
                rows.into_iter().partition(|r| r.spec.path == spec.path);
            rows = others;
            in_file_order(&mut its);
            read.push(Output {
                spec,
                rows: its.into_iter().map(|r| r.row).collect(),
            });
        }
        for row in rules.notices(&read).rows {
            self.row(Finished::new(&rules::SPEC, row))?;
        }
        let notice = |l: &&mut Open| l.lines.spec().path == rules::SPEC.path;
        if let Some(log) = self.open.iter_mut().find(notice) {
            let ended = log.lines.end(&mut log.out, save::now);
            log.tell(ended)?;
        }
        self.flush()
    }
}

/// The time of a live capture while nothing arrives.
struct Clock {
    /// When there was nothing more to read after the latest packet, also by the clock of the system.
    read: Option<(Instant, SystemTime)>,
    /// When the time was last passed on.
    told: Instant,
}

impl Clock {
    fn new() -> Self {
        Self {
            read: None,
            told: Instant::now(),
        }
    }

    /// How long nothing can have come from before, `None` if that is not known: a packet may still be
    /// on its way, or the clock was set back, and the next packet has an earlier time than expected.
    fn quiet(&self, now: Instant, system: SystemTime) -> Option<u64> {
        let (read, read_system) = self.read?;
        let quiet = system.duration_since(read_system).ok()?;
        let quiet = quiet.min(now.duration_since(read));
        u64::try_from(quiet.checked_sub(DELIVERY)?.as_nanos()).ok()
    }

    /// Passes the time on to `stream` when a tick is over. It is counted from the time and arrival of
    /// the latest packet, whatever the times before it were: a clock may have been set.
    fn tick(&mut self, stream: &mut Stream) {
        let now = Instant::now();
        if now.duration_since(self.told) < TICK {
            return;
        }
        self.told = now;
        if let Some(quiet) = self.quiet(now, SystemTime::now()) {
            stream.idle(stream.latest().saturating_add(quiet));
        }
    }
}

/// Before the next frame has to be waited for: writes out what is there. For a live capture also
/// lets time go on until something arrives.
fn settle(
    reader: &Reader,
    clock: &mut Clock,
    stream: &mut Stream,
    logs: &mut Logs<'_>,
) -> io::Result<()> {
    while reader.is_drained() {
        clock
            .read
            .get_or_insert_with(|| (Instant::now(), SystemTime::now()));
        let time = logs
            .waiting
            .map_or(TICK, |since| FLUSH.saturating_sub(since.elapsed()));
        match reader.wait_for_more(time) {
            // The wait for the next frame has no limit.
            None => return logs.flush(),
            Some(more) => {
                if logs.waiting.is_some_and(|since| since.elapsed() >= FLUSH) {
                    logs.flush()?;
                }
                clock.tick(stream);
                logs.take(stream)?;
                if more {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

/// How reading ended.
enum Failure {
    Read(String),
    Write(io::Error),
}

fn read(
    reader: &mut Reader,
    name: &str,
    stream: &mut Stream,
    logs: &mut Logs<'_>,
) -> Result<(), Failure> {
    let mut clock = Clock::new();
    loop {
        settle(reader, &mut clock, stream, logs).map_err(Failure::Write)?;
        match reader.next_frame() {
            Ok(Some(frame)) => {
                stream.frame(&frame);
                clock.read = None;
            }
            Ok(None) => return Ok(()),
            Err(e) => return Err(Failure::Read(read_error(name, &e))),
        }
        logs.frames += 1;
        logs.take(stream).map_err(Failure::Write)?;
    }
}

/// The closing lines, as `oxishark -i` has them.
fn report(end: &CaptureEnd, frames: u64) {
    let packets = |n: u64| if n == 1 { "packet" } else { "packets" };
    for (name, n) in &end.dropped {
        eprintln!("{n} {} dropped from {name}", packets(*n));
    }
    if end.started {
        eprintln!("{frames} {} captured", packets(frames));
    }
}

fn failed(message: &str) -> ExitCode {
    eprintln!("oxiwatch: {message}");
    ExitCode::from(2)
}

/// Opens the input, and gives its name for messages.
fn open(o: &Options) -> Result<(Reader, &str), String> {
    match &o.input {
        Input::Live(capture) => {
            let reader = open_live(capture, "oxiwatch").map_err(|(e, _)| e)?;
            Ok((reader, "the capture"))
        }
        Input::Capture(path) => {
            let reader = super::open(path)?;
            Ok((reader, path))
        }
        Input::Logs(_) => Err("--logs is no capture".into()),
    }
}

/// The whole run.
pub(super) fn run(o: &Options, rules: &Rules) -> ExitCode {
    let known = |name: &str| name == rules::SPEC.path || save::names().contains(&name);
    if o.stdout && !known(&o.log) {
        eprintln!("oxiwatch: unknown log: {}", o.log);
        return ExitCode::from(1);
    }
    if !o.stdout {
        // A packet that has come and cannot be written does not come again.
        if let Err(e) = make_dir(o) {
            return failed(&e);
        }
    }
    let read_logs = rules.logs();
    if !read_logs.is_empty() {
        eprintln!(
            "oxiwatch: note: the rules are evaluated at the end, and until then the rows that they \
             read are kept in memory ({})",
            read_logs.join(", ")
        );
    }
    let (mut reader, name) = match open(o) {
        Ok(opened) => opened,
        Err(e) => return failed(&e),
    };
    let mut stream = Stream::new(o.checksums);
    if o.fingerprints {
        stream = stream.with_fingerprints();
    }
    let mut logs = Logs {
        options: o,
        open: Vec::new(),
        waiting: None,
        frames: 0,
        read: read_logs,
        kept: Vec::new(),
    };
    // A capture that did not begin leaves the logs of an earlier run alone.
    let mut begun = !(matches!(o.input, Input::Live(_)) && reader.is_empty());
    let mut result = Ok(());
    if begun {
        // conn.log is there from the start, so that `tail -f` finds it.
        result = logs
            .begin(&log::SPEC)
            .map_err(Failure::Write)
            // Even if the first packet takes long to come.
            .and_then(|_| logs.flush().map_err(Failure::Write))
            .and_then(|()| read(&mut reader, name, &mut stream, &mut logs));
    }
    let end = reader.end_capture();
    if let Some(CaptureEnd {
        started: true,
        code: 0,
        ..
    }) = end
    {
        // Interrupted before the first byte: a capture without packets.
        if !begun {
            result = logs.begin(&log::SPEC).map(|_| ()).map_err(Failure::Write);
        }
        begun = true;
    }
    if let Some(report) = reader.report() {
        eprintln!("oxiwatch: warning: {}", report.message);
    }
    if begun && !matches!(result, Err(Failure::Write(_))) {
        stream.end();
        let ended = logs.take(&mut stream).and_then(|()| logs.end(rules));
        if let Err(e) = ended {
            result = Err(Failure::Write(e));
        }
    }
    if let Some(end) = &end {
        report(end, logs.frames);
    }
    let code = end.map_or(0, |end| end.code);
    match result {
        // The program that captures has said why.
        _ if code != 0 => ExitCode::from(code),
        Ok(()) => ExitCode::SUCCESS,
        // Whoever read the output has had enough.
        Err(Failure::Write(e)) if e.kind() == ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(Failure::Write(e)) => failed(&format!("write error: {e}")),
        Err(Failure::Read(e)) => failed(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silence_by_both_clocks() {
        let second = Duration::from_secs(1);
        let start = Instant::now();
        let system = SystemTime::UNIX_EPOCH + 1000 * second;
        let clock = Clock {
            read: Some((start, system)),
            told: start,
        };
        let quiet = |passed: u32, by_system: u32| {
            clock.quiet(
                start + second * passed,
                system + second * by_system - 100 * second,
            )
        };
        assert_eq!(quiet(9, 109), Some(8_000_000_000));
        // Set forward: the packets on their way have the earlier times.
        assert_eq!(quiet(9, 3709), Some(8_000_000_000));
        // Set back: so have those to come.
        assert_eq!(quiet(9, 104), Some(3_000_000_000));
        assert_eq!(quiet(9, 50), None);
        assert_eq!(quiet(1, 101), Some(0));
        assert_eq!(quiet(0, 100), None);
        assert_eq!(Clock::new().quiet(start, system), None);
    }
}
