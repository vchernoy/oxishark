//! Statistics snapshots of a run that may never end: on SIGUSR1 (and SIGINFO where the system has
//! it), periodically, and as JSON lines in a file.
//!
//! The reader counts frames and bytes as they are read, the front end counts the frames it
//! prints, and a few small threads write a snapshot when asked. Nothing is done in a signal
//! handler beyond what `signal-hook` does. Windows has no such signals: only the interval and the
//! file work there.
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Where snapshots go and when.
#[derive(Clone, Debug, Default)]
pub struct SnapshotConfig {
    /// A snapshot every this often.
    pub interval: Option<Duration>,
    /// Append snapshots to this file as JSON lines instead of writing a line to stderr.
    pub file: Option<PathBuf>,
}

/// Counters of a run, shared with the threads that write snapshots.
#[derive(Clone)]
pub struct Stats(Arc<Shared>);

struct Shared {
    frames: AtomicU64,
    bytes: AtomicU64,
    shown: AtomicU64,
    start: Instant,
    /// Frames read and the time at the previous snapshot, for the current rate.
    last: Mutex<(u64, Instant)>,
    file: Option<Mutex<File>>,
}

impl Stats {
    /// Starts counting and the threads that write snapshots (signals, interval).
    ///
    /// # Errors
    /// The statistics file cannot be opened, or a thread cannot be started.
    pub fn start(config: &SnapshotConfig) -> io::Result<Self> {
        let file = config
            .file
            .as_ref()
            .map(|path| OpenOptions::new().create(true).append(true).open(path))
            .transpose()?
            .map(Mutex::new);
        let now = Instant::now();
        let stats = Self(Arc::new(Shared {
            frames: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            shown: AtomicU64::new(0),
            start: now,
            last: Mutex::new((0, now)),
            file,
        }));
        #[cfg(unix)]
        stats.watch_signals()?;
        if let Some(interval) = config.interval {
            let shared = Arc::clone(&stats.0);
            std::thread::Builder::new()
                .name("stats-interval".into())
                .spawn(move || {
                    loop {
                        std::thread::sleep(interval);
                        shared.write("interval");
                    }
                })?;
        }
        Ok(stats)
    }

    /// Counts a frame read from the input.
    pub fn add_frame(&self, bytes: usize) {
        self.0.frames.fetch_add(1, Ordering::Relaxed);
        self.0.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Counts a frame that was printed.
    pub fn add_shown(&self) {
        self.0.shown.fetch_add(1, Ordering::Relaxed);
    }

    /// Writes the last snapshot at the end of the run. It goes to the statistics file only: a
    /// run that was not asked for a file prints nothing extra, as tshark does.
    pub fn finish(&self) {
        if self.0.file.is_some() {
            self.0.write("final");
        }
    }

    #[cfg(unix)]
    fn watch_signals(&self) -> io::Result<()> {
        #[allow(unused_mut)]
        let mut list = vec![signal_hook::consts::SIGUSR1];
        #[cfg(any(
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "macos"
        ))]
        list.push(signal_hook::consts::SIGINFO);
        let mut signals = signal_hook::iterator::Signals::new(list)?;
        let shared = Arc::clone(&self.0);
        std::thread::Builder::new()
            .name("stats-signal".into())
            .spawn(move || {
                for _ in signals.forever() {
                    shared.write("signal");
                }
            })?;
        Ok(())
    }
}

impl Shared {
    #[allow(clippy::cast_precision_loss)] // a rate to one decimal place
    fn write(&self, reason: &str) {
        let now = Instant::now();
        let frames = self.frames.load(Ordering::Relaxed);
        let bytes = self.bytes.load(Ordering::Relaxed);
        let shown = self.shown.load(Ordering::Relaxed);
        let rate = {
            let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
            let span = now.duration_since(last.1).as_secs_f64();
            let rate = if span > 0.0 {
                frames.saturating_sub(last.0) as f64 / span
            } else {
                0.0
            };
            *last = (frames, now);
            rate
        };
        let elapsed = now.duration_since(self.start).as_secs_f64();
        let numbers = Numbers {
            frames,
            bytes,
            shown,
            elapsed,
            rate,
        };
        match &self.file {
            Some(file) => {
                let unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0.0, |d| d.as_secs_f64());
                let line = numbers.json(unix, reason);
                let mut file = file.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = file.write_all(line.as_bytes()).and_then(|()| file.flush());
            }
            None => {
                let _ = writeln!(io::stderr(), "{}", numbers.text());
            }
        }
    }
}

struct Numbers {
    frames: u64,
    bytes: u64,
    shown: u64,
    elapsed: f64,
    rate: f64,
}

impl Numbers {
    /// One line for a person, like `dd`.
    fn text(&self) -> String {
        format!(
            "oxishark: statistics: {} frames read ({} bytes), {} shown, {:.1} s, {:.1} frames/s",
            self.frames, self.bytes, self.shown, self.elapsed, self.rate
        )
    }

    /// One JSON object and a newline.
    fn json(&self, unix: f64, reason: &str) -> String {
        format!(
            "{{\"time\":{unix:.3},\"reason\":\"{reason}\",\"elapsed\":{:.3},\"frames_read\":{},\"bytes_read\":{},\"frames_shown\":{},\"rate\":{:.3}}}\n",
            self.elapsed, self.frames, self.bytes, self.shown, self.rate
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_line_has_the_documented_keys() {
        let n = Numbers {
            frames: 3,
            bytes: 300,
            shown: 2,
            elapsed: 1.5,
            rate: 2.0,
        };
        assert_eq!(
            n.json(10.0, "signal"),
            "{\"time\":10.000,\"reason\":\"signal\",\"elapsed\":1.500,\"frames_read\":3,\"bytes_read\":300,\"frames_shown\":2,\"rate\":2.000}\n"
        );
        assert!(n.text().contains("3 frames read (300 bytes), 2 shown"));
    }
}
