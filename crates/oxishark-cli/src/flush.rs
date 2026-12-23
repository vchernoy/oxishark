//! Output flush policy: flush stdout after N lines or after T, whichever comes first.
//!
//! `-l` (flush after every printed packet, as tshark) is handled by the packet loop. This module
//! adds the size-or-time window (`--flush-lines`, `--flush-interval`). The time trigger has to
//! fire even when no more packets arrive, so a small timer thread flushes the shared buffer.
use std::io::{self, BufWriter, Stdout, StdoutLock, Write};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Time window used for a pipe, FIFO or socket when no flush option is given.
pub(crate) const DEFAULT_INTERVAL: Duration = Duration::from_millis(200);

/// When buffered output is written out (besides a full buffer and the end of the run).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Policy {
    /// Flush when this many output lines are buffered.
    pub(crate) lines: Option<u64>,
    /// Flush when the oldest unflushed output is this old.
    pub(crate) interval: Option<Duration>,
}

impl Policy {
    /// The explicit options, or a time window for input that is not a regular file. `None` is a
    /// live capture.
    pub(crate) fn resolve(
        lines: Option<u64>,
        interval: Option<Duration>,
        line_buffered: bool,
        input: Option<&str>,
    ) -> Self {
        let regular = input.is_some_and(regular_input);
        if lines.is_none() && interval.is_none() && !line_buffered && !regular {
            return Self {
                lines: None,
                interval: Some(DEFAULT_INTERVAL),
            };
        }
        Self { lines, interval }
    }
}

/// True when the input is a regular file (or cannot be told apart from one).
fn regular_input(path: &str) -> bool {
    if path != "-" {
        return std::fs::metadata(path).is_ok_and(|m| m.is_file());
    }
    #[cfg(unix)]
    {
        use rustix::fs::{FileType, fstat};
        fstat(std::io::stdin())
            .is_ok_and(|s| FileType::from_raw_mode(s.st_mode) == FileType::RegularFile)
    }
    #[cfg(not(unix))]
    false
}

struct State {
    buf: BufWriter<Stdout>,
    lines: u64,
    since: Option<Instant>,
    done: bool,
    /// A failed flush by the timer thread, reported by the next write.
    failure: Option<io::Error>,
}

impl State {
    fn flush_now(&mut self) -> io::Result<()> {
        self.lines = 0;
        self.since = None;
        self.buf.flush()
    }
}

struct Shared {
    state: Mutex<State>,
    wake: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Buffered stdout with an optional flush policy.
pub(crate) struct Out(Inner);

enum Inner {
    Plain(BufWriter<StdoutLock<'static>>),
    Windowed { shared: Arc<Shared>, policy: Policy },
}

impl Out {
    pub(crate) fn new(capacity: usize, policy: Policy) -> Self {
        if policy == Policy::default() {
            return Self(Inner::Plain(BufWriter::with_capacity(
                capacity,
                io::stdout().lock(),
            )));
        }
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                buf: BufWriter::with_capacity(capacity, io::stdout()),
                lines: 0,
                since: None,
                done: false,
                failure: None,
            }),
            wake: Condvar::new(),
        });
        if let Some(interval) = policy.interval {
            let shared = Arc::clone(&shared);
            // Without the thread the time trigger would only run when a packet arrives.
            if std::thread::Builder::new()
                .name("flush".into())
                .spawn(move || timer(&shared, interval))
                .is_err()
            {
                eprintln!("oxishark: warning: cannot start the flush timer");
            }
        }
        Self(Inner::Windowed { shared, policy })
    }
}

fn timer(shared: &Shared, interval: Duration) {
    let mut state = shared.lock();
    while !state.done {
        state = match state.since {
            None => shared
                .wake
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner),
            Some(since) => {
                let now = Instant::now();
                let due = since + interval;
                if now >= due {
                    if let Err(e) = state.flush_now() {
                        state.failure.get_or_insert(e);
                    }
                    state
                } else {
                    shared
                        .wake
                        .wait_timeout(state, due - now)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            }
        };
    }
}

impl Drop for Out {
    fn drop(&mut self) {
        if let Inner::Windowed { shared, .. } = &self.0 {
            shared.lock().done = true;
            shared.wake.notify_all();
        }
    }
}

impl Write for Out {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let (shared, policy) = match &mut self.0 {
            Inner::Plain(w) => return w.write(data),
            Inner::Windowed { shared, policy } => (shared, *policy),
        };
        let mut state = shared.lock();
        if let Some(e) = state.failure.take() {
            return Err(e);
        }
        let n = state.buf.write(data)?;
        if n == 0 {
            return Ok(0);
        }
        state.lines += data
            .iter()
            .take(n)
            .fold(0, |sum, &b| sum + u64::from(b == b'\n'));
        let first = state.since.is_none();
        let since = *state.since.get_or_insert_with(Instant::now);
        let full = policy.lines.is_some_and(|max| state.lines >= max);
        let old = policy.interval.is_some_and(|max| since.elapsed() >= max);
        if full || old {
            state.flush_now()?;
        } else if first && policy.interval.is_some() {
            shared.wake.notify_one();
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.0 {
            Inner::Plain(w) => w.flush(),
            Inner::Windowed { shared, .. } => {
                let mut state = shared.lock();
                let failure = state.failure.take();
                state.flush_now()?;
                failure.map_or(Ok(()), Err)
            }
        }
    }
}
