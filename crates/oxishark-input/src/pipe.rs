//! Interrupt a blocking pipe read without doing any output in a signal handler.
use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{FileType, fstat};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub(super) struct Stopped;

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("pipe input stopped by signal")
    }
}

impl std::error::Error for Stopped {}

/// Whether this process was started with SIGHUP ignored.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn hangup_is_ignored() -> bool {
    // The set of ignored signals, the lowest bit for signal 1.
    std::fs::read_to_string("/proc/self/status").is_ok_and(|status| {
        status
            .lines()
            .find_map(|line| line.strip_prefix("SigIgn:"))
            .and_then(|set| u64::from_str_radix(set.trim(), 16).ok())
            .is_some_and(|set| set & 1 != 0)
    })
}

/// Whether this process was started with SIGHUP ignored.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn hangup_is_ignored() -> bool {
    use std::sync::OnceLock;
    static IGNORED: OnceLock<bool> = OnceLock::new();
    *IGNORED.get_or_init(survives_hangup)
}

/// Asks a shell, because there is no way to read the disposition of a signal without unsafe code.
/// A program inherits an ignored signal, so one that sends itself SIGHUP only survives then.
#[cfg(any(test, not(any(target_os = "linux", target_os = "android"))))]
fn survives_hangup() -> bool {
    use std::process::{Command, Stdio};
    Command::new("/bin/sh")
        .args(["-c", "kill -HUP $$; exit 0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// SIGINT, SIGTERM and SIGHUP as something to poll for. A SIGHUP that was ignored when this
/// process started stays ignored.
pub(super) struct Signals {
    wake: UnixStream,
    registrations: Vec<signal_hook::SigId>,
}

impl Signals {
    pub(super) fn new() -> io::Result<Self> {
        let (wake, notify) = UnixStream::pair()?;
        wake.set_nonblocking(true)?;
        let mut signals = Self {
            wake,
            registrations: Vec::new(),
        };
        // As tshark: `nohup` starts a program with SIGHUP ignored, and it stays ignored. A script
        // starts a background job with SIGINT ignored, and that ends the capture all the same.
        let hangup = Some(SIGHUP).filter(|_| !hangup_is_ignored());
        for signal in [SIGINT, SIGTERM].into_iter().chain(hangup) {
            signals
                .registrations
                .push(signal_hook::low_level::pipe::register(
                    signal,
                    notify.try_clone()?,
                )?);
        }
        Ok(signals)
    }

    /// Readable after a signal.
    pub(super) fn wake(&self) -> &UnixStream {
        &self.wake
    }

    /// Whether a signal has arrived, or does within `time`.
    pub(super) fn arrive_within(&self, time: Duration) -> bool {
        let mut fds = [PollFd::new(&self.wake, PollFlags::IN)];
        let time = time.try_into().ok();
        poll(&mut fds, time.as_ref()).is_ok_and(|n| n > 0)
    }

    /// Forgets the signals that have arrived.
    pub(super) fn clear(&self) -> io::Result<()> {
        let mut bytes = [0; 64];
        loop {
            match (&self.wake).read(&mut bytes) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        for id in self.registrations.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}

/// Whether `fd` is a pipe, a FIFO or a socket, whose other end can go away.
pub(super) fn is_pipe(fd: impl AsFd) -> bool {
    fstat(fd).is_ok_and(|s| {
        matches!(
            FileType::from_raw_mode(s.st_mode),
            FileType::Fifo | FileType::Socket
        )
    })
}

/// As much as a pipe takes without blocking when `poll` says that it can be written to.
const PIECE: usize = if cfg!(target_os = "linux") { 4096 } else { 512 };

/// The standard output of a run that catches signals. Without this, a run whose reader has stalled
/// would wait in a write for ever, whatever signals arrive. A first signal leaves the reader its
/// time: it may be a pager, and the output is wanted. A second one ends the wait.
pub(super) struct Output {
    signals: Signals,
    /// When the first signal arrived during the present wait.
    asked: Option<Instant>,
    /// A signal has ended a wait. Nothing more is written: a buffer in front of this one tries
    /// again when it is dropped.
    over: bool,
    /// The most that is written at once.
    piece: usize,
}

impl Output {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self {
            signals: Signals::new()?,
            asked: None,
            over: false,
            piece: if is_pipe(io::stdout()) {
                PIECE
            } else {
                usize::MAX
            },
        })
    }
}

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let stdout = io::stdout();
        while !self.over {
            let mut fds = [
                PollFd::new(&stdout, PollFlags::OUT),
                PollFd::new(self.signals.wake(), PollFlags::IN),
            ];
            rustix::io::retry_on_intr(|| poll(&mut fds, None))?;
            let [out, wake] = fds;
            if !out.revents().is_empty() {
                self.asked = None;
                if !wake.revents().is_empty() {
                    self.signals.clear()?;
                }
                let piece = bytes.get(..self.piece).unwrap_or(bytes);
                // Not through `Stdout`, which has a buffer of its own.
                return rustix::io::retry_on_intr(|| rustix::io::write(&stdout, piece))
                    .map_err(Into::into);
            }
            if !wake.revents().is_empty() {
                self.signals.clear()?;
                let asked = *self.asked.get_or_insert_with(Instant::now);
                self.over = asked.elapsed() >= super::live::STOP_AGAIN;
            }
        }
        Err(io::Error::other("nobody reads the output"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Pipe<R> {
    source: R,
    signals: Signals,
}

pub(super) fn reader<R: Read + AsFd + 'static>(source: R) -> io::Result<super::Input> {
    let kind = FileType::from_raw_mode(fstat(&source)?.st_mode);
    if kind != FileType::Fifo {
        return Ok((Box::new(source), kind != FileType::RegularFile));
    }
    let input = Pipe {
        source,
        signals: Signals::new()?,
    };
    Ok((Box::new(input), true))
}

impl<R: AsFd> Read for Pipe<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut fds = [
            PollFd::new(self.signals.wake(), PollFlags::IN),
            PollFd::new(&self.source, PollFlags::IN),
        ];
        rustix::io::retry_on_intr(|| poll(&mut fds, None))?;
        let [wake, _] = fds;
        if !wake.revents().is_empty() {
            // EOF here would diagnose a partially received record as corrupt.
            return Err(io::Error::other(Stopped));
        }
        // Bypass StdinLock buffering: poll only sees bytes still in the kernel.
        rustix::io::read(&self.source, buf).map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_ways_to_look_at_sighup_agree() {
        // The tests may run under nohup, too.
        assert_eq!(hangup_is_ignored(), survives_hangup());
        let ignoring = std::process::Command::new("/bin/sh")
            .args(["-c", "trap '' HUP; /bin/sh -c 'kill -HUP $$; exit 0'"])
            .status()
            .unwrap();
        assert!(ignoring.success());
    }
}
