//! Interrupt a blocking pipe read without doing any output in a signal handler.
use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{FileType, fstat};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;

#[derive(Debug)]
pub(super) struct Stopped;

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("pipe input stopped by signal")
    }
}

impl std::error::Error for Stopped {}

/// SIGINT, SIGTERM and SIGHUP as something to poll for.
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
        for signal in [SIGINT, SIGTERM, SIGHUP] {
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
