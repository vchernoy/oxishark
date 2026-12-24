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

struct Pipe<R> {
    source: R,
    wake: UnixStream,
    registrations: Vec<signal_hook::SigId>,
}

impl<R> Drop for Pipe<R> {
    fn drop(&mut self) {
        for id in self.registrations.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}

pub(super) fn reader<R: Read + AsFd + 'static>(source: R) -> io::Result<super::Input> {
    let kind = FileType::from_raw_mode(fstat(&source)?.st_mode);
    if kind != FileType::Fifo {
        return Ok((Box::new(source), kind != FileType::RegularFile));
    }
    let (wake, notify) = UnixStream::pair()?;
    let mut input = Pipe {
        source,
        wake,
        registrations: Vec::new(),
    };
    for signal in [SIGINT, SIGTERM, SIGHUP] {
        input
            .registrations
            .push(signal_hook::low_level::pipe::register(
                signal,
                notify.try_clone()?,
            )?);
    }
    Ok((Box::new(input), true))
}

impl<R: AsFd> Read for Pipe<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut fds = [
            PollFd::new(&self.wake, PollFlags::IN),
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
