//! One reading of a capture, with limits: time, size after decompression, and a client that no longer
//! wants the answer.

use crate::files::Opened;
use oxishark_core::Compat;
use oxishark_core::Frame;
use oxishark_core::capture::RecordInfo;
use oxishark_input::{Reader, decode_capture};
use std::cell::Cell;
use std::io::{self, Read};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The limits of a call.
#[derive(Debug, Clone)]
pub struct Limits {
    /// How long a reading may take.
    pub time: Duration,
    /// How many bytes of packets it may read, after decompression.
    pub bytes: u64,
    /// Set when the client has cancelled the call.
    pub cancelled: Arc<AtomicBool>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            time: Duration::from_secs(60),
            bytes: 64 << 30,
            cancelled: Arc::default(),
        }
    }
}

/// Why a reading stopped before the end of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    Time,
    Bytes,
    Cancelled,
}

/// The file underneath the decompression: it ends with an error when the time is over, also when the
/// bytes that it gives never become a packet.
struct Watched {
    file: std::fs::File,
    until: Instant,
    cancelled: Arc<AtomicBool>,
    stop: Rc<Cell<Option<Stop>>>,
}

impl Read for Watched {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let stop = if self.cancelled.load(Ordering::Relaxed) {
            Some(Stop::Cancelled)
        } else {
            (Instant::now() >= self.until).then_some(Stop::Time)
        };
        if stop.is_some() {
            self.stop.set(stop);
            return Err(io::Error::other("stopped"));
        }
        // Compressed input may grow a thousandfold and more, so not too much at once.
        let some = buf.len().min(64 * 1024);
        self.file.read(buf.get_mut(..some).unwrap_or_default())
    }
}

/// The frames of a capture, one after the other.
pub struct Pass {
    reader: Reader,
    name: String,
    limits: Limits,
    until: Instant,
    stop: Rc<Cell<Option<Stop>>>,
    frames: u64,
    bytes: u64,
}

impl Pass {
    /// Begins to read an opened capture.
    ///
    /// # Errors
    /// With a message: it is no capture, or cannot be read.
    pub fn new(opened: Opened, limits: &Limits) -> Result<Self, String> {
        let until = Instant::now() + limits.time;
        let stop = Rc::new(Cell::new(None));
        let watched = Watched {
            file: opened.file,
            until,
            cancelled: limits.cancelled.clone(),
            stop: stop.clone(),
        };
        let compat = Compat::default();
        let reader = decode_capture(&opened.name, true, Box::new(watched), compat)
            .map_err(|(e, _)| format!("{}: cannot be read as a capture ({e})", opened.name))?;
        Ok(Self {
            reader,
            name: opened.name,
            limits: limits.clone(),
            until,
            stop,
            frames: 0,
            bytes: 0,
        })
    }

    /// The next frame. `None` at the end, or when a limit is reached: [`Pass::problem`] tells.
    ///
    /// # Errors
    /// With a message: the file cannot be read any more, or the client has cancelled the call.
    pub fn next_frame(&mut self) -> Result<Option<(Frame<'_>, RecordInfo<'_>)>, String> {
        // The clock costs more than a small packet, so not each time.
        if self.frames % 256 == 0 && self.stop.get().is_none() {
            if self.limits.cancelled.load(Ordering::Relaxed) {
                self.stop.set(Some(Stop::Cancelled));
            } else if Instant::now() >= self.until {
                self.stop.set(Some(Stop::Time));
            }
        }
        if self.bytes > self.limits.bytes {
            self.stop.set(Some(Stop::Bytes));
        }
        match self.stop.get() {
            Some(Stop::Cancelled) => return Err("cancelled".into()),
            Some(_) => return Ok(None),
            None => {}
        }
        match self.reader.next_record() {
            Ok(Some((frame, info))) => {
                self.frames += 1;
                self.bytes += frame.data.len() as u64;
                Ok(Some((frame, info)))
            }
            Ok(None) => Ok(None),
            Err(e) => match self.stop.get() {
                Some(Stop::Cancelled) => Err("cancelled".into()),
                Some(_) => Ok(None),
                None => Err(format!("{}: {e}", self.name)),
            },
        }
    }

    /// Why the capture was not read to its end, if so: a limit, or a file that is cut short or damaged.
    #[must_use]
    pub fn problem(&self) -> Option<String> {
        let frames = self.frames;
        match self.stop.get() {
            Some(Stop::Time) => {
                let seconds = self.limits.time.as_secs();
                Some(format!(
                    "stopped after {seconds} s and {frames} frames (--timeout)"
                ))
            }
            Some(Stop::Bytes) => Some(format!("stopped after {frames} frames (--max-bytes)")),
            Some(Stop::Cancelled) => Some("cancelled".into()),
            None => self.reader.report().map(|r| r.message),
        }
    }
}
