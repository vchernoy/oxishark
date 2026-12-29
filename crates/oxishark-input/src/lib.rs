//! Capture input for oxishark tools: open a file or the standard input, decode gzip, LZ4 and zstd
//! transparently, stop reading a pipe cleanly on SIGINT, SIGTERM or SIGHUP, and capture live with
//! an installed `dumpcap` or `tcpdump`.
//!
//! **API stability.** The Rust API is experimental and may change between 0.x minor releases.
//!
//! Use [`open_capture`] to open a file and [`Reader::next_frame`] to read it incrementally.
//! When it returns `Ok(None)`, check [`Reader::warning`] before treating the result as complete.
//!
//! The `oxishark` CLI and other front ends built on `oxishark-core` share this code, so every tool
//! reads captures the same way and reports a damaged or cut-short capture the same way.

#[cfg(windows)]
mod console;
mod live;
mod lz4_input;
#[cfg(unix)]
mod pipe;
mod snapshot;

pub use live::{
    CaptureEnd, CaptureOptions, Interface, RingFiles, capture_files, list_interfaces,
    list_link_types, open_live,
};
pub use snapshot::{SnapshotConfig, Stats};

use oxishark_core::capture::CopyBlocks;
use oxishark_core::{CaptureReader, Compat, OpenError};
use std::io::Read;

/// An opened input, and whether it is a pipe, socket or device rather than a regular file.
type Input = (Box<dyn Read>, bool);

/// Opens the input: a file, or the standard input for `-`. The capture is read from it in chunks
/// (`CaptureReader`), never as a whole.
///
/// # Errors
/// A message for the user when the input cannot be opened.
fn open_input(path: &str) -> Result<Input, String> {
    if path == "-" {
        #[cfg(unix)]
        return pipe::reader(std::io::stdin().lock()).map_err(|e| read_error(path, &e));
        #[cfg(not(unix))]
        return Ok((Box::new(std::io::stdin().lock()), true));
    }
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!("The file \"{path}\" doesn't exist."));
        }
        Ok(m) if m.is_dir() => {
            return Err(format!("\"{path}\" is a directory (folder), not a file."));
        }
        _ => {}
    }
    std::fs::File::open(path)
        .and_then(|f| {
            #[cfg(unix)]
            return pipe::reader(f);
            #[cfg(not(unix))]
            Ok((Box::new(f) as Box<dyn Read>, false))
        })
        .map_err(|e| format!("The file \"{path}\" could not be opened: {e}."))
}

/// The standard output for a run that reads a live capture ([`open_live`]) and so catches SIGINT,
/// SIGTERM and SIGHUP: a second signal ends a write that waits for a stalled reader.
#[must_use]
pub fn live_output() -> Box<dyn std::io::Write + Send> {
    #[cfg(unix)]
    if let Ok(output) = pipe::Output::new() {
        return Box::new(output);
    }
    Box::new(std::io::stdout())
}

/// The message for an error while reading `path` (`-` is the standard input).
#[must_use]
pub fn read_error(path: &str, e: &std::io::Error) -> String {
    if path == "-" {
        format!("Error reading the standard input: {e}")
    } else {
        format!("The file \"{path}\" could not be read: {e}.")
    }
}

/// How a compressed capture ended early, besides what the capture reader itself reports.
enum End {
    /// gzip or LZ4 data cut short: reported like a capture cut short in a record.
    CutShort(String),
    /// Corrupt compressed data (bad data, failed CRC or checksum): the frames before it are kept,
    /// and the exit code is that of a damaged capture (tshark 4.6.4 gives 14, as for a cut record).
    Corrupt(String),
    /// A signal stopped the reading of a pipe: the end of the capture, nothing to report.
    Stopped,
}

/// The read error that only means that a signal ended the reading.
#[derive(Debug)]
struct Stopped;

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("input stopped by signal")
    }
}

impl std::error::Error for Stopped {}

/// Whether a read error only means that a signal ended the reading.
fn is_stopped(e: &std::io::Error) -> bool {
    matches!(e.get_ref(), Some(cause) if cause.is::<Stopped>())
}

impl End {
    /// The end of the capture that a read error means, or the error itself.
    fn of(e: std::io::Error) -> std::io::Result<Self> {
        if is_stopped(&e) {
            return Ok(Self::Stopped);
        }
        match e.kind() {
            std::io::ErrorKind::UnexpectedEof => Ok(Self::CutShort(e.to_string())),
            std::io::ErrorKind::InvalidData => Ok(Self::Corrupt(e.to_string())),
            _ => Err(e),
        }
    }
}

/// A capture being read: the frames before a compression problem are kept and the problem is a
/// warning at the end, not a read error.
pub struct Reader {
    /// The capture reader underneath, for what this wrapper does not forward.
    pub inner: CaptureReader<Box<dyn Read>>,
    end: Option<End>,
    stats: Option<Stats>,
    /// See [`Reader::stop_at_offset`].
    stop_offset: Option<u64>,
    /// The program that captures, for a live capture. After `inner`, which reads from it.
    live: Option<live::Capturer>,
}

/// Why a capture stopped early, as a message for the user.
pub struct ReadReport {
    /// The text of the report.
    pub message: String,
    /// Whether the problem was found while opening the capture (in its metadata).
    pub opening: bool,
}

impl Reader {
    /// Counts every frame read into `stats` (frames and bytes), for snapshots.
    pub fn set_stats(&mut self, stats: Stats) {
        self.stats = Some(stats);
    }

    /// Ends the capture after the first packet whose record begins at this byte of the
    /// (decompressed) capture or later: `tshark -r file -a filesize:N`.
    pub fn stop_at_offset(&mut self, offset: Option<u64>) {
        self.stop_offset = offset;
    }

    /// Nothing more is read: the input has ended, or the last packet was the last one wanted.
    fn is_done(&self) -> bool {
        self.end.is_some()
            || self
                .stop_offset
                .is_some_and(|stop| self.inner.record_offset().is_some_and(|at| at >= stop))
    }

    /// Ends a live capture ([`open_live`]) after the last frame: stops the program if it still
    /// runs and tells how it went. `None` for any other input, and the second time.
    pub fn end_capture(&mut self) -> Option<CaptureEnd> {
        self.live.take().map(live::Capturer::end)
    }

    /// Stops a live capture, because `counted` packets have arrived ([`CaptureOptions::count`]) or
    /// no more are wanted. What the program has captured can still be read.
    pub fn stop_capture(&self, counted: bool) {
        if let Some(live) = &self.live {
            live.stop(counted);
        }
    }

    /// Whether the next frame or block of a live capture has to be waited for.
    #[must_use]
    pub fn is_drained(&self) -> bool {
        self.inner.buffered() == 0 && !self.live.as_ref().is_some_and(live::Capturer::has_more)
    }

    /// Waits up to `time` for a live capture that [`Reader::is_drained`]: whether the next frame, the
    /// end or a signal has come. `None` for an input without such a wait: any other one, and a live
    /// capture on Windows.
    #[must_use]
    pub fn wait_for_more(&self, time: std::time::Duration) -> Option<bool> {
        self.live.as_ref()?.wait_for_more(time)
    }

    /// The next frame, or `None` at the end (or where reading stopped early).
    ///
    /// # Errors
    /// A read error other than a cut-short or corrupt capture.
    pub fn next_frame(&mut self) -> std::io::Result<Option<oxishark_core::Frame<'_>>> {
        Ok(self.next_record()?.map(|(frame, _)| frame))
    }

    /// The next frame with its record metadata, or `None` at the end.
    ///
    /// # Errors
    /// A read error other than a cut-short or corrupt capture.
    pub fn next_record(
        &mut self,
    ) -> std::io::Result<
        Option<(
            oxishark_core::Frame<'_>,
            oxishark_core::capture::RecordInfo<'_>,
        )>,
    > {
        if self.is_done() {
            return Ok(None);
        }
        match self.inner.next_record() {
            Ok(Some((frame, info))) => {
                if let Some(stats) = &self.stats {
                    stats.add_frame(frame.data.len());
                }
                Ok(Some((frame, info)))
            }
            Ok(None) => Ok(None),
            Err(e) => {
                self.end = Some(End::of(e)?);
                Ok(None)
            }
        }
    }

    /// For a pcapng copy: takes the next block that is not a packet into `blocks`, see
    /// [`CaptureReader::next_copy_block`]. `false` when a packet or the end comes next.
    ///
    /// # Errors
    /// A block that cannot be copied, or a read error other than a cut-short or corrupt capture.
    pub fn next_copy_block(&mut self, blocks: &mut CopyBlocks) -> std::io::Result<bool> {
        if self.is_done() {
            return Ok(false);
        }
        self.inner.next_copy_block(blocks).or_else(|e| {
            self.end = Some(End::of(e)?);
            Ok(false)
        })
    }

    /// Whether the input held no bytes at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// The snap length, link type and nanosecond flag to use when writing this capture out.
    #[must_use]
    pub fn output_header(&self) -> Option<(u32, u32, bool)> {
        self.inner.output_header()
    }

    /// Why reading stopped early, once `next_frame` has returned `None`.
    #[must_use]
    pub fn warning(&self) -> Option<&str> {
        self.inner.warning().or(match &self.end {
            Some(End::CutShort(w) | End::Corrupt(w)) => Some(w.as_str()),
            _ => None,
        })
    }

    /// The message for a capture that stopped early, once `next_frame` has returned `None`.
    #[must_use]
    pub fn report(&self) -> Option<ReadReport> {
        if self.inner.packets_before_metadata_error().is_some() {
            return Some(ReadReport {
                message: format!(
                    "The capture file appears to be damaged or corrupt: {}.",
                    self.inner.warning()?
                ),
                opening: self.inner.metadata_opening_error(),
            });
        }
        let cut = match &self.end {
            Some(End::CutShort(w)) => Some(w.as_str()),
            _ => None,
        };
        let message = match (&self.end, self.inner.warning().or(cut)) {
            (Some(End::Corrupt(e)), _) => Some(format!(
                "The capture file appears to be damaged or corrupt: {e}."
            )),
            (_, Some(w)) => Some(format!(
                "The capture file appears to have been cut short: {w}."
            )),
            (_, None) => None,
        }?;
        Some(ReadReport {
            message,
            opening: self.inner.metadata_opening_error(),
        })
    }
}

/// Ends a zstd stream quietly where it is cut short. Observed with tshark 4.6.4: a `.zst` capture cut
/// inside its second frame, where the first frame ends on a record boundary, prints the frames of the
/// first frame and exits with 0 (no truncation reported); a cut that leaves a partial record is
/// reported as a capture cut short in a record.
struct QuietZstdEnd(Box<dyn Read>);

impl Read for QuietZstdEnd {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.0.read(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(0),
            r => r,
        }
    }
}

/// Why a capture could not be opened.
pub enum OpenFailure {
    /// The input could not be opened or read.
    Io,
    /// The input is not a capture format oxishark understands.
    Format,
    /// A compressed capture is damaged (reported like tshark 4.0 does).
    Damaged,
}

/// Open the capture by magic. Summary, table and capture writes retain
/// strict LZ4 diagnostics regardless of the CLI compatibility profile.
///
/// # Errors
/// The message and the kind of failure.
pub fn open_capture(
    path: &str,
    read_only: bool,
    compat: Compat,
) -> Result<Reader, (String, OpenFailure)> {
    let (src, sequential) = open_input(path).map_err(|e| (e, OpenFailure::Io))?;
    decode(path, read_only, src, compat, sequential)
}

/// [`open_capture`] that recognises the variants of pcap on a pipe too, which tshark does not: on
/// a pipe the first frame of a pcap capture waits until three records or the end have arrived.
///
/// # Errors
/// The message and the kind of failure.
pub fn open_capture_variants(
    path: &str,
    read_only: bool,
    compat: Compat,
) -> Result<Reader, (String, OpenFailure)> {
    let (src, _) = open_input(path).map_err(|e| (e, OpenFailure::Io))?;
    decode(path, read_only, src, compat, false)
}

/// Decodes an already opened file: decompression by magic, then the capture header.
///
/// # Errors
/// The message and the kind of failure.
pub fn decode_capture(
    path: &str,
    read_only: bool,
    src: Box<dyn Read>,
    compat: Compat,
) -> Result<Reader, (String, OpenFailure)> {
    decode(path, read_only, src, compat, false)
}

fn decode(
    path: &str,
    read_only: bool,
    src: Box<dyn Read>,
    compat: Compat,
    sequential: bool,
) -> Result<Reader, (String, OpenFailure)> {
    use oxishark_core::compress::Compression;
    let (kind, mut src) = if read_only {
        lz4_input::reader(src, compat.legacy_cli())
    } else {
        oxishark_core::compress::reader(src)
    }
    .map_err(|e| (read_error(path, &e), OpenFailure::Io))?;
    if kind == Compression::Zstd {
        src = Box::new(QuietZstdEnd(src));
    }
    let old_lz4 = read_only && kind == Compression::Lz4 && compat == Compat::V40;
    let opened = if sequential {
        CaptureReader::sequential(src)
    } else {
        CaptureReader::new(src)
    };
    let inner = opened.map_err(|e| match e {
        OpenError::Io(e) if old_lz4 && e.kind() == std::io::ErrorKind::InvalidData => {
            (read_error(path, &e), OpenFailure::Damaged)
        }
        OpenError::Format(e) if old_lz4 && e.0 == "truncated pcap header" => {
            (e.to_string(), OpenFailure::Damaged)
        }
        OpenError::Io(e) => (read_error(path, &e), OpenFailure::Io),
        OpenError::Format(e) => (e.to_string(), OpenFailure::Format),
    })?;
    Ok(Reader {
        inner,
        end: None,
        stats: None,
        stop_offset: None,
        live: None,
    })
}
