//! Stream selected capture records without reconstructing packet data.
use crate::args::Options;
use oxishark_core::Frame;
use oxishark_core::capture::CopyBlocks;
use oxishark_core::save::{CaptureWriter, Format};
use std::fs::OpenOptions;
use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Codec {
    #[default]
    Plain,
    Gzip,
    Lz4,
}

type Handle = Box<dyn Write>;

enum Output {
    Plain(Handle),
    Gzip(Box<flate2::write::GzEncoder<Handle>>),
    Lz4(Box<lz4_flex::frame::FrameEncoder<Handle>>),
}

impl Output {
    fn stream(&mut self) -> &mut dyn Write {
        match self {
            Self::Plain(out) => out.as_mut(),
            Self::Gzip(out) => out.as_mut(),
            Self::Lz4(out) => out.as_mut(),
        }
    }

    // Propagate errors writing the last compressed block and trailer.
    fn finish(self) -> io::Result<()> {
        let mut handle = match self {
            Self::Plain(out) => out,
            Self::Gzip(out) => out.finish()?,
            Self::Lz4(out) => out.finish().map_err(io::Error::other)?,
        };
        handle.flush()
    }
}

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream().write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream().flush()
    }
}

pub(crate) struct Writer {
    out: BufWriter<Output>,
    le: bool,
    /// What a pcapng copy still has to write besides the packets.
    blocks: CopyBlocks,
    conversion: Option<(CaptureWriter, u32)>,
}

/// Blocks waiting for the next selected packet are written early above this size, so that memory
/// stays bounded when a filter hides every packet.
const PENDING: usize = 16 * 1024 * 1024;

/// `-w` with a conversion to `format` (`-F`).
pub(crate) fn open(
    opts: &Options,
    header: Option<(u32, u32, bool)>,
    format: Option<&str>,
) -> io::Result<Option<Writer>> {
    let Some(path) = &opts.destination else {
        return Ok(None);
    };
    let (link, snap, precise) = header
        .ok_or_else(|| io::Error::other("-w requires classic pcap or Ethernet snoop input"))?;
    let format = Format::from_name(format.unwrap_or("pcapng"))
        .ok_or_else(|| io::Error::other("unknown capture format"))?;
    let format = CaptureWriter::new(format, precise);
    // Check the header before the destination file is created.
    format.header(&mut io::sink(), link, snap, &opts.comments)?;
    let mut out = destination(opts, path)?;
    format.header(&mut out, link, snap, &opts.comments)?;
    Ok(Some(Writer {
        out,
        le: true,
        blocks: CopyBlocks::default(),
        conversion: Some((format, link)),
    }))
}

pub(crate) fn copy(
    opts: &Options,
    path: &str,
    header: &[u8],
    blocks: CopyBlocks,
) -> io::Result<Writer> {
    let mut out = destination(opts, path)?;
    out.write_all(header)?;
    Ok(Writer {
        out,
        le: header.get(8..12) == Some(&0x1a2b_3c4d_u32.to_le_bytes()),
        conversion: None,
        blocks,
    })
}

/// The destination could not be opened.
#[derive(Debug)]
pub(crate) struct NotOpened(io::Error);

impl std::fmt::Display for NotOpened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for NotOpened {}

/// Reports that no output could be prepared. For a destination that cannot be opened that is as
/// tshark does, except that tshark replaces an existing file, and the exit code is 2 then.
pub(crate) fn not_prepared(o: &Options, e: &io::Error) -> ExitCode {
    let cause = e
        .get_ref()
        .and_then(|e| e.downcast_ref::<NotOpened>())
        .map(|e| &e.0);
    let (Some(cause), Some(path)) = (cause, &o.destination) else {
        eprintln!("oxishark: cannot prepare output: {e}");
        return ExitCode::from(2);
    };
    let is_directory = std::path::Path::new(path).is_dir();
    if o.live.is_some() {
        // Without Rust's "(os error 2)".
        let text = cause.to_string();
        let text = if is_directory {
            "Is a directory"
        } else {
            text.split(" (os error").next().unwrap_or_default()
        };
        eprintln!(
            "oxishark: The file to which the capture would be saved (\"{path}\") could not be opened: {text}."
        );
        let exists = cause.kind() == io::ErrorKind::AlreadyExists && !is_directory;
        return ExitCode::from(if exists { 2 } else { 1 });
    }
    if cause.kind() == io::ErrorKind::NotFound {
        eprintln!("oxishark: The path to the file \"{path}\" doesn't exist.");
        let compat = crate::compat();
        return ExitCode::from(if compat.truncated_exit_code() == 2 {
            2
        } else {
            9
        });
    }
    eprintln!("oxishark: cannot prepare output: {cause}");
    ExitCode::from(2)
}

fn destination(opts: &Options, path: &str) -> io::Result<BufWriter<Output>> {
    let codec = opts.compression.unwrap_or_default();
    let handle: Box<dyn Write> = if path == "-" {
        crate::stdout(opts)
    } else {
        let mut file = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            file.mode(if opts.group { 0o640 } else { 0o600 });
        }
        let file = file.write(true).create_new(true).open(path);
        Box::new(file.map_err(|e| io::Error::new(e.kind(), NotOpened(e)))?)
    };
    Ok(BufWriter::new(match codec {
        Codec::Plain => Output::Plain(handle),
        Codec::Gzip => Output::Gzip(Box::new(flate2::write::GzEncoder::new(
            handle,
            flate2::Compression::default(),
        ))),
        Codec::Lz4 => Output::Lz4(Box::new(lz4_flex::frame::FrameEncoder::new(handle))),
    }))
}

impl Writer {
    /// For a pcapng copy: takes over the blocks before the next packet.
    pub(crate) fn blocks(&mut self, reader: &mut oxishark_input::Reader) -> io::Result<()> {
        if self.conversion.is_none() {
            while reader.next_copy_block(&mut self.blocks)? {
                if self.blocks.pending() > PENDING {
                    self.blocks.write_pending(&mut self.out)?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn packet(&mut self, frame: &Frame<'_>, block: Option<&[u8]>) -> io::Result<()> {
        let Some((format, link)) = &self.conversion else {
            self.blocks.write_pending(&mut self.out)?;
            return self
                .out
                .write_all(block.ok_or_else(|| io::Error::other("missing pcapng packet block"))?);
        };
        if frame.linktype != *link {
            return Err(io::Error::other(
                "link type changed during capture conversion",
            ));
        }
        format.packet(&mut self.out, frame)
    }

    /// Before waiting for the next packet of a live capture: writes out the packets so far, so that
    /// the file is sound however the run ends. Compressed output is written out at the end only,
    /// as every flush would cost compression.
    pub(crate) fn settle(&mut self) -> io::Result<()> {
        if matches!(self.out.get_ref(), Output::Plain(_)) {
            self.out.flush()
        } else {
            Ok(())
        }
    }

    /// Call before [`Self::finish`] when the capture is damaged or cut short.
    pub(crate) fn end_early(&mut self, reader: &oxishark_input::Reader) {
        self.blocks.end_early(reader.inner.packets_read());
    }

    pub(crate) fn finish(
        mut self,
        names: Option<crate::nrb::Names>,
        hosts: &crate::hosts::Hosts,
    ) -> io::Result<()> {
        self.blocks.write_pending(&mut self.out)?;
        if let Some(names) = names {
            names.write(&mut self.out, self.le, hosts)?;
        }
        for blocks in self.blocks.statistics.values() {
            self.out.write_all(blocks)?;
        }
        self.out
            .into_inner()
            .map_err(io::IntoInnerError::into_error)?
            .finish()
    }
}

pub(crate) fn failure(e: &io::Error) -> ExitCode {
    eprintln!("oxishark: cannot write capture: {e}");
    ExitCode::from(2)
}
