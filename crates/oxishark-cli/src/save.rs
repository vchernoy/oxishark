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

pub(crate) fn open(opts: &Options, header: Option<(u32, u32, bool)>) -> io::Result<Option<Writer>> {
    let Some(path) = &opts.destination else {
        return Ok(None);
    };
    let (link, snap, precise) = header
        .ok_or_else(|| io::Error::other("-w requires classic pcap or Ethernet snoop input"))?;
    let format = Format::from_name(opts.capture_format.as_deref().unwrap_or("pcapng"))
        .ok_or_else(|| io::Error::other("unknown capture format"))?;
    let format = CaptureWriter::new(format, precise);
    // Check the header before the destination file is created.
    format.header(&mut io::sink(), link, snap, &opts.comments)?;
    let mut out = destination(path, opts.compression.unwrap_or_default(), opts.group)?;
    format.header(&mut out, link, snap, &opts.comments)?;
    Ok(Some(Writer {
        out,
        le: true,
        blocks: CopyBlocks::default(),
        conversion: Some((format, link)),
    }))
}

pub(crate) fn copy(
    path: &str,
    header: &[u8],
    blocks: CopyBlocks,
    codec: Codec,
    group: bool,
) -> io::Result<Writer> {
    let mut out = destination(path, codec, group)?;
    out.write_all(header)?;
    Ok(Writer {
        out,
        le: header.get(8..12) == Some(&0x1a2b_3c4d_u32.to_le_bytes()),
        conversion: None,
        blocks,
    })
}

#[cfg_attr(not(unix), allow(unused_variables))]
fn destination(path: &str, codec: Codec, group: bool) -> io::Result<BufWriter<Output>> {
    let handle: Box<dyn Write> = if path == "-" {
        Box::new(io::stdout())
    } else {
        let mut file = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            file.mode(if group { 0o640 } else { 0o600 });
        }
        Box::new(file.write(true).create_new(true).open(path)?)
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
