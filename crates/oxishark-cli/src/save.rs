//! Stream selected capture records without reconstructing packet data.
use crate::args::Options;
use oxishark_core::Frame;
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
    statistics: Vec<Vec<u8>>,
    conversion: Option<(CaptureWriter, u32)>,
}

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
    let mut out = destination(path, opts.compression.unwrap_or_default())?;
    format.header(&mut out, link, snap, &opts.comments)?;
    Ok(Some(Writer {
        out,
        le: true,
        statistics: Vec::new(),
        conversion: Some((format, link)),
    }))
}

pub(crate) fn copy(
    path: &str,
    header: &[u8],
    statistics: Vec<Vec<u8>>,
    codec: Codec,
) -> io::Result<Writer> {
    let mut out = destination(path, codec)?;
    out.write_all(header)?;
    Ok(Writer {
        out,
        le: header.get(8..12) == Some(&0x1a2b_3c4d_u32.to_le_bytes()),
        conversion: None,
        statistics,
    })
}

fn destination(path: &str, codec: Codec) -> io::Result<BufWriter<Output>> {
    let handle: Box<dyn Write> = if path == "-" {
        Box::new(io::stdout())
    } else {
        let mut file = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            file.mode(0o600);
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
    pub(crate) fn interfaces<R: io::Read>(
        &mut self,
        reader: &mut oxishark_core::capture::CaptureReader<R>,
    ) -> io::Result<()> {
        if self.conversion.is_none() {
            while let Some(blocks) = reader.next_copy_interfaces()? {
                self.out.write_all(&blocks)?;
            }
        }
        Ok(())
    }

    pub(crate) fn packet(&mut self, frame: &Frame<'_>, block: Option<&[u8]>) -> io::Result<()> {
        let Some((format, link)) = &self.conversion else {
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

    pub(crate) fn finish(
        mut self,
        names: Option<crate::nrb::Names>,
        hosts: &crate::hosts::Hosts,
    ) -> io::Result<()> {
        if let Some(names) = names {
            names.write(&mut self.out, self.le, hosts)?;
        }
        for blocks in self.statistics {
            self.out.write_all(&blocks)?;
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
