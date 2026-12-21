//! Stream selected capture records without reconstructing packet data.
use crate::args::Options;
use oxishark_core::Frame;
use oxishark_core::save::{CaptureWriter, Format};
use std::fs::OpenOptions;
use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

pub(crate) struct Writer {
    out: BufWriter<Box<dyn Write>>,
    le: bool,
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
    let mut out = destination(path)?;
    format.header(&mut out, link, snap, &opts.comments)?;
    Ok(Some(Writer {
        out,
        le: true,
        conversion: Some((format, link)),
    }))
}

pub(crate) fn copy(path: &str, header: &[u8]) -> io::Result<Writer> {
    let mut out = destination(path)?;
    out.write_all(header)?;
    Ok(Writer {
        out,
        le: header.get(8..12) == Some(&0x1a2b_3c4d_u32.to_le_bytes()),
        conversion: None,
    })
}

fn destination(path: &str) -> io::Result<BufWriter<Box<dyn Write>>> {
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
    Ok(BufWriter::new(handle))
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
        &mut self,
        names: Option<crate::nrb::Names>,
        hosts: &crate::hosts::Hosts,
    ) -> io::Result<()> {
        if let Some(names) = names {
            names.write(&mut self.out, self.le, hosts)?;
        }
        self.out.flush()
    }
}

pub(crate) fn failure(e: &io::Error) -> ExitCode {
    eprintln!("oxishark: cannot write capture: {e}");
    ExitCode::from(2)
}
