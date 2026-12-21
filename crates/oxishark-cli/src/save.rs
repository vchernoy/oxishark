//! Stream selected classic pcap records without reconstructing packet data.
use crate::args::Options;
use oxishark_core::Frame;
use oxishark_core::save::{CaptureWriter, Format};
use std::fs::OpenOptions;
use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

pub(crate) struct Writer {
    out: BufWriter<Box<dyn Write>>,
    format: CaptureWriter,
}

pub(crate) fn open(opts: &Options, header: Option<(u32, u32, bool)>) -> io::Result<Option<Writer>> {
    let Some(path) = &opts.destination else {
        return Ok(None);
    };
    let (link, snap, precise) =
        header.ok_or_else(|| io::Error::other("-w requires classic pcap input"))?;
    let format = match opts.capture_format.as_deref() {
        None | Some("pcapng") => Format::Pcapng,
        Some("nsecpcap") => Format::NsecPcap,
        Some(_) => Format::Pcap,
    };
    let format = CaptureWriter::new(format, precise);
    // Check the header before the destination file is created.
    format.header(&mut io::sink(), link, snap, &opts.comments)?;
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
    let mut out = BufWriter::new(handle);
    format.header(&mut out, link, snap, &opts.comments)?;
    Ok(Some(Writer { out, format }))
}

impl Writer {
    pub(crate) fn packet(&mut self, frame: &Frame<'_>) -> io::Result<()> {
        self.format.packet(&mut self.out, frame)
    }

    pub(crate) fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

pub(crate) fn failure(e: &io::Error) -> ExitCode {
    eprintln!("oxishark: cannot write capture: {e}");
    ExitCode::from(2)
}
