//! Stream selected classic pcap records without reconstructing packet data.
use crate::args::Options;
use oxishark_core::Frame;
use std::fs::OpenOptions;
use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

pub(crate) struct Writer {
    out: BufWriter<Box<dyn Write>>,
    nanos: bool,
    ng: bool,
}

pub(crate) fn open(opts: &Options, header: Option<(u32, u32, bool)>) -> io::Result<Option<Writer>> {
    let Some(path) = &opts.destination else {
        return Ok(None);
    };
    let (link, snap, precise) =
        header.ok_or_else(|| io::Error::other("-w requires classic pcap input"))?;
    let ng = matches!(opts.capture_format.as_deref(), None | Some("pcapng"));
    let nanos = if ng {
        precise
    } else {
        opts.capture_format.as_deref() == Some("nsecpcap")
    };
    if ng && link > u32::from(u16::MAX) {
        return Err(io::Error::other("link type exceeds pcapng interface width"));
    }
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
    if ng {
        section(&mut out, &opts.comments)?;
        let len = if nanos { 32 } else { 20 };
        words(&mut out, &[1, len, link, snap])?;
        if nanos {
            // if_tsresol, one byte of value 9, padding, end of options.
            words(&mut out, &[0x0001_0009, 9, 0])?;
        }
        words(&mut out, &[len])?;
    } else {
        let magic: u32 = if nanos { 0xa1b2_3c4d } else { 0xa1b2_c3d4 };
        for word in [magic, 0x0004_0002, 0, 0, snap, link] {
            out.write_all(&word.to_le_bytes())?;
        }
    }
    Ok(Some(Writer { out, nanos, ng }))
}

// Section comments are UTF-8 options, padded individually to a four-byte boundary.
// Only the unpadded byte count is stored in each option header.
fn section(out: &mut impl Write, comments: &[String]) -> io::Result<()> {
    let mut options = Vec::new();
    for comment in comments.iter().filter(|c| !c.is_empty()) {
        let size =
            u16::try_from(comment.len()).map_err(|_| io::Error::other("comment too long"))?;
        options.extend(1_u16.to_le_bytes());
        options.extend(size.to_le_bytes());
        options.extend_from_slice(comment.as_bytes());
        while options.len() % 4 != 0 {
            options.push(0);
        }
    }
    if !options.is_empty() {
        options.extend(0_u32.to_le_bytes());
    }
    let len = u32::try_from(options.len())
        .ok()
        .and_then(|n| n.checked_add(28))
        .ok_or_else(|| io::Error::other("section header too long"))?;
    words(out, &[0x0a0d_0d0a, len, 0x1a2b_3c4d, 1, u32::MAX, u32::MAX])?;
    out.write_all(&options)?;
    words(out, &[len])
}

fn words(out: &mut impl Write, values: &[u32]) -> io::Result<()> {
    for value in values {
        out.write_all(&value.to_le_bytes())?;
    }
    Ok(())
}

impl Writer {
    pub(crate) fn packet(&mut self, frame: &Frame<'_>) -> io::Result<()> {
        let seconds =
            u32::try_from(frame.ts_sec).map_err(|_| io::Error::other("pcap timestamp overflow"))?;
        let size =
            u32::try_from(frame.data.len()).map_err(|_| io::Error::other("pcap size overflow"))?;
        let fraction = if self.nanos {
            frame.ts_nsec
        } else {
            frame.ts_nsec / 1000
        };
        if self.ng {
            let units = if self.nanos { 1_000_000_000 } else { 1_000_000 };
            let timestamp = u64::from(seconds) * units + u64::from(fraction);
            let pad = (4 - size % 4) % 4;
            let length = size
                .checked_add(32 + pad)
                .ok_or_else(|| io::Error::other("pcapng block overflow"))?;
            words(&mut self.out, &[6, length, 0])?;
            // Enhanced packet timestamps store the high word first.
            let swapped = timestamp.rotate_left(32);
            self.out.write_all(&swapped.to_le_bytes())?;
            words(&mut self.out, &[size, frame.orig_len])?;
            self.out.write_all(frame.data)?;
            for _ in 0..pad {
                self.out.write_all(&[0])?;
            }
            return words(&mut self.out, &[length]);
        }
        words(&mut self.out, &[seconds, fraction, size, frame.orig_len])?;
        self.out.write_all(frame.data)
    }

    pub(crate) fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

pub(crate) fn failure(e: &io::Error) -> ExitCode {
    eprintln!("oxishark: cannot write capture: {e}");
    ExitCode::from(2)
}
