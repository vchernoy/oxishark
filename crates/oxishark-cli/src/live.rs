//! Live capture (`-i`): what the command line adds to `oxishark_input`'s capture.
use super::{ExitCode, Options, Reader, save::Writer};
use oxishark_input::{CaptureEnd, CaptureOptions};
use std::io::{self, Write};

const TOOL: &str = "oxishark";

/// Stands for the name of the file, as in `tshark -z hosts`.
pub(crate) const NAME: &str = "the temporary capture file";

/// Starts the capture.
pub(crate) fn open(options: &CaptureOptions) -> Result<Reader, ExitCode> {
    oxishark_input::open_live(options, TOOL).map_err(|(e, _)| {
        eprintln!("{TOOL}: {e}");
        ExitCode::from(2)
    })
}

/// Captures into files that dumpcap writes itself, if `-b` asks for that.
pub(crate) fn files(o: &Options) -> Option<ExitCode> {
    let options = o.live.as_ref().filter(|live| live.ring.is_some())?;
    Some(match oxishark_input::capture_files(options, TOOL) {
        Ok(end) => {
            report(&end, end.captured.unwrap_or(0), o);
            ExitCode::from(end.code)
        }
        Err(e) => {
            eprintln!("{TOOL}: {e}");
            ExitCode::from(2)
        }
    })
}

/// The format of the file for `-w`. For `-F pcap` dumpcap has been asked for that format, so the
/// file is of the kind that it delivers, as tshark's is.
pub(crate) fn file_format(o: &Options, header: Option<(u32, u32, bool)>) -> Option<&'static str> {
    match (o.capture_format.as_deref(), header) {
        (Some("pcap"), Some((_, _, false))) => Some("pcap"),
        (Some("pcap" | "nsecpcap"), Some(_)) => Some("nsecpcap"),
        // pcapng, because pcap cannot hold it: several interfaces, for example.
        _ => None,
    }
}

/// Whether the packets of a live capture only go to a file. Then they are not dissected: every
/// microsecond per packet that is saved keeps the capture from losing some.
pub(crate) fn only_saves(o: &Options) -> bool {
    o.live.is_some()
        && o.destination.is_some()
        && o.format.is_none()
        && !o.write_names
        && o.export_objects.is_none()
}

/// Saves a packet of such a capture.
#[inline(never)] // out of the loop that reads files
pub(crate) fn copy(
    writer: Option<&mut Writer>,
    frame: &oxishark_core::Frame<'_>,
    block: Option<&[u8]>,
) -> io::Result<()> {
    writer.map_or(Ok(()), |w| w.packet(frame, block))
}

/// Ends the capture after the last frame, `accepted` of which passed the display filter. Returns
/// the exit code of a capture that failed.
pub(crate) fn end(reader: &mut Reader, accepted: u64, o: &Options) -> Option<ExitCode> {
    let end = reader.end_capture()?;
    report(&end, accepted, o);
    (end.code != 0).then(|| ExitCode::from(end.code))
}

/// Ends a capture whose output could not be prepared for the reason that `explain` prints. The
/// messages of the start come before it.
pub(crate) fn abandon(
    reader: &mut Reader,
    o: &Options,
    explain: impl FnOnce() -> ExitCode,
) -> ExitCode {
    let end = reader.end_capture();
    let code = explain();
    if let Some(end) = end {
        report(&end, 0, o);
    }
    code
}

/// Ends the capture after the packet loop, where `counted` tells that the packets of `-c` have
/// arrived. The statistics that dumpcap writes last still go to the file.
pub(crate) fn finish(
    reader: &mut Reader,
    writer: Option<&mut Writer>,
    (counted, accepted): (bool, u64),
    o: &Options,
) -> io::Result<Option<ExitCode>> {
    if o.live.is_some() {
        reader.stop_capture(counted);
        writer.map_or(Ok(()), |w| w.blocks(reader))?;
    }
    Ok(end(reader, accepted, o))
}

/// The closing lines of tshark 4.2.2. Losses are worth a line even with `-Q`.
fn report(end: &CaptureEnd, captured: u64, o: &Options) {
    let mut out = io::stderr();
    let packets = |n: u64| if n == 1 { "packet" } else { "packets" };
    for (name, n) in &end.dropped {
        let _ = writeln!(out, "{n} {} dropped from {name}", packets(*n));
    }
    if end.started && !o.silent {
        let _ = writeln!(out, "{captured} {} captured", packets(captured));
    }
}

/// Writes out the saved packets before the reader waits for more.
#[inline(never)] // out of the loop that reads files
pub(crate) fn settle(writer: Option<&mut Writer>, reader: &Reader) -> io::Result<()> {
    match writer {
        Some(writer) if reader.is_drained() => writer.settle(),
        _ => Ok(()),
    }
}

/// Prints a list for `-D` or `-L`. `code` is the exit code if there is none.
pub(crate) fn print_list(list: Result<String, String>, code: u8) -> ExitCode {
    match list {
        Ok(text) => match super::sink(io::stdout().write_all(text.as_bytes())) {
            super::Sink::Failed(code) => code,
            _ => ExitCode::SUCCESS,
        },
        Err(e) => {
            eprintln!("{TOOL}: {e}");
            ExitCode::from(code)
        }
    }
}
