//! Live capture (`-i`): what the command line adds to `oxishark_input`'s capture.
use super::{ExitCode, Options, Reader, save::Writer};
use oxishark_input::{CaptureEnd, CaptureOptions};
use std::io::{self, Write};

const TOOL: &str = "oxishark";

/// Stands for the name of the file, as in `tshark -z hosts`.
pub(crate) const NAME: &str = "the temporary capture file";

/// The names for `-y` that libpcap 1.10.4 knows (`pcap_datalink_name_to_val`), which are the ones that
/// tshark accepts, and `USER0` to `USER15`, which a newer libpcap knows too (seen with tshark 4.6.4 of
/// Ubuntu 26.04). A capture leaves the check to its program.
const LINK_TYPES: &str = "\
    A429 A653_ICM AOS APPLE_IP_OVER_IEEE1394 ARCNET ARCNET_LINUX ATM_CLIP ATM_RFC1483 ATSC_ALP \
    AX25_KISS BACNET_MS_TP BLUETOOTH_BREDR_BB BLUETOOTH_HCI_H4 BLUETOOTH_HCI_H4_WITH_PHDR \
    BLUETOOTH_LE_LL BLUETOOTH_LE_LL_WITH_PHDR BLUETOOTH_LINUX_MONITOR CAN20B CAN_SOCKETCAN \
    C_HDLC DBUS DECT DISPLAYPORT_AUX DOCSIS DOCSIS31_XRA31 DSA_TAG_BRCM DSA_TAG_BRCM_PREPEND \
    DSA_TAG_DSA DSA_TAG_EDSA DVB_CI EBHSCR ELEE EN10MB ENC EPON ERF ERF_ETH ERF_POS \
    ETHERNET_MPACKET FC_2 FC_2_WITH_FRAME_DELIMS FDDI FRELAY GPF_F GPF_T GPRS_LLC IEEE802 \
    IEEE802_11 IEEE802_11_RADIO IEEE802_11_RADIO_AVS IEEE802_15_4 IEEE802_15_4_LINUX \
    IEEE802_15_4_NOFCS IEEE802_15_4_NONASK_PHY IEEE802_15_4_TAP IEEE802_16_MAC_CPS \
    IEEE802_16_MAC_CPS_RADIO INFINIBAND IPMB_KONTRON IPMB_LINUX IPMI_HPM_2 IPNET IPOIB IPV4 IPV6 \
    IP_OVER_FC ISO_14443 JUNIPER_ATM1 JUNIPER_ATM2 JUNIPER_ATM_CEMIC JUNIPER_CHDLC JUNIPER_ES \
    JUNIPER_ETHER JUNIPER_FIBRECHANNEL JUNIPER_FRELAY JUNIPER_GGSN JUNIPER_ISM JUNIPER_MFR \
    JUNIPER_MLFR JUNIPER_MLPPP JUNIPER_MONITOR JUNIPER_PIC_PEER JUNIPER_PPP JUNIPER_PPPOE \
    JUNIPER_PPPOE_ATM JUNIPER_SERVICES JUNIPER_SRX_E2E JUNIPER_ST JUNIPER_VP JUNIPER_VS \
    LINUX_EVDEV LINUX_IRDA LINUX_LAPD LINUX_SLL LINUX_SLL2 LOOP LTALK MFR MPEG_2_TS MPLS MTP2 \
    MTP2_WITH_PHDR MTP3 MUX27010 NETANALYZER NETANALYZER_TRANSPARENT NETLINK NFC_LLCP NFLOG NG40 \
    NORDIC_BLE NULL OPENFLOW OPENVIZSLA PFLOG PFSYNC PKTAP PPI PPP PPP_BSDOS PPP_ETHER PPP_PPPD \
    PPP_SERIAL PRISM_HEADER PROFIBUS_DL RAIF1 RAW RDS RTAC_SERIAL SCCP SCTP SDLC SITA SLIP \
    SLIP_BSDOS STANAG_5066_D_PDU SUNATM SYMANTEC_FIREWALL TI_LLN_SNIFFER USBPCAP USB_2_0 \
    USER0 USER1 USER2 USER3 USER4 USER5 USER6 USER7 USER8 USER9 USER10 USER11 USER12 USER13 \
    USER14 USER15 \
    USB_DARWIN USB_FREEBSD USB_LINUX USB_LINUX_MMAPPED VPP_DISPATCH VSOCK WATTSTOPPER_DLM WIHART \
    ZWAVE_R1_R2 ZWAVE_R3 Z_WAVE_SERIAL";

/// Whether `name` is a link type for `-y`, in upper or lower case.
pub(crate) fn is_link_type(name: &str) -> bool {
    LINK_TYPES
        .split(' ')
        .any(|known| known.eq_ignore_ascii_case(name))
}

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
/// microsecond per packet that is saved keeps the capture from losing some. A file that is only
/// copied is `file_only_copies`.
pub(crate) fn only_saves(o: &Options) -> bool {
    o.live.is_some()
        && o.destination.is_some()
        && o.format.is_none()
        && !o.write_names
        && o.export_objects.is_none()
}

/// Whether a file is only copied to another file (`-r in -w out`, no filter, no tables, no
/// output of packets): then the packets are not dissected either (#867).
pub(crate) fn file_only_copies(o: &Options) -> bool {
    o.live.is_none()
        && o.destination.is_some()
        && o.format.is_none()
        && !o.write_names
        && o.export_objects.is_none()
        && o.display_filter.is_none()
        && o.stats.is_empty()
        && !o.two_pass
        && !o.capture_names
        && !o.capture_dns
        && !o.print_packets
        && o.hex.is_none()
}

/// Saves a packet without dissecting it: of a live capture that only saves (`only_saves`) or of a
/// file that is only copied (`file_only_copies`).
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
    failure(&end)
}

fn failure(end: &CaptureEnd) -> Option<ExitCode> {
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
/// arrived. The statistics that dumpcap writes last still go to the file. Returns the exit code of a
/// capture that failed, and whether the capture had begun, without a failure so far.
pub(crate) fn finish(
    reader: &mut Reader,
    writer: Option<&mut Writer>,
    (counted, accepted): (bool, u64),
    o: &Options,
) -> io::Result<(Option<ExitCode>, bool)> {
    if o.live.is_some() {
        reader.stop_capture(counted);
        writer.map_or(Ok(()), |w| w.blocks(reader))?;
    }
    let Some(end) = reader.end_capture() else {
        return Ok((None, true));
    };
    report(&end, accepted, o);
    Ok((failure(&end), end.started && end.code == 0))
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
