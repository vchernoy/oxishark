//! Readers for classic `pcap`, `pcapng` and RFC 1761 Ethernet `snoop` captures.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::{self, Read};
use std::net::IpAddr;
use std::ops::Range;

/// One captured frame. The bytes are borrowed: from the caller's buffer ([`read_capture`]) or from
/// the reader's reusable buffer ([`CaptureReader::next_frame`]).
#[derive(Debug, Clone)]
pub struct Frame<'a> {
    /// 1-based position in the file.
    pub number: u64,
    /// Capture timestamp, whole seconds since the Unix epoch.
    pub ts_sec: u64,
    /// Capture timestamp, nanoseconds within the second.
    pub ts_nsec: u32,
    /// Original length on the wire (exceeds `data.len()` if the capture was truncated).
    pub orig_len: u32,
    /// Link-layer type (`DLT_*`); 1 is Ethernet.
    pub linktype: u32,
    /// The captured bytes.
    pub data: &'a [u8],
}

/// Frames read, plus a warning if the file ended early or contained a bad record.
#[derive(Debug, Default)]
pub struct Capture<'a> {
    /// One entry per pcapng packet, empty for other formats.
    pub interfaces: Vec<PacketInterface>,
    /// Frames successfully read, in file order.
    pub frames: Vec<Frame<'a>>,
    /// Set when reading stopped early; the frames before the problem are still returned.
    pub warning: Option<String>,
}

/// A packet's interface within a pcapng section. Section zero represents
/// a record without interface metadata (including older stored captures).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacketInterface {
    /// One-based section number, or zero for absent metadata.
    pub section_number: u32,
    /// Zero-based interface ID within the section.
    pub interface_id: u32,
}

impl PacketInterface {
    /// Output columns provided by the container, outside packet dissection.
    pub const COLUMNS: [&'static str; 2] = ["frame.section_number", "frame.interface_id"];

    /// Keep container metadata together with the other first-layer frame fields.
    pub fn add_fields(self, fields: &mut crate::Fields) {
        if self.section_number != 0 {
            let values = [self.section_number, self.interface_id];
            fields.0.splice(
                ..0,
                Self::COLUMNS.into_iter().zip(values.map(|v| v.to_string())),
            );
        }
    }
}

/// The input is not a capture file this crate understands.
#[derive(Debug)]
pub struct CaptureError(pub String);

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CaptureError {}

/// Byte-order aware, bounds-checked integer reads.
#[derive(Clone, Copy)]
struct Rd {
    le: bool,
}

impl Rd {
    fn section(input: &[u8]) -> Option<Self> {
        let magic = Self { le: true }.u32(input, 8)?;
        match magic {
            0x1a2b_3c4d => Some(Self { le: true }),
            0x4d3c_2b1a => Some(Self { le: false }),
            _ => None,
        }
    }

    fn u16(self, b: &[u8], o: usize) -> Option<u16> {
        let a: [u8; 2] = b.get(o..o.checked_add(2)?)?.try_into().ok()?;
        Some(if self.le {
            u16::from_le_bytes(a)
        } else {
            u16::from_be_bytes(a)
        })
    }

    fn u32(self, b: &[u8], o: usize) -> Option<u32> {
        let a: [u8; 4] = b.get(o..o.checked_add(4)?)?.try_into().ok()?;
        Some(if self.le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        })
    }
}

// Append before opt_endofopt, or at the option boundary when it is omitted.
// Do not discard unrecognized options or bytes following a premature terminator.
fn section_comments(block: &[u8], r: Rd, comments: &[String]) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::other("invalid pcapng section options");
    let end = block.len().checked_sub(4).ok_or_else(invalid)?;
    let mut pos = 24;
    while pos < end {
        let code = r.u16(block, pos).ok_or_else(invalid)?;
        let size = usize::from(r.u16(block, pos + 2).ok_or_else(invalid)?);
        if code == 0 {
            if size != 0 || pos + 4 != end {
                return Err(invalid());
            }
            break;
        }
        pos += 4 + size.next_multiple_of(4);
        if pos > end {
            return Err(invalid());
        }
    }
    let options = crate::save::comment_options(comments, r.le)?;
    let len = pos
        .checked_add(4)
        .and_then(|n| n.checked_add(options.len()))
        .filter(|&n| n <= 16 * 1024 * 1024)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| io::Error::other("pcapng section header too large"))?;
    let encoded = if r.le {
        len.to_le_bytes()
    } else {
        len.to_be_bytes()
    };
    let mut header = block.get(..pos).ok_or_else(invalid)?.to_vec();
    header
        .get_mut(4..8)
        .ok_or_else(invalid)?
        .copy_from_slice(&encoded);
    header.extend(options);
    header.extend(encoded);
    Ok(header)
}

/// Everything about a frame except its bytes.
#[derive(Debug, Clone, Copy)]
struct Head {
    precision: Option<u32>,
    number: u64,
    ts_sec: u64,
    ts_nsec: u32,
    orig_len: u32,
    linktype: u32,
}

impl Head {
    fn with(self, data: &[u8]) -> Frame<'_> {
        Frame {
            number: self.number,
            ts_sec: self.ts_sec,
            ts_nsec: self.ts_nsec,
            orig_len: self.orig_len,
            linktype: self.linktype,
            data,
        }
    }
}

/// The result of one [`Decoder::step`]. Positions are relative to the `input` of that call.
enum Step {
    /// Consume this many bytes; nothing to report.
    Skip(usize),
    /// A frame; its bytes are `input[data]`. Consume `consumed` bytes.
    Frame {
        consumed: usize,
        head: Head,
        data: Range<usize>,
    },
    /// The next step needs at least this many bytes in `input` (never returned when `eof`).
    More(usize),
    /// The capture ended cleanly.
    End,
    /// Reading stops here; the frames before are valid.
    Warn(String),
}

enum State {
    Start,
    Snoop,
    Pcap {
        r: Rd,
        nanos: bool,
        network: u32,
        snaplen: u32,
        /// Bytes between each 16-byte record header and the packet data: 8 in the modified
        /// (magic `a1b2cd34`) and Red Hat 6.1 variants, 0 in plain pcap.
        ext: Option<usize>,
        /// How the two length fields of a record are read for the version of the file header.
        swap: LengthSwap,
    },
    Pcapng {
        r: Rd,
        ifaces: Vec<Iface>,
        interface: PacketInterface,
        packet_options: Option<PacketOptions>,
    },
    InvalidMetadata {
        opening: bool,
    },
    Done,
}

/// Whether the captured and the original length of a classic pcap record change places, by the
/// version in the file header. Observed with tshark 4.2.2 on files built byte by byte: versions
/// 2.0 to 2.2 and every 543.x swap them in all records, 2.3 swaps them when the captured length
/// is above the original one, and every other version leaves them alone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LengthSwap {
    Never,
    Always,
    WhenCapturedLarger,
}

impl LengthSwap {
    fn of_version(major: u16, minor: u16) -> Self {
        match (major, minor) {
            (543, _) | (2, 0..=2) => Self::Always,
            (2, 3) => Self::WhenCapturedLarger,
            _ => Self::Never,
        }
    }

    /// The (captured, original) lengths of the record header at the start of `rec`.
    fn lengths(self, r: Rd, rec: &[u8]) -> Option<(u32, u32)> {
        let (incl, orig) = (r.u32(rec, 8)?, r.u32(rec, 12)?);
        Some(match self {
            Self::Always => (orig, incl),
            Self::WhenCapturedLarger if incl > orig => (orig, incl),
            _ => (incl, orig),
        })
    }
}

/// Records of a classic pcap body that the layout detection looks at (observed with tshark 4.2.2:
/// damage in the fourth record or later never changes the detected layout).
const LAYOUT_RECORDS: usize = 3;

/// The largest captured length of an Ethernet record tshark accepts (observed: 262144 is read,
/// 262145 is refused).
const MAX_RECORD: u32 = 256 * 1024;

/// How badly the first records of a classic pcap body fit a layout with `ext` extra bytes after
/// each record header: the number of faults in the first record that has any, 0 when the records
/// looked at are sound or the body ends after one of them. `Err(n)` asks for a body of at least
/// `n` bytes; the result for a body is the same however much of it was seen in earlier calls.
///
/// The faults were found by varying one field at a time and comparing the format `captype` 4.2.2
/// prints (see "Reading modified pcap and Red Hat 6.1 pcap" in docs/tshark-behaviour.md).
fn layout_faults(
    r: Rd,
    swap: LengthSwap,
    body: &[u8],
    ext: usize,
    snaplen: u32,
    eof: bool,
) -> Result<u32, usize> {
    let mut at = 0usize;
    // Bytes the body must hold to go on; a body that ends before them has a cut record.
    let missing = |n: usize| if eof { Ok(1) } else { Err(n) };
    for _ in 0..LAYOUT_RECORDS {
        let rest = body.get(at..).unwrap_or_default();
        if rest.is_empty() && eof {
            return Ok(0);
        }
        let (Some(usec), Some((incl, orig))) = (r.u32(rest, 4), swap.lengths(r, rest)) else {
            return missing(at + 16);
        };
        let faults = u32::from(usec >= 1_000_000)
            + u32::from(incl > orig)
            + u32::from(orig > 128 * 1024 * 1024)
            + u32::from(incl > snaplen)
            + u32::from(incl > MAX_RECORD);
        if faults > 0 {
            return Ok(faults);
        }
        // `incl` is at most `MAX_RECORD` here, so the lookahead is bounded.
        let end = 16 + ext + incl as usize;
        if rest.len() < end {
            return missing(at + end);
        }
        at += end;
    }
    Ok(0)
}

/// Whether a classic pcap file with the plain magic uses the Red Hat 6.1 record layout (eight
/// extra bytes after each record header, same global header). `Err(n)` asks for a body of `n`
/// bytes. No field tells the layouts apart, so the first three records decide: Red Hat when they
/// fit its layout better than the plain one. The answer depends only on the bytes of the file,
/// not on how they arrive, so nothing is decided on a prefix that more bytes could overrule.
fn red_hat_layout(
    r: Rd,
    swap: LengthSwap,
    body: &[u8],
    snaplen: u32,
    eof: bool,
) -> Result<bool, usize> {
    let plain = layout_faults(r, swap, body, 0, snaplen, eof)?;
    Ok(plain > 0 && layout_faults(r, swap, body, 8, snaplen, eof)? < plain)
}

/// Blocks that tshark reads as records: packets and custom blocks.
fn is_record_block(btype: u32) -> bool {
    matches!(btype, 2 | 3 | 6 | 0x0000_0bad | 0x4000_0bad)
}

/// Whether the options in `opts` (a list of code, length and value padded to 32 bits) all fit,
/// and the length of the first that does not. A code 0 with length 0 ends the list.
fn option_overflow(r: Rd, mut opts: &[u8]) -> Option<usize> {
    while let (Some(code), Some(len)) = (r.u16(opts, 0), r.u16(opts, 2)) {
        if code == 0 && len == 0 {
            return None;
        }
        let len = usize::from(len);
        opts = match opts.get(4 + len.next_multiple_of(4)..) {
            Some(rest) => rest,
            None => return Some(len),
        };
    }
    None
}

/// Where the options of a name resolution block start: after the record with type 0.
fn name_records_end(r: Rd, body: &[u8]) -> Option<usize> {
    let mut at = 0;
    loop {
        let (kind, len) = (r.u16(body, at)?, usize::from(r.u16(body, at + 2)?));
        at += 4;
        if kind == 0 {
            return Some(at);
        }
        at += len.next_multiple_of(4);
    }
}

/// The error for a block with an option that does not fit in it, and whether the block is
/// metadata (tshark 4.2.2 and 4.6.10 stop at it, like at a length mismatch).
fn option_error(r: Rd, btype: u32, body: &[u8]) -> Option<(String, bool)> {
    let start = match btype {
        0x0a0d_0d0a => 16,
        1 => 8,
        5 => 12,
        4 => name_records_end(r, body)?,
        2 | 6 => (r.u32(body, 12)? as usize)
            .checked_next_multiple_of(4)?
            .checked_add(20)?,
        _ => return None,
    };
    let len = option_overflow(r, body.get(start..)?)?;
    Some((
        format!("pcapng: Not enough data to handle option of length {len}"),
        !is_record_block(btype),
    ))
}

/// The error for a block whose trailing length differs from the leading one, and whether it is a
/// metadata block (exit 3 before the first packet; 2 on 4.2 for a packet or custom block, which are
/// records, and for any block after the first packet), as observed with tshark 4.2.2.
fn trailer_mismatch(r: Rd, input: &[u8], btype: u32, blen: usize) -> Option<(String, bool)> {
    let trailer = r.u32(input, blen - 4).unwrap_or(0) as usize;
    (trailer != blen).then(|| {
        let record = is_record_block(btype);
        (
            format!("pcapng: total block lengths (first {blen} and second {trailer}) don't match"),
            !record,
        )
    })
}

/// The format parser, a state machine over a window of bytes: the whole file at once
/// ([`read_capture`]) or whatever has been buffered so far ([`CaptureReader`]). It never copies
/// frame bytes and keeps no reference to the input between steps.
struct Decoder {
    /// The input is a pipe: no lookahead to tell the classic pcap layouts apart.
    sequential: bool,
    names: Option<InterfaceNames>,
    addresses: Option<Box<AddressUpdates>>,
    state: State,
    /// Frames returned so far.
    count: u64,
    /// Bytes consumed so far (file offset of the start of the next `input`).
    offset: u64,
    /// The input ended inside a pcapng block before the first packet, and not inside a packet.
    cut_opening: bool,
}

impl Decoder {
    fn new() -> Self {
        Self {
            sequential: false,
            names: None,
            addresses: None,
            state: State::Start,
            count: 0,
            offset: 0,
            cut_opening: false,
        }
    }

    fn warn(&mut self, msg: String) -> Step {
        self.state = State::Done;
        Step::Warn(msg)
    }

    fn eat(&mut self, n: usize) -> usize {
        self.offset += n as u64;
        n
    }

    /// Looks at `input` (everything not yet consumed). With `eof` the input is all that is left
    /// of the file; without it more bytes may follow and [`Step::More`] asks for them.
    fn step(&mut self, input: &[u8], eof: bool) -> Result<Step, CaptureError> {
        match &self.state {
            State::Start => self.start(input, eof),
            State::Snoop => Ok(self.snoop_record(input, eof)),
            State::Pcap { .. } => Ok(self.pcap_record(input, eof)),
            State::Pcapng { .. } => Ok(self.pcapng_block(input, eof)),
            State::InvalidMetadata { .. } | State::Done => Ok(Step::End),
        }
    }

    fn start(&mut self, input: &[u8], eof: bool) -> Result<Step, CaptureError> {
        let Some(magic) = input.get(0..4) else {
            return if eof {
                Err(CaptureError("file too short".into()))
            } else {
                Ok(Step::More(4))
            };
        };
        let mut modified = false;
        let (le, nanos) = match magic {
            b"snoo" => {
                if input.len() < 16 {
                    return if eof {
                        Err(CaptureError("truncated snoop header".into()))
                    } else {
                        Ok(Step::More(16))
                    };
                }
                let r = Rd { le: false };
                if !input.starts_with(b"snoop\0\0\0")
                    || r.u32(input, 8) != Some(2)
                    || r.u32(input, 12) != Some(4)
                {
                    return Err(CaptureError(
                        "expected snoop version 2 with Ethernet link type".into(),
                    ));
                }
                self.state = State::Snoop;
                return Ok(Step::Skip(self.eat(16)));
            }
            [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
            [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
            [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
            [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
            // Modified pcap: the same layout with 8 extra bytes per record.
            [0x34, 0xcd, 0xb2, 0xa1] => {
                modified = true;
                (true, false)
            }
            [0xa1, 0xb2, 0xcd, 0x34] => {
                modified = true;
                (false, false)
            }
            [0x0a, 0x0d, 0x0d, 0x0a] => {
                self.state = State::Pcapng {
                    r: Rd { le: true },
                    ifaces: Vec::new(),
                    interface: PacketInterface::default(),
                    packet_options: Some(PacketOptions::default()),
                };
                return Ok(Step::Skip(0));
            }
            _ => {
                return Err(CaptureError(
                    "not a supported capture file (unknown magic)".into(),
                ));
            }
        };
        let r = Rd { le };
        // tshark 4.2.2 and 4.6.10 refuse major versions 0 and 1 (exit 3, #919).
        if let Some(major @ 0..=1) = r.u16(input, 4) {
            return Err(CaptureError(format!(
                "pcap: major version {major} unsupported"
            )));
        }
        let Some(linktype) = r.u32(input, 20) else {
            return if eof {
                Err(CaptureError("truncated pcap header".into()))
            } else {
                Ok(Step::More(24))
            };
        };
        // Only the plain magic can also be Red Hat 6.1: the first records decide.
        let ext = if modified {
            Some(8)
        } else if nanos || self.sequential {
            Some(0)
        } else {
            None
        };
        self.state = State::Pcap {
            r,
            nanos,
            network: linktype,
            snaplen: r.u32(input, 16).unwrap_or_default(),
            ext,
            swap: LengthSwap::of_version(
                r.u16(input, 4).unwrap_or_default(),
                r.u16(input, 6).unwrap_or_default(),
            ),
        };
        Ok(Step::Skip(self.eat(24)))
    }

    // RFC 1761 section 3. The record length includes the header and
    // padding, neither of which belongs to the captured bytes.
    fn snoop_record(&mut self, input: &[u8], eof: bool) -> Step {
        if input.is_empty() && eof {
            self.state = State::Done;
            return Step::End;
        }
        let r = Rd { le: false };
        let (Some(orig_len), Some(cap), Some(size), Some(sec), Some(micros)) = (
            r.u32(input, 0),
            r.u32(input, 4),
            r.u32(input, 8),
            r.u32(input, 16),
            r.u32(input, 20),
        ) else {
            return if eof {
                self.truncated_record()
            } else {
                Step::More(24)
            };
        };
        // A captured length above the original one is accepted, as tshark does (observed).
        if cap.checked_add(24).is_none_or(|n| n > size) || size % 4 != 0 || micros >= 1_000_000 {
            return self.warn(format!("bad snoop record at byte {}", self.offset));
        }
        if input.len() < size as usize {
            return if eof {
                self.truncated_record()
            } else {
                Step::More(size as usize)
            };
        }
        self.count += 1;
        Step::Frame {
            consumed: self.eat(size as usize),
            head: Head {
                precision: Some(6),
                number: self.count,
                ts_sec: u64::from(sec),
                ts_nsec: micros * 1000,
                orig_len,
                linktype: 1,
            },
            data: 24..24 + cap as usize,
        }
    }

    fn pcap_record(&mut self, input: &[u8], eof: bool) -> Step {
        let State::Pcap {
            r,
            nanos,
            network,
            snaplen,
            ext,
            swap,
        } = self.state
        else {
            return Step::End;
        };
        if input.is_empty() {
            if eof {
                self.state = State::Done;
                return Step::End;
            }
            return Step::More(16);
        }
        let ext = if let Some(ext) = ext {
            ext
        } else {
            let ext = match red_hat_layout(r, swap, input, snaplen, eof) {
                Ok(true) => 8,
                Ok(false) => 0,
                Err(n) => return Step::More(n),
            };
            if let State::Pcap { ext: slot, .. } = &mut self.state {
                *slot = Some(ext);
            }
            ext
        };
        let (Some(sec), Some(frac), Some((incl, orig))) =
            (r.u32(input, 0), r.u32(input, 4), swap.lengths(r, input))
        else {
            return if eof {
                self.truncated_record()
            } else {
                Step::More(16)
            };
        };
        if incl > MAX_RECORD {
            // tshark stops at such a record and reports a damaged capture (exit code 2 on 4.2.2).
            self.state = State::InvalidMetadata { opening: false };
            return Step::Warn(format!(
                "pcap: File has {incl}-byte packet, bigger than maximum of {MAX_RECORD}"
            ));
        }
        let incl = incl as usize;
        let Some(end) = (16 + ext).checked_add(incl) else {
            return self.truncated_record();
        };
        if input.len() < end {
            return if eof {
                self.truncated_record()
            } else {
                Step::More(end)
            };
        }
        let head = Head {
            precision: Some(if nanos { 9 } else { 6 }),
            number: self.count + 1,
            ts_sec: u64::from(sec),
            ts_nsec: if nanos {
                frac
            } else {
                frac.saturating_mul(1000)
            },
            orig_len: orig,
            linktype: network & 0xffff,
        };
        self.count += 1;
        Step::Frame {
            consumed: self.eat(end),
            head,
            data: 16 + ext..end,
        }
    }

    fn truncated_record(&mut self) -> Step {
        self.warn(format!("truncated record after frame {}", self.count))
    }

    fn bad_block(&mut self) -> Step {
        self.warn(format!(
            "bad or truncated pcapng block at byte {}",
            self.offset
        ))
    }

    fn incomplete_block(&mut self, r: Rd, input: &[u8], eof: bool, size: usize) -> Step {
        if eof {
            // A capture cut before its first packet is a failed opening (exit 3 with tshark
            // 4.2.2 and 4.6.10), unless the cut block is known to be a packet (#858).
            let packet = input.len() >= 8 && is_record_block(r.u32(input, 0).unwrap_or(0));
            self.cut_opening = self.count == 0 && !packet;
            self.bad_block()
        } else {
            Step::More(size)
        }
    }

    fn metadata_block(&mut self, kind: u32, r: Rd, body: &[u8], len: usize) -> Step {
        if kind == 5 {
            if let Err(reason) = check_isb(r, body) {
                return self.invalid_metadata(
                    "Interface Statistics Block (ISB)",
                    &reason,
                    self.count == 0,
                );
            }
        } else if body.len() < 4 {
            // Custom Blocks are records, so a missing enterprise number
            // is a read error even when no packets have been delivered.
            return self.invalid_metadata(
                "Custom Block (CB)",
                "has no private enterprise number",
                false,
            );
        }
        Step::Skip(self.eat(len))
    }

    fn invalid_metadata(&mut self, name: &str, reason: &str, opening: bool) -> Step {
        self.state = State::InvalidMetadata { opening };
        Step::Warn(format!("pcapng {name} at byte {} {reason}", self.offset))
    }

    #[allow(clippy::too_many_lines)]
    fn pcapng_block(&mut self, input: &[u8], eof: bool) -> Step {
        let State::Pcapng {
            r: state_r,
            ifaces,
            interface,
            packet_options,
        } = &mut self.state
        else {
            return Step::End;
        };
        let mut r = *state_r;
        if input.len() < 12 {
            if eof && input.is_empty() {
                self.state = State::Done;
                return Step::End;
            }
            return self.incomplete_block(r, input, eof, 12);
        }
        let btype = r.u32(input, 0).unwrap_or(0);
        let section = btype == 0x0a0d_0d0a;
        if section {
            // Section header: its byte-order magic sets the endianness for the section.
            let Some(order) = Rd::section(input) else {
                return self.warn("bad pcapng byte-order magic".into());
            };
            r = order;
        }
        let blen = r.u32(input, 4).unwrap_or(0) as usize;
        if blen < 12 || blen % 4 != 0 {
            return self.bad_block();
        }
        if input.len() < blen {
            return self.incomplete_block(r, input, eof, blen);
        }
        let Some(body) = input.get(8..blen - 4) else {
            return self.bad_block();
        };
        if let Some((message, metadata)) =
            trailer_mismatch(r, input, btype, blen).or_else(|| option_error(r, btype, body))
        {
            let opening = metadata && self.count == 0;
            self.state = State::InvalidMetadata { opening };
            return Step::Warn(message);
        }
        *state_r = r;
        if section {
            ifaces.clear();
            if let Some(names) = &mut self.names {
                names.next_section();
            }
            interface.section_number = interface.section_number.saturating_add(1);
        }
        let number = self.count + 1;
        match btype {
            1 => {
                ifaces.push(parse_idb(r, body));
                if self.names.as_mut().is_some_and(|names| !names.add(r, body)) {
                    return self.warn("pcapng interface names exceed the memory limit".into());
                }
            }
            4 if !AddressUpdates::record(&mut self.addresses, r, body, self.offset) => {
                return self.warn("invalid or oversized pcapng name resolution records".into());
            }
            5 | 0x0000_0bad | 0x4000_0bad => return self.metadata_block(btype, r, body, blen),
            2 | 6 => {
                let Some((mut head, data, offset, id)) =
                    parse_packet(r, body, ifaces, number, btype)
                else {
                    return self.warn(if btype == 2 {
                        "bad packet block".into()
                    } else {
                        "bad enhanced packet block".into()
                    });
                };
                let Some(seconds) = head.ts_sec.checked_add_signed(offset) else {
                    return self.warn(
                        "pcapng timestamp outside the supported range after if_tsoffset".into(),
                    );
                };
                // Options follow packet data padded to a 32-bit boundary.
                let tail = body.get(data.end.next_multiple_of(4)..).unwrap_or_default();
                interface.interface_id = id;
                *packet_options = packet_layout(r, btype, tail);
                head.ts_sec = seconds;
                self.count += 1;
                return Step::Frame {
                    consumed: self.eat(blen),
                    head,
                    data: data.start + 8..data.end + 8,
                };
            }
            3 => {
                interface.interface_id = 0;
                *packet_options = Some(PacketOptions::default());
                // Simple packet block: no timestamp, interface 0.
                if let Some((head, kept)) = simple_packet(r, body, ifaces, number) {
                    self.count += 1;
                    return Step::Frame {
                        consumed: self.eat(blen),
                        head,
                        data: 12..12 + kept,
                    };
                }
            }
            _ => {}
        }
        Step::Skip(self.eat(blen))
    }
}

/// Detects the format by magic number and reads every frame of a capture held in memory. The
/// frames borrow `bytes`; nothing is copied.
///
/// # Errors
///
/// Returns [`CaptureError`] if the magic number is unknown or the file header is truncated.
/// Problems after the header (a truncated record, a bad block) are not errors: reading stops
/// and [`Capture::warning`] says why.
pub fn read_capture(bytes: &[u8]) -> Result<Capture<'_>, CaptureError> {
    let mut dec = Decoder::new();
    let mut cap = Capture::default();
    let mut off = 0usize;
    loop {
        let input = bytes.get(off..).unwrap_or(&[]);
        match dec.step(input, true)? {
            Step::Skip(n) => off += n,
            Step::Frame {
                consumed,
                head,
                data,
            } => {
                if let State::Pcapng { interface, .. } = dec.state {
                    cap.interfaces.push(interface);
                }
                cap.frames.push(head.with(input.get(data).unwrap_or(&[])));
                off += consumed;
            }
            Step::Warn(w) => {
                cap.warning = Some(w);
                break;
            }
            Step::End | Step::More(_) => break,
        }
    }
    Ok(cap)
}

/// Why a [`CaptureReader`] could not be opened.
#[derive(Debug)]
pub enum OpenError {
    /// Reading the source failed.
    Io(io::Error),
    /// The source is not a capture file.
    Format(CaptureError),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => e.fmt(f),
            Self::Format(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<io::Error> for OpenError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// The buffer grows by doubling, in steps of at most this many bytes (also the read size once warm).
const CHUNK: usize = 256 * 1024;

/// What [`ChunkParser::poll`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Poll {
    /// A frame is ready: [`ChunkParser::frame`] returns it, until the next `poll`.
    Frame,
    /// Feed more bytes (or call [`ChunkParser::finish`] if there are none).
    NeedInput,
    /// The capture is over; [`ChunkParser::warning`] says whether it ended early.
    End,
}

/// Push parser: bytes go in through [`feed`](Self::feed) in pieces of any size, frames come out
/// of [`poll`](Self::poll) / [`frame`](Self::frame). It is the engine of [`CaptureReader`] and
/// the one the browser build drives with `File` slices; it does no I/O and keeps only the bytes
/// of the record being assembled, so memory does not depend on the size of the capture.
///
/// Gives exactly the frames, the warning and the errors [`read_capture`] gives for the same bytes,
/// however they are split.
///
/// ```
/// # use oxishark_core::{ChunkParser, Poll};
/// let mut p = ChunkParser::new();
/// p.feed(&[]); // nothing yet
/// assert_eq!(p.poll().unwrap(), Poll::NeedInput);
/// p.finish(); // an empty input is a capture with no frames
/// assert_eq!(p.poll().unwrap(), Poll::End);
/// assert!(p.is_empty());
/// ```
pub struct ChunkParser {
    buf: Vec<u8>,
    /// Unconsumed bytes are `buf[pos..end]`.
    pos: usize,
    end: usize,
    eof: bool,
    dec: Decoder,
    warning: Option<String>,
    empty: bool,
    /// The frame `poll` last returned, as positions in `buf`.
    last: Option<(Head, Range<usize>)>,
    /// Where the record of that frame begins in the input.
    record: u64,
    /// Bytes the decoder asked for at the last `NeedInput`.
    wanted: usize,
}

impl Default for ChunkParser {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkParser {
    /// A parser with nothing fed yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            end: 0,
            eof: false,
            dec: Decoder::new(),
            warning: None,
            empty: false,
            last: None,
            record: 0,
            wanted: 0,
        }
    }

    /// A parser for a live pipe: every record is returned as soon as its bytes are there. Red Hat
    /// 6.1 pcap has the magic of plain pcap and shows only in the records that follow, so it is
    /// not recognised here and is read as plain pcap, as tshark does on a pipe (observed).
    #[must_use]
    pub fn sequential() -> Self {
        let mut parser = Self::new();
        parser.dec.sequential = true;
        parser
    }

    /// Room to write more input into: moves the unconsumed bytes to the front and grows the
    /// buffer if it is full. Never empty. Pair with [`commit`](Self::commit).
    pub fn spare(&mut self) -> &mut [u8] {
        if self.pos > 0 {
            self.buf.copy_within(self.pos..self.end, 0);
            self.end -= self.pos;
            self.pos = 0;
        }
        if self.end == self.buf.len() {
            // Grow with the data that actually arrives, so a corrupt length field cannot make
            // us allocate gigabytes.
            let more = self.buf.len().clamp(4096, CHUNK);
            self.buf.resize(self.buf.len() + more, 0);
        }
        self.buf.get_mut(self.end..).unwrap_or(&mut [])
    }

    /// Declares that `n` bytes of the slice from [`spare`](Self::spare) were written.
    pub fn commit(&mut self, n: usize) {
        self.end = (self.end + n).min(self.buf.len());
    }

    /// Appends `bytes` to the input.
    pub fn feed(&mut self, mut bytes: &[u8]) {
        // One growth for the whole piece instead of many small ones.
        if self.pos > 0 && self.buf.len() - self.end < bytes.len() {
            self.buf.copy_within(self.pos..self.end, 0);
            self.end -= self.pos;
            self.pos = 0;
        }
        let need = self.end + bytes.len();
        if self.buf.len() < need {
            self.buf.resize(need, 0);
        }
        while !bytes.is_empty() {
            let room = self.spare();
            let n = room.len().min(bytes.len());
            let (head, tail) = bytes.split_at(n);
            if let Some(dst) = room.get_mut(..n) {
                dst.copy_from_slice(head);
            }
            self.commit(n);
            bytes = tail;
        }
    }

    /// Declares the end of the input: what is buffered is all there is.
    pub fn finish(&mut self) {
        self.eof = true;
    }

    /// Bytes the parser needs buffered before it can go on (a hint for readers).
    #[must_use]
    pub fn wanted(&self) -> usize {
        self.wanted
    }

    /// True once the input turned out to have no bytes at all (after [`finish`](Self::finish)).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.empty
    }

    /// Why reading stopped early (a truncated record, a bad block); set once [`poll`](Self::poll)
    /// has returned [`Poll::End`].
    #[must_use]
    pub fn warning(&self) -> Option<&str> {
        self.warning.as_deref()
    }

    /// Looks for the next frame in what has been fed.
    ///
    /// # Errors
    ///
    /// [`CaptureError`] if the input is not a supported capture file (or is too short to tell);
    /// only possible before the first frame.
    pub fn poll(&mut self) -> Result<Poll, CaptureError> {
        self.last = None;
        loop {
            let input = self.buf.get(self.pos..self.end).unwrap_or(&[]);
            if self.eof && input.is_empty() && matches!(self.dec.state, State::Start) {
                self.empty = true;
                self.dec.state = State::Done;
            }
            let step = match self.dec.step(input, self.eof) {
                Ok(s) => s,
                Err(e) => {
                    self.dec.state = State::Done;
                    return Err(e);
                }
            };
            match step {
                Step::Skip(n) => self.pos += n,
                Step::More(n) => {
                    self.wanted = n;
                    return Ok(Poll::NeedInput);
                }
                Step::Frame {
                    consumed,
                    head,
                    data,
                } => {
                    self.last = Some((head, self.pos + data.start..self.pos + data.end));
                    self.pos += consumed;
                    self.record = self.dec.offset.saturating_sub(consumed as u64);
                    return Ok(Poll::Frame);
                }
                Step::Warn(w) => {
                    self.warning = Some(w);
                    return Ok(Poll::End);
                }
                Step::End => return Ok(Poll::End),
            }
        }
    }

    /// Single-interface output defaults while the capture is active. Snoop has
    /// no snapshot length. `TShark` writes 256 KiB and keeps microsecond precision.
    /// It also writes 256 KiB for a classic pcap whose snapshot length is 0 (no limit): records
    /// longer than the header says would make a Red Hat 6.1 copy unreadable.
    #[must_use]
    pub fn output_header(&self) -> Option<(u32, u32, bool)> {
        if matches!(self.dec.state, State::Snoop) {
            Some((1, MAX_RECORD, false))
        } else {
            self.pcap_header()
                .map(|(link, snap, nanos)| (link, if snap == 0 { MAX_RECORD } else { snap }, nanos))
        }
    }

    /// Classic pcap link type, snapshot length and nanosecond flag of the file being parsed;
    /// `None` for pcapng or before the global header was read.
    #[must_use]
    pub fn pcap_header(&self) -> Option<(u32, u32, bool)> {
        match self.dec.state {
            State::Pcap {
                network,
                snaplen,
                nanos,
                ..
            } => Some((network & 0xffff, snaplen, nanos)),
            _ => None,
        }
    }

    fn packet_comments(&self) -> Option<PacketComments<'_>> {
        let State::Pcapng { r, .. } = self.dec.state else {
            return None;
        };
        let (head, data) = self.last.as_ref()?;
        head.precision?; // Simple Packet Blocks have no options.
        let start = data.end.checked_add(3)? & !3;
        let tail = self.buf.get(start..self.pos.checked_sub(4)?)?;
        // Both timed block formats have a 28-byte prefix. Only the
        // obsolete Packet Block has a 16-bit drop count at offset 10.
        let header = self.buf.get(data.start.checked_sub(28)?..data.start)?;
        let header_drops = if r.u32(header, 0) == Some(2) {
            r.u16(header, 10).filter(|&n| n != u16::MAX)
        } else {
            None
        };
        Some(PacketComments {
            tail,
            le: r.le,
            header_drops,
        })
    }

    /// Numeric pcapng metadata for the current packet, if present.
    #[must_use]
    pub fn packet_metadata(&self) -> PacketMetadata {
        self.packet_comments()
            .map(PacketComments::metadata)
            .unwrap_or_default()
    }

    /// Interface metadata of the last frame returned by the parser.
    #[must_use]
    pub fn packet_interface(&self) -> PacketInterface {
        match self.dec.state {
            State::Pcapng { interface, .. } => interface,
            _ => PacketInterface::default(),
        }
    }

    /// Decimal digits of the timestamp of the frame found by the last [`poll`](Self::poll) (6 for
    /// microseconds, 9 for nanoseconds, ...), or `None` when that frame has no timestamp.
    #[must_use]
    pub fn precision(&self) -> Option<u32> {
        self.last.as_ref().and_then(|(head, _)| head.precision)
    }

    /// The frame found by the last [`poll`](Self::poll), if it returned [`Poll::Frame`].
    #[must_use]
    pub fn frame(&self) -> Option<Frame<'_>> {
        let (head, range) = self.last.as_ref()?;
        Some(head.with(self.buf.get(range.clone()).unwrap_or(&[])))
    }
}

/// Streaming reader: frames one by one from any [`Read`] (file, stdin, socket), through a single
/// reusable buffer. Memory is the largest frame plus a fixed 256 KiB, not the size of the file.
///
/// Gives exactly the frames, the warning and the errors [`read_capture`] gives for the same bytes,
/// however the source splits them into reads.
///
/// ```
/// # use oxishark_core::CaptureReader;
/// let mut r = CaptureReader::new(&[][..]).unwrap(); // an empty input is a capture with no frames
/// assert!(r.next_frame().unwrap().is_none());
/// ```
pub struct CaptureReader<R> {
    src: R,
    copy_packets: bool,
    copy_sections: bool,
    copy_base: u32,
    p: ChunkParser,
    done: bool,
    /// A source error held back until the frames the data before it decides have been returned.
    deferred: Option<io::Error>,
}

/// Type of a pcapng Section Header Block.
const SECTION: u32 = 0x0a0d_0d0a;

/// Limit on a copied block and on all blocks before the first packet.
const MAX_COPIED: usize = 16 * 1024 * 1024;

/// Block types other than packets that tshark 4.2.2 counts as records of their own (observed: a
/// row of `-T fields -e frame.number` for each): systemd journal entries, two kinds of custom
/// blocks and three of system calls. This reader has no such rows, so frame numbers, `-c` and
/// filters would not select the same blocks.
const COUNTED_BLOCKS: [u32; 6] = [9, 0xbad, 0x4000_0bad, 0x204, 0x216, 0x221];

/// The blocks of a pcapng capture that a copy keeps besides the packets, each group in file
/// order. The interfaces, secrets and names read since the last written packet go before the next
/// one or at the end, in this order; the statistics go at the very end (all as observed with
/// tshark 4.2.2).
#[derive(Debug, Default)]
pub struct CopyBlocks {
    /// Interface Description Blocks.
    pub interfaces: Vec<u8>,
    /// Decryption Secrets Blocks: key material, which stays readable in the copy.
    pub secrets: Vec<u8>,
    /// Name Resolution Blocks.
    pub names: Vec<u8>,
    /// Interface Statistics Blocks by output interface.
    pub statistics: BTreeMap<u32, Vec<u8>>,
    /// The first output interface described since the last packet, where its description starts in
    /// `interfaces`, and the number of packets read before it.
    recent: (u32, usize, u64),
    /// Bytes added to `statistics`, which are held until the end of the copy.
    statistics_len: usize,
    all_statistics: bool,
}

impl CopyBlocks {
    /// Keeps the statistics that follow the packets too, for a capture that is being made: the
    /// file that dumpcap 4.2.2 writes has them at its end. A copy of that file loses them.
    pub fn keep_all_statistics(&mut self) {
        self.all_statistics = true;
    }

    /// Bytes held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pending() + self.statistics_len
    }

    /// Whether there is nothing to write.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes that go before the next packet.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.interfaces.len() + self.secrets.len() + self.names.len()
    }

    /// Writes and forgets what goes before the next packet.
    ///
    /// # Errors
    ///
    /// The sink's error.
    #[inline]
    pub fn write_pending(&mut self, out: &mut impl io::Write) -> io::Result<()> {
        if self.pending() == 0 {
            return Ok(());
        }
        for group in [&mut self.interfaces, &mut self.secrets, &mut self.names] {
            if !group.is_empty() {
                out.write_all(group)?;
                group.clear();
            }
        }
        self.recent.1 = 0;
        Ok(())
    }

    /// Call when reading ended early, after `packets` packets: forgets the interfaces described
    /// after the last of them, and their statistics (as observed with tshark 4.2.2).
    pub fn end_early(&mut self, packets: u64) {
        let (first, at, before) = self.recent;
        if before == packets {
            self.interfaces.truncate(at);
            self.statistics.retain(|&id, _| id < first);
            self.statistics_len = self.statistics.values().map(Vec::len).sum();
        }
    }

    /// Adds one complete block, read after `packets` packets. `base` is the output number of the
    /// first interface of its section and `count` the number of interfaces described there so
    /// far. `None` if it is malformed.
    fn add(
        &mut self,
        r: Rd,
        block: &[u8],
        (base, count): (u32, usize),
        packets: u64,
    ) -> Option<()> {
        match r.u32(block, 0)? {
            1 if block.len() >= 20 => {
                if self.recent.2 != packets {
                    let id = base.checked_add(u32::try_from(count).ok()?)?;
                    self.recent = (id, self.interfaces.len(), packets);
                }
                self.interfaces.extend_from_slice(block);
            }
            4 if names_are_sound(block, r) => self.names.extend_from_slice(block),
            1 | 4 => return None,
            // Statistics count only until the first packet after their interface, or when they
            // describe an interface at all.
            5 => {
                let id = r.u32(block, 8)?;
                if (packets != self.recent.2 && !self.all_statistics)
                    || usize::try_from(id).is_ok_and(|id| id >= count)
                    || base.checked_add(id)? < self.recent.0
                {
                    return Some(());
                }
                let id = base.checked_add(statistics_interface(block, r)?)?;
                let group = self.statistics.entry(id).or_default();
                let start = group.len();
                group.extend_from_slice(block);
                self.statistics_len += block.len();
                let id = if r.le {
                    id.to_le_bytes()
                } else {
                    id.to_be_bytes()
                };
                group.get_mut(start + 8..start + 12)?.copy_from_slice(&id);
            }
            10 => self.secrets.extend(secrets_block(block, r)?),
            _ => {}
        }
        Some(())
    }
}

/// Options affecting the raw JSON layout of an Enhanced Packet Block.
/// No packet comment text is retained.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacketOptions {
    /// At least one packet comment.
    pub comment: bool,
    /// Packet flags with direction, reception type and the high byte of link errors.
    pub flags: Option<u32>,
    /// Interface queue number.
    pub queue: Option<u32>,
    /// A packet identifier is present.
    pub id: bool,
    /// A drop count is present.
    pub drops: bool,
}

// Reject unknown or ambiguous layouts only for consumers that require a
// complete description of the options. Other readers still see the frame.
fn packet_layout(r: Rd, btype: u32, mut tail: &[u8]) -> Option<PacketOptions> {
    if btype != 6 && !tail.is_empty() && tail != [0; 4] {
        return None;
    }
    let mut layout = PacketOptions::default();
    while !tail.is_empty() {
        let code = r.u16(tail, 0)?;
        let n = usize::from(r.u16(tail, 2)?);
        match (code, n) {
            (0, 0) if tail.len() == 4 => break,
            (1, _) => layout.comment = true,
            (2, 4) if layout.flags.is_none() => {
                // The FCS length can change payload offsets. Keep rejecting it
                // and all unverified bits even when the direction is valid.
                let flags = r.u32(tail, 4)?;
                if flags & !0xff00_001f != 0 {
                    return None;
                }
                layout.flags = Some(flags);
            }
            (4, 8) if !layout.drops => layout.drops = true,
            (5, 8) if !layout.id => layout.id = true,
            (6, 4) if layout.queue.is_none() => layout.queue = Some(r.u32(tail, 4)?),
            _ => return None,
        }
        tail = tail.get(4 + n.next_multiple_of(4)..)?;
    }
    Some(layout)
}

/// Borrowed pcapng packet comment options in file order.
#[derive(Clone, Copy, Debug, Default)]
pub struct PacketComments<'a> {
    header_drops: Option<u16>,
    tail: &'a [u8],
    le: bool,
}

impl<'a> PacketComments<'a> {
    /// Read comment bytes up to the first malformed option or end marker.
    pub fn values(self) -> impl Iterator<Item = &'a [u8]> {
        self.entries()
            .filter_map(|(code, value)| (code == 1).then_some(value))
    }

    fn entries(mut self) -> impl Iterator<Item = (u16, &'a [u8])> {
        let r = Rd { le: self.le };
        std::iter::from_fn(move || {
            let code = r.u16(self.tail, 0)?;
            if code == 0 {
                return None;
            }
            let size = usize::from(r.u16(self.tail, 2)?);
            let value = self.tail.get(4..4 + size)?;
            self.tail = self.tail.get(4 + size.next_multiple_of(4)..)?;
            Some((code, value))
        })
    }
}

/// The numeric per-packet options that survive a browser session restore.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacketMetadata {
    /// Raw packet flags.
    pub flags: Option<u32>,
    /// Interface queue.
    pub queue: Option<u32>,
    /// Packet identifier.
    pub id: Option<u64>,
    /// Drop count, including the obsolete Packet Block header fallback.
    pub drops: Option<u64>,
}

impl PacketComments<'_> {
    fn metadata(self) -> PacketMetadata {
        let r = Rd { le: self.le };
        let mut flags = None;
        let (mut queue, mut id, mut drops) = (None, None, None);
        for (code, value) in self.entries() {
            match (code, value.len()) {
                (2, 4) if flags.is_none() => flags = r.u32(value, 0),
                (6, 4) if queue.is_none() => queue = r.u32(value, 0),
                (4 | 5, 8) => {
                    let target = if code == 4 { &mut drops } else { &mut id };
                    if let Ok(bytes) = value.try_into() {
                        target.get_or_insert(if r.le {
                            u64::from_le_bytes(bytes)
                        } else {
                            u64::from_be_bytes(bytes)
                        });
                    }
                }
                _ => {}
            }
        }
        if drops.is_none() {
            drops = self.header_drops.map(u64::from);
        }
        PacketMetadata {
            flags,
            queue,
            id,
            drops,
        }
    }
}

impl PacketMetadata {
    /// Append available numeric values in the active compatibility profile.
    pub fn add_fields(self, fields: &mut crate::Fields) {
        let values = [self.queue.map(u64::from), self.id, self.drops];
        let flags = self.flags;
        let [
            queue,
            id,
            drops,
            raw,
            direction,
            reception,
            fcs,
            reserved,
            errors @ ..,
        ] = RecordInfo::PACKET_COLUMNS;
        if let Some(bits) = flags {
            fields.0.push((raw, format!("0x{bits:08x}")));
            fields.0.push((direction, format!("0x{:08x}", bits & 3)));
            fields.0.push((reception, ((bits >> 2) & 7).to_string()));
            fields.0.push((fcs, ((bits >> 5) & 15).to_string()));
            fields.0.push((reserved, ((bits >> 9) & 127).to_string()));
            // Each error occupies one bit of the most significant octet.
            let numeric = matches!(fields.compat(), crate::Compat::V40);
            for (shift, name) in (24..32).zip(errors) {
                let set = bits & (1 << shift) != 0;
                let text = match (numeric, set) {
                    (true, true) => "1",
                    (true, false) => "0",
                    (false, true) => "True",
                    (false, false) => "False",
                };
                fields.0.push((name, text.to_owned()));
            }
        }
        for (name, value) in [queue, id, drops].into_iter().zip(values) {
            if let Some(value) = value {
                fields.0.push((name, value.to_string()));
            }
        }
    }
}

/// Capture metadata for one borrowed frame.
#[derive(Clone, Copy, Debug)]
pub struct RecordInfo<'a> {
    addresses: Option<&'a AddressUpdates>,
    /// Borrowed Enhanced Packet Block after [`CaptureReader::prepare_pcapng_copy`].
    /// Its interface ID counts the interfaces of all sections copied so far.
    pub packet_block: Option<&'a [u8]>,
    /// Requested pcapng interface name, or `unknown` for an unnamed interface.
    pub interface_name: Option<&'a str>,
    /// Requested pcapng interface description, absent if no `if_description` option.
    pub interface_description: Option<&'a str>,
    /// Decimal timestamp digits, absent for untimed simple packet blocks.
    pub precision: Option<u32>,
    /// Interface metadata, if provided by the container.
    pub interface: PacketInterface,
    /// Raw packet option layout, absent if unsupported.
    pub options: Option<PacketOptions>,
    /// Capture container for this record.
    pub format: RecordFormat,
    /// Comments on this packet only. No text is allocated while reading.
    pub comments: PacketComments<'a>,
}

impl RecordInfo<'_> {
    /// Numeric pcapng packet option columns.
    pub const PACKET_COLUMNS: [&'static str; 16] = [
        "frame.interface_queue",
        "frame.packet_id",
        "frame.drop_count",
        "frame.packet_flags",
        "frame.packet_flags_direction",
        "frame.packet_flags_reception_type",
        "frame.packet_flags_fcs_length",
        "frame.packet_flags_reserved",
        "frame.packet_flags_crc_error",
        "frame.packet_flags_packet_too_error",
        "frame.packet_flags_packet_too_short_error",
        "frame.packet_flags_wrong_inter_frame_gap_error",
        "frame.packet_flags_unaligned_frame_error",
        "frame.packet_flags_start_frame_delimiter_error",
        "frame.packet_flags_preamble_error",
        "frame.packet_flags_symbol_error",
    ];

    /// Read only the first well-formed flags option for packet dissection.
    pub(crate) fn packet_flags(&self) -> u32 {
        let r = Rd {
            le: self.comments.le,
        };
        self.comments
            .entries()
            .find_map(|(code, value)| {
                if code == 2 && value.len() == 4 {
                    return r.u32(value, 0);
                }
                None
            })
            .unwrap_or(0)
    }

    /// Read only the first option of each kind. Unknown options do not
    /// hide later fields, even when raw JSON cannot describe the layout.
    pub fn add_packet_fields(self, fields: &mut crate::Fields) {
        self.comments.metadata().add_fields(fields);
    }

    /// Add the requested per-record metadata to the first frame layer.
    pub fn add_fields(self, fields: &mut crate::Fields) {
        if let Some(description) = self.interface_description {
            fields
                .0
                .insert(0, ("frame.interface_description", description.to_owned()));
        }
        if let Some(name) = self.interface_name {
            fields
                .0
                .insert(0, ("frame.interface_name", name.to_owned()));
        }
        self.interface.add_fields(fields);
    }

    /// Address labels introduced after the previous packet, if requested.
    pub fn address_names(&self) -> impl Iterator<Item = (IpAddr, &str)> {
        self.addresses.into_iter().flat_map(|updates| {
            updates
                .records
                .iter()
                .map(|(&address, (_, name))| (address, name.as_str()))
        })
    }
}

/// The container determines which metadata accompanies the packet bytes.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum RecordFormat {
    /// Classic libpcap.
    Pcap,
    /// A packet block in a pcapng section.
    Pcapng {
        /// Packet options beyond an end marker.
        packet_options: bool,
    },
    /// RFC 1761 snoop.
    Snoop,
    /// Another capture format.
    Other,
}

impl<R: Read> CaptureReader<R> {
    /// Reads the file header. An empty source is accepted (no frames, see [`Self::is_empty`]).
    ///
    /// # Errors
    ///
    /// [`OpenError::Format`] if the source is not a supported capture file (or too short to tell),
    /// [`OpenError::Io`] if reading fails.
    pub fn new(src: R) -> Result<Self, OpenError> {
        Self::with_parser(src, ChunkParser::new())
    }

    /// Like [`Self::new`] for a live pipe: no record waits for the ones after it, see
    /// [`ChunkParser::sequential`].
    ///
    /// # Errors
    ///
    /// As for [`Self::new`].
    pub fn sequential(src: R) -> Result<Self, OpenError> {
        Self::with_parser(src, ChunkParser::sequential())
    }

    fn with_parser(src: R, p: ChunkParser) -> Result<Self, OpenError> {
        let mut r = Self {
            src,
            copy_packets: false,
            copy_sections: false,
            copy_base: 0,
            p,
            done: false,
            deferred: None,
        };
        // Read until the header decides: pcap consumes it, pcapng starts at block 0.
        while matches!(r.p.dec.state, State::Start) {
            r.fill()?;
            let input = r.p.buf.get(r.p.pos..r.p.end).unwrap_or(&[]);
            if r.p.eof && input.is_empty() {
                r.p.empty = true;
                r.p.dec.state = State::Done;
                break;
            }
            match r.p.dec.step(input, r.p.eof) {
                Err(e) => return Err(OpenError::Format(e)),
                Ok(Step::Skip(n)) => r.p.pos += n,
                Ok(_) => {}
            }
        }
        Ok(r)
    }

    /// Start a pcapng copy: read everything before the first packet and return the header of the
    /// output section, in the original byte order, with its options and unknown length. Nonempty
    /// UTF-8 `comments` are appended after its options. The other blocks go to `blocks`.
    ///
    /// `sections` allows further sections, which are flattened into the first one: their
    /// interfaces follow the earlier ones.
    ///
    /// # Errors
    ///
    /// Read error, malformed or missing blocks, or what [`Self::next_copy_block`] refuses. All of
    /// this is known before any output. The header and blocks are limited to 16 MiB together.
    pub fn prepare_pcapng_copy(
        &mut self,
        comments: &[String],
        sections: bool,
        blocks: &mut CopyBlocks,
    ) -> io::Result<Vec<u8>> {
        let invalid = || io::Error::other("expected a pcapng section with interfaces");
        let mut header = loop {
            let State::Pcapng { r, .. } = &self.p.dec.state else {
                return Err(invalid());
            };
            let input = self.p.buf.get(self.p.pos..self.p.end).unwrap_or_default();
            if input.len() < 12 && !self.p.eof {
                self.fill()?;
                continue;
            }
            if r.u32(input, 0) != Some(SECTION) {
                return Err(invalid());
            }
            match self.p.dec.step(input, self.p.eof).map_err(|_| invalid())? {
                Step::Skip(n) => {
                    let State::Pcapng { r, .. } = self.p.dec.state else {
                        return Err(invalid());
                    };
                    let block = input.get(..n).ok_or_else(invalid)?;
                    if n < 28
                        || r.u32(block, n - 4) != u32::try_from(n).ok()
                        || r.u16(block, 12) != Some(1)
                    {
                        return Err(invalid());
                    }
                    let header = if comments.iter().any(|s| !s.is_empty()) {
                        section_comments(block, r, comments)?
                    } else {
                        block.to_vec()
                    };
                    self.p.pos += n;
                    break header;
                }
                Step::More(n) if n <= MAX_COPIED => self.fill()?,
                _ => return Err(invalid()),
            }
        };
        header.get_mut(16..24).ok_or_else(invalid)?.fill(0xff);
        self.copy_packets = true;
        self.copy_sections = sections;
        while self.next_copy_block(blocks)? {
            if header.len().saturating_add(blocks.len()) > MAX_COPIED {
                return Err(io::Error::other(
                    "pcapng blocks before the first packet exceed 16 MiB",
                ));
            }
        }
        if let Some(reason) = self.p.warning() {
            return Err(io::Error::other(reason.to_owned()));
        }
        self.check_copy_block()?;
        // What is left must be a packet, though it may be cut, and a packet needs an interface.
        let State::Pcapng { r, ifaces, .. } = &self.p.dec.state else {
            return Err(invalid());
        };
        let left = self.p.buf.get(self.p.pos..self.p.end).unwrap_or_default();
        if !left.is_empty() && (left.len() < 8 || r.u32(left, 0) != Some(6)) {
            return Err(io::Error::other("cut short before the first packet"));
        }
        if !left.is_empty() && ifaces.is_empty() {
            return Err(invalid());
        }
        Ok(header)
    }

    /// Reads one block that is not a packet and adds what a copy keeps of it to `blocks`. Call it
    /// until it returns `false` before each record. Only the interface IDs in the borrowed output
    /// blocks change, never the input metadata used for filtering.
    ///
    /// As observed with tshark 4.2.2, interface descriptions, decryption secrets and name
    /// resolution records are kept wherever they are, interface statistics only when no packet came
    /// since their interface was described, and blocks of unknown types not at all.
    ///
    /// # Errors
    ///
    /// Read errors, damaged blocks, blocks that tshark counts as packets (custom blocks among
    /// them), a further section when not allowed, without interfaces, in another byte order or
    /// with options, and an interface count that cannot fit in a packet block.
    pub fn next_copy_block(&mut self, blocks: &mut CopyBlocks) -> io::Result<bool> {
        let other = |s: &str| io::Error::other(s.to_owned());
        if !self.copy_packets || self.done {
            return Ok(false);
        }
        // Nearly always a packet comes next; its header is checked when it is read.
        if let (State::Pcapng { r, .. }, Some(input)) =
            (&self.p.dec.state, self.p.buf.get(self.p.pos..self.p.end))
        {
            if input.len() >= 12 && r.u32(input, 0) == Some(6) {
                return Ok(false);
            }
        }
        while self.p.end - self.p.pos < 12 && !self.p.eof {
            self.fill()?;
        }
        let State::Pcapng { r, ifaces, .. } = &self.p.dec.state else {
            return Ok(false);
        };
        let input = self.p.buf.get(self.p.pos..self.p.end).unwrap_or_default();
        let kind = r.u32(input, 0).filter(|_| input.len() >= 12);
        let interfaces = ifaces.len();
        // A capture with no interface at all has no packets either, and tshark copies it.
        let base = self.copy_base;
        if interfaces == 0 && (kind == Some(SECTION) || kind.is_none() && base > 0) {
            return Err(other("expected a pcapng section with interfaces"));
        }
        match kind {
            // The packets and what `next_record` reports: the end, or a few stray bytes.
            None | Some(2 | 3 | 6) => return Ok(false),
            Some(SECTION) => {
                if !self.copy_sections {
                    return Err(other(
                        "a pcapng copy with this profile requires a single section",
                    ));
                }
                // Do not discard options or copy interface blocks into a section
                // that would interpret their stored bytes in the opposite order.
                if r.u32(input, 8) != Some(0x1a2b_3c4d) || r.u32(input, 4) != Some(28) {
                    return Err(other(
                        "expected the same pcapng byte order and no additional section options",
                    ));
                }
                self.copy_base = u32::try_from(interfaces)
                    .ok()
                    .and_then(|n| base.checked_add(n))
                    .ok_or_else(|| other("too many pcapng interfaces"))?;
            }
            Some(kind) if COUNTED_BLOCKS.contains(&kind) => {
                return Err(io::Error::other(format!(
                    "pcapng block type {kind:#x} is a record of its own and cannot be copied"
                )));
            }
            Some(_) => {}
        }
        let n = loop {
            let input = self.p.buf.get(self.p.pos..self.p.end).unwrap_or_default();
            match self.p.dec.step(input, self.p.eof) {
                Ok(Step::Skip(n)) => break n,
                Ok(Step::More(n)) if n <= MAX_COPIED => self.fill()?,
                // The same end of input as without a copy.
                Ok(Step::Warn(w)) => {
                    self.p.warning = Some(w);
                    self.done = true;
                    return Ok(false);
                }
                _ => return Err(other("pcapng block too large to copy")),
            }
        };
        let State::Pcapng { r, .. } = self.p.dec.state else {
            return Err(other("bad pcapng block"));
        };
        let block = self.p.buf.get(self.p.pos..self.p.pos + n);
        let block = block
            .filter(|b| r.u32(b, n - 4) == u32::try_from(n).ok())
            .ok_or_else(|| other("bad pcapng block length"))?;
        blocks
            .add(r, block, (base, interfaces), self.p.dec.count)
            .ok_or_else(|| {
                let kind = kind.unwrap_or_default();
                io::Error::other(format!("bad or unsupported pcapng block of type {kind:#x}"))
            })?;
        // The other groups are written before the next packet; these wait for the end.
        if blocks.statistics_len > MAX_COPIED {
            return Err(other("pcapng interface statistics exceed 16 MiB"));
        }
        self.p.pos += n;
        Ok(true)
    }

    // Poll normally skips other blocks. In copy mode they are taken by `next_copy_block`, so
    // that nothing the output needs is lost. Fewer bytes than a block header are left to `poll`.
    fn check_copy_block(&mut self) -> io::Result<()> {
        while self.p.end - self.p.pos < 12 && !self.p.eof {
            self.fill()?;
        }
        let input = self.p.buf.get(self.p.pos..self.p.end).unwrap_or_default();
        if input.len() >= 12
            && !matches!(self.p.dec.state, State::Pcapng { r, .. } if r.u32(input, 0) == Some(6))
        {
            return Err(io::Error::other(
                "a pcapng copy requires Enhanced Packet Blocks",
            ));
        }
        Ok(())
    }

    /// Consume the initial section and everything up to its first packet
    /// before converting a pcapng capture to classic Ethernet pcap. The first
    /// packet stays in the input buffer. Later sections or interfaces can
    /// change the link type, so the writer must still check each frame.
    ///
    /// # Errors
    ///
    /// Source read failure, malformed header, or unsupported interface layout.
    pub fn prepare_ethernet_pcap(&mut self) -> io::Result<()> {
        if self.prepare_pcap_linktype()? != 1 {
            return Err(io::Error::other("conversion requires Ethernet interfaces"));
        }
        Ok(())
    }

    /// Read the pcapng interfaces described before the first packet and return their common link type.
    /// The first packet stays buffered. Check subsequent frames for link changes.
    ///
    /// # Errors
    ///
    /// Source read failure, malformed header, missing interfaces or mixed link types.
    pub fn prepare_pcap_linktype(&mut self) -> io::Result<u32> {
        let invalid = || io::Error::other("conversion requires pcapng with one link type");
        loop {
            let State::Pcapng {
                r,
                ifaces,
                interface,
                ..
            } = &self.p.dec.state
            else {
                return Err(invalid());
            };
            let input = self.p.buf.get(self.p.pos..self.p.end).unwrap_or_default();
            if input.len() < 8 && !self.p.eof {
                self.fill()?;
                continue;
            }
            // Everything before the first packet counts, also behind names, secrets or statistics.
            let kind = r.u32(input, 0).filter(|_| input.len() >= 8);
            if interface.section_number != 0
                && (input.is_empty()
                    || matches!(kind, Some(2 | 3 | 6))
                    || kind == Some(SECTION) && !ifaces.is_empty())
            {
                let link = ifaces.first().ok_or_else(invalid)?.linktype;
                if ifaces.iter().any(|i| i.linktype != link) {
                    return Err(invalid());
                }
                return Ok(link);
            }
            match self.p.dec.step(input, self.p.eof).map_err(|_| invalid())? {
                Step::Skip(n) => self.p.pos += n,
                Step::More(_) => self.fill()?,
                Step::Warn(reason) => return Err(io::Error::other(reason)),
                _ => return Err(invalid()),
            }
        }
    }

    /// Declared frame check sequence length in bytes for classic pcap.
    /// The P flag distinguishes an explicit zero from an unspecified length.
    /// Frame data always includes all captured bytes.
    #[must_use]
    pub fn pcap_fcs_length(&self) -> Option<u8> {
        let State::Pcap { network, .. } = self.p.dec.state else {
            return None;
        };
        // The upper nibble counts 16-bit words when bit 26 is set.
        (network & (1 << 26) != 0).then_some(((network >> 28) * 2) as u8)
    }

    /// Format selected by the reader. Available after opening, before the
    /// first packet. An empty source has no detected format.
    #[must_use]
    pub fn record_format(&self) -> RecordFormat {
        match self.p.dec.state {
            State::Pcap {
                ext: None | Some(0),
                ..
            } => RecordFormat::Pcap,
            State::Snoop => RecordFormat::Snoop,
            State::Pcapng { packet_options, .. } => RecordFormat::Pcapng {
                packet_options: packet_options != Some(PacketOptions::default()),
            },
            _ => RecordFormat::Other,
        }
    }

    /// Link type, snapshot length and nanosecond flag for saving classic
    /// pcap or Ethernet snoop input. Read before consuming the capture.
    #[must_use]
    pub fn output_header(&self) -> Option<(u32, u32, bool)> {
        self.p.output_header()
    }

    /// Classic pcap link type, snapshot length and nanosecond precision flag. Call before reading frames.
    /// Empty sources, snoop and pcapng have no global pcap header.
    #[must_use]
    pub fn pcap_header(&self) -> Option<(u32, u32, bool)> {
        match self.p.dec.state {
            State::Pcap {
                network,
                snaplen,
                nanos,
                ..
            } => Some((network & 0xffff, snaplen, nanos)),
            _ => None,
        }
    }

    /// True if the source had no bytes at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.p.is_empty()
    }

    /// Why reading stopped early (a truncated record, a bad block); set once
    /// [`Self::next_frame`] has returned `None`.
    #[must_use]
    pub fn warning(&self) -> Option<&str> {
        self.p.warning()
    }

    /// Number of packets before a malformed metadata block stopped parsing.
    /// Custom Blocks are read as records even before the first packet.
    #[must_use]
    pub fn packets_before_metadata_error(&self) -> Option<u64> {
        matches!(self.p.dec.state, State::InvalidMetadata { .. }).then_some(self.p.dec.count)
    }

    /// Bytes that have been read from the source and not been returned yet.
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.p.end.saturating_sub(self.p.pos)
    }

    /// Where the record of the last frame began: bytes from the start of the (decompressed)
    /// capture. `None` before the first frame.
    #[must_use]
    pub fn record_offset(&self) -> Option<u64> {
        (self.p.dec.count > 0).then_some(self.p.record)
    }

    /// Number of packets read so far, whatever was selected of them.
    #[must_use]
    pub fn packets_read(&self) -> u64 {
        self.p.dec.count
    }

    /// Whether the input failed while reading initial metadata, before record processing.
    #[must_use]
    pub fn metadata_opening_error(&self) -> bool {
        self.p.dec.cut_opening
            || matches!(self.p.dec.state, State::InvalidMetadata { opening: true })
    }

    /// Reads once from the source into the parser (sets end of input on EOF).
    fn fill(&mut self) -> io::Result<()> {
        loop {
            let room = self.p.spare();
            match self.src.read(room) {
                Ok(0) => {
                    self.p.finish();
                    return Ok(());
                }
                Ok(n) => {
                    self.p.commit(n);
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// The next frame, or `None` at the end of the capture (check [`Self::warning`] then). The
    /// frame borrows the reader's buffer and is valid until the next call.
    ///
    /// # Errors
    ///
    /// Source I/O errors, or invalid blocks in pcapng copy mode.
    pub fn next_frame(&mut self) -> io::Result<Option<Frame<'_>>> {
        Ok(self.next_frame_with_precision()?.map(|(frame, _)| frame))
    }

    /// Like [`Self::next_frame`], also returning the number of decimal time digits
    /// for this frame (0 to 9). A simple packet block has no timestamp (`None`).
    ///
    /// # Errors
    ///
    /// Source I/O errors, or invalid blocks in pcapng copy mode.
    pub fn next_frame_with_precision(&mut self) -> io::Result<Option<(Frame<'_>, Option<u32>)>> {
        Ok(self
            .next_record()?
            .map(|(frame, info)| (frame, info.precision)))
    }

    /// Request names from pcapng Name Resolution Blocks before reading any frames.
    /// Limit the number of distinct addresses between consecutive packets.
    pub fn collect_address_names(&mut self, compat: crate::Compat, limit: usize) {
        self.p.dec.addresses = Some(Box::new(AddressUpdates {
            records: HashMap::new(),
            limit,
            last_wins: compat == crate::Compat::V40,
        }));
    }

    /// Collect pcapng interface names and descriptions. Enable before reading any frames.
    /// The 4.0 and 4.2 profiles index names across sections. Other profiles
    /// restart the list at each section. Retained entries are limited to 16 MiB.
    pub fn collect_interface_names(&mut self, compat: crate::Compat) {
        self.p.dec.names = Some(InterfaceNames {
            global: compat.is_40_or_42(),
            values: Vec::new(),
            bytes: 0,
        });
    }

    /// Read one frame and its capture metadata, borrowing the same buffer as [`Self::next_frame`].
    ///
    /// # Errors
    ///
    /// Source I/O errors, or invalid blocks in pcapng copy mode.
    pub fn next_record(&mut self) -> io::Result<Option<(Frame<'_>, RecordInfo<'_>)>> {
        if let Some(updates) = &mut self.p.dec.addresses {
            updates.records.clear();
        }
        while !self.done {
            if self.copy_packets {
                self.check_copy_block()?;
            }
            let start = self.p.pos;
            // `poll` fails only on the header, which `new` has read.
            match self.p.poll() {
                Ok(Poll::Frame) => {
                    let precision = self.p.last.as_ref().and_then(|(head, _)| head.precision);
                    let packet_block = if self.copy_packets {
                        let invalid = || io::Error::other("bad pcapng packet block length");
                        let block = self.p.buf.get_mut(start..self.p.pos).ok_or_else(invalid)?;
                        let State::Pcapng { r, .. } = self.p.dec.state else {
                            return Err(invalid());
                        };
                        if r.u32(block, block.len().saturating_sub(4))
                            != u32::try_from(block.len()).ok()
                        {
                            return Err(invalid());
                        }
                        if self.copy_base != 0 {
                            let id = self
                                .copy_base
                                .checked_add(r.u32(block, 8).ok_or_else(invalid)?)
                                .ok_or_else(|| io::Error::other("too many pcapng interfaces"))?;
                            let bytes = if r.le {
                                id.to_le_bytes()
                            } else {
                                id.to_be_bytes()
                            };
                            block
                                .get_mut(8..12)
                                .ok_or_else(invalid)?
                                .copy_from_slice(&bytes);
                        }
                        Some(self.p.buf.get(start..self.p.pos).ok_or_else(invalid)?)
                    } else {
                        None
                    };
                    let interface = self.p.packet_interface();
                    let text = self
                        .p
                        .dec
                        .names
                        .as_ref()
                        .and_then(|names| names.values.get(interface.interface_id as usize));
                    let interface_description = text.and_then(|entry| entry.description.as_deref());
                    let info = RecordInfo {
                        addresses: self.p.dec.addresses.as_deref(),
                        packet_block,
                        interface,
                        interface_name: text.map(|entry| {
                            entry
                                .name
                                .as_deref()
                                .or(interface_description)
                                .unwrap_or("unknown")
                        }),
                        interface_description,
                        precision,
                        comments: self.p.packet_comments().unwrap_or_default(),
                        options: match self.p.dec.state {
                            State::Pcapng { packet_options, .. } => packet_options,
                            _ => Some(PacketOptions::default()),
                        },
                        format: self.record_format(),
                    };
                    return Ok(self.p.frame().map(|frame| (frame, info)));
                }
                Ok(Poll::NeedInput) => {
                    if let Err(e) = self.fill() {
                        // The first record of a classic file waits for the next ones, which tell
                        // the layouts apart. A damaged source ends that wait like end of input,
                        // so the frame before the damage is still returned.
                        if self.p.eof || !matches!(self.p.dec.state, State::Pcap { ext: None, .. })
                        {
                            return Err(e);
                        }
                        self.deferred = Some(e);
                        self.p.finish();
                    }
                }
                Ok(Poll::End) | Err(_) => self.done = true,
            }
        }
        match self.deferred.take() {
            Some(e) => Err(e),
            None => Ok(None),
        }
    }
}

// Reading skips option values of any width, but the entire padded
// value must fit inside the block, even for unknown or end options.
fn check_isb(r: Rd, body: &[u8]) -> Result<(), String> {
    // Interface ID and two timestamp words precede all options.
    let mut options = body
        .get(12..)
        .ok_or_else(|| format!("has only {} body bytes, expected at least 12", body.len()))?;
    while let (Some(code), Some(len)) = (r.u16(options, 0), r.u16(options, 2)) {
        let padded = usize::from(len).div_ceil(4) * 4;
        let Some(rest) = options.get(4 + padded..) else {
            return Err(format!("has insufficient data for option of length {len}"));
        };
        if code == 0 {
            break;
        }
        options = rest;
    }
    Ok(())
}

// Accept comments, timestamps, counters and the custom options meant to be copied.
// Never copy unknown metadata, malformed option lengths or data after the end marker.
fn statistics_interface(block: &[u8], r: Rd) -> Option<u32> {
    let id = r.u32(block, 8)?;
    let mut options = block.get(20..block.len().checked_sub(4)?)?;
    while !options.is_empty() && options != [0; 4] {
        let len = usize::from(r.u16(options, 2)?);
        if !matches!(
            (r.u16(options, 0)?, len),
            (2..=8, 8) | (1, 1..) | (2988 | 2989, 4..)
        ) {
            return None;
        }
        options = options.get(4 + len.next_multiple_of(4)..)?;
    }
    Some(id)
}

/// The Decryption Secrets Block without its options, which tshark does not copy either.
fn secrets_block(block: &[u8], r: Rd) -> Option<Vec<u8>> {
    let end = usize::try_from(r.u32(block, 12)?)
        .ok()?
        .checked_next_multiple_of(4)?
        .checked_add(16)?;
    if end > block.len() - 4 {
        return None;
    }
    let mut out = block.get(..end)?.to_vec();
    let len = u32::try_from(end + 4).ok()?;
    let len = if r.le {
        len.to_le_bytes()
    } else {
        len.to_be_bytes()
    };
    out.get_mut(4..8)?.copy_from_slice(&len);
    out.extend(len);
    Some(out)
}

/// Whether the records of a Name Resolution Block fit in it, each with its address and ended
/// names. tshark stops at a block where they do not.
fn names_are_sound(block: &[u8], r: Rd) -> bool {
    let mut records = block.get(8..block.len() - 4).unwrap_or_default();
    if records.len() < 4 {
        return false;
    }
    while let (Some(kind), Some(len)) = (r.u16(records, 0), r.u16(records, 2)) {
        let len = usize::from(len);
        let address = match kind {
            0 => return true,
            1 => 4,
            2 => 16,
            _ => 0,
        };
        let Some(value) = records.get(4..4 + len) else {
            return false;
        };
        let Some(names) = value.get(address..) else {
            return false;
        };
        if address != 0 && !names.is_empty() && !names.ends_with(&[0]) {
            return false;
        }
        records = records
            .get(4 + len.next_multiple_of(4)..)
            .unwrap_or_default();
    }
    true
}

fn simple_packet(r: Rd, body: &[u8], ifaces: &[Iface], number: u64) -> Option<(Head, usize)> {
    let orig_len = r.u32(body, 0)?;
    let kept = (orig_len as usize).min(body.len().saturating_sub(4));
    let head = Head {
        number,
        precision: None,
        ts_sec: 0,
        ts_nsec: 0,
        orig_len,
        linktype: ifaces.first()?.linktype,
    };
    Some((head, kept))
}

#[derive(Debug)]
struct AddressUpdates {
    records: HashMap<IpAddr, (u64, String)>,
    limit: usize,
    last_wins: bool,
}

impl AddressUpdates {
    fn record(state: &mut Option<Box<Self>>, r: Rd, body: &[u8], block: u64) -> bool {
        state
            .as_mut()
            .is_none_or(|updates| updates.add(r, body, block))
    }

    fn add(&mut self, r: Rd, mut body: &[u8], block: u64) -> bool {
        while let (Some(kind), Some(len)) = (r.u16(body, 0), r.u16(body, 2)) {
            if kind == 0 {
                return true;
            }
            let len = usize::from(len);
            let Some(value) = body.get(4..4 + len) else {
                return false;
            };
            body = body.get(4 + len.next_multiple_of(4)..).unwrap_or_default();
            let (address, names) = match kind {
                1 => {
                    let Some((bytes, names)) = value.split_first_chunk::<4>() else {
                        return false;
                    };
                    (IpAddr::from(*bytes), names)
                }
                2 => {
                    let Some((bytes, names)) = value.split_first_chunk::<16>() else {
                        return false;
                    };
                    (IpAddr::from(*bytes), names)
                }
                _ => continue,
            };
            let Some(names) = names.strip_suffix(&[0]) else {
                return false;
            };
            let mut choices = names.split(|&byte| byte == 0);
            let selected = if self.last_wins {
                choices.next_back()
            } else {
                choices.next()
            };
            let Some(label) = selected
                .filter(|value| !value.is_empty() && value.len() <= 255)
                .and_then(|value| std::str::from_utf8(value).ok())
            else {
                return false;
            };
            if let Some((previous, _)) = self.records.get(&address) {
                if !self.last_wins && *previous == block {
                    continue;
                }
            } else if self.records.len() >= self.limit {
                return false;
            }
            self.records.insert(address, (block, label.to_owned()));
        }
        false
    }
}

#[derive(Default)]
struct InterfaceText {
    name: Option<Box<str>>,
    description: Option<Box<str>>,
}

struct InterfaceNames {
    global: bool,
    values: Vec<InterfaceText>,
    bytes: usize,
}

impl InterfaceNames {
    fn next_section(&mut self) {
        if !self.global {
            self.values.clear();
            self.bytes = 0;
        }
    }

    fn add(&mut self, r: Rd, body: &[u8]) -> bool {
        let mut rest = body.get(8..).unwrap_or_default();
        let mut text = InterfaceText::default();
        self.bytes += std::mem::size_of::<InterfaceText>();
        while let (Some(code), Some(n)) = (r.u16(rest, 0), r.u16(rest, 2)) {
            let len = usize::from(n);
            let field = match code {
                0 => break,
                2 => Some(&mut text.name),
                3 => Some(&mut text.description),
                _ => None,
            };
            if let Some(slot) = field.filter(|s| s.is_none()) {
                let Some(value) = rest.get(4..4 + len) else {
                    break;
                };
                let value = value.split(|&b| b == 0).next().unwrap_or_default();
                let decoded = String::from_utf8_lossy(value);
                self.bytes += decoded.len();
                *slot = Some(decoded.into_owned().into_boxed_str());
            }
            rest = rest.get(4 + len.next_multiple_of(4)..).unwrap_or_default();
        }
        if self.bytes > 16 * 1024 * 1024 {
            return false;
        }
        self.values.push(text);
        true
    }
}

/// Per-interface state from an Interface Description Block.
struct Iface {
    /// Signed seconds relative to the epoch (`if_tsoffset`).
    offset: i64,
    precision: u32,
    linktype: u32,
    /// Timestamp units per second.
    units: u128,
}

/// Parses `if_tsresol` and `if_tsoffset` (options 9 and 14) from an interface description block body.
fn parse_idb(r: Rd, body: &[u8]) -> Iface {
    let linktype = u32::from(r.u16(body, 0).unwrap_or(0));
    let mut offset = 0;
    let mut units: u128 = 1_000_000; // default: microseconds
    let mut o = 8usize;
    while let (Some(code), Some(len)) = (r.u16(body, o), r.u16(body, o + 2)) {
        if code == 0 {
            break;
        }
        if code == 9 {
            if let Some(&v) = body.get(o + 4) {
                units = if v & 0x80 == 0 {
                    10u128.pow(u32::from(v).min(30))
                } else {
                    1u128 << (v & 0x7f).min(100)
                };
            }
        }
        if code == 14 && len == 8 {
            if let Some(bytes) = body.get(o + 4..o + 12).and_then(|b| b.try_into().ok()) {
                offset = if r.le {
                    i64::from_le_bytes(bytes)
                } else {
                    i64::from_be_bytes(bytes)
                };
            }
        }
        o += 4 + usize::from(len).div_ceil(4) * 4;
    }
    Iface {
        offset,
        linktype,
        units,
        precision: units.ilog10().min(9),
    }
}

/// The obsolete Packet Block starts with a 16-bit interface id and a 16-bit
/// drop count. The Enhanced Packet Block has a 32-bit id in their place.
fn parse_packet(
    r: Rd,
    body: &[u8],
    ifaces: &[Iface],
    number: u64,
    kind: u32,
) -> Option<(Head, Range<usize>, i64, u32)> {
    let id = if kind == 2 {
        u32::from(r.u16(body, 0)?)
    } else {
        r.u32(body, 0)?
    };
    let iface = ifaces.get(id as usize)?;
    let ts = (u128::from(r.u32(body, 4)?) << 32) | u128::from(r.u32(body, 8)?);
    let caplen = r.u32(body, 12)? as usize;
    let orig = r.u32(body, 16)?;
    let end = 20usize.checked_add(caplen)?;
    body.get(20..end)?;
    let head = Head {
        number,
        precision: Some(iface.precision),
        ts_sec: u64::try_from(ts / iface.units).ok()?,
        ts_nsec: u32::try_from((ts % iface.units) * 1_000_000_000 / iface.units).ok()?,
        orig_len: orig,
        linktype: iface.linktype,
    };
    Some((head, 20..end, iface.offset, id))
}

#[cfg(test)]
mod option_tests {
    use super::{Rd, packet_layout};

    #[test]
    fn packet_option_boundaries() {
        let r = Rd { le: false };
        let flags = [0, 2, 0, 4, 0, 0, 0, 1];
        assert_eq!(packet_layout(r, 6, &flags).and_then(|o| o.flags), Some(1));
        let extended = [0, 2, 0, 4, 0x80, 0, 0, 5];
        assert_eq!(
            packet_layout(r, 6, &extended).and_then(|o| o.flags),
            Some(0x8000_0005)
        );
        assert!(packet_layout(r, 6, &[0, 2, 0, 4, 0, 0, 0, 33]).is_none());
        for n in 1..flags.len() {
            assert!(packet_layout(r, 6, flags.get(..n).unwrap_or_default()).is_none());
        }
        assert!(packet_layout(r, 6, &flags.repeat(2)).is_none());
        assert!(packet_layout(r, 2, &flags).is_none());
        let comment = [0, 1, 0, 1, b'X', 0, 0, 0];
        assert!(packet_layout(r, 6, &comment.repeat(2)).is_some_and(|o| o.comment));
        assert!(packet_layout(r, 6, comment.get(..7).unwrap_or_default()).is_none());
    }
}

#[cfg(test)]
mod extended_pcap_tests {
    use super::read_capture;

    fn eth(n: u8) -> Vec<u8> {
        let mut d = vec![0xff; 6];
        d.extend([0xaa; 6]);
        d.extend([8, 0]);
        d.extend(0..n);
        d
    }

    /// A little- or big-endian classic file; `ext` bytes follow each 16-byte record header.
    fn build(magic: u32, le: bool, ext: usize, records: &[(u32, u32, &[u8], u32)]) -> Vec<u8> {
        let w = |v: u32| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        let h = |v: u16| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        let mut b = Vec::new();
        b.extend(w(magic));
        b.extend(h(2));
        b.extend(h(4));
        for v in [0, 0, 65535, 1] {
            b.extend(w(v));
        }
        for (sec, usec, data, orig) in records {
            for v in [*sec, *usec, data.len() as u32, *orig] {
                b.extend(w(v));
            }
            b.extend(vec![0u8; ext]);
            b.extend(*data);
        }
        b
    }

    fn lens(bytes: &[u8]) -> (Vec<(usize, u64, u32)>, Option<String>) {
        let cap = read_capture(bytes).unwrap();
        let frames = cap
            .frames
            .iter()
            .map(|f| (f.data.len(), f.ts_sec, f.ts_nsec))
            .collect();
        (frames, cap.warning)
    }

    #[test]
    fn modified_pcap_in_both_byte_orders() {
        let (a, b, c) = (eth(30), eth(40), eth(20));
        let recs = [(1, 5, &a[..], 44), (2, 0, &b[..], 54), (3, 9, &c[..], 34)];
        for le in [true, false] {
            let (frames, warning) = lens(&build(0xa1b2_cd34, le, 8, &recs));
            assert_eq!(warning, None);
            assert_eq!(frames, [(44, 1, 5000), (54, 2, 0), (34, 3, 9000)]);
        }
    }

    #[test]
    fn red_hat_layout_is_detected_from_the_records() {
        let (a, b, c) = (eth(30), eth(40), eth(20));
        let recs = [(1, 5, &a[..], 44), (2, 0, &b[..], 54), (3, 9, &c[..], 34)];
        let want = [(44, 1, 5000), (54, 2, 0), (34, 3, 9000)];
        for le in [true, false] {
            // One, two and three records (#669).
            for n in 1..=3 {
                let (frames, warning) = lens(&build(0xa1b2_c3d4, le, 8, &recs[..n]));
                assert_eq!(warning, None, "{n} records");
                assert_eq!(frames, want[..n], "{n} records");
            }
            // The same records without the extra bytes stay plain pcap.
            let (frames, warning) = lens(&build(0xa1b2_c3d4, le, 0, &recs));
            assert_eq!((frames, warning), (want.to_vec(), None));
        }
        assert_eq!(lens(&build(0xa1b2_c3d4, true, 8, &[])).0, []);
    }

    #[test]
    fn red_hat_layout_with_an_empty_first_record() {
        // Both records chain as plain pcap too, but only the Red Hat reading ends cleanly (#669).
        let b = [0u8; 44];
        let recs = [(1, 0, &[][..], 0), (2, 0, &b[..], 44)];
        let (frames, warning) = lens(&build(0xa1b2_c3d4, true, 8, &recs));
        assert_eq!(warning, None);
        assert_eq!(frames, [(0, 1, 0), (44, 2, 0)]);
    }

    /// Reads a plain pcap with `version` and one record of captured length `incl`, original
    /// length `orig` (header fields) and `incl` bytes of data.
    fn versioned(version: (u16, u16), incl: u32, orig: u32) -> (Vec<(u32, u32)>, Option<String>) {
        let mut bytes = build(
            0xa1b2_c3d4,
            true,
            0,
            &[(1, 0, &vec![0; incl as usize], orig)],
        );
        bytes[4..6].copy_from_slice(&version.0.to_le_bytes());
        bytes[6..8].copy_from_slice(&version.1.to_le_bytes());
        let cap = read_capture(&bytes).unwrap();
        let rows = cap.frames.iter().map(|f| (f.data.len() as u32, f.orig_len));
        (rows.collect(), cap.warning)
    }

    #[test]
    fn major_versions_0_and_1_are_refused() {
        for (magic, ext) in [(0xa1b2_c3d4, 0), (0xa1b2_3c4d, 0), (0xa1b2_cd34, 8)] {
            for version in [(0u16, 0u16), (0, 4), (1, 0), (1, 4)] {
                let mut bytes = build(magic, true, ext, &[(1, 0, &[0; 4], 4)]);
                bytes[4..6].copy_from_slice(&version.0.to_le_bytes());
                bytes[6..8].copy_from_slice(&version.1.to_le_bytes());
                let error = read_capture(&bytes).err().map(|e| e.to_string());
                let major = version.0;
                assert_eq!(
                    error
                        .as_deref()
                        .map(|e| e.contains(&format!("major version {major} unsupported"))),
                    Some(true),
                    "{magic:x} {version:?}: {error:?}"
                );
            }
        }
    }

    #[test]
    fn old_versions_swap_the_lengths() {
        // Observed with tshark 4.2.2 (#859): 2.0 to 2.2 and 543.x swap them in every record, 2.3 when
        // the captured length is the larger one.
        for version in [(2, 0), (2, 2), (543, 0), (543, 7)] {
            // The 20 bytes left over are read as one more (empty) record, as tshark does.
            assert_eq!(versioned(version, 60, 40).0[0], (40, 60), "{version:?}");
            assert_eq!(versioned(version, 60, 60).0, [(60, 60)], "{version:?}");
            // The data ends before the swapped captured length.
            let (frames, warning) = versioned(version, 40, 60);
            assert_eq!(frames, [], "{version:?}");
            assert!(warning.is_some());
        }
        assert_eq!(versioned((2, 3), 60, 40).0[0], (40, 60));
        assert_eq!(versioned((2, 3), 40, 60).0, [(40, 60)]);
        for version in [(2, 4), (3, 0), (542, 0), (544, 0)] {
            assert_eq!(versioned(version, 60, 40).0, [(60, 40)], "{version:?}");
            assert_eq!(versioned(version, 40, 60).0, [(40, 60)], "{version:?}");
        }
    }

    #[test]
    fn a_record_above_262144_bytes_is_refused() {
        let ok = vec![0u8; 262_144];
        let big = vec![0u8; 262_145];
        let good = [0u8; 36];
        let recs = [(1, 0, &good[..], 36), (2, 0, &ok[..], 262_144)];
        let (frames, warning) = lens(&build(0xa1b2_3c4d, true, 0, &recs));
        assert_eq!((frames.len(), warning), (2, None));
        for magic in [0xa1b2_3c4d, 0xa1b2_cd34] {
            let ext = if magic == 0xa1b2_cd34 { 8 } else { 0 };
            let recs = [(1, 0, &good[..], 36), (2, 0, &big[..], 262_145)];
            let (frames, warning) = lens(&build(magic, true, ext, &recs));
            assert_eq!(frames.len(), 1);
            assert_eq!(
                warning.as_deref(),
                Some("pcap: File has 262145-byte packet, bigger than maximum of 262144")
            );
        }
    }

    fn pcapng_block(kind: u32, body: &[u8], trailer: Option<u32>) -> Vec<u8> {
        let len = 12 + body.len() as u32;
        let mut out = [kind, len]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect::<Vec<u8>>();
        out.extend(body);
        out.extend(trailer.unwrap_or(len).to_le_bytes());
        out
    }

    #[test]
    fn pcapng_blocks_with_two_different_lengths_end_the_read() {
        // tshark 4.2.2 (#858): "total block lengths (first N and second M) don't match".
        let mut section = Vec::from(0x1a2b_3c4du32.to_le_bytes());
        section.extend([1, 0, 0, 0]);
        section.extend((-1i64).to_le_bytes());
        let section = pcapng_block(0x0a0d_0d0a, &section, None);
        let iface = pcapng_block(1, &[1, 0, 0, 0, 0xff, 0xff, 0, 0], None);
        let mut packet = vec![0u8; 20];
        packet[12..16].copy_from_slice(&4u32.to_le_bytes());
        packet[16..20].copy_from_slice(&4u32.to_le_bytes());
        packet.extend([0; 4]);
        let good = pcapng_block(6, &packet, None);
        let bad = pcapng_block(6, &packet, Some(99));
        let read = |parts: &[&[u8]]| {
            let bytes = parts.concat();
            let cap = read_capture(&bytes).unwrap();
            (cap.frames.len(), cap.warning)
        };
        assert_eq!(read(&[&section, &iface, &good, &good]), (2, None));
        let message = Some(format!(
            "pcapng: total block lengths (first {} and second 99) don't match",
            good.len()
        ));
        assert_eq!(
            read(&[&section, &iface, &good, &bad, &good]),
            (1, message.clone())
        );
        assert_eq!(read(&[&section, &iface, &bad, &good]), (0, message));
    }

    #[test]
    fn pcapng_options_that_do_not_fit_end_the_read() {
        // tshark 4.2.2 and 4.6.10 (#858): "Not enough data to handle option of length N".
        let mut section = Vec::from(0x1a2b_3c4du32.to_le_bytes());
        section.extend([1, 0, 0, 0]);
        section.extend((-1i64).to_le_bytes());
        let section = pcapng_block(0x0a0d_0d0a, &section, None);
        let iface = pcapng_block(1, &[1, 0, 0, 0, 0xff, 0xff, 0, 0], None);
        let mut packet = vec![0u8; 20];
        packet[12..16].copy_from_slice(&4u32.to_le_bytes());
        packet[16..20].copy_from_slice(&4u32.to_le_bytes());
        packet.extend([0; 4]);
        let with = |option: &[u8]| pcapng_block(6, &[&packet[..], option].concat(), None);
        let long = [1, 0, 100, 0, b'a', b'b', b'c', b'd'];
        let fits = [1, 0, 4, 0, b'a', b'b', b'c', b'd'];
        let padded_over = [1, 0, 5, 0, b'a', b'b', b'c', b'd'];
        let after_end = [0, 0, 0, 0, 1, 0, 100, 0, 0, 0, 0, 0];
        let read = |parts: &[&[u8]]| {
            let bytes = parts.concat();
            let cap = read_capture(&bytes).unwrap();
            (cap.frames.len(), cap.warning)
        };
        let message = |n: u32| {
            Some(format!(
                "pcapng: Not enough data to handle option of length {n}"
            ))
        };
        let (good, fit) = (with(&[]), with(&fits));
        assert_eq!(read(&[&section, &iface, &fit, &good]), (2, None));
        assert_eq!(
            read(&[&section, &iface, &with(&after_end), &good]),
            (2, None)
        );
        assert_eq!(
            read(&[&section, &iface, &with(&long), &good]),
            (0, message(100))
        );
        assert_eq!(
            read(&[&section, &iface, &good, &with(&long)]),
            (1, message(100))
        );
        assert_eq!(
            read(&[&section, &iface, &with(&padded_over)]),
            (0, message(5))
        );
        let bad_iface = pcapng_block(
            1,
            &[&[1, 0, 0, 0, 0xff, 0xff, 0, 0][..], &long].concat(),
            None,
        );
        assert_eq!(read(&[&section, &bad_iface, &good]), (0, message(100)));
    }

    #[test]
    fn plain_pcap_with_trailing_bytes_stays_plain() {
        let (a, b) = (eth(30), eth(40));
        let mut bytes = build(
            0xa1b2_c3d4,
            true,
            0,
            &[(1, 0, &a[..], 44), (2, 0, &b[..], 54)],
        );
        bytes.extend([0; 8]);
        let (frames, warning) = lens(&bytes);
        assert_eq!(frames.len(), 2);
        assert!(warning.is_some_and(|w| w.starts_with("truncated record")));
    }

    #[test]
    fn extended_layout_needs_captured_not_above_original() {
        // Plain pcap whose only record claims a shorter original length plus 8 trailing bytes.
        let a = eth(30);
        let (frames, warning) = lens(&build(0xa1b2_c3d4, true, 8, &[(1, 0, &a[..], 20)]));
        assert_eq!(frames.len(), 1);
        assert!(warning.is_some());
    }

    #[test]
    fn truncated_red_hat_file_keeps_earlier_frames() {
        let (a, b, c) = (eth(30), eth(40), eth(20));
        let mut bytes = build(
            0xa1b2_c3d4,
            true,
            8,
            &[(1, 0, &a[..], 44), (2, 0, &b[..], 54), (3, 0, &c[..], 34)],
        );
        bytes.truncate(bytes.len() - 5);
        let (frames, warning) = lens(&bytes);
        assert_eq!(frames.len(), 2);
        assert!(warning.is_some_and(|w| w.starts_with("truncated record")));
    }
}
