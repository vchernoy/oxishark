//! Readers for the classic `pcap` and `pcapng` capture file formats.

use std::fmt;

/// One captured frame.
#[derive(Debug, Clone)]
pub struct Frame {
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
    pub data: Vec<u8>,
}

/// Frames read, plus a warning if the file ended early or contained a bad record.
#[derive(Debug, Default)]
pub struct Capture {
    /// Frames successfully read, in file order.
    pub frames: Vec<Frame>,
    /// Set when reading stopped early; the frames before the problem are still returned.
    pub warning: Option<String>,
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

/// Detects the format by magic number and reads every frame.
///
/// # Errors
///
/// Returns [`CaptureError`] if the magic number is unknown or the file header is truncated.
/// Problems after the header (a truncated record, a bad block) are not errors: reading stops
/// and [`Capture::warning`] says why.
pub fn read_capture(bytes: &[u8]) -> Result<Capture, CaptureError> {
    match bytes.get(0..4) {
        Some([0xd4, 0xc3, 0xb2, 0xa1]) => read_pcap(bytes, true, false),
        Some([0xa1, 0xb2, 0xc3, 0xd4]) => read_pcap(bytes, false, false),
        Some([0x4d, 0x3c, 0xb2, 0xa1]) => read_pcap(bytes, true, true),
        Some([0xa1, 0xb2, 0x3c, 0x4d]) => read_pcap(bytes, false, true),
        Some([0x0a, 0x0d, 0x0d, 0x0a]) => Ok(read_pcapng(bytes)),
        Some(_) => Err(CaptureError(
            "not a pcap or pcapng file (unknown magic)".into(),
        )),
        None => Err(CaptureError("file too short".into())),
    }
}

fn read_pcap(b: &[u8], le: bool, nanos: bool) -> Result<Capture, CaptureError> {
    let r = Rd { le };
    let linktype = r
        .u32(b, 20)
        .ok_or_else(|| CaptureError("truncated pcap header".into()))?
        & 0x0fff_ffff;
    let mut cap = Capture::default();
    let mut off = 24usize;
    while off < b.len() {
        let rec = (|| {
            let sec = r.u32(b, off)?;
            let frac = r.u32(b, off + 4)?;
            let incl = r.u32(b, off + 8)? as usize;
            let orig = r.u32(b, off + 12)?;
            let start = off + 16;
            let data = b.get(start..start.checked_add(incl)?)?;
            Some((sec, frac, orig, data, start + incl))
        })();
        let Some((sec, frac, orig, data, next)) = rec else {
            cap.warning = Some(format!("truncated record after frame {}", cap.frames.len()));
            break;
        };
        let nsec = if nanos {
            frac
        } else {
            frac.saturating_mul(1000)
        };
        cap.frames.push(Frame {
            number: cap.frames.len() as u64 + 1,
            ts_sec: u64::from(sec),
            ts_nsec: nsec,
            orig_len: orig,
            linktype,
            data: data.to_vec(),
        });
        off = next;
    }
    Ok(cap)
}

/// Per-interface state from an Interface Description Block.
struct Iface {
    linktype: u32,
    /// Timestamp units per second.
    units: u128,
}

/// Parses `if_tsresol` (option code 9) from an interface description block body.
fn parse_idb(r: Rd, body: &[u8]) -> Iface {
    let linktype = u32::from(r.u16(body, 0).unwrap_or(0));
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
        o += 4 + usize::from(len).div_ceil(4) * 4;
    }
    Iface { linktype, units }
}

/// Parses an Enhanced Packet Block body into a frame; `None` if malformed.
fn parse_epb(r: Rd, body: &[u8], ifaces: &[Iface], number: u64) -> Option<Frame> {
    let iface = ifaces.get(r.u32(body, 0)? as usize)?;
    let ts = (u128::from(r.u32(body, 4)?) << 32) | u128::from(r.u32(body, 8)?);
    let caplen = r.u32(body, 12)? as usize;
    let orig = r.u32(body, 16)?;
    let data = body.get(20..20usize.checked_add(caplen)?)?;
    Some(Frame {
        number,
        ts_sec: u64::try_from(ts / iface.units).ok()?,
        ts_nsec: u32::try_from((ts % iface.units) * 1_000_000_000 / iface.units).ok()?,
        orig_len: orig,
        linktype: iface.linktype,
        data: data.to_vec(),
    })
}

fn read_pcapng(b: &[u8]) -> Capture {
    let mut cap = Capture::default();
    let mut r = Rd { le: true };
    let mut ifaces: Vec<Iface> = Vec::new();
    let mut off = 0usize;
    while off + 12 <= b.len() {
        let btype = r.u32(b, off).unwrap_or(0);
        if btype == 0x0a0d_0d0a {
            // Section header: its byte-order magic sets the endianness for the section.
            r = match (Rd { le: true }).u32(b, off + 8) {
                Some(0x1a2b_3c4d) => Rd { le: true },
                Some(0x4d3c_2b1a) => Rd { le: false },
                _ => {
                    cap.warning = Some("bad pcapng byte-order magic".into());
                    break;
                }
            };
            ifaces.clear();
        }
        let blen = r.u32(b, off + 4).unwrap_or(0) as usize;
        let body = (blen >= 12 && blen % 4 == 0)
            .then(|| b.get(off + 8..off.checked_add(blen)? - 4))
            .flatten();
        let Some(body) = body else {
            cap.warning = Some(format!("bad or truncated pcapng block at byte {off}"));
            break;
        };
        match btype {
            1 => ifaces.push(parse_idb(r, body)),
            6 => {
                let number = cap.frames.len() as u64 + 1;
                if let Some(frame) = parse_epb(r, body, &ifaces, number) {
                    cap.frames.push(frame);
                } else {
                    cap.warning = Some("bad enhanced packet block".into());
                    break;
                }
            }
            3 => {
                // Simple packet block: no timestamp, interface 0.
                if let (Some(orig), Some(iface)) = (r.u32(body, 0), ifaces.first()) {
                    let data = body.get(4..).unwrap_or(&[]);
                    let kept = data.get(..(orig as usize).min(data.len())).unwrap_or(&[]);
                    cap.frames.push(Frame {
                        number: cap.frames.len() as u64 + 1,
                        ts_sec: 0,
                        ts_nsec: 0,
                        orig_len: orig,
                        linktype: iface.linktype,
                        data: kept.to_vec(),
                    });
                }
            }
            _ => {}
        }
        off += blen;
    }
    cap
}
