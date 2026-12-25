//! Writer for the capture files `oxishark -w` produces (pcapng, classic pcap with microsecond or
//! nanosecond timestamps, modified pcap, Ethernet snoop v2), shared by the CLI and the browser build so both give the same bytes.
//!
//! The writer is stateless: [`CaptureWriter::header`] and [`CaptureWriter::packet`] append to any
//! [`Write`], one frame at a time, so a caller can stream a capture of any size.

use crate::Frame;
use std::io::{self, Write};

/// The output file format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// pcapng; the timestamp resolution follows the source capture.
    Pcapng,
    /// Classic pcap, microsecond timestamps.
    Pcap,
    /// Classic pcap, nanosecond timestamps.
    NsecPcap,
    /// Modified Ethernet pcap, microsecond timestamps and eight extra bytes per record.
    ModPcap,
    /// Red Hat 6.1 Ethernet pcap, eight additional bytes per record.
    RedHatPcap,
    /// RFC 1761 Ethernet snoop, microsecond timestamps.
    Snoop,
}

impl Format {
    // Classic captures have no metadata for the extra record fields.
    fn extension(self) -> &'static [u8] {
        match self {
            Self::RedHatPcap | Self::ModPcap => &[0; 8],
            _ => &[],
        }
    }

    /// The format named by the CLI `-F` argument.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "pcapng" => Some(Self::Pcapng),
            "pcap" => Some(Self::Pcap),
            "modpcap" => Some(Self::ModPcap),
            "rh6_1pcap" => Some(Self::RedHatPcap),
            "snoop" => Some(Self::Snoop),
            "nsecpcap" => Some(Self::NsecPcap),
            _ => None,
        }
    }
}

/// Writes frames in one [`Format`].
#[derive(Debug, Clone, Copy)]
pub struct CaptureWriter {
    nanos: bool,
    format: Format,
}

impl CaptureWriter {
    /// A writer for `format`. `precise` says whether the source has nanosecond timestamps; it
    /// only matters for pcapng, which keeps the source resolution.
    #[must_use]
    pub fn new(format: Format, precise: bool) -> Self {
        let ng = format == Format::Pcapng;
        Self {
            nanos: if ng {
                precise
            } else {
                format == Format::NsecPcap
            },
            format,
        }
    }

    /// Writes the file header: for pcapng the section header (with `comments` as section
    /// comments) and the interface description, for pcap and snoop the global header.
    ///
    /// # Errors
    ///
    /// The sink's error, an incompatible link type or unsupported comment.
    pub fn header(
        &self,
        out: &mut impl Write,
        link: u32,
        snap: u32,
        comments: &[String],
    ) -> io::Result<()> {
        if self.format == Format::Snoop {
            if link != 1 || !comments.is_empty() {
                return Err(io::Error::other(
                    "snoop requires Ethernet and no capture comments",
                ));
            }
            // Version 2, network type 4 (Ethernet), both in network byte order.
            return out.write_all(b"snoop\0\0\0\0\0\0\x02\0\0\0\x04");
        }
        if self.format == Format::Pcapng {
            if link > u32::from(u16::MAX) {
                return Err(io::Error::other("link type exceeds pcapng interface width"));
            }
            section(out, comments)?;
            let len = if self.nanos { 32 } else { 20 };
            words(out, &[1, len, link, snap])?;
            if self.nanos {
                // if_tsresol, one byte of value 9, padding, end of options.
                words(out, &[0x0001_0009, 9, 0])?;
            }
            words(out, &[len])
        } else {
            if !self.format.extension().is_empty() && (link != 1 || !comments.is_empty()) {
                return Err(io::Error::other(
                    "extended pcap requires Ethernet and no capture comments",
                ));
            }
            let magic: u32 = match self.format {
                Format::ModPcap => 0xa1b2_cd34,
                Format::NsecPcap => 0xa1b2_3c4d,
                _ => 0xa1b2_c3d4,
            };
            for word in [magic, 0x0004_0002, 0, 0, snap, link] {
                out.write_all(&word.to_le_bytes())?;
            }
            Ok(())
        }
    }

    /// Writes one frame.
    ///
    /// # Errors
    ///
    /// The sink's error, or an error for a timestamp or size the format cannot hold.
    pub fn packet(&self, out: &mut impl Write, frame: &Frame<'_>) -> io::Result<()> {
        let seconds =
            u32::try_from(frame.ts_sec).map_err(|_| io::Error::other("pcap timestamp overflow"))?;
        let size =
            u32::try_from(frame.data.len()).map_err(|_| io::Error::other("pcap size overflow"))?;
        let fraction = if self.nanos {
            frame.ts_nsec
        } else {
            frame.ts_nsec / 1000
        };
        if self.format == Format::Snoop {
            if frame.linktype != 1 {
                return Err(io::Error::other("snoop requires Ethernet frames"));
            }
            let length = u32::try_from(self.packet_len(size))
                .map_err(|_| io::Error::other("snoop record overflow"))?;
            // A fraction of a second of one million microseconds or more (a corrupt capture) is not valid
            // snoop; tshark writes zero there for the reference input.
            let fraction = if fraction >= 1_000_000 { 0 } else { fraction };
            // The fourth word is the cumulative drop count, unavailable in pcap.
            for value in [frame.orig_len, size, length, 0, seconds, fraction] {
                out.write_all(&value.to_be_bytes())?;
            }
            out.write_all(frame.data)?;
            for _ in 0..(4 - size % 4) % 4 {
                out.write_all(&[0])?;
            }
            return Ok(());
        }
        if self.format == Format::Pcapng {
            let units = if self.nanos { 1_000_000_000 } else { 1_000_000 };
            let timestamp = u64::from(seconds) * units + u64::from(fraction);
            let pad = (4 - size % 4) % 4;
            let length = size
                .checked_add(32 + pad)
                .ok_or_else(|| io::Error::other("pcapng block overflow"))?;
            words(out, &[6, length, 0])?;
            // Enhanced packet timestamps store the high word first.
            let swapped = timestamp.rotate_left(32);
            out.write_all(&swapped.to_le_bytes())?;
            words(out, &[size, frame.orig_len])?;
            out.write_all(frame.data)?;
            for _ in 0..pad {
                out.write_all(&[0])?;
            }
            return words(out, &[length]);
        }
        if !self.format.extension().is_empty() && frame.linktype != 1 {
            return Err(io::Error::other("extended pcap requires Ethernet frames"));
        }
        words(out, &[seconds, fraction, size, frame.orig_len])?;
        out.write_all(self.format.extension())?;
        out.write_all(frame.data)
    }

    /// Bytes of the header [`header`](Self::header) writes (no comments).
    #[must_use]
    pub fn header_len(&self) -> u64 {
        match self.format {
            Format::Snoop => 16,
            Format::Pcapng if self.nanos => 28 + 32,
            Format::Pcapng => 28 + 20,
            _ => 24,
        }
    }

    /// Bytes [`packet`](Self::packet) writes for a frame of `captured` bytes.
    #[must_use]
    pub fn packet_len(&self, captured: u32) -> u64 {
        let n = u64::from(captured);
        match self.format {
            Format::Snoop => 24 + n.div_ceil(4) * 4,
            Format::Pcapng => 32 + n.div_ceil(4) * 4,
            format => 16 + format.extension().len() as u64 + n,
        }
    }
}

// Section comments are UTF-8 options, padded individually to a four-byte boundary.
// Only the unpadded byte count is stored in each option header.
pub(crate) fn comment_options(comments: &[String], le: bool) -> io::Result<Vec<u8>> {
    let encode = |n: u16| if le { n.to_le_bytes() } else { n.to_be_bytes() };
    let mut options = Vec::new();
    for comment in comments.iter().filter(|c| !c.is_empty()) {
        let size =
            u16::try_from(comment.len()).map_err(|_| io::Error::other("comment too long"))?;
        options.extend(encode(1));
        options.extend(encode(size));
        options.extend_from_slice(comment.as_bytes());
        while options.len() % 4 != 0 {
            options.push(0);
        }
    }
    if !options.is_empty() {
        options.extend(0_u32.to_le_bytes());
    }
    Ok(options)
}

fn section(out: &mut impl Write, comments: &[String]) -> io::Result<()> {
    let options = comment_options(comments, true)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(data: &[u8]) -> Frame<'_> {
        Frame {
            number: 1,
            ts_sec: 5,
            ts_nsec: 123_456_789,
            orig_len: 99,
            linktype: 1,
            data,
        }
    }

    #[test]
    fn sizes_match_what_is_written() {
        for (format, precise) in [
            (Format::Pcapng, false),
            (Format::Pcapng, true),
            (Format::Pcap, false),
            (Format::NsecPcap, false),
            (Format::ModPcap, true),
            (Format::RedHatPcap, true),
            (Format::Snoop, true),
        ] {
            let w = CaptureWriter::new(format, precise);
            let mut out = Vec::new();
            w.header(&mut out, 1, 65535, &[]).unwrap();
            assert_eq!(out.len() as u64, w.header_len());
            for n in 0..9u8 {
                let data = vec![7u8; usize::from(n)];
                let before = out.len();
                w.packet(&mut out, &frame(&data)).unwrap();
                assert_eq!((out.len() - before) as u64, w.packet_len(u32::from(n)));
            }
        }
    }

    #[test]
    fn snoop_fraction_stays_below_one_million() {
        let w = CaptureWriter::new(Format::Snoop, false);
        let mut out = Vec::new();
        w.header(&mut out, 1, 65535, &[]).unwrap();
        let mut record = frame(&[0; 4]);
        (record.ts_sec, record.ts_nsec) = (10, 4_294_967_000);
        w.packet(&mut out, &record).unwrap();
        let cap = crate::read_capture(&out).unwrap();
        assert_eq!(cap.warning, None);
        assert_eq!(cap.frames.len(), 1);
        assert_eq!((cap.frames[0].ts_sec, cap.frames[0].ts_nsec), (10, 0));
    }

    /// Writes `records` of (original length, data) as Red Hat 6.1 pcap and reads them back.
    fn red_hat(
        sec: u64,
        snap: u32,
        records: &[(u32, &[u8])],
    ) -> (Vec<(u32, usize)>, Option<String>) {
        let w = CaptureWriter::new(Format::RedHatPcap, false);
        let mut out = Vec::new();
        w.header(&mut out, 1, snap, &[]).unwrap();
        for (orig, data) in records {
            let mut record = frame(data);
            (record.ts_sec, record.ts_nsec, record.orig_len) = (sec, 0, *orig);
            w.packet(&mut out, &record).unwrap();
        }
        let cap = crate::read_capture(&out).unwrap();
        let rows = cap.frames.iter().map(|f| (f.orig_len, f.data.len()));
        (rows.collect(), cap.warning)
    }

    #[test]
    fn red_hat_pcap_reads_back_unless_the_first_header_is_unsound() {
        // The records of the `writer_roundtrip` fuzz failure of #886.
        let short = [0, 0, 0, 0, 0, 0, 0, 0xff];
        let long = [&[0; 133][..], &[0xff]].concat();
        let max = 1 << 27;
        for n in 1..=2 {
            let records = [(max, &short[..]), (134, &long[..])];
            assert_eq!(
                red_hat(0, 134, &records[..n]),
                (vec![(max, 8), (134, 134)][..n].to_vec(), None)
            );
        }
        // Both layouts have this first header, so a fault in it does not tell them apart and the
        // file is read as plain pcap. tshark 4.2.2 and 4.4.7 do the same with each of them.
        for (snap, orig) in [(1_862_188_067, 218_157_724), (134, max + 1), (7, 8), (0, 8)] {
            let (rows, warning) = red_hat(1_000_000_000, snap, &[(orig, &short), (134, &long)]);
            assert_eq!(rows, [(orig, 8)], "{snap} {orig}");
            // The second record header is read from the middle of the first one's data, so tshark
            // 4.2.2 ends with the "bigger than maximum" error (#859) where it used to be cut short.
            assert!(
                warning
                    .as_deref()
                    .is_some_and(|w| w.starts_with("truncated record") || w.contains("bigger than")),
                "{snap} {orig}: {warning:?}"
            );
        }
    }

    #[test]
    fn plain_pcap_with_an_unsound_record_can_pass_for_red_hat() {
        // Found by the fuzz targets while fixing #886, which read plain output as from a pipe. tshark 4.2.2, 4.4.7 and 4.6.4 give
        // the same six frames for this file and report it as cut short.
        let w = CaptureWriter::new(Format::Pcap, false);
        let mut out = Vec::new();
        w.header(&mut out, 1, 65535, &[]).unwrap();
        for (orig, n) in [(1 << 26, 0), (43, 134)] {
            let data = vec![0; n];
            let mut record = frame(&data);
            record.orig_len = orig;
            w.packet(&mut out, &record).unwrap();
        }
        let cap = crate::read_capture(&out).unwrap();
        let rows: Vec<_> = cap
            .frames
            .iter()
            .map(|f| (f.orig_len, f.data.len()))
            .collect();
        assert_eq!(rows.first(), Some(&(1 << 26, 0)));
        assert_eq!(rows.get(1..), Some(&[(0, 0); 5][..]));
        assert_eq!(
            cap.warning.as_deref(),
            Some("truncated record after frame 6")
        );
    }

    #[test]
    fn modified_pcap_rejects_non_ethernet_before_writing() {
        for format in [Format::ModPcap, Format::RedHatPcap] {
            let w = CaptureWriter::new(format, false);
            let mut out = Vec::new();
            assert!(w.header(&mut out, 101, 65535, &[]).is_err());
            let mut record = frame(&[1, 2, 3]);
            record.linktype = 101;
            assert!(w.packet(&mut out, &record).is_err());
            assert_eq!(out, Vec::<u8>::new());
        }
    }

    #[test]
    fn pcap_record_layout() {
        let w = CaptureWriter::new(Format::Pcap, false);
        let mut out = Vec::new();
        w.packet(&mut out, &frame(&[1, 2, 3])).unwrap();
        let mut want = Vec::new();
        for v in [5u32, 123_456, 3, 99] {
            want.extend(v.to_le_bytes());
        }
        want.extend([1, 2, 3]);
        assert_eq!(out, want);
    }

    #[test]
    fn rejects_wide_link_type_in_pcapng_only() {
        let mut out = Vec::new();
        assert!(
            CaptureWriter::new(Format::Pcapng, false)
                .header(&mut out, 70000, 1, &[])
                .is_err()
        );
        assert!(
            CaptureWriter::new(Format::Pcap, false)
                .header(&mut out, 70000, 1, &[])
                .is_ok()
        );
    }

    #[test]
    fn format_names() {
        assert_eq!(Format::from_name("nsecpcap"), Some(Format::NsecPcap));
        assert_eq!(Format::from_name("x"), None);
    }
}
