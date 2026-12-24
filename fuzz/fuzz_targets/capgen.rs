//! Structure-aware capture builders for the capture-reader harnesses: the fuzz input is read as a
//! stream of choices (byte order, magic, block types, honest or lying lengths, options), so the
//! mutator reaches the reader's state machine without first having to produce a valid header.
#![allow(dead_code)]

use oxishark_core::{CaptureReader, ChunkParser, Poll, read_capture};

/// Reads choices from the fuzz input; past the end every choice is 0.
pub struct Src<'a>(pub &'a [u8]);

impl Src<'_> {
    pub fn u8(&mut self) -> u8 {
        let (&b, rest) = self.0.split_first().unwrap_or((&0, &[]));
        self.0 = rest;
        b
    }
    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }
    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.u8()).collect()
    }
    pub fn empty(&self) -> bool {
        self.0.is_empty()
    }
    /// A length: mostly small, sometimes a boundary value.
    pub fn len(&mut self, max: usize) -> usize {
        let b = self.u8();
        match b {
            0..=199 => usize::from(b) % (max + 1),
            200..=219 => 0,
            220..=239 => max,
            _ => usize::from(self.u16()) % (max + 1),
        }
    }
}

/// Byte-order aware writer.
pub struct W {
    pub le: bool,
    pub out: Vec<u8>,
}

impl W {
    pub fn u16(&mut self, v: u16) {
        self.out.extend(if self.le { v.to_le_bytes() } else { v.to_be_bytes() });
    }
    pub fn u32(&mut self, v: u32) {
        self.out.extend(if self.le { v.to_le_bytes() } else { v.to_be_bytes() });
    }
    pub fn pad4(&mut self) {
        while self.out.len() % 4 != 0 {
            self.out.push(0);
        }
    }
}

const LINKS: [u32; 10] = [0, 1, 101, 113, 127, 228, 0xffff, 0x1_0000, 0xffff_ffff, 147];
const SNAPS: [u32; 6] = [0, 1, 65535, 0x7fff_ffff, 0xffff_ffff, 262144];

/// A classic capture: any of the magics, either byte order, honest or lying record lengths.
pub fn pcap(s: &mut Src<'_>) -> Vec<u8> {
    let sel = s.u8();
    // Magics: microsecond, nanosecond, modified (Kuznetzov), plus a bad one; 4 = byte swapped.
    let magic: u32 = [0xa1b2_c3d4, 0xa1b2_3c4d, 0xa1b2_cd34, 0xa1b2_c3d5, 0xa1b2_cd34, 0x1b2c_3d4a][usize::from(sel) % 6];
    let le = sel & 0x80 == 0;
    let mut w = W { le, out: Vec::new() };
    w.u32(magic);
    let (maj, min) = if sel & 0x40 == 0 { (2, 4) } else { (s.u16(), s.u16()) };
    w.u16(maj);
    w.u16(min);
    w.u32(s.u32()); // thiszone
    w.u32(if sel & 0x20 == 0 { 0 } else { s.u32() }); // sigfigs
    let snap = SNAPS[usize::from(s.u8()) % SNAPS.len()];
    w.u32(if s.u8() & 1 == 0 { snap } else { s.u32() });
    let link = LINKS[usize::from(s.u8()) % LINKS.len()];
    w.u32(if s.u8() & 1 == 0 { link } else { s.u32() });
    while !s.empty() && w.out.len() < 1 << 20 {
        let ctl = s.u8();
        w.u32(s.u32() % 0x8000_0000); // seconds
        w.u32(match ctl % 4 {
            0 => s.u32() % 1_000_000,
            1 => s.u32() % 1_000_000_000,
            _ => s.u32(),
        });
        let n = s.len(300);
        let (cap, orig, body): (u32, u32, usize) = match (ctl >> 2) % 8 {
            0..=3 => (n as u32, n as u32, n),
            4 => (n as u32, s.u32(), n),
            5 => (s.u32(), s.u32(), n), // caplen unrelated to the data present
            6 => (0xffff_ffff, 0xffff_ffff, n),
            _ => (n as u32 + 1, n as u32, n),
        };
        w.u32(cap);
        w.u32(orig);
        // Modified pcap / Red Hat records carry eight extra bytes.
        if ctl & 0x80 != 0 {
            w.out.extend(s.bytes(8));
        }
        let b = s.bytes(body);
        w.out.extend(b);
    }
    w.out
}

fn options(s: &mut Src<'_>, w: &mut W, max: usize) {
    let n = s.len(max);
    for _ in 0..n {
        let code = [1u16, 2, 3, 4, 5, 6, 8, 9, 12, 13, 0x8000, 2988, 2989, s.u16()][usize::from(s.u8()) % 14];
        let real = s.len(40);
        let declared = match s.u8() % 6 {
            0 | 1 | 2 | 3 => real as u16,
            4 => s.u16(),
            _ => 0xffff,
        };
        w.u16(code);
        w.u16(declared);
        let b = s.bytes(real);
        w.out.extend(b);
        w.pad4();
    }
    if s.u8() % 8 != 0 {
        w.u32(0); // opt_endofopt
    }
}

/// Builds the body of one pcapng block of kind `ty`.
fn body(s: &mut Src<'_>, w: &mut W, ty: u32) {
    match ty {
        0x0a0d_0d0a => {
            w.u32(match s.u8() % 8 {
                0..=5 => 0x1a2b_3c4d,
                6 => 0x4d3c_2b1a,
                _ => s.u32(),
            });
            let (a, b) = if s.u8() % 4 == 0 { (s.u16(), s.u16()) } else { (1, 0) };
            w.u16(a);
            w.u16(b);
            let (x, y) = if s.u8() % 2 == 0 { (u32::MAX, u32::MAX) } else { (s.u32(), s.u32()) };
            w.u32(x);
            w.u32(y);
            options(s, w, 4);
        }
        1 => {
            let l = LINKS[usize::from(s.u8()) % LINKS.len()];
            w.u16(l as u16);
            w.u16(0);
            w.u32(SNAPS[usize::from(s.u8()) % SNAPS.len()]);
            // if_tsresol, if_tsoffset, if_fcslen, if_name
            if s.u8() % 2 == 0 {
                let r = s.u8();
                w.u16(9);
                w.u16(1);
                w.out.push(r);
                w.pad4();
            }
            options(s, w, 4);
        }
        2 | 6 => {
            // Obsolete packet block (2) and enhanced packet block (6).
            if ty == 2 {
                w.u16(s.u16() % 3);
                w.u16(s.u16() % 3);
            } else {
                w.u32(s.u32() % 4);
            }
            w.u32(s.u32() % 3);
            w.u32(s.u32());
            let n = s.len(200);
            let cap = if s.u8() % 4 == 0 { s.u32() } else { n as u32 };
            w.u32(cap);
            w.u32(if s.u8() % 4 == 0 { s.u32() } else { n as u32 });
            let b = s.bytes(n);
            w.out.extend(b);
            w.pad4();
            options(s, w, 3);
        }
        3 => {
            let n = s.len(200);
            w.u32(if s.u8() % 4 == 0 { s.u32() } else { n as u32 });
            let b = s.bytes(n);
            w.out.extend(b);
            w.pad4();
        }
        4 => {
            for _ in 0..s.len(5) {
                let t = [1u16, 2, 0, s.u16()][usize::from(s.u8()) % 4];
                w.u16(t);
                let n = s.len(30);
                w.u16(if s.u8() % 4 == 0 { s.u16() } else { n as u16 });
                let b = s.bytes(n);
                w.out.extend(b);
                w.pad4();
            }
            w.u32(0);
            options(s, w, 3);
        }
        5 => {
            w.u32(s.u32() % 3);
            w.u32(s.u32());
            w.u32(s.u32());
            options(s, w, 6);
        }
        0xa => {
            w.u32([0x544c_534b, 0x5749_5247, s.u32()][usize::from(s.u8()) % 3]);
            let n = s.len(60);
            w.u32(if s.u8() % 4 == 0 { s.u32() } else { n as u32 });
            let b = s.bytes(n);
            w.out.extend(b);
            w.pad4();
            options(s, w, 2);
        }
        _ => {
            // Custom (0x0bad, 0x4000_0bad) and unknown blocks: a private enterprise number then data.
            w.u32(s.u32() % 0x10000);
            let n = s.len(120);
            let b = s.bytes(n);
            w.out.extend(b);
            w.pad4();
            options(s, w, 2);
        }
    }
}

/// A pcapng file: several sections, each with its own byte order, blocks of every type, honest or
/// lying block lengths.
pub fn pcapng(s: &mut Src<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut w = W { le: true, out: Vec::new() };
    let mut first = true;
    while !s.empty() && out.len() < 1 << 20 {
        let sel = s.u8();
        let ty: u32 = if first {
            0x0a0d_0d0a
        } else {
            [0x0a0d_0d0a, 1, 1, 6, 6, 6, 3, 2, 4, 5, 0xa, 0x0bad, 0x4000_0bad, 0x8000_0000, 0x1_0000, 7, s.u32()]
                [usize::from(sel & 0x1f) % 17]
        };
        first = false;
        if ty == 0x0a0d_0d0a {
            w.le = sel & 0x80 == 0;
        }
        w.out.clear();
        w.u32(ty);
        w.u32(0); // length, patched below
        body(s, &mut w, ty);
        let honest = (w.out.len() + 4) as u32;
        let (head, tail) = match (sel >> 5) & 7 {
            0..=3 => (honest, honest),
            4 => (s.u32(), honest),
            5 => (honest, s.u32()),
            6 => (honest + 4, honest + 4), // claims 4 bytes more than there are
            _ => (s.u32() | 0x8000_0000, s.u32()),
        };
        let mut b = std::mem::take(&mut w.out);
        let put = |v: u32, le: bool| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        b[4..8].copy_from_slice(&put(head, w.le));
        b.extend(put(tail, w.le));
        out.extend(b);
        if sel & 0x1f == 0x1f && s.u8() % 4 == 0 {
            // Trailing garbage or a truncated final block.
            let cut = usize::from(s.u8()) % 20;
            let l = out.len();
            out.truncate(l.saturating_sub(cut));
        }
    }
    out
}

/// One frame of [`read_plain`]: seconds, nanoseconds, original length, link type, data.
pub type Row = (u64, u32, u32, u32, Vec<u8>);

/// Reads a capture as from a pipe, where a file with the magic of plain pcap is plain pcap. From
/// a regular file the first records decide between plain pcap and Red Hat 6.1, and a plain file
/// with an unsound record (captured length above the original one, say) can pass for the other,
/// for tshark too (#886). So this is the reader for output that is known to be plain.
pub fn read_plain(data: &[u8]) -> Result<(Vec<Row>, Option<String>), String> {
    let _ = read_capture(data);
    let mut p = ChunkParser::sequential();
    p.feed(data);
    p.finish();
    let mut rows = Vec::new();
    while p.poll().map_err(|e| e.0)? == Poll::Frame {
        let f = p.frame().expect("frame after Poll::Frame");
        rows.push((f.ts_sec, f.ts_nsec, f.orig_len, f.linktype, f.data.to_vec()));
    }
    Ok((rows, p.warning().map(str::to_string)))
}

/// Every reader must agree: the whole-buffer reader, the push parser fed in pieces of `step`
/// bytes (0 means all at once), and the `Read` based reader.
pub fn agree(data: &[u8], step: usize) {
    let whole = read_capture(data);
    let mut p = ChunkParser::new();
    let mut got = Vec::new();
    let mut fed = 0usize;
    let mut err = None;
    let mut finished = false;
    'outer: loop {
        match p.poll() {
            Ok(Poll::Frame) => {
                let f = p.frame().expect("frame after Poll::Frame");
                got.push((f.number, f.ts_sec, f.ts_nsec, f.orig_len, f.linktype, f.data.to_vec()));
            }
            Ok(Poll::NeedInput) => {
                if fed >= data.len() {
                    if finished {
                        break 'outer;
                    }
                    p.finish();
                    finished = true;
                } else {
                    let n = if step == 0 { data.len() } else { step }.min(data.len() - fed);
                    p.feed(&data[fed..fed + n]);
                    fed += n;
                }
            }
            Ok(Poll::End) => break,
            Err(e) => {
                err = Some(e.0);
                break;
            }
        }
    }
    match whole {
        Ok(cap) => {
            assert!(err.is_none(), "push parser failed where read_capture succeeded: {err:?}");
            assert_eq!(cap.frames.len(), got.len(), "frame count");
            for (a, b) in cap.frames.iter().zip(&got) {
                assert_eq!((a.number, a.ts_sec, a.ts_nsec, a.orig_len, a.linktype), (b.0, b.1, b.2, b.3, b.4));
                assert_eq!(a.data, &b.5[..]);
            }
            assert_eq!(p.warning(), cap.warning.as_deref(), "warning");
        }
        Err(e) => {
            if let Some(m) = err {
                assert_eq!(m, e.0);
            } else {
                assert!(data.is_empty() || got.is_empty());
            }
        }
    }
    let _ = CaptureReader::new(data).map(|mut r| while let Ok(Some(_)) = r.next_frame() {});
}
