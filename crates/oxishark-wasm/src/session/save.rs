//! Saving the frames that pass a display filter as a capture file, like `oxishark -w`.
//!
//! The page drives it in steps so memory stays constant in the number of frames and the page
//! stays responsive: [`Session::write_begin`] returns the file header, then for each step
//! [`Session::write_plan`] says which bytes of the spool (spooled mode) hold the next frames and
//! [`Session::write_step`] returns the next piece of the output, until [`Session::write_done`];
//! [`Session::write_end`] closes the job. The page appends every piece to a temporary file. The
//! output is produced by the CLI's writer ([`oxishark_core::save`]), so it is byte-identical to
//! `oxishark -r in -Y filter -w out` for classic pcap and Ethernet snoop input.

use super::{Session, from_js, js_num, plan_of};
use crate::summary::{Need, resolve};
use oxishark_core::dissect::FieldPlan;
use oxishark_core::save::{CaptureWriter, Format};
use oxishark_filter::Filter;
use wasm_bindgen::prelude::wasm_bindgen;

/// Snapshot length written when the source has none (pcapng or a restored capture).
const DEFAULT_SNAP: u32 = 262_144;

/// A save in progress.
pub(super) struct Job {
    writer: CaptureWriter,
    link: u32,
    filter: Option<Filter>,
    probe: FieldPlan,
    needed: Vec<Need>,
    known: Vec<&'static str>,
    /// The next frame to look at.
    next: usize,
    /// The frames the last plan covers: `[next, run_end)`.
    run_end: usize,
    /// Frames written and bytes produced so far (header included).
    frames: u64,
    bytes: u64,
}

impl Session {
    /// The link type a saved capture declares: the pcap or snoop source's, else the first frame's.
    fn save_link(&self) -> u32 {
        self.src_header
            .map(|h| h.0)
            .or_else(|| self.store.metas.get(0).map(|m| m.linktype))
            .unwrap_or(1)
    }

    fn writer_for(&self, format: &str) -> Result<CaptureWriter, String> {
        let format = Format::from_name(format).ok_or_else(|| {
            format!("unknown capture format {format:?} (pcapng, pcap, nsecpcap, modpcap, rh6_1pcap or snoop)")
        })?;
        Ok(CaptureWriter::new(
            format,
            self.src_header.is_none_or(|h| h.2),
        ))
    }

    fn begin_write(&mut self, format: &str, filter: &str) -> Result<Vec<u8>, String> {
        let writer = self.writer_for(format)?;
        let (filter, probe, needed, known) = if filter.trim().is_empty() {
            (None, FieldPlan::default(), Vec::new(), Vec::new())
        } else {
            let f = crate::session::parse_filter(filter).map_err(|e| e.message)?;
            let (needed, known) = resolve(&f.field_names());
            let probe = plan_of(&f);
            (Some(f), probe, needed, known)
        };
        let link = self.save_link();
        let snap = self.src_header.map_or(DEFAULT_SNAP, |h| h.1);
        let mut head = Vec::new();
        writer
            .header(&mut head, link, snap, &[])
            .map_err(|e| e.to_string())?;
        self.save = Some(Job {
            writer,
            link,
            filter,
            probe,
            needed,
            known,
            next: 0,
            run_end: 0,
            frames: 0,
            bytes: head.len() as u64,
        });
        Ok(head)
    }

    /// Plans the next run of frames: at most `max_bytes` of captured bytes (one frame at least).
    /// `[offset, bytes, n]`; `[0, 0, 0]` when all frames were looked at.
    fn plan_write(&mut self, max_bytes: usize) -> [f64; 3] {
        let spooled = self.store.spool.is_some();
        let Some(job) = self.save.as_ref() else {
            return [0.0, 0.0, 0.0];
        };
        let start = job.next;
        if start >= self.store.len() {
            return [0.0, 0.0, 0.0];
        }
        let plan = if spooled {
            self.plan_range(start, usize::MAX, max_bytes)
        } else {
            let mut n = 0usize;
            let mut bytes = 0usize;
            for m in self.store.metas.iter_from(start) {
                let grown = bytes + m.len as usize;
                if n > 0 && grown > max_bytes {
                    break;
                }
                bytes = grown;
                n += 1;
            }
            [0.0, js_num(bytes as u64), js_num(n as u64)]
        };
        let n = from_js(plan[2]) as usize;
        if let Some(job) = self.save.as_mut() {
            job.run_end = start + n;
        }
        plan
    }

    /// Frame `i` from the planned bytes (spooled mode) or memory.
    fn save_frame<'a>(
        &'a self,
        i: usize,
        bytes: &'a [u8],
        base: u64,
    ) -> Option<oxishark_core::Frame<'a>> {
        if self.store.spool.is_some() {
            self.store.frame_in(i, bytes, base)
        } else {
            self.store.frame(i)
        }
    }

    /// Writes the planned frames that pass; `bytes` are the planned spool bytes read from `base`.
    fn write_run(&mut self, bytes: &[u8], base: u64) -> Result<Vec<u8>, String> {
        let Some(job) = self.save.as_ref() else {
            return Err("no save in progress".to_owned());
        };
        let (writer, link, mut next, end) = (job.writer, job.link, job.next, job.run_end);
        let mut out = Vec::new();
        let mut frames = 0u64;
        while next < end {
            let i = next;
            let mut pass = true;
            if let Some(f) = job.filter.as_ref() {
                pass = if let Some(b) = self.verdict_with(f, &job.needed, &job.known, i) {
                    b
                } else {
                    let fr = self
                        .save_frame(i, bytes, base)
                        .ok_or_else(|| format!("frame {} is missing from the spool", i + 1))?;
                    self.pass_with(f, &job.probe, i, &fr)
                };
            }
            if pass {
                let fr = self
                    .save_frame(i, bytes, base)
                    .ok_or_else(|| format!("frame {} is missing from the spool", i + 1))?;
                if fr.linktype & 0xffff != link & 0xffff {
                    return Err(format!(
                        "frame {} has link type {} but the file is written with link type {link} \
                         (a capture file holds one link type here)",
                        fr.number, fr.linktype
                    ));
                }
                writer
                    .packet(&mut out, &fr)
                    .map_err(|e| format!("frame {}: {e}", fr.number))?;
                frames += 1;
            }
            next += 1;
        }
        if let Some(job) = self.save.as_mut() {
            job.next = next;
            job.frames += frames;
            job.bytes += out.len() as u64;
        }
        Ok(out)
    }

    /// The size of the file saving `indices` (every frame if `all`) would give.
    fn save_size_of(&self, format: &str, indices: &[u32], all: bool) -> Result<u64, String> {
        let writer = self.writer_for(format)?;
        let mut size = writer.header_len();
        if all {
            for m in self.store.metas.iter() {
                size += writer.packet_len(m.len);
            }
        } else {
            for &i in indices {
                if let Some(m) = self.store.metas.get(i as usize) {
                    size += writer.packet_len(m.len);
                }
            }
        }
        Ok(size)
    }
}

#[wasm_bindgen]
impl Session {
    /// Starts saving as `format` (`pcapng`, `pcap`, `nsecpcap` or `snoop`) the frames passing the display
    /// filter text `filter` (blank: all frames); independent of the filter the table uses.
    /// Returns the file header, the first bytes of the output.
    ///
    /// # Errors
    ///
    /// A message for an unknown format, a filter that does not parse or a link type the format
    /// cannot hold.
    pub fn write_begin(&mut self, format: &str, filter: &str) -> Result<Vec<u8>, String> {
        self.begin_write(format, filter)
    }

    /// `[offset, bytes, n]`: the next `n` frames of the save, whose captured bytes lie in the
    /// `bytes` bytes at `offset` of the spooled stream (at most `max_bytes`, one frame at least).
    /// In memory mode `offset` and the bytes to read are 0. `[0, 0, 0]` when done.
    #[must_use]
    pub fn write_plan(&mut self, max_bytes: u32) -> Vec<f64> {
        self.plan_write(max_bytes as usize).to_vec()
    }

    /// Writes the frames of the last plan: returns the output for those of them that pass the
    /// filter. `bytes` are the planned spool bytes read at `base` (empty in memory mode).
    ///
    /// # Errors
    ///
    /// A message when a frame cannot be written (mixed link types, a timestamp the format cannot
    /// hold) or the spool does not match the index.
    pub fn write_step(&mut self, bytes: &[u8], base: f64) -> Result<Vec<u8>, String> {
        self.write_run(bytes, from_js(base))
    }

    /// True when every frame was looked at.
    #[must_use]
    pub fn write_done(&self) -> bool {
        self.save
            .as_ref()
            .is_none_or(|j| j.next >= self.store.len())
    }

    /// `[frames written, bytes produced so far, frames looked at]` of the save.
    #[must_use]
    pub fn write_progress(&self) -> Vec<f64> {
        self.save.as_ref().map_or_else(
            || vec![0.0, 0.0, 0.0],
            |j| vec![js_num(j.frames), js_num(j.bytes), js_num(j.next as u64)],
        )
    }

    /// Ends the save (also to cancel it); returns the number of frames written.
    pub fn write_end(&mut self) -> f64 {
        js_num(self.save.take().map_or(0, |j| j.frames))
    }

    /// Bytes of the file `write_begin` would produce for the frames `indices` (every frame when
    /// `all`), exactly.
    ///
    /// # Errors
    ///
    /// A message for an unknown format.
    pub fn save_size(&self, format: &str, indices: &[u32], all: bool) -> Result<f64, String> {
        self.save_size_of(format, indices, all).map(js_num)
    }
}

#[cfg(test)]
#[allow(clippy::cast_sign_loss, clippy::cast_precision_loss)]
mod tests {
    use super::super::tests::capture;
    use super::*;

    /// Runs a whole save the way the page does; `spool` is the spooled stream in spooled mode.
    fn save(
        s: &mut Session,
        spool: Option<&[u8]>,
        format: &str,
        filter: &str,
        budget: u32,
    ) -> Vec<u8> {
        let mut out = s.write_begin(format, filter).unwrap();
        while !s.write_done() {
            let [off, len, n] = s.write_plan(budget)[..] else {
                unreachable!()
            };
            assert!(n >= 1.0);
            let bytes = spool.map_or(&[][..], |sp| &sp[off as usize..(off + len) as usize]);
            out.extend(s.write_step(bytes, off).unwrap());
        }
        s.write_end();
        out
    }

    fn expected(format: Format, frames: &[usize]) -> Vec<u8> {
        let cap = capture();
        let all = oxishark_core::read_capture(&cap).unwrap();
        let w = CaptureWriter::new(format, false);
        let mut out = Vec::new();
        w.header(&mut out, 1, 65535, &[]).unwrap();
        for &i in frames {
            w.packet(&mut out, &all.frames[i]).unwrap();
        }
        out
    }

    #[test]
    fn snoop_input_keeps_microseconds_in_pcapng() {
        let records = expected(Format::Snoop, &[0, 1]);
        let mut session = Session::from_bytes(&records).unwrap();
        let mut want = Vec::new();
        let writer = CaptureWriter::new(Format::Pcapng, false);
        writer.header(&mut want, 1, DEFAULT_SNAP, &[]).unwrap();
        for frame in oxishark_core::read_capture(&records).unwrap().frames {
            writer.packet(&mut want, &frame).unwrap();
        }
        assert_eq!(save(&mut session, None, "pcapng", "", 1), want);
    }

    #[test]
    fn memory_save_matches_the_cli_writer() {
        for (name, format) in [
            ("pcapng", Format::Pcapng),
            ("pcap", Format::Pcap),
            ("nsecpcap", Format::NsecPcap),
            ("modpcap", Format::ModPcap),
            ("rh6_1pcap", Format::RedHatPcap),
            ("snoop", Format::Snoop),
        ] {
            for budget in [1, 100, 1 << 20] {
                let mut s = Session::from_bytes(&capture()).unwrap();
                assert_eq!(
                    save(&mut s, None, name, "", budget),
                    expected(format, &[0, 1])
                );
                let mut s = Session::from_bytes(&capture()).unwrap();
                assert_eq!(
                    save(&mut s, None, name, "udp.dstport == 53", budget),
                    expected(format, &[0])
                );
                let size = s.save_size(name, &[0], false).unwrap();
                assert_eq!(size as usize, expected(format, &[0]).len());
                assert_eq!(
                    s.save_size(name, &[], true).unwrap() as usize,
                    expected(format, &[0, 1]).len()
                );
            }
        }
    }

    #[test]
    fn spooled_save_matches_memory_save() {
        let cap = capture();
        let mut s = Session::spooled();
        s.push(&cap).unwrap();
        s.finish().unwrap();
        let spool = s.take_spool();
        for budget in [1, 70, 1 << 20] {
            for filter in ["", "udp.dstport == 9", "frame.number == 7"] {
                let mut m = Session::from_bytes(&cap).unwrap();
                let a = save(&mut m, None, "pcapng", filter, budget);
                let b = save(&mut s, Some(&spool), "pcapng", filter, budget);
                assert_eq!(a, b, "{filter:?} {budget}");
            }
        }
    }

    #[test]
    fn bad_requests_are_errors() {
        let mut s = Session::from_bytes(&capture()).unwrap();
        assert!(s.write_begin("zip", "").is_err());
        assert!(s.write_begin("pcap", "udp.dstport ==").is_err());
        assert!(s.write_done());
    }
}
