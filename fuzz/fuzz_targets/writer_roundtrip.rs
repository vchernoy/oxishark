#![no_main]
mod capgen;
use libfuzzer_sys::fuzz_target;
use oxishark_core::save::{CaptureWriter, Format};
use oxishark_core::{Frame, read_capture};

// Frames from fuzz input are written in every output format and read back: the frames must
// survive (data, original length, link type, timestamp to the format's resolution), the size
// predictions (`header_len`, `packet_len`) must be exact, and nothing may panic. The input is
// `[format, link lo, link hi, snap...]` then records `[ts_sec(4), ts_nsec(4), orig_len(4), len(2), data]`.
fuzz_target!(|data: &[u8]| {
    let mut s = capgen::Src(data);
    let fmts = [Format::Pcapng, Format::Pcap, Format::NsecPcap, Format::ModPcap, Format::RedHatPcap, Format::Snoop];
    let sel = s.u8();
    let format = fmts[usize::from(sel) % fmts.len()];
    let precise = sel & 0x40 != 0;
    let link = if sel & 0x80 != 0 { u32::from(s.u16()) } else { 1 };
    let snap = s.u32();
    let comments: Vec<String> = if sel & 0x20 != 0 {
        {
        let n = usize::from(s.u8()) % 40;
        vec![String::from_utf8_lossy(&s.bytes(n)).into_owned()]
    }
    } else {
        Vec::new()
    };
    let mut recs = Vec::new();
    while !s.empty() && recs.len() < 64 {
        let sec = u64::from(s.u32());
        let nsec = s.u32() % 1_000_000_000;
        let orig = s.u32();
        let n = s.len(400);
        recs.push((sec, nsec, orig, s.bytes(n)));
    }
    // Red Hat 6.1 has no magic of its own (same header as plain pcap with eight extra bytes per
    // record), so the reader tells the two by the first two records: the plain layout wins when
    // they chain, the Red Hat one is taken when only it chains. Keep the generated records out of
    // that inherent ambiguity: a Red Hat record has an original length not below the captured
    // one, a length of at least 8 and a last byte of 0xff, which makes the plain reading of the
    // next header carry a fraction of at least 0xff00_0000.
    if format == Format::RedHatPcap {
        for r in &mut recs {
            if r.3.len() < 8 {
                r.3.resize(8, 0);
            }
            if let Some(last) = r.3.last_mut() {
                *last = 0xff;
            }
            r.2 = r.2.max(r.3.len() as u32);
            // A timestamp of exactly 0.000000 is not accepted as a Red Hat record, nor a second record
            // dated before the first or a year after it.
            r.0 = 1_000_000_000;
        }
    }
    let w = CaptureWriter::new(format, precise);
    let mut out = Vec::new();
    if w.header(&mut out, link, snap, &comments).is_err() {
        return;
    }
    let mut written = Vec::new();
    for (i, (sec, nsec, orig, d)) in recs.iter().enumerate() {
        let f = Frame { number: i as u64 + 1, ts_sec: *sec, ts_nsec: *nsec, orig_len: *orig, linktype: link, data: d };
        let before = out.len() as u64;
        if w.packet(&mut out, &f).is_ok() {
            assert_eq!(out.len() as u64 - before, w.packet_len(d.len() as u32), "packet_len");
            written.push((sec, nsec, orig, d));
        } else {
            out.truncate(before as usize);
        }
    }
    let hl = w.header_len();
    if comments.iter().all(String::is_empty) && format != Format::Snoop {
        let first = out.len() as u64 - written.iter().map(|r| w.packet_len(r.3.len() as u32)).sum::<u64>();
        assert_eq!(first, hl, "header_len");
    }
    if format == Format::RedHatPcap && written.len() == 1 {
        // One record plus eight extra bytes is the same as a truncated plain capture.
        let _ = read_capture(&out);
        return;
    }
    let cap = read_capture(&out).unwrap_or_else(|e| panic!("own output rejected: {e}"));
    assert!(cap.warning.is_none(), "warning on own output: {:?}", cap.warning);
    assert_eq!(cap.frames.len(), written.len());
    let nanos = match format {
        Format::Pcapng => precise,
        Format::NsecPcap => true,
        _ => false,
    };
    for (f, (sec, nsec, orig, d)) in cap.frames.iter().zip(&written) {
        assert_eq!(f.data, &d[..]);
        assert_eq!(f.orig_len, **orig);
        assert_eq!(f.linktype, link);
        assert_eq!(f.ts_sec, **sec);
        assert_eq!(f.ts_nsec, if nanos { **nsec } else { **nsec / 1000 * 1000 });
    }
});
