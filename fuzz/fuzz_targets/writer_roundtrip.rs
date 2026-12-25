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
    let mut snap = s.u32();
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
    // record), so the reader tells the two by the first three records: the layout with fewer
    // faults in its first unsound record, plain pcap on a tie. The header of the first record is
    // the same in both layouts, so when it is unsound itself the file is ambiguous and plain, for
    // tshark 4.2 and 4.4 too (#886). Keep those three records sound: a captured length not above
    // the original one or the snapshot length, and an original length of at most 2^27. A length
    // of at least 8 and a last byte of 0xff make the plain reading of the next header carry a
    // fraction of at least 0xff00_0000. Later records and the time do not matter.
    if format == Format::RedHatPcap {
        for r in recs.iter_mut().take(3) {
            if r.3.len() < 8 {
                r.3.resize(8, 0);
            }
            if let Some(last) = r.3.last_mut() {
                *last = 0xff;
            }
            r.2 = r.2.clamp(r.3.len() as u32, 1 << 27);
            snap = snap.max(r.3.len() as u32);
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
    let (frames, warning) = if format == Format::Pcap {
        capgen::read_plain(&out).unwrap_or_else(|e| panic!("own output rejected: {e}"))
    } else {
        let cap = read_capture(&out).unwrap_or_else(|e| panic!("own output rejected: {e}"));
        let row = |f: &Frame<'_>| (f.ts_sec, f.ts_nsec, f.orig_len, f.linktype, f.data.to_vec());
        (cap.frames.iter().map(row).collect(), cap.warning)
    };
    assert!(warning.is_none(), "warning on own output: {warning:?}");
    assert_eq!(frames.len(), written.len());
    let nanos = match format {
        Format::Pcapng => precise,
        Format::NsecPcap => true,
        _ => false,
    };
    for (f, (sec, nsec, orig, d)) in frames.iter().zip(&written) {
        let nsec = if nanos { **nsec } else { **nsec / 1000 * 1000 };
        assert_eq!(*f, (**sec, nsec, **orig, link, d.to_vec()));
    }
});
