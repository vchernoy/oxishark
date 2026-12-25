#![no_main]
mod capgen;
use capgen::Src;
use libfuzzer_sys::fuzz_target;
use oxishark_wasm::Session;
use std::time::Instant;

const FILTERS: &[&str] = &[
    "", "tcp", "udp", "ip.src == 10.0.0.1", "dns.qry.name contains \"a\"", "frame.len > 60", "tcp.port == 80 or udp.port == 53",
    "not ip", "http.host matches \"^a.*\"", "eth.src in {00:00:00:00:00:00 00:01:02:03:04:05}", "ip.ttl < 64 && !arp", "tcp.analysis.flags",
];
const STATS: &[&str] = &[
    "conv,tcp", "conv,udp", "conv,ip", "conv,eth", "conv,ipv6", "endpoints,ip", "endpoints,tcp", "endpoints,eth", "io,stat,1", "io,stat,0",
    "io,stat,0,COUNT(frame)frame", "io,phs", "conn,1700000000", "bogus", "conv,tcp,", "io,stat,0.001,tcp",
];
const COLUMNS: &[&str] = &["", "frame.number\nip.src\nip.dst", "frame.number\nframe.number", "nonexistent.field", "tcp.srcport\nudp.srcport\ndns.qry.name\nhttp.host"];
const FORMATS: &[&str] = &["pcapng", "pcap", "nsecpcap", "snoop", "modpcap", "rh6_1pcap", "bogus"];

fn text(s: &mut Src<'_>) -> String {
    match s.u8() % 3 {
        0 => FILTERS[usize::from(s.u8()) % FILTERS.len()].to_string(),
        1 => String::from_utf8_lossy(&s.bytes(s.0.len().min(60))).into_owned(),
        _ => {
            let n = s.len(30);
            format!("{} {}", FILTERS[usize::from(s.u8()) % FILTERS.len()], String::from_utf8_lossy(&s.bytes(n)))
        }
    }
}

fn spool_scan(s: &Session, stream: &[u8]) {
    let n = s.frames();
    let plan = s.plan(0, n, 4096);
    if let [off, len, k] = plan[..] {
        let (o, l) = (off as usize, len as usize);
        if k >= 1.0 && o.saturating_add(l) <= stream.len() {
            let _ = s.scan_bytes(0, k as u32, &stream[o..o + l], off);
        }
    }
}

// The browser Session driven like the page does: a capture (raw bytes, or built from choices) fed
// in chunks of any size, then filter, scan, rows, details, columns, colouring rules, legend
// counts, statistics passes and saves in every format with a display filter. No call may panic
// (a panic aborts the Wasm instance), the saved output must read back with the frames the filter
// selected, and the whole session must stay fast.
fuzz_target!(|data: &[u8]| {
    let start = Instant::now();
    let mut s = Src(data);
    let sel = s.u8();
    let step = [1usize, 2, 7, 64, 1000, 65536][usize::from(s.u8()) % 6];
    let file = if sel & 1 == 0 {
        let take = s.0.len();
        s.bytes(take)
    } else if sel & 2 == 0 {
        capgen::pcap(&mut s)
    } else {
        capgen::pcapng(&mut s)
    };
    let tail = Src(&file[file.len().min(8)..]);
    let mut t = Src(tail.0);
    let spooled = sel & 4 != 0;
    let mut session = if spooled { Session::spooled() } else { Session::streaming() };
    let mut stream = Vec::new();
    let mut failed = false;
    for c in file.chunks(step) {
        if session.push(c).is_err() {
            failed = true;
            break;
        }
        stream.extend(session.take_spool());
    }
    if failed || session.finish().is_err() {
        // Restoring from garbage must fail cleanly as well.
        let mut r = Session::spooled();
        let _ = r.restore(&file);
        let _ = r.finish_restore(None);
        return;
    }
    stream.extend(session.take_spool());
    let n = session.frames();
    let _ = session.info();
    let filter = text(&mut t);
    let _ = session.set_filter(&filter);
    let all: Vec<u32> = (0..n.min(200)).collect();
    if spooled {
        spool_scan(&session, &stream);
        let mut r = Session::spooled();
        for c in stream.chunks(step.max(16)) {
            r.restore(c).expect("restore of own spool");
        }
        r.finish_restore(None).expect("finish_restore of own spool");
        assert_eq!(r.frames(), n, "restored frame count");
        for &i in all.iter().take(20) {
            let loc = session.locate(&[i]);
            if let [off, len] = loc[..] {
                let (o, l) = (off as usize, len as usize);
                if o.saturating_add(l) <= stream.len() {
                    let _ = session.rows_bytes(&[i], &stream[o..o + l]);
                    let _ = session.details(i, &stream[o..o + l]);
                    let _ = session.frame_bytes(i, &stream[o..o + l]);
                }
            }
        }
    } else {
        let hits = session.scan(0, n);
        assert!(hits.windows(2).all(|w| w[0] < w[1]) && hits.iter().all(|&i| i < n));
        let _ = session.rows(&all);
        for &i in all.iter().take(20) {
            let _ = session.details(i, &[]);
            let _ = session.frame_bytes(i, &[]);
        }
        let _ = session.set_columns(COLUMNS[usize::from(t.u8()) % COLUMNS.len()]);
        let _ = session.rows(&all);
        let rules = format!("{}\n{}", text(&mut t), text(&mut t));
        let _ = session.set_rules(&rules, &[1, 0, 1]);
        let _ = session.rule_colors(&all);
        let _ = session.set_count_filters(&rules);
        let _ = session.filter_counts();
        let _ = session.set_time_format(["a", "ad", "r", "e", "u", "ud", "x"][usize::from(t.u8()) % 7]);
        let _ = session.rows(&all);
        for _ in 0..2 {
            let spec = STATS[usize::from(t.u8()) % STATS.len()];
            let f = text(&mut t);
            let _ = session.stats_begin(spec, &f);
            for _ in 0..1000 {
                if session.stats_step(1 + u32::from(t.u8())) == 0 {
                    break;
                }
            }
            let _ = session.stats_progress();
            let _ = session.stats_error();
            let _ = session.stats_result();
        }
        // Save with a filter: the output must be a readable capture of the frames that pass.
        for _ in 0..2 {
            let format = FORMATS[usize::from(t.u8()) % FORMATS.len()];
            let f = text(&mut t);
            let Ok(mut out) = session.write_begin(format, &f) else { continue };
            let mut fail = false;
            while !session.write_done() {
                let plan = session.write_plan(1 + u32::from(t.u16()));
                assert!(plan[2] >= 1.0, "write_plan made no progress");
                match session.write_step(&[], 0.0) {
                    Ok(b) => out.extend(b),
                    Err(_) => {
                        fail = true;
                        break;
                    }
                }
            }
            let written = session.write_end();
            // snoop is left out: a pcap record with a fraction of a million or more is written to snoop
            // as is and not read back (#668); rh6_1pcap has no magic of its own.
            if !fail && matches!(format, "pcapng" | "pcap" | "nsecpcap" | "modpcap") {
                let size = session.save_size(format, &[], true);
                let _ = size;
                let frames = if format == "pcap" {
                    capgen::read_plain(&out).map(|(rows, _)| rows.len())
                } else {
                    oxishark_core::read_capture(&out).map(|cap| cap.frames.len()).map_err(|e| e.0)
                };
                match frames {
                    Ok(n) => assert_eq!(n as f64, written, "saved {format} frames"),
                    Err(e) => panic!("saved {format} is unreadable: {e}"),
                }
            }
        }
    }
    assert!(start.elapsed().as_secs() < 8, "slow session: {:?}", start.elapsed());
});
