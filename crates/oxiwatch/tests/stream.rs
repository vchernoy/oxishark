//! The rows of a [`Stream`] against those of [`Logs`], on every capture of the repository.
#![allow(clippy::unwrap_used)]

use oxishark_core::Compat;
use oxishark_input::open_capture_variants;
use oxiwatch::{Finished, Logs, Stream, in_file_order};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn captures(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            captures(&path, found);
        } else if path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().contains(".pcap"))
        {
            found.push(path);
        }
    }
}

type Texts = BTreeMap<&'static str, Vec<String>>;

fn cells(row: &oxiwatch::writer::Row) -> String {
    row.cells().collect::<Vec<_>>().join("\t")
}

fn frames(path: &str, mut each: impl FnMut(&oxishark_core::Frame<'_>)) {
    let Ok(mut reader) = open_capture_variants(path, true, Compat::default()) else {
        return;
    };
    while let Ok(Some(frame)) = reader.next_frame() {
        each(&frame);
    }
}

/// Runs a stream and puts its rows in the order of a file. With `idle`, time goes on after each
/// packet up to the next one, as far as a live capture can know.
fn streamed(path: &str, checksums: bool, idle: bool) -> (Texts, usize) {
    let mut stream = Stream::new(checksums);
    let mut rows: BTreeMap<&str, Vec<Finished>> = BTreeMap::new();
    let mut before_end = 0;
    let mut times: Vec<u64> = Vec::new();
    if idle {
        frames(path, |f| {
            times.push(f.ts_sec * 1_000_000_000 + u64::from(f.ts_nsec));
        });
    }
    let mut n = 0;
    frames(path, |f| {
        stream.frame(f);
        n += 1;
        if let Some(next) = times.get(n) {
            let now = stream.latest();
            for part in 1..4 {
                if *next > now {
                    stream.idle(now + (next - now) / 4 * part);
                }
            }
        }
        for row in stream.finished() {
            before_end += 1;
            rows.entry(row.spec.path).or_default().push(row);
        }
    });
    stream.end();
    for row in stream.finished() {
        rows.entry(row.spec.path).or_default().push(row);
    }
    let texts = rows
        .into_iter()
        .map(|(name, mut rows)| {
            in_file_order(&mut rows);
            (name, rows.iter().map(|r| cells(&r.row)).collect())
        })
        .collect();
    (texts, before_end)
}

fn http_example() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/examples/httppipe.pcap")
}

#[test]
fn http_rows_arrive_with_the_last_body_byte_or_trailer() {
    // Three pipelined GETs (the third response is split), a chunked reply and a POST.
    let mut stream = Stream::new(false);
    let mut got = Vec::new();
    frames(http_example().to_str().unwrap(), |f| {
        stream.frame(f);
        for item in stream.finished().filter(|r| r.spec.path == "http") {
            let count = |i| item.row.get(i).unwrap().parse::<u32>().unwrap();
            got.push((f.number, count(6), count(15)));
        }
    });
    stream.end();
    assert!(stream.finished().all(|r| r.spec.path != "http"));
    // Frame number, trans_depth, response_body_len after decoding.
    let want = [
        (6, 1, 19),
        (8, 2, 18),
        (11, 3, 37), // split headers
        (16, 4, 77), // terminating chunk and empty trailer
        (21, 5, 16),
    ];
    assert_eq!(got, want);
}

#[test]
fn http_same_time_keeps_connection_order_and_depth() {
    // Two copies send the same three requests at the same time. Only the second
    // connection receives a reply, twice (a retransmission), before the capture ends.
    let mut stream = Stream::new(false);
    let mut logs = Logs::default();
    let mut rows = Vec::new();
    frames(http_example().to_str().unwrap(), |f| {
        if f.number > 6 {
            return;
        }
        if f.number <= 4 {
            stream.frame(f);
            logs.frame(f);
        }
        let mut bytes = f.data.to_vec();
        // Change the client port in the Ethernet/IPv4/TCP example, checksums off.
        let from_server = bytes[34..36] == 80u16.to_be_bytes();
        let port = if from_server { 36 } else { 34 };
        bytes[port..port + 2].copy_from_slice(&41501u16.to_be_bytes());
        let mut other = f.clone();
        other.data = &bytes;
        let copies = if f.number == 6 { 2 } else { 1 };
        for _ in 0..copies {
            stream.frame(&other);
            logs.frame(&other);
            rows.extend(stream.finished().filter(|r| r.spec.path == "http"));
        }
    });
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].row.get(3), Some("41501"));
    stream.end();
    rows.extend(stream.finished().filter(|r| r.spec.path == "http"));
    in_file_order(&mut rows);
    let whole = logs.finish();
    let http = whole.iter().find(|o| o.spec.path == "http").unwrap();
    assert_eq!(http.rows.len(), 6);
    let got: Vec<_> = rows.iter().map(|r| &r.row).collect();
    let want: Vec<_> = http.rows.iter().collect();
    assert_eq!(got, want);
}

#[test]
fn same_rows_as_from_the_whole_capture() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut paths = Vec::new();
    for dir in ["corpus", "web/examples", "crates/oxiwatch/tests/data"] {
        captures(&root.join(dir), &mut paths);
    }
    paths.sort();
    assert!(paths.len() > 100, "{}", paths.len());
    let mut early = 0;
    for path in paths {
        let path = path.to_str().unwrap();
        for checksums in [false, true] {
            let mut logs = if checksums {
                Logs::checking_checksums()
            } else {
                Logs::default()
            };
            frames(path, |f| logs.frame(f));
            let whole: Texts = logs
                .finish()
                .iter()
                .filter(|o| !o.rows.is_empty())
                .map(|o| (o.spec.path, o.rows.iter().map(cells).collect()))
                .collect();
            for idle in [false, true] {
                let (texts, before_end) = streamed(path, checksums, idle);
                early += before_end;
                for (name, rows) in &whole {
                    let got = texts.get(name).map(Vec::as_slice).unwrap_or_default();
                    assert_eq!(got.len(), rows.len(), "{path} {name} idle {idle}");
                    for (got, want) in got.iter().zip(rows) {
                        assert_eq!(got, want, "{path} {name} idle {idle}");
                    }
                }
                assert_eq!(texts.len(), whole.len(), "{path}");
            }
        }
    }
    assert!(early > 1000, "{early}");
}
