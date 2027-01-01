//! Reading and writing capture files: compression, damaged files, `-w`.
//! Split from the former `cli.rs`; the expected values are fixed by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{run, run_as, sample_pcap};

/// The compressed fixtures of the core crate: `corpus/synthetic/edge_seed100.pcap` in two gzip
/// members and in two zstd frames.
fn compressed(name: &str) -> (String, Vec<u8>) {
    let path = format!(
        "{}/../oxishark-core/tests/data/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let data = std::fs::read(&path).unwrap();
    (path, data)
}

/// One pcapng section with a comment on the packet: header, interface, then an enhanced packet.
fn commented_pcapng() -> Vec<u8> {
    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let len = u32::try_from(12 + body.len()).unwrap();
        let mut b = kind.to_le_bytes().to_vec();
        b.extend(len.to_le_bytes());
        b.extend(body);
        b.extend(len.to_le_bytes());
        b
    }
    let pcap = sample_pcap();
    let frame = pcap.get(40..).unwrap();
    let mut shb = vec![0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0];
    shb.extend([0xff; 8]);
    let mut epb = vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    epb.extend(u32::try_from(frame.len()).unwrap().to_le_bytes());
    epb.extend(u32::try_from(frame.len()).unwrap().to_le_bytes());
    epb.extend(frame);
    epb.resize(epb.len().next_multiple_of(4), 0);
    // opt_comment "hi", then opt_endofopt.
    epb.extend([1, 0, 2, 0, b'h', b'i', 0, 0, 0, 0, 0, 0]);
    [
        block(0x0a0d_0d0a, &shb),
        block(1, &[1, 0, 0, 0, 0xff, 0xff, 0, 0]),
        block(6, &epb),
    ]
    .concat()
}

#[test]
fn invalid_capture_compression_does_not_start_writing() {
    for args in [
        &["-nr-", "--compress", "zstd", "-w-"][..],
        &["-nr-", "--compress=invalid", "-w-"],
        &["-nr-", "-w-", "--compress"],
        &["-nr-", "--compress=gzip", "-Tfields", "-eframe.number"],
    ] {
        let (status, stdout, stderr) = run_as("4.6", args, &sample_pcap());
        assert_ne!(status, Some(0), "{args:?}");
        assert!(stdout.is_empty() && !stderr.is_empty());
    }
}

#[test]
fn compressed_captures_read_like_the_uncompressed_file() {
    let plain = format!(
        "{}/../../corpus/synthetic/edge_seed100.pcap",
        env!("CARGO_MANIFEST_DIR")
    );
    let fields = [
        "-T",
        "fields",
        "-e",
        "frame.number",
        "-e",
        "ip.src",
        "-e",
        "tcp.stream",
        "-e",
        "tcp.analysis.flags",
    ];
    let mut args = vec!["-r", plain.as_str()];
    args.extend(fields);
    let (rc, want, err) = run_as("4.6", &args, b"");
    assert_eq!(rc, Some(0), "{err}");
    assert!(want.lines().count() > 100);
    for name in ["edge_seed100.pcap.gz", "edge_seed100.pcap.zst"] {
        let (path, data) = compressed(name);
        // By path and through the standard input: the compression is recognised by its magic.
        let mut by_path = vec!["-r", path.as_str()];
        by_path.extend(fields);
        let mut by_stdin = vec!["-r", "-"];
        by_stdin.extend(fields);
        for (args, input) in [(by_path, &[][..]), (by_stdin, &data[..])] {
            let (rc, out, err) = run_as("4.6", &args, input);
            assert_eq!(rc, Some(0), "{name}: {err}");
            assert_eq!(out, want, "{name}");
        }
        let (rc, out, err) = run(&["table", &path], b"");
        let (_, table, _) = run(&["table", &plain], b"");
        assert_eq!(rc, Some(0), "{name}: {err}");
        assert_eq!(out, table, "{name}");
    }
}

#[test]
fn truncated_and_corrupt_compressed_captures() {
    let args = ["-r", "-", "-T", "fields", "-e", "frame.number"];
    for name in ["edge_seed100.pcap.gz", "edge_seed100.pcap.zst"] {
        let gzip = name.ends_with("gz");
        let (_, data) = compressed(name);
        let (_, all, _) = run(&args, &data);
        // Cut in the second member/frame (the first ends on a record boundary). gzip: the frames
        // before the cut are printed, then the capture is reported cut short in a record. zstd: the
        // stream ends quietly after the first frame, as tshark 4.6.4 does.
        let cut = &data[..data.len() - 100];
        for (compat, code) in [("4.2", 2), ("4.6", 14)] {
            let (rc, out, err) = run_as(compat, &args, cut);
            assert!(!out.is_empty() && all.starts_with(&out), "{name}");
            if gzip {
                assert_eq!(rc, Some(code), "{name} {compat}: {err}");
                assert!(err.contains("cut short"), "{err}");
            } else {
                assert_eq!(rc, Some(0), "{name} {compat}: {err}");
                assert!(out.len() < all.len(), "{name}");
            }
        }
        // Cut inside the file header: gzip cannot be read (like a truncated pcap header); zstd
        // yields no bytes, which is an empty capture.
        let (rc, out, err) = run(&args, &data[..6]);
        assert_eq!(
            (rc, out.as_str()),
            (Some(if gzip { 3 } else { 0 }), ""),
            "{name}: {err}"
        );
        // A flipped bit in the last checksum: the capture is reported damaged with the exit code of
        // a damaged capture. gzip prints every frame; zstd drops the bytes of the failing frame's
        // last block (here the whole second frame), as tshark 4.6.4 does.
        let mut bad = data.clone();
        let n = bad.len();
        bad[n - 2] ^= 0x10;
        for (compat, code) in [("4.2", 2), ("4.6", 14)] {
            let (rc, out, err) = run_as(compat, &args, &bad);
            assert_eq!(rc, Some(code), "{name} {compat}: {err}");
            if gzip {
                assert_eq!(out, all, "{name}");
            } else {
                assert!(!out.is_empty() && out.len() < all.len() && all.starts_with(&out));
            }
            assert!(err.contains("corrupt"), "{err}");
        }
    }
}

#[test]
fn summary_of_a_cut_short_capture_fails_like_fields() {
    let mut cut = sample_pcap();
    cut.truncate(cut.len() - 3);
    let (code, out, err) = run(&["summary", "-"], &cut);
    assert!(out.contains("\"frames\":1"), "{out}");
    assert!(err.contains("cut short"), "{err}");
    let (fields_code, _, _) = run(&["-r", "-", "-T", "fields", "-e", "frame.number"], &cut);
    assert_eq!(code, fields_code);
    assert_ne!(code, Some(0));
    let (code, _, _) = run_as("4.6", &["summary", "-"], &cut);
    assert_eq!(code, Some(14));
    let (code, _, _) = run(&["summary", "-"], &sample_pcap());
    assert_eq!(code, Some(0));
}

#[test]
fn summary_status_follows_fields_for_a_bad_pcapng_block() {
    // A section header, an interface description and a block that is cut short (#915).
    let mut cap = Vec::new();
    cap.extend([
        0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0,
    ]);
    cap.extend([0xff; 8]);
    cap.extend([28, 0, 0, 0]);
    cap.extend([
        1, 0, 0, 0, 20, 0, 0, 0, 1, 0, 0, 0, 0xff, 0xff, 0, 0, 20, 0, 0, 0,
    ]);
    cap.extend([6, 0, 0, 0, 7, 0, 0, 0, b'a', b'b', b'c']);
    for compat in ["4.2", "4.6"] {
        let (summary, out, err) = run_as(compat, &["summary", "-"], &cap);
        let (fields, _, _) = run_as(
            compat,
            &["-r", "-", "-T", "fields", "-e", "frame.number"],
            &cap,
        );
        assert_ne!(summary, Some(0), "{compat}");
        assert_eq!(summary, fields, "{compat}");
        assert!(out.contains("\"frames\":0"), "{out}");
        assert!(err.contains("cut short"), "{err}");
    }
}

#[test]
fn summary_of_a_capture_damaged_at_opening_gives_status_3() {
    // A section header and an interface block whose two lengths differ: damaged before any packet.
    let mut cap = Vec::new();
    cap.extend([
        0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0,
    ]);
    cap.extend([0xff; 8]);
    cap.extend([28, 0, 0, 0]);
    cap.extend([
        1, 0, 0, 0, 20, 0, 0, 0, 1, 0, 0, 0, 0xff, 0xff, 0, 0, 24, 0, 0, 0,
    ]);
    for (compat, code) in [("4.0", 2), ("4.2", 3), ("4.6", 3)] {
        let (summary, _, err) = run_as(compat, &["summary", "-"], &cap);
        let (fields, _, fields_err) = run_as(
            compat,
            &["-r", "-", "-T", "fields", "-e", "frame.number"],
            &cap,
        );
        assert_eq!(summary, Some(code), "{compat}: {err}");
        assert_eq!(summary, fields, "{compat}");
        assert_eq!(err, fields_err, "{compat}");
        assert!(err.contains("damaged or corrupt"), "{err}");
    }
}

#[test]
fn copying_a_file_with_w_keeps_every_packet() {
    // `-r in -w out` copies without dissecting (#867); `-Y frame` takes the full path. Both
    // must write the same bytes, for a pcap and for a pcapng with a packet comment.
    let dir = std::env::temp_dir().join(format!("oxishark-copy-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fast = dir.join("fast");
    let slow = dir.join("slow");
    let rows = |path: &std::path::Path| {
        run(
            &[
                "-r",
                path.to_str().unwrap(),
                "-T",
                "fields",
                "-e",
                "frame.number",
            ],
            b"",
        )
        .1
    };
    for (input, numbers) in [(sample_pcap(), "1\n2\n"), (commented_pcapng(), "1\n")] {
        for path in [&fast, &slow] {
            let _ = std::fs::remove_file(path);
        }
        let (code, _, _) = run(&["-r", "-", "-w", fast.to_str().unwrap()], &input);
        assert_eq!(code, Some(0));
        let (code, _, _) = run(
            &["-r", "-", "-Y", "frame", "-w", slow.to_str().unwrap()],
            &input,
        );
        assert_eq!(code, Some(0));
        let (copy, full) = (std::fs::read(&fast).unwrap(), std::fs::read(&slow).unwrap());
        assert_eq!(copy, full);
        assert_eq!(rows(&fast), rows(&slow));
        assert_eq!(rows(&fast), numbers);
        // The packets stay what they were: a copy of the copy is the same again.
        let again = dir.join("again");
        let _ = std::fs::remove_file(&again);
        let (code, _, _) = run(
            &["-r", fast.to_str().unwrap(), "-w", again.to_str().unwrap()],
            b"",
        );
        assert_eq!(code, Some(0));
        assert_eq!(std::fs::read(&again).unwrap(), copy);
    }
    // The pcapng comment survives the copy.
    let _ = std::fs::remove_file(&fast);
    run(
        &["-r", "-", "-w", fast.to_str().unwrap()],
        &commented_pcapng(),
    );
    assert!(std::fs::read(&fast).unwrap().windows(2).any(|w| w == b"hi"));
    // -c still stops the copy.
    let _ = std::fs::remove_file(&fast);
    run(
        &["-r", "-", "-c", "1", "-w", fast.to_str().unwrap()],
        &sample_pcap(),
    );
    assert_eq!(rows(&fast), "1\n");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_filter_or_a_table_with_w_still_dissects() {
    // The copy shortcut must not apply: -Y filters what is written, -z prints a table.
    let dir = std::env::temp_dir().join(format!("oxishark-nocopy-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("out");
    let out_arg = out.to_str().unwrap();
    let (code, _, _) = run(
        &["-r", "-", "-Y", "frame.number == 2", "-w", out_arg],
        &sample_pcap(),
    );
    assert_eq!(code, Some(0));
    let (_, kept, _) = run(&["-r", out_arg, "-T", "fields", "-e", "frame.number"], b"");
    assert_eq!(kept, "1\n");
    std::fs::remove_file(&out).unwrap();
    // Tables cannot be combined with -w at all.
    let (code, _, err) = run(
        &["-r", "-", "-q", "-z", "io,phs", "-w", out_arg],
        &sample_pcap(),
    );
    assert_eq!(code, Some(2), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}
