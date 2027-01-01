//! End-to-end tests of the command line: exit codes, output format and robustness against
//! garbage arguments. The byte-for-byte comparison with tshark lives in `make oracle`
//! (`tools/oracle/flags.py`); here the expected values are fixed by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, Write};
use std::process::{Command, Stdio};

/// Ethernet + IPv4 + UDP frame, wrapped in a classic little-endian pcap with two copies.
fn sample_pcap() -> Vec<u8> {
    let mut frame = vec![
        0xaa, 0xbb, 0xcc, 0, 0, 2, 0xaa, 0xbb, 0xcc, 0, 0, 1, 0x08, 0x00,
    ];
    frame.extend([
        0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ]);
    frame.extend([0x04, 0xd2, 0x00, 0x35, 0, 8, 0, 0]);
    let mut p = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    p.extend([0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    for i in 0u8..2 {
        p.extend([i + 1, 0, 0, 0, 0, 0, 0, 0]);
        let len = u32::try_from(frame.len()).unwrap().to_le_bytes();
        p.extend(len);
        p.extend(len);
        p.extend(&frame);
    }
    p
}

/// The second record in `sample_pcap`, with its timestamp replaced and no added frames.
fn wide_pcap(second: u32) -> Vec<u8> {
    let mut cap = sample_pcap();
    let start = 24 + 16 + 42;
    cap.get_mut(start..start + 4)
        .expect("second record timestamp")
        .copy_from_slice(&second.to_le_bytes());
    cap
}

#[test]
fn io_stat_whole_capture_works_with_sparse_extreme() {
    for compat in ["4.2", "4.6"] {
        let (code, out, err) = run_as(
            compat,
            &["-nq", "-r", "-", "-z", "io,stat,0"],
            &wide_pcap(1_000_000_001),
        );
        assert_eq!(code, Some(0), "{err}");
        assert!(
            out.lines().any(|line| {
                let cells: Vec<_> = line.split('|').map(str::trim).collect();
                cells.windows(2).any(|pair| pair == ["2", "84"])
            }),
            "{out}"
        );
    }
}

#[cfg(target_os = "linux")]
fn bounded_io_stat(
    compat: &str,
    spec: &str,
    capture: &[u8],
    memory_kib: &str,
    stdout: Stdio,
    timeout_seconds: u64,
) -> std::process::Output {
    use std::time::{Duration, Instant};
    let mut child = Command::new("sh")
        .args([
            "-c",
            "ulimit -v \"$1\" || exit 125; shift; exec \"$@\"",
            "sh",
            memory_kib,
            env!("CARGO_BIN_EXE_oxishark"),
            "-nq",
            "-r",
            "-",
            "-z",
            spec,
        ])
        .env("OXISHARK_COMPAT", compat)
        .stdin(Stdio::piped())
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(capture).unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() >= Duration::from_secs(timeout_seconds) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("io,stat deadline exceeded: {spec}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output().unwrap()
}

// Reject oversized reports before output: a regression cannot exhaust the test runner
// or collect the enormous table because the child has an address-space limit and deadline.
#[cfg(target_os = "linux")]
#[test]
fn io_stat_sparse_extreme_is_rejected_under_memory_limit() {
    for compat in ["4.2", "4.6"] {
        for (second, spec) in [
            (20_000_002, "io,stat,1"),
            (10_000_002, "io,stat,1,udp,udp"),
            (1_000_000_001, "io,stat,1"),
        ] {
            let out = bounded_io_stat(
                compat,
                spec,
                &wide_pcap(second),
                "524288",
                Stdio::piped(),
                10,
            );
            assert_eq!(out.status.code(), Some(2), "{:?}", out.stderr);
            assert!(out.stdout.is_empty(), "unexpected partial statistic");
            assert!(
                String::from_utf8_lossy(&out.stderr)
                    .contains("choose a larger interval or fewer columns")
            );
        }
    }
}

// The header alone would exceed 1 GiB without the preflight. No giant output
// is collected even if the regression returns: the child's pipe and deadline bound it.
#[cfg(target_os = "linux")]
#[test]
fn io_stat_wide_header_is_rejected_before_output() {
    let spec = format!("io,stat,0{}", ",udp".repeat(10_000));
    for compat in ["4.2", "4.6"] {
        let out = bounded_io_stat(compat, &spec, &sample_pcap(), "524288", Stdio::piped(), 10);
        assert_eq!(out.status.code(), Some(2), "{:?}", out.stderr);
        assert_eq!(out.stdout, [] as [u8; 0]);
        assert!(String::from_utf8_lossy(&out.stderr).contains("text size limit"));
    }
}

// The existing oracle requires 3,300,945 rows for this 11-frame DHCP capture.
// Its text is larger than the child limit, so it must be streamed instead of buffered.
#[cfg(target_os = "linux")]
#[test]
fn io_stat_streams_existing_multi_million_row_capture_under_memory_limit() {
    let out = bounded_io_stat(
        "4.6",
        "io,stat,0.001",
        include_bytes!("../../../corpus/synthetic/dhcp_lease.pcap"),
        "131072",
        Stdio::null(),
        120,
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
}

#[test]
fn tree_filters_keep_the_capture_origin_and_separate_the_tables() {
    let (code, out, err) = run(
        &[
            "-n",
            "-q",
            "-r",
            "-",
            "-z",
            "plen,tree,frame.number == 2",
            "-z",
            "ip_hosts,tree,frame.number == 1",
        ],
        &sample_pcap(),
    );
    assert_eq!(code, Some(0), "{err}");
    let lengths = out
        .lines()
        .find(|l| l.starts_with("Packet Lengths "))
        .unwrap();
    assert_eq!(
        lengths.split_whitespace().collect::<Vec<_>>(),
        [
            "Packet", "Lengths", "1", "42.00", "42", "42", "100%", "0.0100", "1.000"
        ]
    );
    let host = out.lines().find(|l| l.contains("10.0.0.1")).unwrap();
    assert!(host.trim_end().ends_with("0.000"));
    for bad in ["ptype,tree,udp", "plen,tree,frame.number =="] {
        assert_ne!(
            run(&["-q", "-r", "-", "-z", bad], &sample_pcap()).0,
            Some(0)
        );
    }
}

#[test]
fn ipv6_hosts_keep_both_endpoints_in_descending_order_on_ties() {
    let cap = include_bytes!("../../../docs/samples/dns_basic.pcap");
    let (code, out, err) = run(
        &["-nq", "-r-", "-z", "ipv6_hosts,tree,frame.number == 3"],
        cap,
    );
    assert_eq!(code, Some(0), "{err}");
    let rows: Vec<_> = out
        .lines()
        .filter(|line| line.starts_with(" 2001:"))
        .collect();
    assert_eq!(rows.len(), 2);
    for (line, address) in rows.iter().zip(["2001:db8::2", "2001:db8::1"]) {
        assert_eq!(
            line.split_whitespace().collect::<Vec<_>>(),
            [address, "1", "100.00%", "0.0100", "2.000"]
        );
    }
}

#[test]
fn source_and_destination_trees_keep_directions_and_family_separate() {
    let cap = include_bytes!("../../../docs/samples/dns_basic.pcap");
    let args = [
        "-nqr-",
        "-z",
        "ipv6_srcdst,tree",
        "-z",
        "ip_srcdst,tree,frame.number == 2",
    ];
    let (code, out, err) = run_as("4.6", &args, cap);
    assert_eq!(code, Some(0), "{err}");
    let (v4, v6) = out.split_once("IPv6 Statistics").unwrap();
    for (text, family, src, dst, time) in [
        (v4, "IPv4", "192.0.2.1", "192.0.2.2", "1.000"),
        (v6, "IPv6", "2001:db8::1", "2001:db8::2", "2.000"),
    ] {
        let (sources, destinations) = text
            .split_once(&format!("Destination {family} Addresses"))
            .unwrap();
        assert!(sources.contains(&format!("Source {family} Addresses")));
        for (group, addr, other) in [(sources, src, dst), (destinations, dst, src)] {
            assert!(!group.contains(other));
            let row = group.lines().find(|line| line.contains(addr)).unwrap();
            assert_eq!(
                row.split_whitespace().collect::<Vec<_>>(),
                [addr, "1", "100.00%", "0.0100", time]
            );
        }
    }
}

/// Runs oxishark imitating tshark 4.2.2 (what most of these tests describe).
fn run(args: &[&str], stdin: &[u8]) -> (Option<i32>, String, String) {
    run_as("4.2", args, stdin)
}

/// Runs oxishark imitating the given tshark release (`OXISHARK_COMPAT`).
fn run_as(compat: &str, args: &[&str], stdin: &[u8]) -> (Option<i32>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .env("OXISHARK_COMPAT", compat)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = child.stdin.take().unwrap();
    let out = std::thread::scope(|scope| {
        // (beside the reading: a long input can have a long output before its end)
        scope.spawn(move || {
            // The child may exit before reading everything (bad arguments): ignore a broken pipe.
            let _ = pipe.write_all(stdin);
        });
        child.wait_with_output().unwrap()
    });
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn fields_from_stdin() {
    let (rc, out, _) = run(
        &[
            "-r",
            "-",
            "-T",
            "fields",
            "-e",
            "frame.number",
            "-e",
            "ip.dst",
            "-e",
            "arp.opcode",
        ],
        &sample_pcap(),
    );
    assert_eq!(rc, Some(0));
    assert_eq!(out, "1\t10.0.0.2\t\n2\t10.0.0.2\t\n");
}

#[test]
fn frame_number_digit_separator_respects_compat() {
    let args = ["-r", "-", "-Tfields", "-eframe.number", "-Eseparator=1"];
    let cap = sample_pcap();
    assert_eq!(run_as("4.2", &args, &cap).1, "1\n2\n");
    assert_eq!(run_as("4.6", &args, &cap).1, "\\1\n2\n");
}

#[test]
fn separators_quotes_header_count() {
    let args = [
        "-r",
        "-",
        "-Tfields",
        "-eframe.number",
        "-eudp.dstport",
        "-Eheader=y",
        "-Eseparator=,",
        "-Equote=d",
        "-c1",
        "-n",
        "-q",
    ];
    let (rc, out, _) = run(&args, &sample_pcap());
    assert_eq!(rc, Some(0));
    assert_eq!(out, "frame.number,udp.dstport\n\"1\",\"53\"\n");
}

#[test]
fn bom_and_repeated_field() {
    let (_, out, _) = run(
        &[
            "-r", "-", "-T", "fields", "-e", "ip.ttl", "-e", "ip.ttl", "-E", "bom=y",
        ],
        &sample_pcap(),
    );
    // tshark 4.2.2 fills only the last of a repeated -e.
    assert_eq!(out, "\u{feff}\t64\n\t64\n");
}

#[test]
fn exit_codes() {
    let cap = sample_pcap();
    assert_eq!(
        run(&["-r", "/nonexistent", "-T", "fields", "-e", "ip.src"], b"").0,
        Some(3)
    );
    assert_eq!(
        run(
            &["-r", "-", "-T", "fields", "-e", "ip.src"],
            b"not a capture"
        )
        .0,
        Some(3)
    );
    // Cut in the middle of the second record: the first frame is still printed, exit code 2.
    let cut = &cap[..cap.len() - 5];
    let (rc, out, _) = run(&["-r", "-", "-T", "fields", "-e", "frame.number"], cut);
    assert_eq!((rc, out.as_str()), (Some(2), "1\n"));
    // ... but -c 1 never reaches the damage.
    assert_eq!(
        run(
            &["-r", "-", "-T", "fields", "-e", "frame.number", "-c", "1"],
            cut
        )
        .0,
        Some(0)
    );
    assert_eq!(
        run(
            &["-T", "fields", "-e", "ip.src", "-c", "0", "-r", "-"],
            &cap
        )
        .0,
        Some(1)
    );
    assert_eq!(run(&["-r", "-", "-T", "json"], &cap).0, Some(2));
    assert_eq!(run(&["--version"], b"").0, Some(0));
}

/// Garbage in every argument position: never a panic (Rust panics exit with 101), never a hang.
#[test]
fn garbage_arguments_do_not_panic() {
    let cap = sample_pcap();
    let atoms = [
        "",
        "-",
        "--",
        "---",
        "-r",
        "-T",
        "-e",
        "-E",
        "-c",
        "-o",
        "-nq",
        "-c0",
        "-c-1",
        "-c99999999999",
        "fields",
        "json",
        "frame.number",
        "ip.src#",
        "é",
        "\u{1f980}",
        "header=",
        "=",
        "==y",
        "separator=/",
        "separator=é",
        "aggregator=\u{1f980}",
        "quote=",
        "occurrence=zz",
        "bom=y",
        "-Efoo",
        "-E\u{0}",
        "\u{7f}",
        "-\u{e9}",
        "-ñq",
        "-T\u{1f980}",
        "-r-",
        "-r\u{1f980}",
        "table",
        "-o",
        "ip.defragment:TRUE",
        "-ofoo",
        "%s%n",
        "../../..",
        "-h",
        "-v",
        "--help",
        "--=",
    ];
    // Deterministic pseudo-random combinations (xorshift), 1 to 6 arguments each.
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..400 {
        let n = 1 + usize::try_from(next() % 6).unwrap();
        let args: Vec<&str> = (0..n)
            .map(|_| atoms[usize::try_from(next()).unwrap() % atoms.len()])
            .collect();
        // Skip candidates with NUL: they cannot be passed to a process at all.
        if args.iter().any(|a| a.contains('\0')) {
            continue;
        }
        let (rc, _, _) = run(&args, &cap);
        assert!(matches!(rc, Some(c) if c != 101), "{args:?} -> {rc:?}");
    }
}

#[test]
fn tshark_46_differs_in_exit_code_escaping_and_field_names() {
    let cap = sample_pcap();
    // A capture cut inside a record: 2 on 4.2, 14 on 4.6; the first frame is printed either way.
    let cut = &cap[..cap.len() - 5];
    let args = ["-r", "-", "-T", "fields", "-e", "frame.number"];
    assert_eq!(run_as("4.2", &args, cut).0, Some(2));
    assert_eq!(
        run_as("4.6", &args, cut),
        (Some(14), "1\n".into(), run_as("4.6", &args, cut).2)
    );
    // 4.6 accepts blanks around a field name, an empty name, and `name#N`; 4.2 rejects them.
    for field in ["ip.ttl ", "ip.ttl#1", ""] {
        let args = ["-r", "-", "-T", "fields", "-e", field];
        assert_eq!(run_as("4.2", &args, &cap).0, Some(1), "4.2 {field:?}");
        assert_eq!(run_as("4.6", &args, &cap).0, Some(0), "4.6 {field:?}");
    }
    let (_, out, _) = run_as(
        "4.6",
        &[
            "-r", "-", "-T", "fields", "-e", "ip.ttl#1", "-e", "ip.ttl#2",
        ],
        &cap,
    );
    assert_eq!(out, "64\t\n64\t\n");
    assert_eq!(
        run_as("4.6", &["-r", "-", "-T", "fields", "-e", "#1"], &cap).0,
        Some(1)
    );
    assert_eq!(
        run_as("4.6", &["-r", "-", "-T", "fields", "-e", "ip.ttl#x"], &cap).0,
        Some(1)
    );
}

#[test]
fn tshark_44_has_the_46_field_names_and_the_42_exit_code() {
    let cap = sample_pcap();
    // Field names: as 4.6 (tshark 4.4.19 accepts blanks, an empty name and `name#N`).
    for field in ["ip.ttl ", "ip.ttl#1", ""] {
        let args = ["-r", "-", "-T", "fields", "-e", field];
        assert_eq!(run_as("4.4.19", &args, &cap).0, Some(0), "4.4 {field:?}");
    }
    let args = ["-r", "-", "-T", "fields", "-e", "ip.ttl#x"];
    assert_eq!(run_as("4.4.19", &args, &cap).0, Some(1));
    let (_, out, _) = run_as(
        "4.4.19",
        &[
            "-r", "-", "-T", "fields", "-e", "ip.ttl#1", "-e", "ip.ttl#2",
        ],
        &cap,
    );
    assert_eq!(out, "64\t\n64\t\n");
    // A capture cut inside a record: exit code 2 as on 4.2 (14 only from 4.6), first frame printed.
    let cut = &cap[..cap.len() - 5];
    let args = ["-r", "-", "-T", "fields", "-e", "frame.number"];
    let (rc, out, _) = run_as("4.4.19", &args, cut);
    assert_eq!((rc, out.as_str()), (Some(2), "1\n"));
}

/// `http.request` and `http.response` (#757): values and frames as tshark 4.2.2 prints them.
#[test]
fn http_message_kinds() {
    let cap = include_bytes!("../../../web/examples/httppipe.pcap");
    let frames = |expr: &str| {
        let args = ["-r-", "-Y", expr, "-Tfields", "-eframe.number"];
        let (rc, out, err) = run_as("4.2.2", &args, cap);
        assert_eq!(rc, Some(0), "{expr}: {err}");
        out.replace('\n', " ")
    };
    for expr in ["http.request", "http.request == 1", "http.request == True"] {
        assert_eq!(frames(expr), "4 13 20 ", "{expr}");
    }
    assert_eq!(frames("http.request == 0"), "");
    assert_eq!(frames("http.response"), "6 8 11 16 21 ");
    assert_eq!(frames("http.request && http.response"), "");
    assert_eq!(frames("!http.request && http"), frames("http.response"));

    let kinds = [
        "-r-",
        "-Y",
        "frame.number in {4, 6}",
        "-ehttp.request",
        "-ehttp.response",
    ];
    let shown = |version: &str, more: &[&str]| run_as(version, &[&kinds, more].concat(), cap).1;
    assert_eq!(shown("4.2.2", &["-Tfields"]), "True,True,True\t\n\tTrue\n");
    assert_eq!(shown("4.0.17", &["-Tfields"]), "1,1,1\t\n\t1\n");
    assert_eq!(
        shown("4.2.2", &["-Tfields", "-Eoccurrence=l"]),
        "True\t\n\tTrue\n"
    );
    let json = shown("4.2.2", &["-Tjson"]).replace(char::is_whitespace, "");
    assert!(json.contains(r#""http.request":["True","True","True"]"#));
    assert!(json.contains(r#""http.response":["True"]"#));
    let ek = shown("4.2.2", &["-Tek"]);
    assert!(ek.contains(r#""http_request":["True","True","True"]"#));
    assert!(shown("4.2.2", &["-Tpdml"]).contains(r#"<field name="http.response" value="True"/>"#));
}

#[test]
fn selected_json_and_bulk_records() {
    let cap = sample_pcap();
    let args = [
        "-r-",
        "-Tjson",
        "-eframe.number",
        "-eip.src",
        "-eframe.number",
        "-ehttp.host",
        "--no-duplicate-keys",
        "-Y",
        "frame.number == 2",
    ];
    let (status, text, _) = run_as("4.6", &args, &cap);
    assert_eq!(status, Some(0));
    assert_eq!(
        text,
        r#"[
  {
    "_index": "packets-1970-01-01",
    "_score": null,
    "_source": {
      "layers": {
        "ip.src": [
          "10.0.0.1"
        ],
        "frame.number": [
          "2"
        ]
      }
    }
  }
]
"#
    );
    assert_eq!(
        run(&["-r-", "-Tjson", "-eip.src", "-Y", "tcp"], &cap).1,
        "[]\n"
    );
    assert_eq!(
        run(&["-r-", "-Tek", "-eip.src", "-c1"], &cap).1,
        r#"{"index":{"_index":"packets-1970-01-01","_type":"doc"}}
{"timestamp":"1000","layers":{"ip_src":["10.0.0.1"]}}
"#
    );
    assert_eq!(run(&["-r-", "-Tek", "-enosuch"], &cap).0, Some(1));
}

#[test]
fn json_index_offset_crosses_midnight_without_shifting_timestamps() {
    let cap = sample_pcap();
    let tokyo = include_bytes!("../../../corpus/synthetic/tcp_http.pcap");
    for fmt in ["-Tjson", "-Tek"] {
        let args = ["-r-", fmt, "-eframe.time_epoch", "-c1"];
        for (input, offset, utc, shifted) in [
            (cap.as_slice(), "-03:30", "1970-01-01", "1969-12-31"),
            (tokyo.as_slice(), "+09:00", "2023-11-14", "2023-11-15"),
        ] {
            let (status, base, _) = run(&args, input);
            assert_eq!(status, Some(0));
            assert!(base.contains(utc));
            let mut local = args.to_vec();
            local.extend(["--index-offset", offset]);
            let (status, text, _) = run(&local, input);
            assert_eq!(status, Some(0));
            assert_eq!(text, base.replace(utc, shifted));
        }
    }
    for invalid in ["+24:00", "-00:60", "09:00", "+a0:00", "+9:00", "🦀"] {
        assert_eq!(
            run(
                &["-r-", "-Tek", "-eip.src", "--index-offset", invalid],
                &cap
            )
            .0,
            Some(1)
        );
    }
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
fn shell_completion() {
    let (code, out, err) = run(&["--completions", "unknown"], &[]);
    assert_eq!(code, Some(2));
    assert!(out.is_empty() && err.contains("bash"));
    for shell in ["bash", "fish", "zsh"] {
        let (code, script, err) = run(&["--completions", shell], &[]);
        assert_eq!(code, Some(0), "{err}");
        assert!(script.contains("oxishark --list-fields"));
    }
    let (code, names, _) = run(&["--list-fields"], &[]);
    assert_eq!(code, Some(0));
    let mut web = Vec::new();
    oxishark_filter::registry::completions(|name, _, _| web.push(name));
    assert_eq!(names.lines().collect::<Vec<_>>(), web);
    let (_, cli, _) = run(&["--list-fields", "--cli"], &[]);
    let mut expected = web.clone();
    expected.extend(oxishark_filter::registry::CAPTURE_TIMES);
    expected.extend(oxishark_core::capture::RecordInfo::PACKET_COLUMNS);
    assert_eq!(cli.lines().collect::<Vec<_>>(), expected);
    for name in web {
        assert!(oxishark_filter::Filter::parse(name).is_ok(), "{name}");
    }
    let (_, all, _) = run(&["--list-output-fields"], &[]);
    let mut args = vec!["-r", "-", "-Tfields"];
    let mut filter_only = Vec::new();
    for name in cli.lines() {
        assert!(
            oxishark_filter::Filter::parse_with_record(name, oxishark_core::Compat::default())
                .is_ok(),
            "{name}"
        );
        if all.lines().any(|s| s == name) {
            args.extend(["-e", name]);
        } else {
            filter_only.push(name);
        }
    }
    // A DCCP protocol label needs relative sequence numbers. The exception protocols are filter
    // tests only.
    assert_eq!(
        filter_only,
        [
            "dccp",
            "mpls",
            "dhcp",
            "dhcpv6",
            "_ws.malformed",
            "_ws.short",
            "_ws.unreassembled"
        ]
    );
    let (code, _, err) = run(&args, &sample_pcap());
    assert_eq!(code, Some(0), "{err}");
    let (_, output, _) = run(&["--list-output-fields", "tcp."], &[]);
    assert!(output.lines().any(|name| name == "tcp.srcport"));
    assert!(output.lines().any(|name| name == "tcp.port"));
    assert!(output.lines().all(|name| {
        name.starts_with("tcp.")
            && (oxishark_core::table::is_supported_field(name)
                || oxishark_filter::registry::lookup(name)
                    .is_some_and(oxishark_filter::registry::FieldDef::is_header_flag))
    }));
}

/// `tools/oracle/reports.py` compares the types of the glossary with tshark. The fields without a
/// value in it are those that the filters refuse in a comparison (#1108).
#[test]
fn filters_and_glossary_agree_on_the_fields_without_a_value() {
    use oxishark_filter::registry::{FieldDef, fields, lookup};
    let (_, glossary, _) = run(&["-G", "fields"], &[]);
    let types: std::collections::HashMap<&str, &str> = glossary
        .lines()
        .filter_map(|row| {
            let cells: Vec<_> = row.split('\t').collect();
            (cells[0] == "F").then(|| (cells[2], cells[3]))
        })
        .collect();
    let mut refused = 0;
    for def in fields() {
        let Some(&ty) = types.get(def.name) else {
            continue;
        };
        // Bytes from 4.6 on, and no value before.
        let none = ty == "FT_NONE" || def.name == "tls.handshake.verify_data";
        assert_eq!(def.has_no_value(), none, "{} {ty}", def.name);
        refused += usize::from(none);
    }
    assert!(refused > 100, "{refused}");
    assert!(lookup("icmp.no_resp").is_some_and(FieldDef::has_no_value));
}

#[cfg(unix)]
const BASH_PROBE: &str = r#"
            eval "$(oxishark --completions bash)" || exit 1
            COMP_WORDS=(oxishark --compress gz); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == gzip ]] || exit 1
            COMP_WORDS=(oxishark --log-level deb); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == debug ]] || exit 1
            COMP_WORDS=(oxishark -d udp.port == 60000 : 5,n); COMP_CWORD=6
            _oxishark && [[ ${COMPREPLY[*]} == 5,ntp ]] || exit 1
            COMP_WORDS=(oxishark -d udp.port == 53,dn); COMP_CWORD=4
            _oxishark && [[ ${COMPREPLY[*]} == 53,dns ]] || exit 1
            COMP_WORDS=(oxishark -d udp.port==53-123,n); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == udp.port==53-123,ntp ]] || exit 1
            COMP_WORDS=(oxishark --disable-heuristic dn)
            _oxishark && [[ ${COMPREPLY[*]} == dns_udp ]] || exit 1
            COMP_WORDS=(oxishark --disable-protocol md)
            _oxishark && [[ ${COMPREPLY[*]} == mdns ]] || exit 1
            COMP_WORDS=(oxishark --disable-protocol ss)
            _oxishark && [[ ${COMPREPLY[*]} == ssdp ]] || exit 1
            COMP_WORDS=(oxishark -d udp.port==42000,dh)
            _oxishark && [[ ${COMPREPLY[*]} == udp.port==42000,dhcp ]] || exit 1
            for protocol in mdns llmnr ssdp vxlan; do
                COMP_WORDS=(oxishark -d udp.port==42000,"${protocol:0:1}")
                _oxishark && [[ ${COMPREPLY[*]} == udp.port==42000,"$protocol" ]] || exit 1
            done
            COMP_WORDS=(oxishark -d udp.port==65535:2,n)
            _oxishark && [[ ${#COMPREPLY[@]} == 0 ]] || exit 1
            COMP_WORDS=(oxishark -G fields,frame.nu); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == fields,frame.number ]] || exit 1
            COMP_WORDS=(oxishark -Y frame.time_delta_d); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == frame.time_delta_displayed ]] || exit 1
            COMP_WORDS=(oxishark -o ip.defragment : F); COMP_CWORD=4
            _oxishark && [[ ${COMPREPLY[*]} == FALSE ]] || exit 1
            COMP_WORDS=(oxishark -o ip.defragment :); COMP_CWORD=3
            _oxishark && [[ ${COMPREPLY[*]} == "TRUE FALSE" ]] || exit 1
            COMP_WORDS=(oxishark -o ipv6.defragment:F); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == ipv6.defragment:FALSE ]] || exit 1
            COMP_WORDS=(oxishark -o ip.defragment:F); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == ip.defragment:FALSE ]] || exit 1
            COMP_WORDS=(oxishark -u h); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == hms ]] || exit 1
            COMP_WORDS=(oxishark summ); COMP_CWORD=1
            _oxishark && [[ ${COMPREPLY[*]} == summary ]] || exit 1
            COMP_WORDS=(oxishark -z icmpv6); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == icmpv6,srt ]] || exit 1
            COMP_WORDS=(oxishark -z plen); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == plen,tree ]] || exit 1
            COMP_WORDS=(oxishark -z io,p)
            _oxishark && [[ ${COMPREPLY[*]} == io,phs ]] || exit 1
            COMP_WORDS=(oxishark -z follow,udp,)
            _oxishark && [[ ${COMPREPLY[*]} == "follow,udp,raw,0 follow,udp,ascii,0 follow,udp,hex,0 follow,udp,yaml,0" ]] || exit 1
            COMP_WORDS=(oxishark -z follow,tcp,)
            _oxishark && [[ ${COMPREPLY[*]} == "follow,tcp,raw,0 follow,tcp,ascii,0 follow,tcp,hex,0 follow,tcp,yaml,0" ]] || exit 1
            COMP_WORDS=(oxishark -z endpoints,eth)
            _oxishark && [[ ${COMPREPLY[*]} == endpoints,eth ]] || exit 1
            COMP_WORDS=(oxishark -E header =); COMP_CWORD=3
            _oxishark && [[ ${COMPREPLY[*]} == "y n" ]] || exit 1
            COMP_WORDS=(oxishark -E quote = s); COMP_CWORD=4
            _oxishark && [[ ${COMPREPLY[*]} == s ]] || exit 1
            COMP_WORDS=(oxishark -E occurrence=); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == "occurrence=f occurrence=l occurrence=a" ]] || exit 1
            COMP_WORDS=(oxishark -a d); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[*]} == duration: ]] || exit 1
            COMP_WORDS=(oxishark -b in)
            _oxishark && [[ ${COMPREPLY[*]} == interval: ]] || exit 1
            # Names of interfaces are never run, and are quoted on the command line.
            oxishark() { printf '%s\n' '1. $(echo run>&2)' '2. `echo run>&2`' '3. eth0' '4. et*' '5. lo (Loopback)'; }
            COMP_WORDS=(oxishark -i ''); COMP_CWORD=2
            [[ -z $(_oxishark 2>&1) ]] || exit 1
            _oxishark && [[ ${#COMPREPLY[@]} == 5 && ${COMPREPLY[4]} == lo ]] || exit 1
            eval "names=(${COMPREPLY[*]})"
            [[ ${names[0]} == '$(echo run>&2)' && ${names[1]} == '`echo run>&2`' ]] || exit 1
            COMP_WORDS=(oxishark -i et)
            _oxishark && [[ ${COMPREPLY[*]} == 'eth0 et\*' ]] || exit 1
            unset -f oxishark
            COMP_WORDS=(oxishark -T fie); COMP_CWORD=2
            _oxishark && [[ ${COMPREPLY[0]} == fields ]] || exit 1
            COMP_WORDS=(oxishark -G fty)
            _oxishark && [[ ${COMPREPLY[0]} == ftypes ]] || exit 1
            COMP_WORDS=(oxishark -e fram)
            _oxishark && [[ " ${COMPREPLY[*]} " == *" frame "* ]] || exit 1
            COMP_WORDS=(oxishark -e dns.flags.rc)
            _oxishark && [[ ${COMPREPLY[*]} == dns.flags.rcode ]] || exit 1
            COMP_WORDS=(oxishark -e tcp.srcp)
            _oxishark && [[ ${COMPREPLY[0]} == tcp.srcport ]] || exit 1
            COMP_WORDS=(oxishark -Y "ip.src == 1.2.3.4 and tc")
            _oxishark && [[ ${COMPREPLY[0]} == "ip.src == 1.2.3.4 and tcp" ]]
        "#;

// Cargo runs these probes in CI as well. Local machines need only their own shells.
#[cfg(unix)]
#[test]
fn load_completion_scripts() {
    for (shell, flags, probe) in [
        ("bash", &["--norc", "-c"][..], BASH_PROBE),
        (
            "zsh",
            &["-fc"][..],
            r#"
            autoload -Uz compinit; compinit -D && source <(oxishark --completions zsh) || exit 1
            # Record what the function hands to the Zsh completion system.
            compadd() { print -rl -- "$@"; }
            words=(oxishark --enable-protocol md); CURRENT=3
            _oxishark | grep -qx mdns || exit 1
            words=(oxishark --enable-protocol ss); CURRENT=3
            _oxishark | grep -qx ssdp || exit 1
            words=(oxishark --compress lz); CURRENT=3
            _oxishark | grep -qx lz4 || exit 1
            words=(oxishark --log-level deb); CURRENT=3
            _oxishark | grep -qx debug || exit 1
            words=(oxishark -a d); CURRENT=3
            _oxishark | grep -qx duration: || exit 1
            words=(oxishark -G he); CURRENT=3
            _oxishark | grep -qx help || exit 1
            words=(oxishark -z conv); CURRENT=3
            _oxishark | grep -qx conv,eth || exit 1
            _oxishark | grep -qx io,phs || exit 1
            _oxishark | grep -qx icmpv6,srt || exit 1
            _oxishark | grep -qx follow,udp,hex,0 || exit 1
            compadd() { print -rl -- "$names[@]"; }
            # Names of interfaces are never run; compadd quotes them for the command line.
            oxishark() { print -r -- '1. $(echo run>&2)'; }
            words=(oxishark -i ''); CURRENT=3; PREFIX=
            _oxishark | grep -qF '$(echo run' || exit 1
            unfunction oxishark
            words=(oxishark -o ip.defragment:F); CURRENT=3; PREFIX=$words[3]
            _oxishark | grep -qx ip.defragment:FALSE || exit 1
            words=(oxishark -e dns.flags.rc); CURRENT=3; PREFIX=$words[3]
            _oxishark | grep -qx dns.flags.rcode || exit 1
            words=(oxishark -e fram); CURRENT=3; PREFIX=$words[3]
            _oxishark | grep -qx frame || exit 1
            words=(oxishark -d udp.port==53:2,n); CURRENT=3; PREFIX=$words[3]
            _oxishark | grep -qx udp.port==53:2,ntp || exit 1
            compset() { :; }
            words=(oxishark -G fields,frame.nu); CURRENT=3; PREFIX=$words[3]
            _oxishark | grep -qx frame.number || exit 1
            compadd() { print -rl -- "$@"; }
            words=(oxishark sum); CURRENT=2
            _oxishark | grep -qx summary
            "#,
        ),
        (
            "fish",
            &["--no-config", "-c"][..],
            r"
            oxishark --completions fish | source
            complete -C 'oxishark summary Cargo.tom' | grep -q '^Cargo.toml'; or exit 1
            complete -C 'oxishark --disable-protocol ss' | grep -qx ssdp; or exit 1
            complete -C 'oxishark --compress no' | grep -qx none; or exit 1
            complete -C 'oxishark --log-level deb' | grep -qx debug; or exit 1
            complete -C 'oxishark -a dur' | grep -qx duration:; or exit 1
            complete -C 'oxishark --disable-protocol md' | grep -qx mdns; or exit 1
            complete -C 'oxishark summ' | grep -q '^summary'; or exit 1
            complete -C 'oxishark -z io,p' | grep -qx io,phs; or exit 1
            complete -C 'oxishark -z follow,udp,y' | grep -qx follow,udp,yaml,0; or exit 1
            complete -C 'oxishark -z icmpv6' | grep -qx 'icmpv6,srt'; or exit 1
            complete -C 'oxishark -z io,stat,' | grep -q '^io,stat,0'; or exit 1
            complete -C 'oxishark -d udp.port==53:2,n' | grep -qx 'udp.port==53:2,ntp'; or exit 1
            complete -C 'oxishark -G hel' | grep -qx help; or exit 1
            complete -C 'oxishark -G fields,frame.nu' | grep -q '^fields,frame.number'; or exit 1
            complete -C 'oxishark -o ip.defragment:F' | grep -qx ip.defragment:FALSE; or exit 1
            complete -C 'oxishark -T jsonr' | grep -q '^jsonraw'; or exit 1
            complete -C 'oxishark -e fram' | grep -qx frame; or exit 1
            complete -C 'oxishark -e dns.flags.rc' | grep -qx dns.flags.rcode; or exit 1
            complete -C 'oxishark -e tcp.srcp' | grep -q '^tcp.srcport'; or exit 1
            # Names of interfaces are never run; fish quotes them for the command line.
            function oxishark; echo '1. $(echo run>&2)'; end
            complete -C 'oxishark -i ' | grep -qF 'echo'
        ",
        ),
    ] {
        check_shell(shell, flags, probe);
    }
}

#[cfg(unix)]
fn check_shell(shell: &str, flags: &[&str], probe: &str) {
    let bin = std::path::Path::new(env!("CARGO_BIN_EXE_oxishark"))
        .parent()
        .unwrap();
    let status = Command::new(shell)
        .env("OXISHARK_COMPAT", "4.6")
        .env(
            "PATH",
            format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
        )
        .args(flags)
        .arg(probe)
        .status();
    match status {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        other => assert!(other.unwrap().success(), "{shell}"),
    }
}

#[test]
fn repeated_layer_selectors_keep_the_last_position_across_frames() {
    let (code, out, err) = run_as(
        "4.6",
        &[
            "-r",
            "-",
            "-T",
            "fields",
            "-e",
            "ip.ttl#1",
            "-e",
            "frame.number",
            "-e",
            "ip.ttl#2",
            "-e",
            "ip.ttl#1",
        ],
        &sample_pcap(),
    );
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(out, "\t1\t\t64\n\t2\t\t64\n");
}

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
fn line_buffered_output_arrives_before_stdin_closes() {
    use std::io::{BufRead, BufReader};
    use std::sync::mpsc;
    use std::time::Duration;

    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .args(["-nlQ", "-r", "-", "-T", "fields", "-e", "frame.number"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let output = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(output).lines() {
            tx.send(line.unwrap()).unwrap();
        }
    });
    input.write_all(&sample_pcap()).unwrap();
    let lines = [1, 2].map(|_| rx.recv_timeout(Duration::from_secs(5)));
    drop(input);
    assert!(child.wait().unwrap().success());
    reader.join().unwrap();
    assert_eq!(lines, [Ok("1".to_owned()), Ok("2".to_owned())]);
}

/// Sends the capture to a child that keeps stdin open, and waits for `expected` frame numbers to
/// arrive on stdout before closing it. The bound is generous: it is only there to end a hang.
fn live_frames(flags: &[&str], pcap: &[u8], expected: usize) -> Vec<String> {
    use std::io::{BufRead, BufReader};
    use std::sync::mpsc;
    use std::time::Duration;

    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .args(["-nQ", "-r", "-", "-T", "fields", "-e", "frame.number"])
        .args(flags)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let output = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(output).lines() {
            if tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    input.write_all(pcap).unwrap();
    input.flush().unwrap();
    let lines: Vec<String> = (0..expected)
        .filter_map(|_| rx.recv_timeout(Duration::from_secs(10)).ok())
        .collect();
    drop(input);
    let status = child.wait().unwrap();
    reader.join().unwrap();
    assert!(status.success());
    lines
}

#[test]
fn a_lone_packet_is_flushed_after_the_interval() {
    // Only the capture header and the first packet: the input then goes quiet.
    let pcap = sample_pcap();
    let first = &pcap[..24 + 16 + 42];
    for flags in [
        &["--flush-interval", "0.05"][..],
        &["--flush-interval=50ms"],
        &[],
    ] {
        assert_eq!(live_frames(flags, first, 1), ["1"], "{flags:?}");
    }
}

#[test]
fn flush_lines_writes_out_a_full_window_while_the_input_stays_open() {
    // The interval is an hour: only the line count can flush the first two packets.
    let flags = ["--flush-lines", "2", "--flush-interval", "3600"];
    assert_eq!(live_frames(&flags, &sample_pcap(), 2), ["1", "2"]);
}

#[test]
fn flush_options_reject_bad_values() {
    for args in [
        &["--flush-lines", "0"][..],
        &["--flush-lines=x"],
        &["--flush-lines"],
        &["--flush-interval", "0"],
        &["--flush-interval=-1"],
        &["--flush-interval", "fast"],
        &["--flush-interval"],
    ] {
        let mut all = vec!["-r", "-"];
        all.extend(args);
        let (code, out, err) = run(&all, &sample_pcap());
        assert_eq!(code, Some(1), "{args:?}: {err}");
        assert_eq!(out, "");
        assert!(err.contains("flush-"), "{args:?}: {err}");
    }
}

/// A child reading stdin that stays open, with its stderr lines delivered on a channel.
fn live_child(flags: &[&str]) -> (std::process::Child, std::sync::mpsc::Receiver<String>) {
    use std::io::{BufRead, BufReader};
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .args(["-n", "-r", "-", "-T", "fields", "-e", "frame.number", "-l"])
        .args(flags)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let errors = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(errors).lines() {
            if tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    (child, rx)
}

#[cfg(unix)]
#[test]
fn sigusr1_prints_a_snapshot_and_the_run_continues() {
    use std::time::Duration;
    let (mut child, errors) = live_child(&[]);
    let mut input = child.stdin.take().unwrap();
    input.write_all(&sample_pcap()).unwrap();
    input.flush().unwrap();
    // The snapshot handler is installed before the first frame is printed: wait for the frames,
    // as a SIGUSR1 sent earlier would kill the process.
    let mut frames = std::io::BufReader::new(child.stdout.take().unwrap());
    for _ in 0..2 {
        let mut line = String::new();
        std::io::BufRead::read_line(&mut frames, &mut line).unwrap();
        assert_ne!(line, "");
    }
    // Signal repeatedly until both frames are counted: the child may not have read them yet.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let line = loop {
        assert!(
            std::time::Instant::now() < deadline,
            "no snapshot with both frames"
        );
        let status = Command::new("kill")
            .args(["-USR1", &child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        let Ok(line) = errors.recv_timeout(Duration::from_secs(2)) else {
            continue;
        };
        if line.contains("2 frames read (84 bytes), 2 shown") {
            break line;
        }
    };
    assert!(line.starts_with("oxishark: statistics:"), "{line}");
    // Still running: closing the input ends it normally.
    assert!(child.try_wait().unwrap().is_none());
    drop(input);
    assert!(child.wait().unwrap().success());
}

#[test]
fn stats_file_gets_a_final_json_line() {
    let path = std::env::temp_dir().join(format!("oxishark-stats-final-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let file = path.to_str().unwrap();
    for _ in 0..2 {
        let (code, out, err) = run(&["-nQ", "-r", "-", "--stats-file", file], &sample_pcap());
        assert_eq!(code, Some(0), "{err}");
        assert_eq!((out.as_str(), err.as_str()), ("", ""));
    }
    let text = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    // The file is appended to: one final record per run.
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    for line in lines {
        assert!(line.starts_with("{\"time\":"), "{line}");
        assert!(line.contains("\"reason\":\"final\""), "{line}");
        assert!(
            line.contains("\"frames_read\":2,\"bytes_read\":84,"),
            "{line}"
        );
    }
}

#[test]
fn stats_interval_writes_snapshots_while_the_input_stays_open() {
    use std::time::Duration;
    let path = std::env::temp_dir().join(format!("oxishark-stats-tick-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let (mut child, errors) = live_child(&[
        "--stats-interval",
        "0.05",
        "--stats-file",
        path.to_str().unwrap(),
    ]);
    let mut input = child.stdin.take().unwrap();
    input.write_all(&sample_pcap()).unwrap();
    input.flush().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        if text
            .lines()
            .any(|l| l.contains("\"reason\":\"interval\"") && l.contains("\"frames_read\":2,"))
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no interval snapshot: {text}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(input);
    assert!(child.wait().unwrap().success());
    // With a file, nothing goes to stderr.
    assert!(errors.try_recv().is_err());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn stats_options_reject_bad_values() {
    for args in [
        &["--stats-interval", "0"][..],
        &["--stats-interval=soon"],
        &["--stats-interval"],
        &["--stats-file="],
        &["--stats-file"],
    ] {
        let mut all = vec!["-r", "-"];
        all.extend(args);
        let (code, out, err) = run(&all, &sample_pcap());
        assert_eq!(code, Some(1), "{args:?}: {err}");
        assert_eq!(out, "");
        assert!(err.contains("stats-"), "{args:?}: {err}");
    }
}

#[test]
fn raw_frame_json_rejects_unknown_spans_and_full_trees() {
    let pcap = sample_pcap();
    for args in [
        &["-r", "-", "-T", "jsonraw"][..],
        &["-r", "-", "-T", "jsonraw", "-j", "ip"],
    ] {
        let (code, out, err) = run(args, &pcap);
        assert_eq!(code, Some(2));
        assert_eq!(out, "");
        assert_ne!(err, "");
    }
    let args = ["-r", "-", "-Tjsonraw", "-j", "frame"];
    let (code, out, err) = run(&args, &pcap);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(out.matches("\"udp_raw\"").count(), 2);
    assert!(!out.contains("\"data_raw\""));
    // A UDP length exceeding the enclosing IP payload is still unsupported.
    let mut bad = pcap;
    bad[24 + 16 + 14 + 20 + 5] = 9;
    let (code, out, err) = run(&args, &bad);
    assert_eq!(code, Some(2));
    assert_eq!(out, "");
    assert!(err.contains("unsupported raw layer layout"));
}

#[test]
fn raw_frame_json_rejects_short_link_headers() {
    for (link, size) in [
        (0u32, 4u32),
        (108, 4),
        (9, 4),
        (113, 16),
        (276, 20),
        (101, 1),
        (228, 1),
        (229, 1),
    ] {
        let mut cap = sample_pcap();
        cap.truncate(20);
        cap.extend(link.to_le_bytes());
        cap.extend([0; 8]);
        cap.extend((size - 1).to_le_bytes());
        cap.extend((size - 1).to_le_bytes());
        cap.extend(vec![0; usize::try_from(size - 1).unwrap()]);
        let (code, out, err) = run(&["-r", "-", "-Tjsonraw", "-j", "frame"], &cap);
        assert_eq!(code, Some(2), "link {link}: {err}");
        assert_eq!(out, "");
        assert!(
            err.contains("unsupported raw layer layout"),
            "link {link}: {err}"
        );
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
fn dump_selected_frames_with_separator() {
    let (code, out, err) = run(
        &[
            "-r",
            "-",
            "-x",
            "--hexdump",
            "delimit",
            "-S",
            "end",
            "-Y",
            "frame.number == 2",
        ],
        &sample_pcap(),
    );
    assert_eq!(code, Some(0), "{err}");
    assert!(out.starts_with("0000  aa bb cc 00 00 02"));
    assert!(out.ends_with("|.....5....|\nend\n"));
    assert_eq!(out.lines().count(), 4);
}

#[test]
fn filtered_hex_time() {
    for (mode, expected) in [
        ("d", "1.000000"),
        ("dd", ""),
        ("r", "1.000000"),
        ("e", "2.000000"),
    ] {
        let args = [
            "-r-",
            "--hexdump",
            "time",
            "-t",
            mode,
            "-Y",
            "frame.number == 2",
        ];
        let (code, out, err) = run_as("4.6.10", &args, &sample_pcap());
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(out.lines().next(), Some(expected));
        assert_eq!(run_as("4.4", &args, &sample_pcap()).0, Some(1));
    }
}

#[test]
fn udp_decode_as_data_keeps_transport_fields() {
    let cap = include_bytes!("../../../corpus/synthetic/dns_basic.pcap");
    let mut args = vec![
        "-r-",
        "-Tfields",
        "-eudp.srcport",
        "-edns.id",
        "-dudp.port==53,data",
    ];
    let (code, out, err) = run(&args, cap);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(out, "53124\t\n53\t\n");
    args.push("-Ydns");
    assert_eq!(run(&args, cap).1, "");
    args.push("-dudp.port==53,dns");
    assert_eq!(run(&args, cap).1, "53124\t0x1234\n53\t0x1234\n");
}

#[test]
fn dhcp_reserved_flags_print_as_hex() {
    let cap = include_bytes!("../../../corpus/synthetic/dhcp_lease.pcap");
    let args = [
        "-r-",
        "-Tfields",
        "-c1",
        "-edhcp.flags",
        "-edhcp.flags.reserved",
    ];
    let (code, out, err) = run(&args, cap);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(out, "0x8000\t0x0000\n");
}

#[test]
fn ieee8021ad_tag_pairs_use_svid_and_cvid() {
    // Observed with tshark 4.2.2 and 4.6.4: two tags in a row are one layer.
    let cap = include_bytes!("data/ieee8021ad_pairs.pcap");
    let args = [
        "-r-",
        "-Tfields",
        "-eframe.number",
        "-eieee8021ad.id",
        "-eieee8021ad.svid",
        "-eieee8021ad.cvid",
        "-eieee8021ad.priority",
    ];
    let (code, out, err) = run(&args, cap);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        out,
        "1\t10\t\t\t5\n2\t\t10\t2957\t5,1\n3\t3\t1\t2\t0,1,1\n4\t\t1,3\t2,4\t0,0,0,0\n5\t3\t\t\t1\n"
    );
    let (_, out, _) = run(
        &[
            "-r-",
            "-Tfields",
            "-eframe.number",
            "-Yieee8021ad.cvid==2957",
        ],
        cap,
    );
    assert_eq!(out, "2\n");
}

#[test]
fn xns_idp_padding_follows_the_idp_length() {
    // Observed with tshark 4.2.2: the IDP length (bytes 2 and 3 of the payload) ends the packet.
    // Frames (IDP length / frame payload): 1: 30/30, 2: 30/60, 3: 30/80 (padding and trailer
    // behind a minimal header), 4: 100/100 (no tail), 5: 200/100 (length beyond the frame),
    // 6: 40/40, 7: 0/20 (length zero, all of it trailer), 8: 30/50 (padding only),
    // 9: 2/62 (length inside the header, the tail is not zero so it is all trailer).
    let cap = include_bytes!("data/xns_idp_padding.pcap");
    let args = [
        "-r-",
        "-Tfields",
        "-eframe.number",
        "-eeth.padding",
        "-eeth.trailer",
        "-eeth.fcs",
    ];
    let (code, out, err) = run(&args, cap);
    assert_eq!(code, Some(0), "{err}");
    // Per frame: bytes of padding and trailer, and the FCS.
    let sizes: Vec<String> = out
        .lines()
        .map(|line| {
            let c: Vec<&str> = line.split('\t').collect();
            format!("{} {} {} {}", c[0], c[1].len() / 2, c[2].len() / 2, c[3])
        })
        .collect();
    assert_eq!(
        sizes,
        [
            "1 0 0 ",
            "2 16 10 0x00000000",
            "3 16 30 0x00000000",
            "4 0 0 ",
            "5 0 0 ",
            "6 0 0 ",
            "7 0 20 ",
            "8 16 0 0x00000000",
            "9 0 56 0x00000000"
        ]
    );
}

#[test]
fn udp_decode_as_priority() {
    let mut capture = include_bytes!("../../../corpus/loopback/dns_loopback.pcap").to_vec();
    capture
        .get_mut(74..78)
        .expect("UDP ports")
        .copy_from_slice(&[0xee, 0x48, 0xea, 0x60]);
    let args = ["-r-", "-c1", "-Tfields", "-entp.flags", "-Yntp"];
    for rules in [
        ["-dudp.port==61000,dns", "-dudp.port==60000,ntp"],
        ["-dudp.port==60000,ntp", "-dudp.port==61000,dns"],
        ["-dudp.port==60000:1001,dns", "-dudp.port==60000,ntp"],
    ] {
        let mut opts = args.to_vec();
        opts.extend(rules);
        let (code, out, err) = run(&opts, &capture);
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(out, "0xbe\n");
        opts.push("-dudp.port==60000,dns");
        let (code, out, err) = run(&opts, &capture);
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(out, "");
    }
}

#[test]
fn udp_decode_as_dns() {
    let mut capture = include_bytes!("../../../corpus/loopback/dns_loopback.pcap").to_vec();
    // Make the first query compete with the built-in mDNS registration.
    capture
        .get_mut(74..78)
        .expect("UDP ports")
        .copy_from_slice(&[0xea, 0x60, 0x14, 0xe9]);
    let args = ["-r-", "-c1", "-Tfields", "-edns.id", "-Ydns"];
    let (status, out, _) = run(&args, &capture);
    assert_eq!(status, Some(0));
    assert_eq!(out, "");
    let mut opts = args.to_vec();
    opts.extend(["-d", "udp.port==60000,dns"]);
    let (status, out, err) = run(&opts, &capture);
    assert_eq!(status, Some(0), "{err}");
    assert_eq!(out, "0xbeef\n");
    for format in ["-Tjson", "-Tek"] {
        let (status, text, err) = run(
            &[
                "-r-",
                "-c1",
                format,
                "-edns.id",
                "-Ydns",
                "-dudp.port==60000,dns",
            ],
            &capture,
        );
        assert_eq!(status, Some(0), "{err}");
        assert!(text.contains("0xbeef"));
    }
    opts.push("-dudp.port==54,dns");
    assert_eq!(run(&opts, &capture).1, "0xbeef\n");
    for rule in ["-dudp.port==59999-60000,dns", "-dudp.port==59999:2,dns"] {
        let mut multiple = args.to_vec();
        multiple.extend(["-dudp.port==54,dns", rule]);
        assert_eq!(run(&multiple, &capture).1, "0xbeef\n");
    }
    for (arg, code) in [
        ("-dudp.port==54:0,dns", 1),
        ("-dudp.port==65535:2,dns", 1),
        ("-dudp.port==55-54,dns", 1),
        ("-dudp.port==65536,dns", 1),
        ("-dtcp.port==53,dns", 2),
    ] {
        let mut invalid = args.to_vec();
        invalid.push(arg);
        assert_eq!(run(&invalid, &capture).0, Some(code));
    }
}

#[test]
fn io_phs_prints_the_protocol_hierarchy() {
    let pcap = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../corpus/synthetic/dns_basic.pcap"),
    )
    .unwrap();
    let (code, out, _) = run(&["-r", "-", "-q", "-z", "io,phs"], &pcap);
    assert_eq!(code, Some(0));
    assert!(out.contains("Protocol Hierarchy Statistics\nFilter: \n\n"));
    assert!(out.contains(&format!("{:<40} frames:2 bytes:169", "      dns")));
    // 4.6 always shows the `frame` root; 4.2 does not unless a frame field is named.
    let (_, out46, _) = run_as("4.6", &["-r", "-", "-q", "-z", "io,phs"], &pcap);
    assert!(out46.contains(&format!("{:<40} frames:2 bytes:169", "frame")));
    let (_, bad, err) = run(&["-r", "-", "-q", "-z", "io,phs,((("], &pcap);
    assert_eq!(bad, "");
    assert!(err.contains("Couldn't register io,phs tap"));
}

#[test]
fn endpoint_pairs_and_occurrences() {
    let bytes = include_bytes!("../../../corpus/synthetic/dns_basic.pcap");
    let args = [
        "-r-",
        "-c1",
        "-Tfields",
        "-eeth.addr",
        "-eip.addr",
        "-eudp.port",
    ];
    let (status, out, err) = run(&args, bytes);
    assert_eq!(status, Some(0), "{err}");
    assert_eq!(
        out,
        "aa:bb:cc:00:00:02,aa:bb:cc:00:00:01\t10.0.0.5,10.0.0.1\t53124,53\n"
    );
    let mut last = args.to_vec();
    last.push("-Eoccurrence=l");
    assert_eq!(run(&last, bytes).1, "aa:bb:cc:00:00:01\t10.0.0.1\t53\n");
}

#[test]
fn explicit_hosts_label_tables_after_grouping() {
    let pcap = sample_pcap();
    let args = [
        "-qr",
        "-",
        "-z",
        "conv,udp",
        "-z",
        "endpoints,ip",
        "-Nn",
        "-H",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/hosts.txt"),
    ];
    for version in ["4.0", "4.2", "4.4", "4.6"] {
        let (code, out, err) = run_as(version, &args, &pcap);
        assert_eq!(code, Some(0), "{err}");
        let numeric = run_as(version, &[args.as_slice(), &["-n"]].concat(), &pcap).1;
        assert!(numeric.contains("10.0.0.1:1234"));
        let expected = if version == "4.2" {
            numeric
        } else {
            numeric
                .replace("10.0.0.1:1234   ", "source.test:1234")
                .replace("10.0.0.1   ", "source.test")
        };
        assert_eq!(out, expected);
    }
}

#[test]
fn offline_hosts_only_change_selected_host_fields() {
    let pcap = sample_pcap();
    let base = [
        "-r",
        "-",
        "-c1",
        "-Tfields",
        "-eip.host",
        "-eip.src_host",
        "-eip.src",
    ];
    let hosts = [
        "-H",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/hosts.txt"),
    ];
    let args = [base.as_slice(), &hosts, &["-N", "n"]].concat();
    let numeric = "10.0.0.1,10.0.0.2\t10.0.0.1\t10.0.0.1\n";
    for version in ["4.0", "4.4", "4.6"] {
        let (code, out, err) = run_as(version, &args, &pcap);
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(out, "source.test,10.0.0.2\tsource.test\t10.0.0.1\n");
    }
    assert_eq!(run_as("4.2", &args, &pcap).1, numeric);
    assert_eq!(
        run_as("4.6", &[args.as_slice(), &["-n"]].concat(), &pcap).1,
        numeric
    );
    assert_eq!(
        run_as("4.6", &[base.as_slice(), &hosts].concat(), &pcap).1,
        numeric
    );
    assert_eq!(
        run_as("4.6", &[base.as_slice(), &["-N", "n"]].concat(), &pcap).1,
        numeric
    );
    // N without n changes nothing: no external resolver is ever used.
    assert_eq!(
        run_as("4.6", &[base.as_slice(), &["-N", "N"]].concat(), &pcap).1,
        numeric
    );
    for bad in [["-N", "x"], ["-H", "tests/missing-hosts"]] {
        assert_ne!(
            run_as("4.6", &[base.as_slice(), &bad].concat(), &pcap).0,
            Some(0)
        );
    }
}

#[test]
fn follow_udp_endpoints() {
    let data = include_bytes!("../../../corpus/synthetic/dns_basic.pcap");
    let args = [
        "-nqr",
        "-",
        "-z",
        "follow,udp,hex,10.0.0.1:53,10.0.0.5:53124,2",
    ];
    let (code, out, err) = run(&args, data);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("Filter: ((ip.src eq 10.0.0.1 and udp.srcport eq 53)"));
    assert!(out.contains("Node 0: 10.0.0.5:53124\nNode 1: 10.0.0.1:53\n\t00000000"));
    for spec in [
        "follow,udp,raw,10.0.0.1:53,[::1]:53",
        "follow,udp,raw,10.0.0.1:0,10.0.0.5:53124",
        "follow,udp,raw,10.0.0.1:65536,10.0.0.5:53124",
    ] {
        let (code, out, _) = run(&["-nqr", "-", "-z", spec], data);
        assert_eq!(code, Some(1));
        assert_eq!(out, "");
    }
}

#[test]
fn follow_udp_standalone() {
    let data = include_bytes!("../../../corpus/synthetic/dns_basic.pcap");
    let args = ["-nqr", "-", "-z", "follow,udp,raw,0"];
    let (code, out, err) = run(&args, data);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("Node 0: 10.0.0.5:53124\nNode 1: 10.0.0.1:53\n"));
    assert!(out.contains("\n\t"));
    let (_, out, _) = run(&args, &sample_pcap());
    assert!(out.contains("Node 0: :0\nNode 1: :0\n==="));
    let (code, out, err) = run(&["-nqr", "-", "-z", "follow,udp,hex,0"], data);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("\n00000000  "));
    assert!(out.contains("\n\t00000000  "));
    let (code, out, err) = run(&["-nqr", "-", "-z", "follow,udp,yaml,0"], data);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.starts_with("peers:\n  - peer: 0\n    host: 10.0.0.5\n    port: 53124\n"));
    assert!(out.contains("  - packet: 2\n    peer: 1\n    timestamp: 1700000000.009999990\n"));
    assert!(out.contains("    data: !!binary |\n      EjQBAAAB"));
    let (code, out, err) = run(&["-nqr", "-", "-z", "follow,udp,ascii,0,2"], data);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("Node 1: 10.0.0.1:53\n\t"));
    for spec in [
        "follow,udp,raw,-1",
        "follow,udp,ascii,0,2-1",
        "follow,udp,invalid,0",
    ] {
        assert_ne!(run(&["-nqr", "-", "-z", spec], data).0, Some(0));
    }
    assert_ne!(
        run(
            &["-nqr", "-", "-z", "follow,udp,raw,0", "-z", "conv,udp"],
            data
        )
        .0,
        Some(0)
    );
}

/// One IPv4 TCP segment between 10.0.0.1:40000 and 10.0.0.2:80 as a pcap record.
fn tcp_record(client: bool, seq: u32, ack: u32, flags: u8, data: &[u8], usec: u32) -> Vec<u8> {
    let (a, b, pa, pb) = if client {
        (1, 2, 40000u16, 80u16)
    } else {
        (2, 1, 80, 40000)
    };
    let mut frame = vec![0u8; 12];
    frame.extend_from_slice(&[0x08, 0x00, 0x45, 0x00]);
    frame.extend_from_slice(&u16::try_from(40 + data.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, a, 10, 0, 0, b]);
    frame.extend_from_slice(&pa.to_be_bytes());
    frame.extend_from_slice(&pb.to_be_bytes());
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.extend_from_slice(&ack.to_be_bytes());
    frame.extend_from_slice(&[0x50, flags, 0x20, 0, 0, 0, 0, 0]);
    frame.extend_from_slice(data);
    let len = u32::try_from(frame.len()).unwrap();
    let mut record = Vec::new();
    for v in [1, usec, len, len] {
        record.extend_from_slice(&v.to_le_bytes());
    }
    record.extend_from_slice(&frame);
    record
}

/// Segments (from the client, flags, payload) and the expected lines.
type PhsCase<'a> = (&'a [(bool, u8, &'a [u8])], &'a [&'a str]);

/// The lines of `-z io,phs` below `tcp` (tshark 4.2.2): split messages, data that starts no message
/// (#264) and CONNECT tunnels (#304).
#[test]
fn io_phs_of_http_over_several_segments() {
    let get: &[u8] = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n";
    let ok: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
    let tls: &[u8] = b"\x17\x03\x03\x00\x04abcd";
    let cases: [PhsCase<'_>; 5] = [
        (
            &[(true, 0x18, &get[..20]), (true, 0x18, &get[20..])],
            &["http 1", "  tcp.segments 1"],
        ),
        (
            &[(true, 0x18, get), (true, 0x18, b"no message\r\n")],
            &["http 2"],
        ),
        (
            &[(false, 0x18, ok), (false, 0x11, b"")],
            &["tcp.segments 1", "  http 1"],
        ),
        (
            &[
                (true, 0x18, b"CONNECT h:443 HTTP/1.1\r\n\r\n"),
                (false, 0x18, ok),
                (true, 0x18, tls),
            ],
            &["http 3", "  tls 1"],
        ),
        (
            &[
                (true, 0x18, b"CONNECT h:80 HTTP/1.1\r\n\r\n"),
                (false, 0x18, ok),
                (true, 0x18, get),
            ],
            &["http 3", "  data 1"],
        ),
    ];
    for (segments, want) in cases {
        let mut data = sample_pcap();
        data.truncate(24);
        let mut seq = [1u32, 1];
        for &(client, flags, payload) in segments {
            let d = usize::from(!client);
            let usec = u32::try_from(data.len()).unwrap();
            data.extend(tcp_record(client, seq[d], seq[1 - d], flags, payload, usec));
            seq[d] += u32::try_from(payload.len()).unwrap();
        }
        let (code, out, err) = run(&["-r", "-", "-q", "-z", "io,phs"], &data);
        assert_eq!(code, Some(0), "{err}");
        let below: Vec<String> = out
            .lines()
            .filter_map(|l| l.strip_prefix("      "))
            .map(|l| {
                let (name, rest) = l.split_once("frames:").unwrap();
                format!("{} {}", name.trim_end(), rest.split_once(' ').unwrap().0)
            })
            .collect();
        assert_eq!(below, want);
    }
}

/// Segments of the client (sequence number, payload) and the expected lines.
type LoosePhsCase<'a> = (&'a [(u32, &'a [u8])], &'a [&'a str]);

/// The same with reassembly off (tshark 4.2.2, `corpus/tcp_cases`): what leaves the conversation HTTP
/// for data that starts no message.
#[test]
fn io_phs_of_http_without_reassembly() {
    let get: &[u8] = b"GET /a HTTP/1.1\r\n\r\n";
    let late = 1 + u32::try_from(get.len()).unwrap();
    let chunked: &[u8] = b"HTTP/1.1 200 X\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nC";
    let cases: [LoosePhsCase<'_>; 4] = [
        (
            &[(1, get), (late, b"abcdefgh"), (late + 8, b"ijklmnop")],
            &["http 3"],
        ),
        // The request is out of order: nobody reads it.
        (
            &[(late, b"abcdefgh"), (1, get), (late + 8, b"ijklmnop")],
            &[],
        ),
        // The packet is malformed at the last chunk: the byte behind it is no more data.
        (&[(1, chunked)], &["http 1", "  _ws.unreassembled 1"]),
        // Data behind a 1xx response counts.
        (
            &[(1, b"HTTP/1.1 100 X\r\n\r\nabc\r\n")],
            &["http 1", "  http 1"],
        ),
    ];
    for (segments, want) in cases {
        let mut data = sample_pcap();
        data.truncate(24);
        for &(seq, payload) in segments {
            let usec = u32::try_from(data.len()).unwrap();
            data.extend(tcp_record(true, seq, 1, 0x18, payload, usec));
        }
        let args = [
            "-r",
            "-",
            "-o",
            "tcp.desegment_tcp_streams:FALSE",
            "-q",
            "-z",
            "io,phs",
        ];
        let (code, out, err) = run(&args, &data);
        assert_eq!(code, Some(0), "{err}");
        let below: Vec<String> = out
            .lines()
            .filter_map(|l| l.strip_prefix("      "))
            .map(|l| {
                let (name, rest) = l.split_once("frames:").unwrap();
                format!("{} {}", name.trim_end(), rest.split_once(' ').unwrap().0)
            })
            .collect();
        assert_eq!(below, want);
    }
}

/// A handshake, `AAAA`, `CCCC` after a four-byte hole, then a server ACK past the hole: the
/// expected text is tshark 4.2.2's (`tools/oracle/follow_tcp.py`, "hole, ack 12").
fn tcp_hole() -> Vec<u8> {
    let mut data = sample_pcap();
    data.truncate(24);
    for (client, seq, ack, flags, payload) in [
        (true, 1000, 0, 0x02, &b""[..]),
        (false, 5000, 1001, 0x12, b""),
        (true, 1001, 5001, 0x10, b""),
        (true, 1001, 5001, 0x18, b"AAAA"),
        (true, 1009, 5001, 0x18, b"CCCC"),
        (false, 5001, 1013, 0x10, b""),
        (false, 5001, 1013, 0x18, b"back"),
    ] {
        let usec = u32::try_from(data.len()).unwrap();
        data.extend(tcp_record(client, seq, ack, flags, payload, usec));
    }
    data
}

#[test]
fn follow_tcp_standalone() {
    let data = tcp_hole();
    let (code, out, err) = run(&["-nqr", "-", "-z", "follow,tcp,ascii,0"], &data);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        out,
        "\n===================================================================\n\
         Follow: tcp,ascii\nFilter: tcp.stream eq 0\n\
         Node 0: 10.0.0.1:40000\nNode 1: 10.0.0.2:80\n\
         4\nAAAA\n34\n[4 bytes missing in capture file].\n4\nCCCC\n\t4\nback\n\
         ===================================================================\n"
    );
    let (code, out, err) = run(&["-nqr", "-", "-z", "follow,tcp,yaml,0,2"], &data);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.ends_with(
        "packets:\n  - packet: 6\n    peer: 0\n    timestamp: 0.000000000\n    data: !!binary |\n      WzQgYnl0ZXMgbWlzc2luZyBpbiBjYXB0dXJlIGZpbGVdAA==\n"
    ));
    let (code, out, err) = run(&["-nqr", "-", "-z", "follow,tcp,hex,0,3-"], &data);
    assert_ne!(code, Some(0), "{out}{err}");
    let (code, out, err) = run(&["-nqr", "-", "-z", "follow,tcp,hex,0,3-9"], &data);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("Node 1: 10.0.0.2:80\n00000026  43 43 43 43"));
    assert!(out.contains("\n\t00000000  62 61 63 6b"));
    let pair = "follow,tcp,raw,10.0.0.2:80,10.0.0.1:40000";
    let (code, out, err) = run(&["-nqr", "-", "-z", pair], &data);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("Filter: ((ip.src eq 10.0.0.2 and tcp.srcport eq 80)"));
    assert!(out.contains("\n41414141\n"));
    let (_, out, _) = run(&["-nqr", "-", "-z", "follow,tcp,ascii,1"], &data);
    assert!(out.contains("Node 0: :0\nNode 1: :0\n==="));
    for spec in [
        "follow,tcp,utf8,0",
        "follow,tcp,raw,x",
        "follow,tcp,raw,1x",
        "follow,tcp,raw,",
        "follow,tcp,raw,0,0",
        "follow,udp,utf8,0",
    ] {
        assert_eq!(run(&["-nqr", "-", "-z", spec], &data).0, Some(1), "{spec}");
    }
}

/// Data whose rest is in another segment (#1281): nothing when the segments are put together.
#[test]
fn the_filter_for_unreassembled_data_finds_the_messages_that_a_segment_cuts() {
    let data = include_bytes!("../../../web/examples/reassembly.pcap");
    let args = ["-r", "-", "-Y", "_ws.unreassembled", "-T", "fields", "-e"];
    let off = ["-o", "tcp.desegment_tcp_streams:FALSE"];
    for compat in ["4.2", "4.4", "4.6"] {
        let whole = [&args[..], &["frame.number"]].concat();
        assert_eq!(run_as(compat, &whole, data).1, "");
        let (code, out, _) = run_as(compat, &[&off[..], &whole].concat(), data);
        assert_eq!((code, out.as_str()), (Some(0), "4\n5\n9\n18\n"));
        // A test for filters only, like `_ws.short`.
        let (code, _, err) = run_as(compat, &[&args[..], &["_ws.unreassembled"]].concat(), data);
        assert_eq!(code, Some(1), "{err}");
    }
}

/// `http` selects what `-z io,phs` counts (#43): a segment that only goes on with a body has no
/// `http.*` field. The frames are tshark's, on 4.2.2, 4.4.19, 4.6.4 and 4.6.10.
#[test]
fn the_filter_for_http_finds_segments_without_a_field() {
    let data = include_bytes!("../../../web/examples/reassembly.pcap");
    let frames = |desegment: &str, filter: &str| {
        let args = ["-r", "-", "-o", desegment, "-Y", filter, "-T", "fields"];
        let reference = ["-e", "frame.number", "--reference"];
        let (code, out, err) = run(&[&args[..], &reference[..2]].concat(), data);
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(run(&[&args[..], &reference].concat(), data).1, out);
        out.lines().collect::<Vec<_>>().join(" ")
    };
    let off = "tcp.desegment_tcp_streams:FALSE";
    assert_eq!(frames(off, "http"), "4 5 7 9 10 12 13 15 16 18 19 21 23 24");
    assert_eq!(
        frames(off, "http and !http.request.method and !http.response.code"),
        "5 7 10 12 13 15 16 19 21 24"
    );
    assert_eq!(
        frames("tcp.desegment_tcp_streams:TRUE", "http"),
        "7 16 21 24"
    );
}

#[test]
fn follow_tcp_retransmissions_print_once() {
    let data = include_bytes!("../../../web/examples/retransmission.pcap");
    let (code, out, err) = run(&["-nqr", "-", "-z", "follow,tcp,raw,0"], data);
    assert_eq!(code, Some(0), "{err}");
    // One request and seven 1000-byte segments: the fast and the timeout retransmission repeat
    // bytes already printed.
    let lines: Vec<&str> = out
        .lines()
        .filter(|l| !l.contains(':') && !l.starts_with('='))
        .collect();
    assert_eq!(lines.len(), 9, "{out}");
    assert_eq!(lines.iter().filter(|l| l.starts_with('\t')).count(), 7);
    assert!(lines.iter().skip(2).all(|l| l.len() == 2001));
}

#[test]
fn selected_time_fields_track_filtered_frames() {
    for (version, displayed) in [("4.6.10", ""), ("4.4.19", "0.000000000")] {
        let (code, out, err) = run_as(
            version,
            &[
                "-r-",
                "-Y",
                "frame.number == 2",
                "-Tfields",
                "-t",
                "r",
                "-eframe.time_relative",
                "-eframe.time_delta",
                "-eframe.time_delta_displayed",
            ],
            &sample_pcap(),
        );
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(out, format!("1.000000000\t1.000000000\t{displayed}\n"));
    }
}

/// `frame.time` is in the zone of the machine and in the format of the release (#1241,
/// `check_local` in `tools/oracle/time_fields.py`).
#[test]
fn the_frame_time_is_local() {
    let time = |version: &str, zone: &str, args: &[&str]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
            .env("OXISHARK_COMPAT", version)
            .env("TZ", zone)
            .args(["-r-", "-c1"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // (a refused filter ends the program before it reads)
        let _ = child.stdin.take().unwrap().write_all(&sample_pcap());
        let out = child.wait_with_output().unwrap();
        (
            out.status.code(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    };
    let fields = ["-Tfields", "-eframe.time"];
    for (version, zone, want) in [
        ("4.2.2", "UTC0", "Jan  1, 1970 00:00:01.000000000 UTC\n"),
        ("4.4.19", "EST5", "Dec 31, 1969 19:00:01.000000000 EST\n"),
        ("4.6.10", "UTC0", "1970-01-01T00:00:01.000000000+0000\n"),
        ("4.6.10", "EST5", "1969-12-31T19:00:01.000000000-0500\n"),
        ("4.6.10", "", "1970-01-01T00:00:01.000000000+0000\n"),
    ] {
        assert_eq!(
            time(version, zone, &fields),
            (Some(0), want.to_owned(), String::new()),
            "{version} {zone}"
        );
    }
    // It is a column only: no filter knows it.
    let (code, out, err) = time("4.6.10", "UTC0", &["-Y", "frame.time"]);
    assert_ne!(code, Some(0));
    assert_eq!(out, "");
    assert!(err.contains("frame.time"), "{err}");
}

/// The response shows the full URI of a request that the filter leaves out (#1241), as
/// `tools/oracle/full_uri.py` compares it.
#[test]
fn a_filter_does_not_change_the_full_uri_of_a_response() {
    let data = include_bytes!("../../../web/examples/httppipe.pcap");
    let output = ["-r", "-", "-T", "fields", "-e", "http.response.code"];
    let output = [&output[..], &["-e", "http.request.full_uri"]].concat();
    for version in ["4.4.19", "4.6.10"] {
        let (code, all, err) = run_as(version, &output, data);
        assert_eq!(code, Some(0), "{err}");
        let want: Vec<_> = all.lines().filter(|row| row.starts_with("200\t")).collect();
        assert!(
            want.contains(&"200\thttp://example.com/static/c.txt"),
            "{all}"
        );
        for more in [&[][..], &["--reference"]] {
            let args = [&output[..], &["-Y", "http.response.code == 200"], more].concat();
            let (code, out, err) = run_as(version, &args, data);
            assert_eq!(code, Some(0), "{err}");
            assert_eq!(out.lines().collect::<Vec<_>>(), want, "{version} {more:?}");
        }
    }
}

#[test]
fn udp_conversation_fields_survive_a_display_filter() {
    // The conversation of a frame counts the frames the filter rejects (#622).
    let data = include_bytes!("../../../corpus/synthetic/dns_basic.pcap");
    let args = [
        "-r",
        "-",
        "-T",
        "fields",
        "-e",
        "frame.number",
        "-e",
        "udp.stream",
        "-e",
        "udp.time_delta",
        "-Y",
        "frame.number == 2",
    ];
    let (code, out, err) = run(&args, data);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(out, "2\t0\t0.010000000\n");
}

/// The scaled window and the times of a TCP conversation count the frames the filter rejects, and a
/// statistic next to them does not take them away (it leaves them out when nothing asks for them).
#[test]
fn tcp_windows_and_times_survive_a_display_filter() {
    let small = include_bytes!("../../../corpus/loopback/http_small.pcapng");
    let back = include_bytes!("../../../corpus/synthetic/tcp_back_ooo.pcap");
    let fields = ["frame.number", "tcp.window_size", "tcp.time_relative"];
    let cases: [(&[u8], &str, &str); 2] = [
        (
            small,
            "tcp.window_size > 65535 && tcp.time_delta > 0.0001",
            "6\t65536\t0.002638929\t0.002558739\n",
        ),
        (
            back,
            "tcp.time_delta < 0",
            "5\t65535\t0.090000000\t-0.010000000\n",
        ),
    ];
    for (data, filter, want) in cases {
        let mut args = vec!["-r", "-", "-T", "fields", "-Y", filter];
        for name in fields.iter().chain(&["tcp.time_delta"]) {
            args.extend(["-e", name]);
        }
        let (code, out, err) = run(&args, data);
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(out, want);
        args.extend(["-z", "io,phs"]);
        let (code, out, err) = run(&args, data);
        assert_eq!(code, Some(0), "{err}");
        assert!(out.starts_with(want), "{out}");
        let count = format!("io,stat,0,{filter}");
        let (code, table, err) = run(&["-r", "-", "-q", "-z", &count], data);
        assert_eq!(code, Some(0), "{err}");
        assert!(table.contains("|      1 |"), "{table}");
    }
}

#[test]
fn red_hat_records_are_recognised_in_a_file_and_not_on_a_pipe() {
    // Two records with eight extra bytes after each header; the magic is that of plain pcap.
    let mut data = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    data.extend([0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    for sec in [1u8, 2] {
        data.extend([sec, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 20, 0, 0, 0]);
        data.extend([0xee; 8]);
        data.extend([sec; 20]);
    }
    let path = std::env::temp_dir().join(format!("oxishark-rh-{}.pcap", std::process::id()));
    std::fs::write(&path, &data).unwrap();
    let fields = ["-n", "-T", "fields", "-e", "eth.dst"];
    let file = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .arg("-r")
        .arg(&path)
        .args(fields)
        .output()
        .unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(file.status.success());
    assert_eq!(file.stdout, b"01:01:01:01:01:01\n02:02:02:02:02:02\n");

    // A live pipe: the first record comes out although neither the next one nor the end is there.
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .args(["-l", "-r", "-"])
        .args(fields)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(&data[..68]).unwrap();
    input.flush().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut row = String::new();
        let _ = std::io::BufReader::new(stdout).read_line(&mut row);
        let _ = tx.send(row);
    });
    // A reader that waits for more must fail the test, not hang it.
    let row = rx.recv_timeout(std::time::Duration::from_secs(60));
    drop(input);
    child.wait().unwrap();
    assert_eq!(row.as_deref(), Ok("ee:ee:ee:ee:ee:ee\n"));
}

/// Statistics leave out the fields of TLS and of certificates unless a filter or a column reads them.
#[test]
fn statistics_read_the_tls_fields_that_are_asked_for() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../corpus/synthetic/tls_x509.pcap"
    );
    let table = |args: &[&str]| {
        let (code, out, err) = run(&[&["-r", path][..], args].concat(), b"");
        assert_eq!(code, Some(0), "{args:?}: {err}");
        out
    };
    // `-T fields` alone reads just its columns.
    let columns = [
        "-T",
        "fields",
        "-e",
        "x509ce.dNSName",
        "-e",
        "tls.handshake.type",
    ];
    let shown = table(&columns);
    let names = |part: usize| {
        let cells = shown.lines().filter_map(|l| l.split('\t').nth(part));
        cells.filter(|c| !c.is_empty()).count()
    };
    assert_eq!((names(0), names(1)), (5, 195));
    for tap in ["io,phs", "conv,tcp"] {
        let both = table(&[&columns[..], &["-z", tap]].concat());
        assert!(both.starts_with(&shown), "{tap}");
    }
    for (filter, frames) in [("x509ce.dNSName", 5), ("tls.handshake.type", 195)] {
        let tree = table(&["-q", "-z", &format!("io,phs,{filter}")]);
        assert!(tree.contains(&format!("frames:{frames} ")), "{tree}");
        let stat = table(&["-q", "-z", &format!("io,stat,0,{filter}")]);
        assert!(stat.contains(&format!(" {frames} | ")), "{stat}");
    }
    assert!(table(&["-q", "-z", "io,phs"]).contains("tls  "));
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
fn stats_file_dash_is_refused_without_creating_a_file() {
    let dir = std::env::temp_dir().join(format!("oxishark-stats-dash-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .current_dir(&dir)
        .args(["-r", "-", "-q", "--stats-file", "-"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not supported yet"));
    assert!(!dir.join("-").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// One DNS answer with a TXT string `x<byte>y` per frame (the bytes 7, 8, 11 and 12).
fn txt_controls_pcap() -> Vec<u8> {
    let mut p = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    p.extend([0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    for (i, byte) in [7u8, 8, 11, 12].into_iter().enumerate() {
        let mut dns = vec![
            0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, b'a', 0, 0, 16, 0, 1,
        ];
        dns.extend([
            0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60, 0, 4, 3, b'x', byte, b'y',
        ]);
        let udp_len = u16::try_from(8 + dns.len()).unwrap().to_be_bytes();
        let ip_len = u16::try_from(28 + dns.len()).unwrap().to_be_bytes();
        let mut frame = vec![0xaa, 0xbb, 0xcc, 0, 0, 1, 0xaa, 0xbb, 0xcc, 0, 0, 2, 8, 0];
        frame.extend([0x45, 0, ip_len[0], ip_len[1], 0, 1, 0, 0, 64, 17, 0, 0]);
        frame.extend([
            192, 0, 2, 2, 192, 0, 2, 1, 0, 53, 0x15, 0xb3, udp_len[0], udp_len[1], 0, 0,
        ]);
        frame.extend(dns);
        let len = u32::try_from(frame.len()).unwrap().to_le_bytes();
        p.extend([u8::try_from(i).unwrap(), 0, 0, 0, 0, 0, 0, 0]);
        p.extend(len);
        p.extend(len);
        p.extend(frame);
    }
    p
}

#[test]
fn fields_escape_bel_bs_vt_ff_like_each_release() {
    // Observed with tshark 4.0.17, 4.2.2, 4.2.6, 4.4.19 and 4.6.10: only the first two write
    // BEL raw (4.0 also VT); BS and FF are escaped everywhere.
    let pcap = txt_controls_pcap();
    let args = ["-n", "-r", "-", "-T", "fields", "-e", "dns.txt"];
    let expect = |compat: &str, rows: &[&[u8]]| {
        let (code, out, _) = run_as(compat, &args, &pcap);
        assert_eq!(code, Some(0), "{compat}");
        let want: Vec<u8> = rows.iter().flat_map(|r| [*r, b"\n"].concat()).collect();
        assert_eq!(out.as_bytes(), want.as_slice(), "{compat}");
    };
    expect("4.0.17", &[b"x\x07y", b"x\\by", b"x\x0by", b"x\\fy"]);
    expect("4.2.2", &[b"x\x07y", b"x\\by", b"x\\vy", b"x\\fy"]);
    expect("4.4.19", &[b"x\\ay", b"x\\by", b"x\\vy", b"x\\fy"]);
    expect("4.6.10", &[b"x\\ay", b"x\\by", b"x\\vy", b"x\\fy"]);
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

#[test]
fn help_goes_to_stdout_and_a_bare_call_fails_with_examples() {
    let (code, out, err) = run(&[], &[]);
    assert_eq!((code, out.as_str()), (Some(2), ""));
    assert!(err.contains("  oxishark summary file.pcap\n"), "{err}");
    assert!(err.contains("oxishark -h"), "{err}");
    for args in [&["-h"][..], &["--help"], &["-r", "x", "-h"]] {
        let (code, out, err) = run(args, &[]);
        assert_eq!((code, err.as_str()), (Some(0), ""), "{args:?}");
        assert!(out.contains("\n  -z conv,<type> "), "{out}");
    }
}

/// The lines of `sample_pcap()`.
const LIST: &str = concat!(
    "    1   0.000000     10.0.0.1 → 10.0.0.2     UDP 42 1234 → 53 Len=0\n",
    "    2   1.000000     10.0.0.1 → 10.0.0.2     UDP 42 1234 → 53 Len=0\n",
);

#[test]
fn without_output_options_the_packets_are_listed() {
    let second = LIST.split_inclusive('\n').nth(1).unwrap();
    let first = LIST.split_inclusive('\n').next().unwrap();
    for (args, want) in [
        (&["-r", "-"][..], LIST),
        (&["-r", "-", "-T", "text"], LIST),
        (&["-r", "-", "-Y", "frame.number == 2"], second),
        (&["-r", "-", "-c", "1"], first),
        (&["-r", "-", "-Y", "tcp"], ""),
        (&["-r", "-", "-q"], ""),
    ] {
        let (code, out, err) = run(args, &sample_pcap());
        assert_eq!(
            (code, out.as_str(), err.as_str()),
            (Some(0), want, ""),
            "{args:?}"
        );
    }
    // The list comes before the tables, and -q leaves it out.
    let (_, table, _) = run(&["-r", "-", "-q", "-z", "io,phs"], &sample_pcap());
    let (code, both, _) = run(&["-r", "-", "-z", "io,phs"], &sample_pcap());
    assert_eq!((code, both), (Some(0), format!("{LIST}{table}")));
    // A copy of the packets has it only with -P.
    let copy = std::env::temp_dir().join(format!("oxishark-list-{}.pcap", std::process::id()));
    let name = copy.to_str().unwrap();
    for (more, want) in [(&[][..], ""), (&["-P"], LIST)] {
        let args = [&["-r", "-", "-w", name], more].concat();
        let (code, out, err) = run(&args, &sample_pcap());
        std::fs::remove_file(&copy).unwrap();
        assert_eq!((code, out.as_str()), (Some(0), want), "{err}");
    }
}

#[test]
fn a_line_that_tshark_may_word_differently_is_marked() {
    // The second packet gets data and the port of a protocol that is not described (SNMP): the start
    // of a message, which tshark 4.0.17 to 4.6.10 list with this text (#1416).
    let mut cap = sample_pcap();
    let at = cap.len() - 42;
    cap[at + 17] = 30;
    cap[at + 36..at + 40].copy_from_slice(&[0, 161, 0, 10]);
    let length = cap.len() - 42 - 8;
    cap[length] = 44;
    cap[length + 4] = 44;
    cap.extend([0x30, 0x82]);
    let first = LIST.split_inclusive('\n').next().unwrap();
    let marked = "    2   1.000000     10.0.0.1 → 10.0.0.2     UDP 44 [oxishark] 1234 → 161 Len=2[Malformed Packet]\n";
    let note =
        "oxishark: 1 of 2 packets has [oxishark] in the list: tshark may describe it differently\n";
    let (code, out, err) = run(&["-r", "-"], &cap);
    assert_eq!((code, out), (Some(0), format!("{first}{marked}")));
    assert_eq!(err, note);
    let (code, _, err) = run(&["-r", "-", "-Q", "-T", "text"], &cap);
    assert_eq!((code, err.as_str()), (Some(0), ""));
    for (format, info) in [
        ("tabs", "\t[oxishark] 1234 → 161 Len=2[Malformed Packet]\n"),
        (
            "psml",
            "<section>[oxishark] 1234 → 161 Len=2[Malformed Packet]</section>",
        ),
    ] {
        let (code, out, err) = run(&["-r", "-", "-T", format], &cap);
        assert_eq!((code, err.as_str()), (Some(0), note));
        assert!(out.contains(info), "{out}");
        assert_eq!(out.matches("[oxishark]").count(), 1, "{out}");
    }
}

#[test]
fn the_list_takes_the_same_packets_as_other_outputs() {
    // (notes for the list are kept among the fields, and must not count as fields of HTTP)
    let cap = include_bytes!("../../../docs/samples/tcp_eviction.pcap");
    for filter in ["http", "!http", "tcp.analysis.flags", "tls"] {
        let (_, list, _) = run(&["-nr", "-", "-Y", filter], cap);
        let fields = [
            "-nr",
            "-",
            "-Y",
            filter,
            "-T",
            "fields",
            "-e",
            "frame.number",
        ];
        let (_, rows, _) = run(&fields, cap);
        let listed: Vec<_> = list
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .collect();
        assert_eq!(listed, rows.lines().collect::<Vec<_>>(), "{filter}");
    }
}

#[test]
fn lines_of_a_forgotten_conversation_are_marked() {
    let cap = include_bytes!("../../../web/examples/varied.pcap");
    let count = |limit: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_oxishark"));
        cmd.args(["-nr", "-", "-Y", "tcp"]);
        if let Some(limit) = limit {
            cmd.env("OXISHARK_MAX_FLOWS", limit);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().unwrap();
        child.stdin.take().unwrap().write_all(cap).unwrap();
        let out = child.wait_with_output().unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .matches("[oxishark]")
            .count()
    };
    assert!(count(Some("1")) > count(None));
}

#[test]
fn a_message_with_very_many_questions_is_listed_in_time() {
    // 10,900 questions in each of 20 messages: this took seconds when each looked for its name anew.
    let mut dns = vec![0, 1, 1, 0, 0x2a, 0x94, 0, 0, 0, 0, 0, 0];
    dns.extend([0, 0, 1, 0, 1].repeat(10_900));
    let len = |n: usize| u16::try_from(n).unwrap().to_be_bytes();
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0];
    frame.extend(len(28 + dns.len()));
    frame.extend([
        0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0x9c, 0x40, 0, 53,
    ]);
    frame.extend(len(8 + dns.len()));
    frame.extend([0, 0]);
    frame.extend(dns);
    let mut cap = sample_pcap();
    cap.truncate(24);
    for _ in 0..20 {
        let n = u32::try_from(frame.len()).unwrap().to_le_bytes();
        cap.extend([0; 8]);
        cap.extend(n);
        cap.extend(n);
        cap.extend(&frame);
    }
    let start = std::time::Instant::now();
    let (code, out, _) = run(&["-nr", "-"], &cap);
    assert_eq!((code, out.lines().count()), (Some(0), 20));
    // (seconds even in a debug build of the quadratic version: over a minute)
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}

#[test]
fn the_list_shows_tcp_http_and_tls() {
    // As printed by tshark 4.6.10 (`tools/oracle/packet_list.py` compares all captures).
    for (cap, number, want) in [
        (
            &include_bytes!("../../../web/examples/retransmission.pcap")[..],
            "13",
            "TCP 54 [TCP Dup ACK 10#3] 41300 → 80 [ACK] Seq=55 Ack=1001 Win=8192 Len=0",
        ),
        (
            &include_bytes!("../../../web/examples/reassembly.pcap")[..],
            "7",
            "HTTP 95 GET /reports/summary.html HTTP/1.1 ",
        ),
        (
            &include_bytes!("../../../web/examples/tls.pcap")[..],
            "4",
            "TLSv1 283 Client Hello (SNI=example.com)",
        ),
    ] {
        let filter = format!("frame.number == {number}");
        let (code, out, err) = run(&["-r", "-", "-Y", &filter], cap);
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(out.trim_end_matches('\n').ends_with(want), "{out}");
    }
}

#[test]
fn subcommands_have_a_help_of_their_own() {
    for cmd in ["summary", "table", "problems"] {
        for flag in ["-h", "--help"] {
            let (code, out, err) = run(&[cmd, flag], &[]);
            assert_eq!((code, err.as_str()), (Some(0), ""));
            assert!(out.starts_with(&format!("usage: oxishark {cmd} ")), "{out}");
        }
        let (code, out, err) = run(&[cmd], &[]);
        assert_eq!((code, out.as_str()), (Some(2), ""));
        assert!(err.contains(&format!("oxishark {cmd} -h")), "{err}");
        assert_eq!(err.lines().count(), 1, "{err}");
    }
    assert_eq!(run(&["summary", "a", "b"], &[]).0, Some(2));
    assert_eq!(run(&["table", "-", "-x"], &sample_pcap()).0, Some(2));
}

/// The commands that the help shows, run as they stand on a sample.
#[cfg(unix)]
#[test]
fn examples_of_the_help_work() {
    let dir = std::env::temp_dir().join(format!("oxishark-examples-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sample = include_bytes!("../../../docs/samples/dns_basic.pcap");
    std::fs::write(dir.join("file.pcap"), sample).unwrap();
    let bin = std::path::Path::new(env!("CARGO_BIN_EXE_oxishark"));
    let path = std::env::join_paths(
        std::iter::once(bin.parent().unwrap().to_path_buf())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let texts = [
        run(&[], &[]).2,
        run(&["-h"], &[]).1,
        run(&["summary", "-h"], &[]).1,
        run(&["problems", "-h"], &[]).1,
    ];
    let mut commands = 0;
    for line in texts.iter().flat_map(|t| t.lines()) {
        // Not those of a live capture, nor those that need a second program.
        if !line.starts_with("  oxishark ") || line.contains(" -i ") || line.contains(" | ") {
            continue;
        }
        let out = Command::new("sh")
            .args(["-c", line])
            .current_dir(&dir)
            .env("PATH", &path)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && err.is_empty(), "{line}: {err}");
        commands += 1;
    }
    assert!(commands >= 8, "found only {commands} examples");
    assert!(dir.join("web.pcapng").exists() && dir.join("logs/dns.log").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn non_utf8_argument_fails_without_panic() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let bad = OsStr::from_bytes(b"a\xff.pcap");
    let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .arg("-r")
        .arg(bad)
        .arg("-c")
        .arg("1")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("is not valid UTF-8"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
}
