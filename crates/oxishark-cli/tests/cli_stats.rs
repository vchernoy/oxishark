//! Statistics tables (`-z`): io,stat, io,phs, trees, endpoints and follow.
//! Split from the former `cli.rs`; the expected values are fixed by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{run, run_as, sample_pcap};
use std::io::Write;
use std::process::{Command, Stdio};

/// The second record in `sample_pcap`, with its timestamp replaced and no added frames.
fn wide_pcap(second: u32) -> Vec<u8> {
    let mut cap = sample_pcap();
    let start = 24 + 16 + 42;
    cap.get_mut(start..start + 4)
        .expect("second record timestamp")
        .copy_from_slice(&second.to_le_bytes());
    cap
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

/// Segments of the client (sequence number, payload) and the expected lines.
type LoosePhsCase<'a> = (&'a [(u32, &'a [u8])], &'a [&'a str]);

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
