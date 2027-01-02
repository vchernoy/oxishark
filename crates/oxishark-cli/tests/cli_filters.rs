//! Display filters and `-d` decode-as rules on the command line.
//! Split from the former `cli.rs`; the expected values are fixed by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{run, run_as, sample_pcap};
use std::io::{BufRead, Write};
use std::process::{Command, Stdio};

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

/// The bytes of DNS and DHCP, over UDP and over TCP. The frames are those of tshark 4.2.2; 4.6 puts
/// more retransmitted messages together, and 4.0 does not take `02:` for a byte.
#[test]
fn filters_read_the_bytes_of_dns_and_dhcp() {
    let udp = &include_bytes!("../../../corpus/synthetic/dns_basic.pcap")[..];
    let tcp = &include_bytes!("../../../corpus/synthetic/dns_tcp_retrans.pcap")[..];
    let dhcp = &include_bytes!("../../../corpus/synthetic/dhcp_lease.pcap")[..];
    for (cap, filter, frames) in [
        (udp, "dns contains \"example\"", "1 2"),
        (udp, "dns[2:2] == 01:00", "1"),
        (udp, "len(dns) > 40 and dns matches \"EXAMPLE\"", "2"),
        (
            tcp,
            "dns contains \"example\"",
            "34 36 38 39 41 43 45 47 49",
        ),
        (dhcp, "dhcp contains 35:01:01", "1 9"),
        (dhcp, "dhcp contains 35:01:05 and dhcp[0] == 02:", "4 6"),
        (dhcp, "dns contains \"example\" or count(ntp) > 0", ""),
    ] {
        let args = ["-r-", "-Tfields", "-eframe.number", "-Y", filter];
        let (code, out, err) = run(&args, cap);
        assert_eq!(code, Some(0), "{filter}: {err}");
        assert_eq!(
            out.lines().collect::<Vec<_>>().join(" "),
            frames,
            "{filter}"
        );
    }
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
        // (on Windows that is the zone of the machine, `tools/windows/local_time.py`)
        if cfg!(windows) && zone.is_empty() {
            continue;
        }
        assert_eq!(
            time(version, zone, &fields),
            (Some(0), want.to_owned(), String::new()),
            "{version} {zone}"
        );
    }
    // The packets of PDML have the local time too, in one form for all releases (#1478).
    for (version, zone, want) in [
        ("4.2.2", "EST5", "Dec 31, 1969 19:00:01.000000000 EST"),
        ("4.6.10", "EST5", "Dec 31, 1969 19:00:01.000000000 EST"),
        ("4.6.10", "", "Jan  1, 1970 00:00:01.000000000 UTC"),
    ] {
        if cfg!(windows) && zone.is_empty() {
            continue;
        }
        let (_, out, _) = time(version, zone, &["-Tpdml", "-eframe.number"]);
        let want = format!("show=\"{want}\" showname=\"Captured Time\" value=\"1.000000000\"");
        assert!(out.contains(&want), "{version} {zone} {out}");
    }
    let utc = ["-Tfields", "-eframe.time_utc"];
    for (version, want) in [
        ("4.2.2", "Jan  1, 1970 00:00:01.000000000 UTC\n"),
        ("4.6.10", "1970-01-01T00:00:01.000000000Z\n"),
    ] {
        assert_eq!(time(version, "EST5", &utc).1, want, "{version}");
    }
    assert_ne!(time("4.0.17", "EST5", &utc).0, Some(0));
    // A date in a filter is in that zone too, unless it names one (`tools/oracle/dates.py`).
    for (text, there) in [
        ("frame.time == \"1969-12-31 19:00:01\"", true),
        ("frame.time_utc == \"1969-12-31 19:00:01\"", true),
        ("frame.time == \"1970-01-01 00:00:01\"", false),
        ("frame.time == \"1970-01-01 00:00:01Z\"", true),
    ] {
        let (code, out, err) = time(
            "4.6.10",
            "EST5",
            &["-Tfields", "-eframe.number", "-Y", text],
        );
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(out, if there { "1\n" } else { "" }, "{text}");
        let tap = format!("io,phs,{text}");
        let (code, out, _) = time("4.6.10", "EST5", &["-q", "-z", &tap]);
        assert_eq!(code, Some(0), "{tap}");
        assert_eq!(out.contains("frames:1 "), there, "{out}");
    }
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

/// `-Y` on the layers of a frame selects what the protocol's name does, whatever the output reads:
/// the frames are dissected lazily for the filter and again for the output, or once.
#[test]
fn a_filter_on_the_layers_of_a_frame_selects_what_the_protocol_does() {
    let path = format!(
        "{}/../../web/examples/varied.pcap",
        env!("CARGO_MANIFEST_DIR")
    );
    let by_field = r#"frame.protocols contains "dns""#;
    let rows = |filter: &str, output: &[&str]| {
        let mut args = vec!["-n", "-r", path.as_str(), "-Y", filter];
        args.extend(output);
        let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
            .env("OXISHARK_COMPAT", "4.2.2")
            .args(&args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    // A filter that reads the layers among other things, and output that reads them too.
    let mixed = r#"dns && frame.protocols contains "dns""#;
    let numbers = ["-T", "fields", "-e", "frame.number"];
    assert_eq!(rows(mixed, &numbers), rows("dns", &numbers));
    let both = [
        "-T",
        "fields",
        "-e",
        "frame.number",
        "-e",
        "frame.protocols",
    ];
    assert_eq!(
        rows(mixed, &both).lines().count(),
        rows("dns", &numbers).lines().count()
    );
    for output in [
        &["-T", "fields", "-e", "frame.number"][..],
        &["-T", "fields", "-e", "frame.number", "-e", "dns.id"][..],
        &[
            "-T",
            "fields",
            "-e",
            "frame.protocols",
            "-e",
            "frame.number",
        ][..],
        &["-T", "json", "-e", "frame.number"][..],
        &[][..],
    ] {
        let by_name = rows("dns", output);
        assert!(by_name.lines().count() > 3, "{output:?}");
        let got = rows(by_field, output);
        if output.contains(&"frame.protocols") {
            // (the value itself is in the output)
            let numbers = |text: &str| -> Vec<String> {
                text.lines()
                    .filter_map(|l| l.rsplit('\t').next().map(str::to_owned))
                    .collect()
            };
            assert_eq!(numbers(&got), numbers(&by_name), "{output:?}");
        } else {
            assert_eq!(got, by_name, "{output:?}");
        }
    }
}
