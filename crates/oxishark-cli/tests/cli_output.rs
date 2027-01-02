//! Output formats of the command line: fields, JSON, separators, hex dumps and the packet list.
//! Split from the former `cli.rs`; the expected values are fixed by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{run, run_as, run_as_utc, run_utc, sample_pcap};
use std::io::Write;
use std::process::{Command, Stdio};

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

/// The lines of `sample_pcap()`.
const LIST: &str = concat!(
    "    1   0.000000     10.0.0.1 → 10.0.0.2     UDP 42 1234 → 53 Len=0\n",
    "    2   1.000000     10.0.0.1 → 10.0.0.2     UDP 42 1234 → 53 Len=0\n",
);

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
    let (status, text, _) = run_as_utc("4.6", &args, &cap);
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
        run_utc(&["-r-", "-Tjson", "-eip.src", "-Y", "tcp"], &cap).1,
        "[]\n"
    );
    assert_eq!(
        run_utc(&["-r-", "-Tek", "-eip.src", "-c1"], &cap).1,
        r#"{"index":{"_index":"packets-1970-01-01","_type":"doc"}}
{"timestamp":"1000","layers":{"ip_src":["10.0.0.1"]}}
"#
    );
    assert_eq!(run_utc(&["-r-", "-Tek", "-enosuch"], &cap).0, Some(1));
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
            let (status, base, _) = run_utc(&args, input);
            assert_eq!(status, Some(0));
            assert!(base.contains(utc));
            let mut local = args.to_vec();
            local.extend(["--index-offset", offset]);
            let (status, text, _) = run_utc(&local, input);
            assert_eq!(status, Some(0));
            assert_eq!(text, base.replace(utc, shifted));
        }
    }
    for invalid in ["+24:00", "-00:60", "09:00", "+a0:00", "+9:00", "🦀"] {
        assert_eq!(
            run_utc(
                &["-r-", "-Tek", "-eip.src", "--index-offset", invalid],
                &cap
            )
            .0,
            Some(1)
        );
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
    // As fields: the text, and the protocol of a damaged message or one that is not read. The other
    // columns have no mark, and no note when nothing in them is in doubt.
    let fields = |names: &[&str]| {
        let mut args = vec!["-r", "-", "-T", "fields"];
        args.extend(names.iter().flat_map(|name| ["-e", name]));
        let (code, out, err) = run(&args, &cap);
        assert_eq!(code, Some(0), "{err}");
        (out, err)
    };
    let (out, err) = fields(&["_ws.col.protocol", "_ws.col.info", "_ws.col.def_src"]);
    let row = "[oxishark] UDP\t[oxishark] 1234 → 161 Len=2[Malformed Packet]\t10.0.0.1\n";
    assert_eq!(out.lines().nth(1), Some(row.trim_end()), "{out}");
    let note = "oxishark: tshark may have other values in the columns (_ws.col.*) or in frame.protocols of 1 of 2 packets\n";
    assert_eq!(err, note);
    let (out, err) = fields(&[
        "_ws.col.number",
        "_ws.col.cls_time",
        "_ws.col.packet_length",
    ]);
    assert_eq!(out.lines().nth(1), Some("2\t1.000000\t44"), "{out}");
    assert_eq!(err, "");
}

#[test]
fn the_columns_of_the_list_are_fields() {
    let cap = sample_pcap();
    let run = |release: &str, args: &[&str]| run_as(release, args, &cap);
    let titles = [
        "No.",
        "Time",
        "Source",
        "Destination",
        "Protocol",
        "Length",
        "Info",
    ];
    let names = [
        "number",
        "cls_time",
        "def_src",
        "def_dst",
        "protocol",
        "packet_length",
        "info",
    ];
    let list: Vec<_> = LIST.lines().collect();
    for (release, header) in [("4.0.17", titles), ("4.2.2", names), ("4.6.10", names)] {
        let given = titles.map(|title| format!("_ws.col.{title}"));
        let mut args = vec![
            "-r",
            "-",
            "-T",
            "fields",
            "-E",
            "header=y",
            "-E",
            "separator=/t",
        ];
        args.extend(given.iter().flat_map(|name| ["-e", name.as_str()]));
        let (code, out, err) = run(release, &args);
        assert_eq!(code, Some(0), "{err}");
        let mut rows = out.lines();
        let shown = header.map(|name| format!("_ws.col.{name}")).join("\t");
        assert_eq!(rows.next(), Some(shown.as_str()), "{release}");
        // The same words as in the list, which adds an arrow and fills up with spaces.
        for (row, line) in rows.zip(&list) {
            let line = line.replacen(" → ", " ", 1);
            let words = line.split_whitespace();
            assert!(
                row.contains("[oxishark]") || row.split_whitespace().eq(words),
                "{row} / {line}"
            );
        }
    }
    // One column given by both its names is one field: its first place stays empty.
    let twice = [
        "-r",
        "-",
        "-c",
        "1",
        "-T",
        "fields",
        "-e",
        "_ws.col.Length",
        "-e",
    ];
    let (_, out, _) = run("4.6.10", &[&twice[..], &["_ws.col.packet_length"]].concat());
    assert!(
        out.starts_with('\t') && out.trim().parse::<u32>().is_ok(),
        "{out}"
    );
    // Names of the other kind, or of no column.
    for (release, name) in [
        ("4.0.17", "_ws.col.info"),
        ("4.6.10", "_ws.col.INFO"),
        ("4.6.10", "_ws.col.Info#1"),
        ("4.6.10", "_ws.col.Info "),
        ("4.2.2", "_ws.col.info "),
        ("4.2.2", "_ws.col.info#1"),
        ("4.6.10", "_ws.col.other"),
    ] {
        let (code, out, err) = run(release, &["-r", "-", "-T", "fields", "-e", name]);
        assert!(
            code == Some(1) && out.is_empty() && err.contains(name),
            "{name}: {err}"
        );
    }
    for more in [
        &["-2"][..],
        &["-M", "5"],
        &["-N", "n"],
        &["-H", "/dev/null"],
    ] {
        let args = [&["-r", "-", "-T", "fields", "-e", "_ws.col.Info"], more].concat();
        let (code, out, err) = run("4.6.10", &args);
        assert!(code == Some(2) && out.is_empty(), "{more:?}");
        assert!(err.contains("_ws.col.*) cannot be combined with"), "{err}");
    }
}

/// `-Y '_ws.col.info contains "SYN"'` and the filters of statistics, from 4.2 on (#1241,
/// `tools/oracle/packet_list.py`).
#[test]
fn filters_on_the_columns_of_the_list() {
    let data = include_bytes!("../../../web/examples/small.pcap");
    let numbers = ["-T", "fields", "-e", "frame.number"];
    let show = |release: &str, text: &str, more: &[&str]| {
        run_as(release, &[&["-nr", "-", "-Y", text], more].concat(), data)
    };
    for (text, want) in [
        ("_ws.col.protocol == \"TCP\"", "1\n2\n3\n"),
        ("_ws.col.info contains \"SYN\"", "1\n2\n"),
        (
            "_ws.col.info matches \"^get \" || _ws.col.number == \"1\"",
            "1\n4\n",
        ),
        (
            "_ws.col.def_src == \"10.0.0.5\" && _ws.col.def_dst",
            "1\n3\n4\n",
        ),
        ("_ws.col.packet_length == \"54\"", "1\n2\n3\n"),
        ("_ws.col.cls_time >= \"0.02\"", "3\n4\n5\n"),
    ] {
        for release in ["4.2.2", "4.4.19", "4.6.10"] {
            let (code, out, err) = show(release, text, &numbers);
            assert_eq!((code, err.as_str()), (Some(0), ""), "{release} {text}");
            assert_eq!(out, want, "{release} {text}");
        }
        assert_eq!(show("4.0.17", text, &numbers).0, Some(4), "{text}");
    }
    // The time since the last packet that the filter let through, whatever is printed.
    let late = "frame.number == 2 || _ws.col.cls_time == \"0.020000\"";
    for more in [
        &["-tdd"][..],
        &["-tdd", "-T", "fields", "-e", "_ws.col.info"],
    ] {
        let (_, out, _) = show("4.6.10", late, more);
        assert_eq!(out.lines().count(), 2, "{out}");
        assert!(out.contains("GET "), "{out}");
    }
    // The fields of the output are those without the filter.
    let protocol = "_ws.col.protocol == \"HTTP\"";
    for more in [
        &["-T", "json", "-e", "_ws.col.info"][..],
        &["-T", "ek", "-e", "frame.number", "-e", "_ws.col.info"],
    ] {
        let (_, plain, _) = show("4.6.10", "http", more);
        assert!(plain.contains("GET "), "{plain}");
        assert_eq!(show("4.6.10", protocol, more).1, plain, "{more:?}");
    }
    let tap = format!("io,stat,0,{protocol},_ws.col.info contains \"SYN\"");
    let (code, out, _) = run_as("4.6.10", &["-nqr", "-", "-z", &tap], data);
    assert_eq!(code, Some(0));
    assert!(out.contains("|      2 |   252 |      2 |   108 |"), "{out}");
    // Statistics without the list count it in the same way.
    for (filter, want) in [("frame", "4 "), ("frame.number != 3", "3 ")] {
        for quiet in [&["-q"][..], &[]] {
            let tap = "plen,tree,_ws.col.cls_time == \"0.010000\"";
            let args = ["-nr", "-", "-tdd", "-Y", filter, "-z", tap];
            let (code, out, err) = run_as("4.6.10", &[&args[..], quiet].concat(), data);
            assert_eq!(code, Some(0), "{err}");
            let all = out.lines().find_map(|l| l.strip_prefix("Packet Lengths "));
            let all = all.map(str::trim_start).unwrap_or_default();
            assert!(all.starts_with(want), "{filter} {quiet:?} {out}");
        }
    }
    // (a table without times is the same with every `-t`)
    let time = ["-nr", "-", "-q", "-z", "plen,tree,ip", "-tdd"];
    assert_eq!(
        run_as("4.6.10", &time, data),
        run_as("4.6.10", &time[..5], data)
    );
    for more in [&["-2"][..], &["-H", "/dev/null"]] {
        let (code, out, err) = show("4.6.10", protocol, more);
        assert!(code == Some(2) && out.is_empty(), "{more:?}");
        assert!(err.contains("_ws.col.*) cannot be combined with"), "{err}");
    }
}

/// A filter on a column sees the text without the mark, and standard error says how many packets
/// tshark may judge in another way.
#[test]
fn filters_on_columns_that_tshark_may_fill_differently() {
    let mut cap = sample_pcap();
    let at = cap.len() - 42;
    cap[at + 36..at + 38].copy_from_slice(&[0, 161]); // SNMP, which is not described here
    let length = cap.len() - 42 - 8;
    cap[length] = 44;
    cap[length + 4] = 44;
    cap[at + 17] = 30;
    cap[at + 39] = 10;
    cap.extend([0x30, 0x82]);
    let (code, out, err) = run(
        &["-r", "-", "-Y", "_ws.col.info matches \"^1234 ... 161\""],
        &cap,
    );
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("[oxishark] 1234 → 161"), "{out}");
    let note = "oxishark: the filter read columns (_ws.col.*) or frame.protocols, which tshark may fill differently in 1 of 2 packets\n";
    assert!(err.ends_with(note), "{err}");
    let (_, _, err) = run(&["-r", "-", "-Q", "-Y", "_ws.col.info"], &cap);
    assert_eq!(err, "");
    let fields = ["-T", "fields", "-e", "frame.number"];
    let time = ["-r", "-", "-Y", "_ws.col.cls_time == \"1.000000\""];
    let (_, out, err) = run(&[&time[..], &fields].concat(), &cap);
    assert_eq!((out.as_str(), err.as_str()), ("2\n", ""));
}

/// Spaces and a number in the name of a column, as tshark 4.4.19 and 4.6.10 take them. A space in
/// front alone gives no value, because nothing else asks for the columns.
#[test]
fn spaces_and_numbers_in_the_names_of_columns() {
    let cap = sample_pcap();
    let first = |given: &[&str]| {
        let mut args = vec!["-r", "-", "-c", "1", "-T", "fields"];
        args.extend(given.iter().flat_map(|name| ["-e", name]));
        let (code, out, err) = run_as("4.6.10", &args, &cap);
        assert_eq!(code, Some(0), "{err}");
        out.trim_end_matches('\n').to_owned()
    };
    let protocol = first(&["_ws.col.protocol"]);
    assert_ne!(protocol, "");
    for name in [
        "_ws.col.protocol ",
        "_ws.col.protocol#1",
        "_ws.col.protocol #1",
    ] {
        assert_eq!(first(&[name]), protocol, "{name:?}");
    }
    for name in [
        " _ws.col.protocol",
        "_ws.col.protocol#2",
        "_ws.col.protocol#0",
    ] {
        assert_eq!(first(&[name]), "", "{name:?}");
    }
    let both = first(&["_ws.col.number", " _ws.col.protocol"]);
    assert_eq!(both, format!("1\t{protocol}"));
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

/// A capture with one DNS message over UDP.
fn dns_capture(message: &[u8]) -> Vec<u8> {
    let length = u32::try_from(42 + message.len()).unwrap().to_le_bytes();
    let mut frame = Vec::new();
    for word in [0xa1b2_c3d4_u32, 0x0004_0002, 0, 0, 65535, 1, 0, 0] {
        frame.extend(word.to_le_bytes());
    }
    frame.extend([length, length].concat());
    frame.extend([0; 12]);
    frame.extend([8, 0, 0x45, 0]);
    let size = u16::try_from(28 + message.len()).unwrap();
    frame.extend(size.to_be_bytes());
    frame.extend([
        0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 53, 0, 90,
    ]);
    frame.extend((size - 20).to_be_bytes());
    frame.extend([0, 0]);
    frame.extend(message);
    frame
}

#[test]
fn the_list_names_every_dns_type() {
    let text = |release: &str, flags: u16, kind: u16, class: u16, data: &[u8]| {
        let mut message = vec![0, 7];
        message.extend(flags.to_be_bytes());
        message.extend([0, 0, 0, 1, 0, 0, 0, 0, 1, b'a', 0]);
        message.extend(kind.to_be_bytes());
        message.extend(class.to_be_bytes());
        message.extend([0, 0, 0, 60, 0, u8::try_from(data.len()).unwrap()]);
        message.extend(data);
        let (code, out, err) = run_as(release, &["-nr", "-"], &dns_capture(&message));
        assert_eq!(code, Some(0), "{err}");
        let (_, info) = out.trim_end().split_once("DNS ").unwrap();
        info.split_once(' ').unwrap().1.to_owned()
    };
    let name = b"\x01b\0";
    for (release, kind, data, want) in [
        ("4.6.10", 51, &[1, 0, 0, 1, 0][..], "NSEC3PARAM a"),
        ("4.6.10", 51, &[], "NSEC3PARAM"),
        ("4.6.10", 250, &[], "TSIG"),
        ("4.6.10", 11, &[1, 2, 3, 4, 6], "WKS 1.2.3.4"),
        ("4.6.10", 39, name, "DNAME b"),
        ("4.6.10", 66, &[], "DSYNC"),
        ("4.4.19", 66, &[], "Unknown (66)"),
        ("4.4.19", 262, &[], "WALLET"),
        ("4.2.2", 262, &[], "Unknown (262)"),
        ("4.2.2", 253, &[], "MAILB"),
        ("4.0.17", 253, &[], "MAILA"),
        ("4.0.17", 258, &[], "Unknown (258)"),
        ("4.6.10", 65534, b"data", "Unknown (65534)"),
    ] {
        let want = format!("Standard query response 0x0007 {want}");
        assert_eq!(text(release, 0x8180, kind, 1, data), want, "{release}");
    }
    let chaos = text("4.6.10", 0x8180, 1, 3, b"\x01b\0\x01\x02");
    assert_eq!(chaos, "Standard query response 0x0007 A b/0402");
    let unknown = text("4.6.10", 0x980c, 1, 1, &[1, 2, 3, 4]);
    assert_eq!(
        unknown,
        "Unknown operation (3) response 0x0007 Unknown error (12) A 1.2.3.4"
    );
    // The values of this type are not read.
    let kx = text("4.6.10", 0x8180, 36, 1, b"\0\x05\x01b\0");
    assert_eq!(kx, "[oxishark] Standard query response 0x0007 KX");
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

/// An `HTTPS` record whose `ech` parameter holds one configuration, which says that it is `length`
/// bytes long (it is 22).
fn ech_message(length: u8) -> Vec<u8> {
    let config = [
        &[7, 0, 32, 0, 2, 9, 9, 0, 4, 0, 1, 0, 1, 64, 5][..],
        b"a.net\0\0",
    ]
    .concat();
    assert_eq!(config.len(), 22);
    [
        &[0, 7, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0, 0][..],
        &[0, 65, 0, 1, 0, 0, 0, 60, 0, 35],
        &[0, 1, 0, 0, 5, 0, 28, 0, 26, 0xfe, 0x0d, 0, length],
        &config,
    ]
    .concat()
}

/// As tshark 4.0.17, 4.2.2, 4.4.19, 4.6.4 and 4.6.10 print the same packets (#730).
#[test]
fn a_record_shows_the_configurations_of_encrypted_client_hello() {
    let print = |release: &str, length: u8, args: &[&str]| {
        let args = [&["-nr", "-"], args].concat();
        let (code, out, err) = run_as(release, &args, &dns_capture(&ech_message(length)));
        assert_eq!(code, Some(0), "{err}");
        out.trim_end().to_owned()
    };
    let fields = [
        "-Tfields",
        "-etls.ech.echconfiglist_length",
        "-etls.ech.echconfig.length",
        "-etls.ech.hpke.keyconfig.public_key",
        "-etls.ech.hpke.keyconfig.cipher_suite.aead_id",
        "-etls.ech.echconfigcontents.public_name",
        "-edns.svcb.svcparam.value",
    ];
    let number = ["-Tfields", "-eframe.number"];
    for release in ["4.2.2", "4.4.19", "4.6.4", "4.6.10"] {
        assert_eq!(
            print(release, 22, &fields),
            "26\t22\t0909\t1\ta.net",
            "{release}"
        );
        for (filter, want) in [
            ("tls.ech.echconfig", "1"),
            ("tls", ""),
            ("_ws.malformed", ""),
        ] {
            let args = [&["-Y", filter][..], &number].concat();
            assert_eq!(print(release, 22, &args), want, "{release} {filter}");
        }
        // A length that leaves four bytes out: they are one more configuration, and the first one
        // is checked against its length only by the newest release.
        assert_eq!(
            print(release, 18, &fields),
            "26\t18,0\t0909\t1\ta.net",
            "{release}"
        );
        let args = [&["-Y", "_ws.malformed"][..], &number].concat();
        let want = if release == "4.6.10" { "1" } else { "" };
        assert_eq!(print(release, 18, &args), want, "{release}");
        // One that goes past the list ends the packet in the older ones.
        assert_eq!(print(release, 23, &args), "1", "{release}");
        let args = ["-q", "-z", "io,phs"];
        let ends = print(release, 23, &args).contains("_ws.malformed");
        assert_eq!(ends, release != "4.6.10", "{release}");
    }
    let bytes = ["-Tfields", "-edns.svcb.svcparam.echconfig"];
    let shown = print("4.0.17", 23, &bytes);
    assert!(shown.starts_with("001afe0d0017070020"), "{shown}");
}

/// The client subnet option takes up to 16 bytes of address, whatever the family says.
#[test]
fn a_client_subnet_that_is_too_long_is_malformed() {
    for (family, size, want) in [(1, 16, ""), (1, 17, "1\t1.2.3.4"), (3, 17, "1\t")] {
        let mut message = vec![0, 7, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 1, 0];
        message.extend([0, 41, 4, 208, 0, 0, 0, 0, 0, size + 8]);
        message.extend([0, 8, 0, size + 4, 0, family, 24, 0]);
        message.extend(1..=size);
        for release in ["4.0.17", "4.2.2", "4.6.10"] {
            let args = ["-nr", "-", "-Y_ws.malformed", "-Tfields", "-eframe.number"];
            let args = [&args[..], &["-edns.opt.client.addr4"]].concat();
            let (code, out, err) = run_as(release, &args, &dns_capture(&message));
            assert_eq!(code, Some(0), "{err}");
            let out = out.trim_end_matches('\n');
            assert_eq!(out, want, "{release} {family} {size}");
        }
    }
}
