//! `-T json` and `-T ek` write the stored values of a plain field as they are (#767): repeated
//! values, `-E occurrence`, an alias of two fields, a field the frame lacks and the frame number.
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;

fn run(args: &[&str]) -> String {
    run_on("icmp.pcap", "frame.number==7", args)
}

fn run_on(capture: &str, filter: &str, args: &[&str]) -> String {
    let capture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../web/examples")
        .join(capture);
    let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .arg("-r")
        .arg(capture)
        .args(["-Y", filter])
        .args(args)
        .env("OXISHARK_COMPAT", "4.6.4")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn layers(args: &[&str]) -> String {
    run(args).lines().nth(1).unwrap().to_owned()
}

#[test]
fn ek_values_and_occurrences() {
    let fields = [
        "-T",
        "ek",
        "-e",
        "ip.src",
        "-e",
        "ip.addr",
        "-e",
        "frame.number",
        "-e",
        "http.host",
    ];
    assert_eq!(
        layers(&fields),
        r#"{"timestamp":"1700000003569","layers":{"ip_src":["10.0.0.1","10.0.0.5"],"ip_addr":["10.0.0.1","10.0.0.5","10.0.0.5","93.184.216.34"],"frame_number":["7"]}}"#
    );
    let last = [&fields[..], &["-E", "occurrence=l"]].concat();
    assert_eq!(
        layers(&last),
        r#"{"timestamp":"1700000003569","layers":{"ip_src":["10.0.0.5"],"ip_addr":["93.184.216.34"],"frame_number":["7"]}}"#
    );
    let first = [&fields[..], &["-E", "occurrence=f"]].concat();
    assert_eq!(
        layers(&first),
        r#"{"timestamp":"1700000003569","layers":{"ip_src":["10.0.0.1"],"ip_addr":["10.0.0.1"],"frame_number":["7"]}}"#
    );
}

#[test]
fn json_values() {
    let text = run(&[
        "-T",
        "json",
        "-e",
        "ip.src",
        "-e",
        "icmp.type",
        "-e",
        "http.host",
        "-e",
        "frame.number",
    ]);
    let want = r#"[
  {
    "_index": "packets-2023-11-14",
    "_score": null,
    "_source": {
      "layers": {
        "ip.src": [
          "10.0.0.1",
          "10.0.0.5"
        ],
        "icmp.type": [
          "11"
        ],
        "frame.number": [
          "7"
        ]
      }
    }
  }
]
"#;
    assert_eq!(text, want);
}

/// A classic pcap of Ethernet frames.
fn pcap(packets: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    out.extend(65535u32.to_le_bytes());
    out.extend(1u32.to_le_bytes());
    for (i, data) in packets.iter().enumerate() {
        out.extend((i as u32 + 1).to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend((data.len() as u32).to_le_bytes());
        out.extend((data.len() as u32).to_le_bytes());
        out.extend(data);
    }
    out
}

fn udp(v6: bool, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = [sport.to_be_bytes(), dport.to_be_bytes()].concat();
    udp.extend((payload.len() as u16 + 8).to_be_bytes());
    udp.extend([0, 0]);
    udp.extend(payload);
    let mut out = vec![0; 12];
    out.extend(if v6 { [0x86, 0xdd] } else { [8, 0] });
    if v6 {
        out.extend([0x60, 0, 0, 0]);
        out.extend((udp.len() as u16).to_be_bytes());
        out.extend([17, 64]);
        out.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        out.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    } else {
        out.extend([0x45, 0]);
        out.extend((udp.len() as u16 + 20).to_be_bytes());
        out.extend([0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2]);
    }
    out.extend(udp);
    out
}

/// A DNS response from the address `192.0.2.1` or `2001:db8::1` that names it `ask.test`.
fn answer(v6: bool) -> Vec<u8> {
    let (kind, address): (u16, &[u8]) = if v6 {
        (
            28,
            &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        )
    } else {
        (1, &[192, 0, 2, 1])
    };
    let mut message = vec![0, 12, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    message.extend(b"\x03ask\x04test\0");
    message.extend(kind.to_be_bytes());
    message.extend([0, 1, 0xc0, 0x0c]);
    message.extend(kind.to_be_bytes());
    message.extend([0, 1, 0, 0, 0, 60, 0, address.len() as u8]);
    message.extend(address);
    udp(v6, 53, 50000, &message)
}

/// The names learned from captured DNS answers show in the host fields of the packets after them,
/// in JSON and EK as in `-T fields`, although the plan of the output is made before any is known.
#[test]
fn captured_dns_names_reach_json_and_ek() {
    let mut packets = Vec::new();
    for v6 in [false, true] {
        let data = udp(v6, 60001, 60002, b"x");
        packets.push(data.clone());
        packets.push(answer(v6));
        packets.push(data);
    }
    let data = pcap(&packets);
    let dir = std::env::temp_dir().join(format!("oxishark-jsonhosts-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("names.pcap");
    std::fs::write(&path, data).unwrap();
    let fields = [
        "-eframe.number",
        "-eip.host",
        "-eip.src_host",
        "-eipv6.host",
        "-eipv6.src_host",
    ];
    for flags in ["d", "nd", "dn"] {
        let ours = |format: &str| {
            let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
                .arg("-r")
                .arg(&path)
                .args(["-N", flags, "-T", format])
                .args(fields)
                .env("OXISHARK_COMPAT", "4.6.4")
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap()
        };
        let table = ours("fields");
        // Names show only while network name resolution (`n`) is on.
        assert_eq!(table.contains("ask.test"), flags != "d", "{flags}: {table}");
        for format in ["json", "ek"] {
            let text = ours(format);
            // The same names as in the table, once each.
            assert_eq!(
                text.matches("ask.test").count(),
                table.matches("ask.test").count(),
                "{flags} {format}: {text}"
            );
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// A field that is not a plain stored value goes the long way, in JSON and EK: a protocol layer
/// (`field#N`), a flag taken from its parent, a protocol name and a resolved MAC address.
#[test]
fn special_fields_keep_their_own_values() {
    let layers_of = |capture: &str, filter: &str, fields: &[&str]| {
        let mut args = vec!["-T", "ek"];
        for f in fields {
            args.extend(["-e", f]);
        }
        run_on(capture, filter, &args)
            .lines()
            .nth(1)
            .unwrap()
            .to_owned()
    };
    // The second IP layer of a packet quoted in an ICMP error, and the protocol lines.
    assert_eq!(
        layers_of("icmp.pcap", "frame.number==7", &["ip.src#2", "ip", "frame"]),
        r#"{"timestamp":"1700000003569","layers":{"ip_src#2":["10.0.0.5"],"ip":["Internet Protocol Version 4, Src: 10.0.0.1, Dst: 10.0.0.5","Internet Protocol Version 4, Src: 10.0.0.5, Dst: 93.184.216.34"],"frame":["Frame 7: Packet, 102 bytes on wire (816 bits), 102 bytes captured (816 bits)"]}}"#
    );
    // Flags are bits of another field, shown as words.
    assert_eq!(
        layers_of(
            "small.pcap",
            "tcp.flags.syn==1",
            &["tcp.flags.syn", "tcp.flags.ack"]
        ),
        r#"{"timestamp":"1700000000000","layers":{"tcp_flags_syn":["True"],"tcp_flags_ack":["False"]}}"#
    );
    // A MAC address with a known name shows the name, not the address.
    assert_eq!(
        layers_of(
            "arp.pcap",
            "frame.number==1",
            &["eth.src_resolved", "eth.dst_resolved", "eth.src"]
        ),
        r#"{"timestamp":"1700000000000","layers":{"eth_src_resolved":["aa:bb:cc:00:00:0a"],"eth_dst_resolved":["Broadcast"],"eth_src":["aa:bb:cc:00:00:0a"]}}"#
    );
    // The same in JSON.
    let json = run_on(
        "arp.pcap",
        "frame.number==1",
        &[
            "-T",
            "json",
            "-e",
            "eth.dst_resolved",
            "-e",
            "tcp.flags.syn",
            "-e",
            "ip",
        ],
    );
    assert!(
        json.contains("\"eth.dst_resolved\": [\n          \"Broadcast\"\n        ]"),
        "{json}"
    );
    let json = run_on(
        "small.pcap",
        "tcp.flags.syn==1",
        &["-T", "json", "-e", "tcp.flags.syn", "-e", "frame"],
    );
    assert!(
        json.contains("\"tcp.flags.syn\": [\n          \"True\"\n        ]"),
        "{json}"
    );
    assert!(
        json.contains("\"frame\": [\n          \"Frame 1:"),
        "{json}"
    );
    let json = run(&["-T", "json", "-e", "ip.src#2"]);
    assert!(
        json.contains("\"ip.src#2\": [\n          \"10.0.0.5\"\n        ]"),
        "{json}"
    );
}

/// A TCP segment from port 40000 to port 80.
fn segment(seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 12];
    out.extend([8, 0, 0x45, 0]);
    out.extend((payload.len() as u16 + 40).to_be_bytes());
    out.extend([0, 1, 0, 0, 64, 6, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2]);
    out.extend([0x9c, 0x40, 0, 80]);
    out.extend(seq.to_be_bytes());
    out.extend([0, 0, 0, 1, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    out.extend(payload);
    out
}

/// A tab in a text field is written as each format and release writes it, distinct from a backslash
/// and a `t`, and a filter sees the tab (observed on tshark 4.2.2, 4.4.19 and 4.6.10; #1241, #1262).
fn check_controls(name: &str, field: &str, data: &[u8]) {
    let file = format!("oxishark-controls-{name}-{}.pcap", std::process::id());
    let path = std::env::temp_dir().join(file);
    std::fs::write(&path, data).unwrap();
    let ours = |compat: &str, args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
            .arg("-r")
            .arg(&path)
            .args(["-e", field])
            .args(args)
            .env("OXISHARK_COMPAT", compat)
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    };
    let filter = format!(r#"-Y{field} contains "a\tb""#);
    assert_eq!(ours("4.2.2", &[&filter, "-Tfields"]), "a\\tb\x07\\t\n");
    for compat in ["4.4.19", "4.6.10"] {
        assert_eq!(ours(compat, &[&filter, "-Tfields"]), "a\\tb\\a\\\\t\n");
    }
    for format in ["-Tjson", "-Tek"] {
        let text = ours("4.6.10", &[&filter, format]);
        assert!(text.contains(r#""a\tb\u0007\\t""#), "{field}: {text}");
    }
    let none = format!(r#"-Y{field} contains "a\\tb""#);
    assert_eq!(ours("4.6.10", &[&none, "-Tfields"]), "");
    std::fs::remove_file(path).unwrap();
}

/// The same when the message is put together from two segments.
#[test]
fn control_characters_in_http_fields() {
    let first = b"GET a\tb\x07\\t HTTP/1.1\r\nHost: a\tb\x07\\t\r\nUser-Agent: a\tb\x07\\t\r\n";
    let whole = [&first[..], b"\r\n"].concat();
    let one = pcap(&[segment(1, &whole)]);
    let two = pcap(&[segment(1, first), segment(1 + first.len() as u32, b"\r\n")]);
    for field in ["http.request.uri", "http.host", "http.user_agent"] {
        check_controls(&format!("{field}-one"), field, &one);
        check_controls(&format!("{field}-two"), field, &two);
    }
}

#[test]
fn control_characters_in_dhcp_fields() {
    let text = b"a\tb\x07\\t";
    let mut message = vec![1, 1, 6, 0];
    message.resize(44, 0);
    message.extend(text);
    message.resize(236, 0);
    message.extend([99, 130, 83, 99, 53, 1, 1, 12, text.len() as u8]);
    message.extend(text);
    message.push(255);
    let mut frame = vec![0; 12];
    frame.extend([8, 0, 0x45, 0]);
    frame.extend((message.len() as u16 + 28).to_be_bytes());
    frame.extend([0, 1, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255]);
    frame.extend([0, 68, 0, 67]);
    frame.extend((message.len() as u16 + 8).to_be_bytes());
    frame.extend([0, 0]);
    frame.extend(message);
    let data = pcap(&[frame]);
    for field in ["dhcp.server", "dhcp.option.hostname"] {
        check_controls(field, field, &data);
    }
}

/// Replay a response's URI relative to the destination's HTTP messages (#1066).
fn check_uri_replay(packets: &[Vec<u8>], want: &[&str], desegment: bool) {
    use std::io::Write;
    use std::process::Stdio;

    let data = pcap(packets);
    for format in ["json", "ek"] {
        for reference in [true, false] {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_oxishark"));
            if reference {
                cmd.arg("--reference");
            }
            if !desegment {
                cmd.args(["-o", "tcp.desegment_tcp_streams:FALSE"]);
            }
            let mut child = cmd
                .args([
                    "-r",
                    "-",
                    "-Y",
                    "http.response.code",
                    "-T",
                    format,
                    "-e",
                    "frame.number",
                    "-e",
                    "http.request.uri",
                ])
                .env("OXISHARK_COMPAT", "4.6.4")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(&data).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            let text = String::from_utf8(out.stdout).unwrap();
            let (layers, frame, uri) = if format == "json" {
                let rows: serde_json::Value = serde_json::from_str(&text).unwrap();
                assert_eq!(rows.as_array().unwrap().len(), 1);
                (
                    rows.pointer("/0/_source/layers").unwrap().clone(),
                    "frame.number",
                    "http.request.uri",
                )
            } else {
                let lines: Vec<_> = text.lines().collect();
                assert_eq!(lines.len(), 2);
                let row: serde_json::Value = serde_json::from_str(lines.last().unwrap()).unwrap();
                (
                    row.get("layers").unwrap().clone(),
                    "frame_number",
                    "http_request_uri",
                )
            };
            assert_eq!(
                layers.get(frame).unwrap(),
                &serde_json::json!([packets.len().to_string()])
            );
            assert_eq!(
                layers.get(uri).unwrap(),
                &serde_json::json!(want),
                "{cmd:?}"
            );
        }
    }
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

#[test]
fn response_uri_order() {
    let a = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n";
    let b = b"GET /b HTTP/1.1\r\nHost: h\r\n\r\n";
    let combined = [&a[..], b, OK].concat();
    for desegment in [true, false] {
        let want = ["/a", "/b", "/b"];
        check_uri_replay(&[segment(1, &combined)], &want, desegment);
        check_uri_replay(
            &[segment(1, a), segment(1 + a.len() as u32, &combined)],
            &want,
            desegment,
        );
    }
}

#[test]
fn response_uri_tab() {
    let request = segment(1, b"GET /a\tb HTTP/1.1\r\nHost: h\r\n\r\n");
    let reply = |seq, data: &[u8]| {
        let mut frame = segment(seq, data);
        // Reverse IPv4 addresses and TCP ports.
        frame.swap(29, 33);
        frame.swap(34, 36);
        frame.swap(35, 37);
        frame
    };
    for desegment in [true, false] {
        check_uri_replay(&[request.clone(), reply(1, OK)], &["/a\tb"], desegment);
    }
    check_uri_replay(
        &[
            request,
            reply(1, OK.split_at(30).0),
            reply(31, OK.split_at(30).1),
        ],
        &["/a\tb"],
        true,
    );
}
