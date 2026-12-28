//! `-T json` and `-T ek` write the stored values of a plain field as they are (#767): repeated
//! values, `-E occurrence`, an alias of two fields, a field the frame lacks and the frame number.
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;

fn run(args: &[&str]) -> String {
    let capture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/examples/icmp.pcap");
    let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .arg("-r")
        .arg(capture)
        .args(["-Y", "frame.number==7"])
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
