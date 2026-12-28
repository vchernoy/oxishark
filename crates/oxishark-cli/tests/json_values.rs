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
