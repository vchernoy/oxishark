//! Pin the order of layer, hex, field and destination checks at the actual CLI boundary.
#![allow(clippy::expect_used)]
use std::process::{Command, Output};

const PROFILES: [Option<&str>; 6] = [
    Some("4.0.17"),
    Some("4.2.2"),
    Some("4.4.19"),
    Some("4.6.4"),
    Some("4.6.10"),
    None,
];

fn run(profile: Option<&str>, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_oxishark"));
    command.env_remove("OXISHARK_COMPAT").env("TZ", "UTC");
    if let Some(profile) = profile {
        command.env("OXISHARK_COMPAT", profile);
    }
    command.args(args).output().expect("run oxishark")
}

fn reject(profile: Option<&str>, args: &[&str], code: i32, stderr: &str) {
    // Invalid combinations must fail before attempting to open this capture.
    let mut input = vec!["-n", "-r", "no-such-layer-test-capture.pcap"];
    input.extend_from_slice(args);
    let output = run(profile, &input);
    assert_eq!(output.status.code(), Some(code), "{profile:?}: {args:?}");
    assert!(output.stdout.is_empty(), "{profile:?}: {args:?}");
    assert_eq!(output.stderr, stderr.as_bytes(), "{profile:?}: {args:?}");
}

const HEX: &str = "oxishark: Raw packet hex data can only be printed as text, PostScript, JSON, JSONRAW or EK JSON\n";
const COLOR: &str = "oxishark: --color with jsonraw or PDML requires packet coloring rules\n";
const UNKNOWN: &str =
    "oxishark: Some fields aren't valid or aren't supported yet:\n\t__unknown_layer__\n";
const OVERWRITE: &str =
    "oxishark: -j or -J was already specified. Overwriting previous protocol filter.\n";
const LAYERS: &str = "oxishark: layer filters require selected JSON, PDML or EK fields\n";
const DUPLICATE: &str =
    "oxishark: --no-duplicate-keys can only be used with \"-T json\" and \"-T jsonraw\"\n";
const VERBOSE: &str = "oxishark: -V and -O currently require selected PDML fields\n";

#[test]
fn layer_errors_precede_hex_fields_and_destination() {
    for profile in PROFILES {
        let legacy = profile == Some("4.0.17");
        reject(
            profile,
            &[
                "-Tpdml",
                "-e",
                "frame.number",
                "--color",
                "-j",
                "__unknown_layer__",
                "-x",
                "-F",
                "pcap",
            ],
            if legacy { 1 } else { 2 },
            if legacy { HEX } else { COLOR },
        );
        reject(
            profile,
            &[
                "-Tpdml",
                "-e",
                "frame.number",
                "-j",
                "__unknown_layer__",
                "-x",
                "-F",
                "pcap",
            ],
            1,
            if legacy { HEX } else { UNKNOWN },
        );
        let legacy_warning = format!("{OVERWRITE}{HEX}");
        reject(
            profile,
            &[
                "-Tpdml",
                "-e",
                "frame.number",
                "-j",
                "frame",
                "-J",
                "dns",
                "-x",
                "-F",
                "pcap",
            ],
            1,
            if legacy { &legacy_warning } else { HEX },
        );
        reject(
            profile,
            &[
                "-Tfields",
                "-e",
                "frame.number",
                "-j",
                "dns",
                "--no-duplicate-keys",
                "-x",
                "-F",
                "pcap",
            ],
            2,
            LAYERS,
        );
        reject(
            profile,
            &[
                "-Tfields",
                "-e",
                "__bad_field__",
                "--no-duplicate-keys",
                "-x",
                "-F",
                "pcap",
            ],
            1,
            DUPLICATE,
        );
        reject(
            profile,
            &[
                "-V",
                "-Tfields",
                "-e",
                "frame.number",
                "-j",
                "__unknown_layer__",
                "-x",
                "-F",
                "pcap",
            ],
            2,
            VERBOSE,
        );
    }
}

#[test]
fn selected_fields_and_identity_are_unchanged() {
    let capture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/samples/dns_basic.pcap"
    );
    for profile in PROFILES {
        let dns = run(
            profile,
            &[
                "-nr",
                capture,
                "-Tfields",
                "-eframe.number",
                "-edns.qry.name",
                "-Ydns",
            ],
        );
        assert!(dns.status.success(), "{profile:?}: {dns:?}");
        assert_eq!(
            dns.stdout, b"1\talpha.example\n3\tbeta.example\n",
            "{profile:?}"
        );
        assert!(dns.stderr.is_empty(), "{profile:?}");
        let pdml = run(
            profile,
            &[
                "-nr",
                capture,
                "-Tpdml",
                "-e",
                "frame.number",
                "-e",
                "dns.qry.name",
                "-j",
                "dns",
            ],
        );
        assert!(pdml.status.success(), "{profile:?}: {pdml:?}");
        assert!(pdml.stderr.is_empty(), "{profile:?}");
        let text = String::from_utf8(pdml.stdout).expect("PDML UTF-8");
        assert!(
            text.contains("<pdml")
                && text.contains("alpha.example")
                && text.contains("beta.example"),
            "{profile:?}"
        );

        for (long, short) in [("--help", "-h"), ("--version", "-v")] {
            let a = run(profile, &[long]);
            let b = run(profile, &[short]);
            assert!(
                a.status.success() && b.status.success(),
                "{profile:?}: {long}"
            );
            assert_eq!(a.stdout, b.stdout, "{profile:?}: {long}");
            assert!(!a.stdout.is_empty(), "{profile:?}: {long}");
            assert!(
                a.stderr.is_empty() && b.stderr.is_empty(),
                "{profile:?}: {long}"
            );
        }
    }
}
