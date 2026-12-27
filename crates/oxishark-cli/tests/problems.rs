//! Problems CLI result and exact frame-selector contracts. WASM parity is checked in `tools/wasm/check.mjs`.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

use serde_json::{Value, json};
use std::{
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

fn command() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_oxishark"));
    cmd.env("OXISHARK_COMPAT", "4.6.10")
        .env_remove("OXISHARK_MAX_FLOWS");
    cmd
}

fn fixture(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../web/examples")
        .join(name)
}

fn value(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap()
}

fn pipe(args: &[&str], bytes: &[u8]) -> Output {
    let mut child = command()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    child.wait_with_output().unwrap()
}

fn machine(path: &Path, scope: &str) -> Value {
    let result = command()
        .args(["problems", path.to_str().unwrap(), "-Y", scope, "--json"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let v = value(&result);
    assert_eq!(v["analysis_complete"], true);
    v
}

#[test]
fn cli_groups_and_exact_selector_frames_agree() {
    for name in [
        "nxdomain.pcap",
        "retransmission.pcap",
        "teardown.pcap",
        "bad.pcap",
        "reassembly.pcap",
    ] {
        let path = fixture(name);
        for scope in ["", "tcp", "frame.number >= 8 && (dns || tcp)"] {
            let cli = machine(&path, scope);
            assert_eq!(cli["scope"], scope);
            assert_eq!(cli["capture"]["read_status"], "complete");
            let groups = cli["groups"].as_array().unwrap();
            assert_eq!(groups.len(), 19);
            let expected_ids = oxishark_filter::problems::GROUPS
                .iter()
                .map(|g| g.id)
                .collect::<Vec<_>>();
            assert_eq!(
                groups
                    .iter()
                    .map(|g| g["id"].as_str().unwrap())
                    .collect::<Vec<_>>(),
                expected_ids
            );
            for group in groups {
                let selector = group["selector"].as_str().unwrap();
                let result = command()
                    .args([
                        "-n",
                        "-r",
                        path.to_str().unwrap(),
                        "-Y",
                        selector,
                        "-T",
                        "fields",
                        "-e",
                        "frame.number",
                    ])
                    .output()
                    .unwrap();
                assert!(
                    result.status.success(),
                    "{name} {scope} {selector} {result:?}"
                );
                let all: Vec<u64> = String::from_utf8(result.stdout)
                    .unwrap()
                    .lines()
                    .map(|s| s.parse().unwrap())
                    .collect();
                assert_eq!(group["count"], all.len(), "{name} {scope} {selector}");
                assert_eq!(
                    group["frames"],
                    json!(all.iter().take(100).collect::<Vec<_>>()),
                    "{name} {scope} {selector}"
                );
                assert_eq!(group["omitted_frames"], all.len().saturating_sub(100));
            }
        }
    }
    let report = machine(&fixture("nxdomain.pcap"), "");
    let groups = report["groups"].as_array().unwrap();
    let frames = |id| &groups.iter().find(|g| g["id"] == id).unwrap()["frames"];
    assert_eq!(*frames("nxdomain"), json!([4, 8, 16]));
    assert_eq!(*frames("servfail"), json!([10]));
    assert_eq!(*frames("dns-error"), json!([12]));
    let report = machine(&fixture("retransmission.pcap"), "frame.number >= 14");
    let groups = report["groups"].as_array().unwrap();
    assert_eq!(
        groups.iter().find(|g| g["id"] == "retransmission").unwrap()["frames"],
        json!([14, 19])
    );
}

#[test]
fn sample_cap_stdin_gzip_partial_and_invalid_scope() {
    let bytes = std::fs::read(fixture("nxdomain.pcap")).unwrap();
    // Retain one global header and repeat record stream (200 × 3 NXDOMAIN hits).
    let mut many = bytes[..24].to_vec();
    for _ in 0..200 {
        many.extend_from_slice(&bytes[24..]);
    }
    let args = ["problems", "-", "--group", "nxdomain", "--json"];
    let result = pipe(&args, &many);
    assert!(result.status.success(), "{result:?}");
    let v = value(&result);
    assert_eq!(v["groups"].as_array().unwrap().len(), 1);
    assert_eq!(v["groups"][0]["count"], 600);
    assert_eq!(v["groups"][0]["frames"].as_array().unwrap().len(), 100);
    assert_eq!(v["groups"][0]["omitted_frames"], 500);
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(&many).unwrap();
    let compressed = pipe(&args, &gzip.finish().unwrap());
    assert!(compressed.status.success(), "{compressed:?}");
    assert_eq!(value(&compressed), v);
    let cut = pipe(&args, &bytes[..bytes.len() - 3]);
    assert_eq!(cut.status.code(), Some(14), "{cut:?}");
    let report = value(&cut);
    assert_eq!(report["capture"]["read_status"], "partial");
    assert_eq!(report["analysis_complete"], false);
    assert_eq!(report["capture"]["frames"], 15);
    assert_eq!(report["groups"][0]["frames"], json!([4, 8]));
    assert!(String::from_utf8_lossy(&cut.stderr).contains("cut short"));
    let zero = pipe(
        &["problems", "-", "-Y", "frame.number > 99", "--json"],
        &bytes,
    );
    assert!(zero.status.success(), "{zero:?}");
    let v = value(&zero);
    assert_eq!(v["capture"]["scoped_frames"], 0);
    assert_eq!(v["analysis_complete"], true);
    assert!(
        v["groups"]
            .as_array()
            .unwrap()
            .iter()
            .all(|g| g["count"] == 0)
    );
    for (flag, text) in [("--group", "no-such-group"), ("-Y", "no.such.field >")] {
        let out = command()
            .args(["problems", "no-such-file.pcap", flag, text, "--json"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert_eq!(out.stdout, [] as [u8; 0]);
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(if flag == "-Y" {
                "invalid scope"
            } else {
                "unknown Problems group"
            })
        );
    }
    let text = pipe(&["problems", "-", "--group", "nxdomain"], &bytes);
    assert!(text.status.success());
    assert!(String::from_utf8_lossy(&text.stdout).contains("nxdomain: 3 frames"));
}

#[test]
fn dropped_state_is_not_a_complete_result() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/samples/tcp_eviction.pcap");
    let run = |strict: bool, room: &str| {
        let mut cmd = command();
        cmd.env("OXISHARK_MAX_FLOWS", room)
            .args(["problems", path.to_str().unwrap(), "--json"]);
        if strict {
            cmd.arg("--ox-strict");
        }
        cmd.output().unwrap()
    };
    let out = run(false, "1");
    let strict = run(true, "1");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(strict.status.code(), Some(20), "{strict:?}");
    assert_eq!(out.stdout, strict.stdout);
    assert_eq!(out.stderr, strict.stderr);
    let report = value(&out);
    assert_eq!(report["capture"]["read_status"], "complete");
    assert_eq!(report["analysis_complete"], false);
    assert!(report["lost_state"]["tcp_conversations"].as_u64().unwrap() > 0);
    assert!(String::from_utf8_lossy(&out.stderr).contains("forgot"));

    let healthy = run(true, "2");
    assert_eq!(healthy.status.code(), Some(0), "{healthy:?}");
    assert_eq!(value(&healthy)["analysis_complete"], true);

    let duplicate = command()
        .args([
            "problems",
            "not-a-capture",
            "--ox-strict",
            "--ox-strict",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(duplicate.status.code(), Some(2), "{duplicate:?}");
    assert!(duplicate.stdout.is_empty());
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("repeated"));
}

#[test]
fn strict_state_keeps_capture_failure_status() {
    let bytes = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/samples/tcp_eviction.pcap"),
    )
    .unwrap();
    let cut = &bytes[..bytes.len() - 5];
    let run = |strict: bool| {
        let mut cmd = command();
        cmd.env("OXISHARK_MAX_FLOWS", "1")
            .args(["problems", "-", "--json"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if strict {
            cmd.arg("--ox-strict");
        }
        let mut child = cmd.spawn().unwrap();
        child.stdin.take().unwrap().write_all(cut).unwrap();
        child.wait_with_output().unwrap()
    };
    let plain = run(false);
    let strict = run(true);
    assert_eq!(plain.status.code(), Some(14), "{plain:?}");
    assert_eq!(strict.status.code(), Some(14), "{strict:?}");
    assert_eq!(plain.stdout, strict.stdout);
    let v = value(&strict);
    assert_eq!(v["capture"]["read_status"], "partial");
    assert_eq!(v["analysis_complete"], false);
    assert!(v["lost_state"]["tcp_conversations"].as_u64().unwrap() > 0);
    let message = String::from_utf8_lossy(&strict.stderr);
    assert!(message.contains("cut short"), "{message}");
    assert!(message.contains("forgot"), "{message}");
}

#[test]
fn pcapng_record_options_match_the_exact_scoped_filter() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/samples/dns_basic.pcapng");
    let bytes = std::fs::read(&path).unwrap();
    let scope = "frame.interface_id == 0";
    let out = pipe(&["problems", "-", "-Y", scope, "--json"], &bytes);
    assert!(out.status.success(), "{out:?}");
    let cli = value(&out);
    let direct = command()
        .args([
            "-n",
            "-r",
            path.to_str().unwrap(),
            "-Y",
            scope,
            "-T",
            "fields",
            "-e",
            "frame.number",
        ])
        .output()
        .unwrap();
    assert!(direct.status.success(), "{direct:?}");
    assert_eq!(
        cli["capture"]["scoped_frames"],
        String::from_utf8(direct.stdout).unwrap().lines().count()
    );
    for group in cli["groups"].as_array().unwrap() {
        let selector = group["selector"].as_str().unwrap();
        let direct = command()
            .args([
                "-n",
                "-r",
                path.to_str().unwrap(),
                "-Y",
                selector,
                "-T",
                "fields",
                "-e",
                "frame.number",
            ])
            .output()
            .unwrap();
        assert!(direct.status.success(), "{direct:?}");
        let frames: Vec<u64> = String::from_utf8(direct.stdout)
            .unwrap()
            .lines()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(group["count"], frames.len());
        assert_eq!(group["frames"], json!(frames));
    }
}
