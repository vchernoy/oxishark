//! Problems CLI results and real Web Session counts/filter rows.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

use oxishark_wasm::Session;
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
fn web_cli_and_exact_selector_frames_agree() {
    for name in [
        "nxdomain.pcap",
        "retransmission.pcap",
        "teardown.pcap",
        "bad.pcap",
        "reassembly.pcap",
    ] {
        let path = fixture(name);
        let mut web = Session::new(&std::fs::read(&path).unwrap()).unwrap();
        for scope in ["", "tcp", "frame.number >= 8 && (dns || tcp)"] {
            let cli = machine(&path, scope);
            assert_eq!(cli["scope"], scope);
            assert_eq!(cli["capture"]["frames"], web.frames());
            assert_eq!(cli["capture"]["read_status"], "complete");
            assert!(
                web.stats_begin("problems", scope)
                    .starts_with("{\"ok\":true")
            );
            while web.stats_progress()[2] == 0.0 {
                assert!(web.stats_step(50) > 0);
            }
            let web_result: Value = serde_json::from_str(&web.stats_result()).unwrap();
            let groups = cli["groups"].as_array().unwrap();
            let web_groups = web_result["groups"].as_array().unwrap();
            assert_eq!(groups.len(), 19);
            assert_eq!(groups.len(), web_groups.len());
            for (group, web_group) in groups.iter().zip(web_groups) {
                for key in ["id", "label", "severity", "summary", "filter", "count"] {
                    assert_eq!(group[key], web_group[key], "{name} {scope} {key} {group}");
                }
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
    let out = command()
        .env("OXISHARK_MAX_FLOWS", "1")
        .args(["problems", path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let report = value(&out);
    assert_eq!(report["capture"]["read_status"], "complete");
    assert_eq!(report["analysis_complete"], false);
    assert!(report["lost_state"]["tcp_conversations"].as_u64().unwrap() > 0);
    assert!(String::from_utf8_lossy(&out.stderr).contains("forgot"));
}

#[test]
fn pcapng_record_options_match_web_with_scoped_problems() {
    let bytes = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/samples/dns_basic.pcapng"),
    )
    .unwrap();
    let mut web = Session::new(&bytes).unwrap();
    let scope = "frame.interface_id == 0";
    let out = pipe(&["problems", "-", "-Y", scope, "--json"], &bytes);
    assert!(out.status.success(), "{out:?}");
    let cli = value(&out);
    assert!(
        web.stats_begin("problems", scope)
            .starts_with("{\"ok\":true")
    );
    while web.stats_progress()[2] == 0.0 {
        assert!(web.stats_step(50) > 0);
    }
    let res: Value = serde_json::from_str(&web.stats_result()).unwrap();
    for (g, w) in cli["groups"]
        .as_array()
        .unwrap()
        .iter()
        .zip(res["groups"].as_array().unwrap())
    {
        assert_eq!(g["count"], w["count"]);
    }
    assert!(web.set_filter(scope).starts_with("{\"ok\":true"));
    assert_eq!(
        cli["capture"]["scoped_frames"],
        web.scan(0, web.frames()).len()
    );
}
