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
    let mut gzip = oxishark_core::compress::Encoder::gzip(Vec::new());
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
    assert_eq!(duplicate.stdout, [] as [u8; 0]);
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

/// An IPv4 packet over Ethernet. `client` sends from port 40000 and the other end from `port`.
fn packet(client: bool, protocol: u8, transport: &[u8]) -> Vec<u8> {
    let mut d = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0, 0x45, 0];
    d.extend(u16::try_from(20 + transport.len()).unwrap().to_be_bytes());
    d.extend([0, 0, 0x40, 0, 64, protocol, 0, 0]);
    let (a, b) = ([10, 0, 0, 1], [10, 0, 0, 2]);
    d.extend(if client { [a, b] } else { [b, a] }.concat());
    d.extend(transport);
    d
}

/// The two ends of one TCP connection with the next sequence number of each.
struct Talk {
    port: u16,
    next: [u32; 2],
}

impl Talk {
    fn segment(&self, client: bool, seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let ports = if client {
            [40000, self.port]
        } else {
            [self.port, 40000]
        };
        let mut d: Vec<u8> = ports.iter().flat_map(|p| p.to_be_bytes()).collect();
        d.extend(seq.to_be_bytes());
        d.extend(self.next[usize::from(client)].to_be_bytes());
        d.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        d.extend(data);
        packet(client, 6, &d)
    }

    fn send(&mut self, client: bool, data: &[u8]) -> Vec<u8> {
        let side = usize::from(!client);
        let d = self.segment(client, self.next[side], 0x18, data);
        self.next[side] += u32::try_from(data.len()).unwrap();
        d
    }

    /// A connection and its three opening segments.
    fn open(port: u16, frames: &mut Vec<Vec<u8>>) -> Self {
        let mut talk = Self {
            port,
            next: [1000, 0],
        };
        frames.push(talk.segment(true, 1000, 0x02, &[]));
        talk.next = [1001, 5000];
        frames.push(talk.segment(false, 5000, 0x12, &[]));
        talk.next = [1001, 5001];
        frames.push(talk.segment(true, 1001, 0x10, &[]));
        talk
    }
}

/// HTTP responses without a body, back to back.
fn responses(codes: &[u16]) -> Vec<u8> {
    let mut d = Vec::new();
    for code in codes {
        write!(d, "HTTP/1.1 {code} Text\r\nContent-Length: 0\r\n\r\n").unwrap();
    }
    d
}

/// DNS responses with these response codes to `a. A IN`, as DNS over TCP sends them.
fn answers(codes: &[u8]) -> Vec<u8> {
    let mut d = Vec::new();
    for (id, code) in (1..).zip(codes) {
        d.extend([0, 19, 0, id, 0x81, 0x80 | code, 0, 1, 0, 0, 0, 0, 0, 0]);
        d.extend([1, b'a', 0, 0, 1, 0, 1]);
    }
    d
}

/// Frames with several messages, a keep-alive and a frame that the capture cuts.
fn several_messages() -> Vec<u8> {
    let mut frames = Vec::new();
    let mut http = Talk::open(80, &mut frames);
    let get = "GET / HTTP/1.1\r\nHost: a\r\n\r\n".repeat(9);
    frames.push(http.send(true, get.as_bytes()));
    for codes in [
        &[302, 503][..], // frame 5: 503 is no 4xx, and 302 does not make it one
        &[404, 200],
        &[404, 500],
        &[200, 999], // frame 8: neither 4xx nor 5xx
        &[599],
    ] {
        frames.push(http.send(false, &responses(codes)));
    }
    frames.push(http.segment(true, http.next[0], 0x10, &[]));
    frames.push(http.segment(true, http.next[0] - 1, 0x10, &[])); // frame 11: keep-alive
    frames.push(http.segment(false, http.next[1], 0x10, &[])); // and its answer
    let mut dns = Talk::open(53, &mut frames);
    for codes in [&[0, 5][..], &[2, 3], &[0], &[1], &[15, 2], &[4]] {
        frames.push(dns.send(false, &answers(codes)));
    }
    let mut d = [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0].to_vec();
    d.extend([0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    let last = frames.len() + 1;
    let udp = [&[0x9c, 0x40, 0x27, 0x10, 0, 108, 0, 0][..], &[0; 100]].concat();
    frames.push(packet(true, 17, &udp));
    for (i, frame) in (1..).zip(&frames) {
        // (the capture has only the headers of the last one)
        let captured = &frame[..if i == last { 42 } else { frame.len() }];
        d.extend(u32::try_from(i).unwrap().to_le_bytes());
        d.extend([0; 4]);
        for part in [captured, frame] {
            d.extend(u32::try_from(part.len()).unwrap().to_le_bytes());
        }
        d.extend(captured);
    }
    d
}

/// The frames of `"1-3 7"`.
fn numbers(ranges: &str) -> Vec<u64> {
    ranges
        .split(' ')
        .flat_map(|r| {
            let (a, b) = r.split_once('-').unwrap_or((r, r));
            a.parse().unwrap()..=b.parse::<u64>().unwrap()
        })
        .collect()
}

/// The frames that tshark 4.6.10 selects with the filter of each group. A group that is not named
/// has none, so a filter of another group cannot stand in for the right one.
#[test]
fn every_group_has_the_expected_frames() {
    let example = |name| std::fs::read(fixture(name)).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for (name, bytes, expected) in [
        (
            "bad.pcap",
            example("bad.pcap"),
            &[
                (
                    "malformed",
                    "21-28 30-41 43-46 49-56 58-61 64-71 73-86 88-89 104 108-112 114 119 156 162 \
                     175-177 181",
                ),
                ("checksum", "89-93 153 164-166 170-172"),
                ("lost", "8"),
                ("ack-lost", "62"),
                ("out-of-order", "16-17 139"),
                ("rst", "18-19"),
                (
                    "retransmission",
                    "5-6 9-11 97 101-102 105-106 121-122 125 127 129-131 133-135 140 142-150",
                ),
                ("spurious-retransmission", "106 127 129-131 133-135"),
                ("duplicate-ack", "12-15"),
            ][..],
        ),
        (
            "retransmission.pcap",
            example("retransmission.pcap"),
            &[
                ("retransmission", "14 19"),
                ("fast-retransmission", "14"),
                ("duplicate-ack", "11-13 18"),
            ],
        ),
        (
            "teardown.pcap",
            example("teardown.pcap"),
            &[
                ("zero-window", "38"),
                ("window-full", "37"),
                ("rst", "29 31"),
            ],
        ),
        (
            "nxdomain.pcap",
            example("nxdomain.pcap"),
            &[
                ("servfail", "10"),
                ("nxdomain", "4 8 16"),
                ("dns-error", "12"),
            ],
        ),
        (
            "several messages",
            several_messages(),
            &[
                ("short", "22"),
                ("servfail", "17 20"),
                ("http-5xx", "5 7 9"),
                ("keep-alive", "11"),
                ("nxdomain", "17"),
                ("dns-error", "16 19-21"),
                ("http-4xx", "6-7"),
            ],
        ),
    ] {
        let out = pipe(&["problems", "-", "--json"], &bytes);
        assert!(out.status.success(), "{name} {out:?}");
        for group in value(&out)["groups"].as_array().unwrap() {
            let id = group["id"].as_str().unwrap();
            let frames = expected.iter().find(|(e, _)| *e == id);
            seen.extend(frames.map(|(e, _)| *e));
            let frames = frames.map_or_else(Vec::new, |(_, r)| numbers(r));
            assert_eq!(group["frames"], json!(frames), "{name} {id}");
        }
    }
    let ids = oxishark_filter::problems::GROUPS.iter().map(|g| g.id);
    assert_eq!(seen, ids.collect());
}

/// The text of a command on an example, which must succeed.
fn text(args: &[&str], example: &str) -> String {
    let (name, more) = args.split_first().unwrap();
    let mut cmd = command();
    let out = cmd.arg(name).arg(fixture(example)).args(more).output();
    let out = out.unwrap();
    assert!(out.status.success(), "{args:?} {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn the_text_lists_the_checks_that_found_something() {
    let some = text(&["problems"], "nxdomain.pcap");
    let listed: Vec<&str> = some.lines().filter(|l| l.contains(" frames (")).collect();
    assert_eq!(listed.len(), 3, "{some}");
    let end = "16 other checks found nothing (--all lists them).\n\
        Groups can overlap; these are frame counts, not a total of distinct problem frames.\n";
    assert!(some.ends_with(end), "{some}");
    assert!(some.lines().count() <= 24, "{some}");

    let none = text(&["problems"], "small.pcap");
    let end = "analysis: complete\nNo problems found by 19 checks (--all lists them).\n";
    assert!(none.ends_with(end), "{none}");
    // No claim about packets that are not there.
    let scope = text(&["problems", "-Y", "sctp"], "small.pcap");
    assert!(scope.ends_with("No frames in scope.\n"), "{scope}");

    let all = text(&["problems", "--all"], "nxdomain.pcap");
    assert_eq!(all.matches(" frames (").count(), 19, "{all}");
    assert!(!all.contains("--all"), "{all}");
    // A check that was asked for is listed, with its zero.
    let one = text(&["problems", "--group", "rst"], "nxdomain.pcap");
    assert!(one.contains("Warning rst: 0 frames"), "{one}");
    assert!(!one.contains("--all"), "{one}");

    for name in ["problems", "analyze"] {
        let file = fixture("small.pcap");
        let out = command()
            .arg(name)
            .arg(file)
            .args(["--all", "--json"])
            .output();
        let out = out.unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("--all"));
    }
}

#[test]
fn the_overview_fits_on_a_screen() {
    let some = text(&["analyze"], "nxdomain.pcap");
    assert!(some.lines().count() <= 24, "{some}");
    assert!(some.contains("\nNotices: not evaluated.\n"), "{some}");
    let all = text(&["analyze", "--all"], "nxdomain.pcap");
    assert_eq!(all.matches(" frames (").count(), 19, "{all}");
    // The remark on failed attempts is for a capture that has some.
    let failed = text(&["analyze"], "bad.pcap");
    let remark = "Notices: not evaluated. Failed TCP attempts do not prove packet loss.\n";
    let attempts = !failed.contains(" 0 failed TCP attempts");
    assert_eq!(failed.contains(remark), attempts, "{failed}");
}

#[test]
fn a_scope_on_the_layers_of_a_frame_selects_what_the_protocol_does() {
    let path = fixture("varied.pcap");
    let scoped = |scope: &str| machine(&path, scope)["capture"]["scoped_frames"].as_u64();
    let dns = scoped("dns");
    assert!(dns > Some(0));
    assert_eq!(scoped(r#"frame.protocols contains "dns""#), dns);
    let rest = scoped("!dns");
    assert!(rest > Some(0));
    assert_eq!(scoped(r#"!(frame.protocols contains "dns")"#), rest);
}
