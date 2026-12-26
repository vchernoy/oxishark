//! `--fingerprints`: JA3, JA3S and JA4 in `ssl.log`, HASSH in `ssh.log`, and rules on them.
//!
//! `tests/data/fingerprints.pcap` is written by `tools/corpus/gen_fingerprints.py`, which hashes the
//! lists it sends on its own and prints the values below; tshark 4.6.4 shows the same ones (the
//! KEXINIT that comes out of order with `-o tcp.reassemble_out_of_order:TRUE`). That the
//! columns equal the packet fields on every capture is tested in
//! `crates/oxishark-cli/tests/ox_log.rs`.

#![allow(clippy::panic, clippy::indexing_slicing, clippy::unwrap_used)]

mod common;

use common::rows;
use oxiwatch::{Logs, writer};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const CAPTURE: &str = "crates/oxiwatch/tests/data/fingerprints.pcap";

const JA3_A: &str = "a41491f361b8dad147a397271628636b";
const JA3_B: &str = "11138d9933242c3a03b6aad35a296476";
const JA4_A: &str = "t13d0406h2_e00fd9ffaebd_fb71836bce29";
const JA4_B: &str = "t13d0306h2_5559582ccdc4_fb71836bce29";
const JA3S: &str = "cce84e7a8b742462e40afb585a3e3ccc";
const HASSH: &str = "c1533aa117cdce0f56e7aa990addbb59";
const HASSH_SERVER: &str = "8985656db38fe37e2055f5105666e61e";

/// The logs of a capture with the fingerprint columns.
fn fingerprinted(capture: &str) -> BTreeMap<String, String> {
    let path = common::root().join(capture);
    let compat = oxishark_core::Compat::default();
    let Ok(mut reader) = oxishark_input::open_capture(path.to_str().unwrap(), true, compat) else {
        panic!("cannot open {capture}");
    };
    let mut logs = Logs::default().with_fingerprints();
    while let Ok(Some(frame)) = reader.next_frame() {
        logs.frame(&frame);
    }
    let text = |o: oxiwatch::Output| {
        let text = writer::text(o.spec, &o.rows, "x", "x");
        (o.spec.path.to_string(), text)
    };
    logs.finish().into_iter().map(text).collect()
}

#[test]
fn values_of_the_generated_clients() {
    let logs = fingerprinted(CAPTURE);
    let ssl = rows(&logs["ssl"], &["id.orig_h"]);
    let got: Vec<_> = ssl
        .iter()
        .map(|(host, r)| {
            (
                host.as_str(),
                r["ja3"].as_str(),
                r["ja3s"].as_str(),
                r["ja4"].as_str(),
            )
        })
        .collect();
    // In one piece, in segments that come out of order or twice, in two records and before a retry.
    // The hello of 10.9.1.6 lost a segment: like the packet field, there is nothing.
    let mut want = ["1", "3", "4", "5", "7"]
        .map(|k| (format!("10.9.1.{k}"), JA3_A, JA4_A))
        .to_vec();
    want.insert(1, ("10.9.1.2".into(), JA3_B, JA4_B));
    let want: Vec<_> = want
        .iter()
        .map(|(host, ja3, ja4)| (host.as_str(), *ja3, JA3S, *ja4))
        .collect();
    assert_eq!(got, want);

    let ssh = rows(&logs["ssh"], &["id.orig_h"]);
    let row = &ssh["10.9.2.1"];
    assert_eq!(
        (row["hassh"].as_str(), row["hasshServer"].as_str()),
        (HASSH, HASSH_SERVER)
    );
}

/// The columns come after those of Zeek, and change nothing else in any log.
#[test]
fn only_columns_are_added() {
    let data = "crates/oxiwatch/tests/data";
    let mut captures = vec![CAPTURE.to_string(), "web/examples/varied.pcap".to_string()];
    for name in ["holes.pcap.gz", "zeek_ssh.pcap", "zeek_ssh_live.pcap.gz"] {
        captures.push(format!("{data}/{name}"));
    }
    for entry in std::fs::read_dir(common::root().join(data).join("tls")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if !name.contains(".zeek-") {
            captures.push(format!("{data}/tls/{name}"));
        }
    }
    let mut cut = 0;
    for capture in &captures {
        let plain = common::oxiwatch(capture);
        let mut full = fingerprinted(capture);
        for (log, more) in [("ssl", "\tja3\tja3s\tja4"), ("ssh", "\thassh\thasshServer")] {
            let Some(text) = full.get_mut(log) else {
                continue;
            };
            assert!(!plain[log].contains(more) && text.contains(&format!("{more}\n")));
            let columns = more.matches('\t').count();
            let short = |line: &str| {
                if line.starts_with('#')
                    && !line.starts_with("#fields")
                    && !line.starts_with("#types")
                {
                    return format!("{line}\n");
                }
                let cells: Vec<&str> = line.split('\t').collect();
                cells[..cells.len() - columns].join("\t") + "\n"
            };
            *text = text.lines().map(short).collect();
            cut += 1;
        }
        assert_eq!(full, plain, "{capture}");
    }
    assert!(cut > 15, "{cut}");
}

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_oxiwatch"))
        .args(args)
        .output()
        .unwrap();
    let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
    (out.status.code(), text(out.stdout), text(out.stderr))
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oxiwatch-prints-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn columns(log: &Path) -> String {
    let text = std::fs::read_to_string(log).unwrap();
    let fields = text.lines().find(|l| l.starts_with("#fields"));
    fields.unwrap().to_owned()
}

/// The rule of issue #878: a list of client fingerprints.
#[test]
fn rules_on_a_list() {
    let dir = scratch("rules");
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    std::fs::write(dir.join("ja3.txt"), format!("# clients\n{JA3_B}\n")).unwrap();
    let text = format!(
        "set bad_ja3 text from \"ja3.txt\"
         rule TLS::Known_Bad_Client {{ log ssl; where ja3 in $bad_ja3; group id.orig_h, ja3; above 0 }}
         rule SSH::Known_Bad_Server {{ log ssh; where hasshServer == \"{HASSH_SERVER}\"; group id.orig_h; above 0 }}
         rule SSH::Other_Client {{ log ssh; where hassh == \"{HASSH_SERVER}\"; above 0 }}\n"
    );
    std::fs::write(dir.join("bad.rules"), text).unwrap();
    let (rules, logs) = (at("bad.rules"), at("logs"));
    let capture = common::root().join(CAPTURE);
    let capture = capture.to_str().unwrap();

    // The rules switch the columns on.
    let made = run(&["-r", capture, "--rules", &rules, "-d", &logs]);
    assert_eq!(made, (Some(0), String::new(), String::new()));
    let notices = |text: &str| -> Vec<(String, String)> {
        let rows = rows(text, &["note"]).into_iter();
        rows.map(|(note, r)| (note, r["msg"].clone())).collect()
    };
    let raised = std::fs::read_to_string(dir.join("logs/notice.log")).unwrap();
    let got = notices(&raised);
    let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["SSH::Known_Bad_Server", "TLS::Known_Bad_Client"]);
    let client = format!("id.orig_h=10.9.1.2 ja3={JA3_B}");
    assert!(got[1].1.contains(&client), "{raised}");
    assert_eq!(raised.matches("TLS::Known_Bad_Client").count(), 1);
    assert!(columns(&dir.join("logs/ssl.log")).ends_with("\tja3\tja3s\tja4"));
    assert!(columns(&dir.join("logs/ssh.log")).ends_with("\thassh\thasshServer"));

    // Also when the rows are written while the capture is read.
    let live = at("live");
    let (code, _, err) = run(&["-l", "-r", capture, "--rules", &rules, "-d", &live]);
    assert_eq!(code, Some(0), "{err}");
    let raised_live = std::fs::read_to_string(dir.join("live/notice.log")).unwrap();
    assert_eq!(notices(&raised_live), got);
    for log in ["ssl.log", "ssh.log"] {
        let of = |logs: &str| columns(&dir.join(logs).join(log));
        assert_eq!(of("live"), of("logs"));
    }

    // The same on those logs, and on logs without the columns.
    let again = ["--rules", &rules, "--stdout", "--logs"];
    let (code, out, err) = run(&[&again[..], &[&logs]].concat());
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert_eq!(notices(&out), got);
    let plain = at("plain");
    run(&["-r", capture, "-d", &plain]);
    assert!(columns(&dir.join("plain/ssl.log")).ends_with("\tsni_matches_cert"));
    let (code, out, err) = run(&[&again[..], &[&plain]].concat());
    assert_eq!((code, out.lines().count()), (Some(0), 0));
    let notes = ["ssl", "ssh", "ssh"]
        .iter()
        .zip(["ja3", "hasshServer", "hassh"]);
    let note = |(log, c): (&&str, &str)| {
        format!("oxiwatch: note: {log}.log in {plain} has no column {c}\n")
    };
    assert_eq!(err, notes.map(note).collect::<String>());

    let (code, _, err) = run(&["--logs", &logs, "--rules", &rules, "--fingerprints"]);
    assert!(code == Some(1) && err.contains("--fingerprints needs a capture"));
    std::fs::remove_dir_all(dir).unwrap();
}

/// Every place where a rule can name a column.
#[test]
fn rules_that_name_a_fingerprint() {
    let of = |text: &str| oxiwatch::rules::Rules::parse(text).unwrap().fingerprints();
    let ssl = |rest: &str| of(&format!("rule A {{ log ssl; {rest}; above 0 }}"));
    assert_eq!(ssl("where server_name == \"ja3\""), []);
    assert_eq!(ssl("where len(ja4) > 3"), [("ssl", "ja4")]);
    assert_eq!(ssl("group uid, ja3s"), [("ssl", "ja3s")]);
    assert_eq!(ssl("count distinct ja3"), [("ssl", "ja3")]);
    assert_eq!(ssl("msg \"{ja3} {ja4}\""), [("ssl", "ja3"), ("ssl", "ja4")]);
    assert_eq!(ssl("sub \"{ja3}\"; group ja3"), [("ssl", "ja3")]);
    let steps = |rest: &str| {
        let steps = "first ssh; then ssl; within 1h";
        of(&format!("rule A {{ {steps}; {rest} }}"))
    };
    assert_eq!(steps("by id.orig_h"), []);
    assert_eq!(steps("by hassh = ja3"), [("ssh", "hassh"), ("ssl", "ja3")]);
    let text = "by id.orig_h; msg \"{first.hasshServer} {then.ja4}\"";
    assert_eq!(steps(text), [("ssh", "hasshServer"), ("ssl", "ja4")]);
}
