//! Threshold rules (`oxiwatch --rules`) and `notice.log`.
//!
//! `tests/data/rules_events.pcap` is written by `tools/corpus/gen_rules.py`; the Zeek 9.0.2 logs
//! next to it come from `zeek -C -r rules_events.pcap`. `notice_zeek.log` is Zeek's own
//! notice.log for `notice_zeek.zeek` on `conn_tcp_history.pcap`, kept to check the format.

#![allow(
    clippy::panic,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used
)]

mod common;

use oxiwatch::rules::{Rules, SPEC};
use oxiwatch::{Output, writer};
use std::path::Path;
use std::process::Command;

const EXAMPLES: &str = include_str!("../rules/examples.rules");
const CAPTURE: &str = "crates/oxiwatch/tests/data/rules_events.pcap";

fn data(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The data rows of a log text, without `uid` (Zeek's are random).
fn body(text: &str, uid_at: Option<usize>) -> Vec<String> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            l.split('\t')
                .enumerate()
                .map(|(i, c)| if Some(i) == uid_at { "-" } else { c })
                .collect::<Vec<_>>()
                .join("\t")
        })
        .collect()
}

/// A Zeek log text as oxiwatch's `Output` for `spec`, columns put in `spec`'s order.
fn output(text: &str, spec: &'static writer::LogSpec) -> Output {
    let mut fields: Vec<&str> = Vec::new();
    let mut rows = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("#fields\t") {
            fields = rest.split('\t').collect();
        } else if !line.starts_with('#') {
            let cells: Vec<&str> = line.split('\t').collect();
            let row: Vec<&str> = spec
                .fields
                .iter()
                .map(|(name, _)| {
                    let i = fields.iter().position(|f| f == name).expect("column");
                    cells[i]
                })
                .collect();
            rows.push(row.into());
        }
    }
    Output { spec, rows }
}

fn ours() -> Vec<Output> {
    let path = common::root().join(CAPTURE);
    let Ok(mut reader) = oxishark_input::open_capture(
        path.to_str().unwrap(),
        true,
        oxishark_core::Compat::default(),
    ) else {
        panic!("cannot open {}", path.display());
    };
    let mut logs = oxiwatch::Logs::default();
    while let Ok(Some(frame)) = reader.next_frame() {
        logs.frame(&frame);
    }
    logs.finish()
}

#[test]
fn examples_parse() {
    let rules = Rules::parse(EXAMPLES).unwrap();
    assert_eq!(rules.len(), 14);
    assert_eq!(rules.logs(), ["conn", "dns", "http", "ssh", "x509"]);
}

#[test]
fn example_rules_on_generated_traffic() {
    let rules = Rules::parse(EXAMPLES).unwrap();
    let notices = rules.notices(&ours());
    let text = writer::text(notices.spec, &notices.rows, "x", "x");
    assert_eq!(
        body(&text, None),
        body(&data("rules_events.pcap.notice.log"), None)
    );
    let notes: Vec<&str> = notices.rows.iter().filter_map(|r| r.get(10)).collect();
    assert_eq!(
        notes,
        [
            "Conn::Many_Rejected",
            "Scan::Port_Scan",
            "DNS::NXDOMAIN_Storm",
            "Flood::S0_Storm",
            "SSH::Many_Connections",
            "Scan::Address_Scan",
        ]
    );
}

/// The logs the rules read agree with Zeek's for this capture.
#[test]
fn logs_match_zeek() {
    let key = [
        "proto",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "ts",
    ];
    let cases = [("rules_events.pcap", CAPTURE)];
    assert!(common::compare("conn", &cases, &key, &[]) > 5000);
    let key = ["id.orig_h", "id.orig_p", "ts"];
    assert!(common::compare("dns", &cases, &key, &[]) > 1000);
}

/// The same rules on Zeek's own conn.log and dns.log raise the same notices.
#[test]
fn rules_on_zeek_logs() {
    let rules = Rules::parse(EXAMPLES).unwrap();
    let theirs = [
        output(
            &data("rules_events.pcap.zeek-conn.log"),
            &oxiwatch::log::SPEC,
        ),
        output(
            &data("rules_events.pcap.zeek-dns.log"),
            ours()
                .into_iter()
                .find(|o| o.spec.path == "dns")
                .unwrap()
                .spec,
        ),
    ];
    assert_eq!(rules.notices(&theirs).rows, rules.notices(&ours()).rows);
}

fn oxiwatch(args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_oxiwatch"));
    let out = { out }.args(args).output().unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (out.status.code(), text(&out.stdout), text(&out.stderr))
}

/// A mistake gets one line, not the whole help after it, which would hide the line.
#[test]
fn a_mistake_in_the_options_gets_one_line() {
    for (args, message) in [
        (&["--jsn"][..], "unknown argument: --jsn"),
        (&["-r"], "-r needs a capture file"),
        (
            &["--json"],
            "no capture given (use -r <capture|-> or -i <interface>)",
        ),
    ] {
        let expected = format!("oxiwatch: {message}; see oxiwatch -h\n");
        assert_eq!(oxiwatch(args), (Some(1), String::new(), expected));
    }
    let (code, out, err) = oxiwatch(&[]);
    assert_eq!((code, out.as_str()), (Some(1), ""));
    assert!(err.contains("no capture given") && err.contains("  --rules <file> "));
    let (code, out, err) = oxiwatch(&["-h"]);
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(out.contains("  --rules <file> "));
}

/// `-d` creates a directory that is missing, parents included, but only when there is a log to write.
#[test]
fn a_missing_output_directory_is_created() {
    let top = std::env::temp_dir().join(format!("oxiwatch-new-{}", std::process::id()));
    let dir = top.join("a").join("b");
    let capture = common::root().join(CAPTURE);
    let run = |capture: &str| oxiwatch(&["-r", capture, "-d", dir.to_str().unwrap()]);
    assert_eq!(run("no-such.pcap").0, Some(2));
    assert!(!top.exists());
    for _ in 0..2 {
        let (code, _, stderr) = run(capture.to_str().unwrap());
        assert_eq!(code, Some(0), "{stderr}");
        assert!(dir.join("conn.log").is_file());
    }
    // A file in the way is an error that names it.
    let file = dir.join("conn.log");
    let (code, _, stderr) = oxiwatch(&[
        "-r",
        capture.to_str().unwrap(),
        "-d",
        file.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("cannot create the directory"), "{stderr}");
    // What cannot be written is said before the capture is opened (#942).
    for dir in [file.clone(), file.join("a").join("b")] {
        let (code, _, stderr) = oxiwatch(&["-r", "no-such.pcap", "-d", dir.to_str().unwrap()]);
        assert_eq!(code, Some(2));
        assert!(stderr.contains("cannot create the directory"), "{stderr}");
        let args = [
            "-r",
            "no-such.pcap",
            "--stdout",
            "-d",
            dir.to_str().unwrap(),
        ];
        assert!(oxiwatch(&args).2.contains("no-such.pcap"));
    }
    let (code, _, stderr) = oxiwatch(&["-r", "no-such.pcap", "--stdout", "--log", "nope"]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("unknown log: nope"), "{stderr}");
    std::fs::remove_dir_all(top).unwrap();
}

#[test]
fn empty_logs_leave_previous_data_intact() {
    let root = common::root();
    let samples = root.join("web/examples");
    let builtin = root.join("crates/oxiwatch/rules/builtin.rules");
    let top = std::env::temp_dir().join(format!("oxiwatch-reuse-{}", std::process::id()));
    for mode in [vec![], vec!["-l"], vec!["--json"], vec!["-l", "--json"]] {
        let dir = top.join(format!("run{}", mode.join("")));
        let run = |file: &str, extra: &[&str]| {
            let capture = samples.join(file);
            let file = capture.to_str().unwrap();
            let mut args = vec!["-r", file, "-d", dir.to_str().unwrap()];
            args.extend_from_slice(&mode);
            args.extend_from_slice(extra);
            oxiwatch(&args)
        };
        let rules = ["--rules", builtin.to_str().unwrap()];
        let strict = ["--ox-log-strict", "--rules", builtin.to_str().unwrap()];
        let (code, _, err) = run("nxdomain.pcap", &strict);
        assert_eq!(code, Some(0), "{err}");
        assert!(!err.contains("no rows"), "{err}");
        let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
        let dns = read("dns.log");
        let notice = read("notice.log");
        let conn = read("conn.log");
        assert!(notice.windows(8).any(|s| s == b"NXDOMAIN"));
        std::fs::write(dir.join("other.log"), "keep").unwrap();

        let (code, _, err) = run("small.pcap", &rules);
        assert_eq!(code, Some(0), "{err}");
        assert!(err.contains("warning: dns.log has no rows"), "{err}");
        assert!(err.contains("warning: notice.log has no rows"), "{err}");
        assert!(!err.contains("conn.log"), "{err}");
        assert_ne!(read("conn.log"), conn);
        let (code, _, err) = run("small.pcap", &["--ox-log-strict"]);
        assert_eq!(code, Some(2), "{err}");
        assert!(err.contains("error: dns.log has no rows"), "{err}");
        assert!(!err.contains("notice.log"), "{err}");
        assert_eq!(read("dns.log"), dns);
        assert_eq!(read("notice.log"), notice);

        let prior = read("conn.log");
        let (code, _, err) = run("arp.pcap", &strict);
        assert_eq!(code, Some(2), "{err}");
        assert!(err.contains("error: conn.log has no rows"), "{err}");
        assert_eq!(read("conn.log"), prior);
        assert_eq!(read("other.log").as_slice(), b"keep");

        let (code, text, err) = run("small.pcap", &["--ox-log-strict", "--stdout"]);
        assert_eq!(code, Some(0), "{err}");
        assert_ne!(text, "");
        assert!(!err.contains("no rows"), "{err}");
        std::fs::remove_file(dir.join("dns.log")).unwrap();
        std::fs::create_dir(dir.join("dns.log")).unwrap();
        let (code, _, err) = run("nxdomain.pcap", &strict);
        assert_eq!(code, Some(2), "{err}");
        assert!(err.contains("write error"), "{err}");
        assert!(err.contains("dns.log"), "{err}");
        assert!(!err.contains("no rows"), "{err}");
    }
    std::fs::remove_dir_all(top).unwrap();
}

#[test]
fn evaluating_saved_logs_only_checks_the_notice_output() {
    let top = std::env::temp_dir().join(format!("oxiwatch-old-notice-{}", std::process::id()));
    let input = top.join("in");
    let out = top.join("out");
    let capture = common::root().join("web/examples/small.pcap");
    let rules = common::root().join("crates/oxiwatch/rules/builtin.rules");
    let src = input.to_str().unwrap();
    let (code, _, err) = oxiwatch(&["-r", capture.to_str().unwrap(), "-d", src]);
    assert_eq!(code, Some(0), "{err}");
    std::fs::create_dir(&out).unwrap();
    let notice = out.join("notice.log");
    std::fs::write(&notice, "old").unwrap();
    std::fs::write(out.join("conn.log"), "unrelated").unwrap();
    let (code, _, err) = oxiwatch(&[
        "--logs",
        src,
        "--rules",
        rules.to_str().unwrap(),
        "-d",
        out.to_str().unwrap(),
        "--ox-log-strict",
    ]);
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("error: notice.log has no rows"), "{err}");
    assert!(!err.contains("conn.log"), "{err}");
    assert_eq!(std::fs::read_to_string(notice).unwrap(), "old");
    std::fs::remove_dir_all(top).unwrap();
}

/// `--logs`: the rules on logs in files, written by oxiwatch and by Zeek.
#[test]
fn rules_on_a_directory_of_logs() {
    let dir = std::env::temp_dir().join(format!("oxiwatch-logs-{}", std::process::id()));
    let (ours, theirs) = (dir.join("ours"), dir.join("zeek"));
    std::fs::create_dir_all(&ours).unwrap();
    std::fs::create_dir_all(&theirs).unwrap();
    let path = |p: &std::path::Path| p.to_str().unwrap().to_owned();
    let (capture, examples) = (common::root().join(CAPTURE), dir.join("ex.rules"));
    std::fs::write(&examples, EXAMPLES).unwrap();
    let (capture, rules, ours_dir) = (path(&capture), path(&examples), path(&ours));
    let run = |args: &[&str]| oxiwatch(&[&["--rules", &rules], args].concat());
    assert_eq!(oxiwatch(&["-r", &capture, "-d", &ours_dir]).0, Some(0));
    for log in ["conn", "dns"] {
        let zeek = data(&format!("rules_events.pcap.zeek-{log}.log"));
        std::fs::write(theirs.join(format!("{log}.log")), zeek).unwrap();
    }
    let want = body(
        &run(&["-r", &capture, "--stdout", "--log", "notice"]).1,
        None,
    );
    assert_eq!(want.len(), 6);
    let (code, text, stderr) = run(&["--logs", &ours_dir, "--stdout"]);
    assert_eq!((code, body(&text, None)), (Some(0), want.clone()));
    let missing: Vec<&str> = stderr.lines().collect();
    assert!(
        matches!(missing[..], [a, b] if a.contains("no http.log") && b.contains("no x509.log")),
        "{stderr}"
    );
    // Into the same directory: notice.log and nothing else; then it is in the way.
    let before = std::fs::read(ours.join("conn.log")).unwrap();
    assert_eq!(run(&["--logs", &ours_dir, "-d", &ours_dir]).0, Some(0));
    let notice = std::fs::read_to_string(ours.join("notice.log")).unwrap();
    assert_eq!(body(&notice, None), want);
    assert_eq!(std::fs::read(ours.join("conn.log")).unwrap(), before);
    let (code, _, stderr) = run(&["--logs", &ours_dir, "-d", &ours_dir]);
    assert!(
        code == Some(2) && stderr.contains("is there already"),
        "{stderr}"
    );
    // Nor through a directory that is only created by this run.
    let around = path(&dir.join("new").join("..").join("ours"));
    let (code, _, stderr) = run(&["--logs", &ours_dir, "-d", &around]);
    assert!(
        code == Some(2) && stderr.contains("is there already"),
        "{stderr}"
    );
    assert_eq!(
        body(&run(&["--logs", &path(&theirs), "--stdout"]).1, None),
        want
    );

    // Nor through a link.
    #[cfg(unix)]
    {
        let link = dir.join("notice.log");
        std::os::unix::fs::symlink(ours.join("notice.log"), &link).unwrap();
        assert_eq!(run(&["--logs", &ours_dir, "-d", &path(&dir)]).0, Some(2));
        std::fs::remove_file(link).unwrap();
    }

    // The alerts of the notice.log that is there count for rules over alerts.
    let over = dir.join("over.rules");
    let text = "rule M::Any { log notice; where note == Conn::Many_Rejected; group src; above 0 }";
    std::fs::write(&over, text).unwrap();
    let args = [
        "--logs",
        &ours_dir,
        "--rules",
        &path(&over),
        "--stdout",
        "--json",
    ];
    let (_, text, stderr) = oxiwatch(&args);
    assert_eq!(text.lines().count(), 1, "{text}{stderr}");
    assert!(
        text.contains("\"note\":\"M::Any\"") && text.contains("10.9.0.66"),
        "{text}"
    );

    // Those of the same rules are not counted twice.
    let text = "rule M::Two { log notice; group src, note; above 1 }";
    std::fs::write(&over, text).unwrap();
    let more = ["--rules", &path(&over), "--logs", &ours_dir, "--stdout"];
    assert_eq!(body(&run(&more).1, None), want);

    for (args, code, want) in [
        (&["--logs", "."][..], 1, "needs --rules"),
        (
            &["--logs", ".", "-r", "x", "--rules", &rules],
            1,
            "do not go together",
        ),
        (
            &["--logs", ".", "--rules", &rules, "--stdout", "--log", "dns"],
            1,
            "only the log notice",
        ),
        (
            &["--logs", "no/such", "--rules", &rules],
            2,
            "no conn.log, dns.log",
        ),
    ] {
        let (got, _, stderr) = oxiwatch(args);
        assert!(
            got == Some(code) && stderr.contains(want),
            "{args:?}: {stderr}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// notice.log's header and a notice with a port, as Zeek 9.0.2 writes them.
#[test]
fn notice_format_matches_zeek() {
    let zeek = data("notice_zeek.log");
    let ours = writer::text(&SPEC, &[], "x", "x");
    for prefix in [
        "#separator",
        "#set_separator",
        "#empty_field",
        "#unset_field",
        "#path",
        "#fields",
        "#types",
    ] {
        let pick = |t: &str| {
            t.lines()
                .find(|l| l.starts_with(prefix))
                .map(str::to_string)
        };
        assert_eq!(pick(&ours), pick(&zeek), "{prefix}");
    }
    // `NOTICE([$note=Test::Plain, $msg=..., $src=, $dst=, $p=80/tcp, $n=7, $suppress_for=0secs])`.
    let theirs = body(&zeek, None)[1].clone();
    let row: Vec<String> = oxiwatch::log::SPEC
        .fields
        .iter()
        .map(|(name, _)| match *name {
            "ts" => "1700000020.010000",
            "id.orig_h" => "10.1.0.1",
            "id.resp_h" => "10.1.0.2",
            "id.resp_p" => "80",
            "proto" => "tcp",
            _ => "-",
        })
        .map(str::to_string)
        .collect();
    let conn = Output {
        spec: &oxiwatch::log::SPEC,
        rows: vec![row.into()],
    };
    let rules = Rules::parse(
        "rule Test::Plain { group id.orig_h id.resp_h id.resp_p; above 0; suppress 0s; msg plain {id.orig_h} }",
    )
    .unwrap();
    let notice = rules.notices(&[conn]).rows.remove(0);
    let mut row: Vec<&str> = notice.cells().collect();
    row[16] = "7";
    assert_eq!(row.join("\t"), theirs);
}

#[test]
fn command_line() {
    let exe = env!("CARGO_BIN_EXE_oxiwatch");
    let dir = std::env::temp_dir().join(format!("oxiwatch-rules-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let rules = dir.join("bad.rules");
    std::fs::write(&rules, "rule A {\n  above lots\n}\n").unwrap();
    let capture = common::root().join(CAPTURE);
    let out = Command::new(exe)
        .args([
            "-r",
            capture.to_str().unwrap(),
            "--rules",
            rules.to_str().unwrap(),
            "-d",
        ])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("bad.rules: line 2:"), "{err}");
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("rules/examples.rules");
    let out = Command::new(exe)
        .args([
            "-r",
            capture.to_str().unwrap(),
            "--rules",
            examples.to_str().unwrap(),
        ])
        .args(["--stdout", "--log", "notice"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        body(&text, None),
        body(&data("rules_events.pcap.notice.log"), None)
    );
    // Without rules there is no notice.log, and asking for it prints nothing.
    let out = Command::new(exe)
        .args([
            "-r",
            capture.to_str().unwrap(),
            "--stdout",
            "--log",
            "notice",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    std::fs::remove_dir_all(&dir).ok();
}

/// The release checks, the installers' tests and the Homebrew formula read this line.
#[test]
fn version() {
    for flag in ["-v", "--version"] {
        let out = Command::new(env!("CARGO_BIN_EXE_oxiwatch"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flag}");
        let text = String::from_utf8_lossy(&out.stdout);
        let want = concat!("oxiwatch ", env!("CARGO_PKG_VERSION"), " (");
        assert!(text.starts_with(want) && text.ends_with(")\n"), "{text:?}");
    }
}

/// The built-in rules of the web page's Alerts tab, through the command line: one notice per
/// scenario of the two example captures (the browser check compares the page with this output).
#[test]
fn builtin_rules_on_web_examples() {
    let exe = env!("CARGO_BIN_EXE_oxiwatch");
    let rules = common::root().join("crates/oxiwatch/rules/builtin.rules");
    for (capture, want) in [
        (
            "portscan.pcap",
            vec!["Scan::Port_Scan", "Conn::Repeated_Failures"],
        ),
        ("nxdomain.pcap", vec!["DNS::NXDOMAIN_Storm"]),
        ("small.pcap", vec![]),
    ] {
        let out = Command::new(exe)
            .arg("-r")
            .arg(common::root().join("web/examples").join(capture))
            .arg("--rules")
            .arg(&rules)
            .args(["--stdout", "--log", "notice"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{capture}");
        let text = String::from_utf8(out.stdout).unwrap();
        let notes: Vec<&str> = text
            .lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| l.split('\t').nth(10).unwrap_or(""))
            .collect();
        assert_eq!(notes, want, "{capture}");
    }
}

/// The names of the rules that fire on `rows` (their set columns) of the log `log`.
fn fired(log: &str, rows: &[&[(&str, &str)]], rules: &Rules) -> Vec<String> {
    let specs = oxiwatch::analyzers::specs();
    let spec = specs.iter().find(|s| s.path == log).unwrap();
    let row = |(k, cells): (usize, &&[(&str, &str)])| {
        let ts = format!("{}.000000", 1_700_000_000 + k);
        let cell = |(name, _): &(&str, &str)| {
            let set = cells.iter().find(|(n, _)| n == name).map(|(_, v)| *v);
            set.map_or(
                if *name == "ts" {
                    ts.clone()
                } else {
                    "-".into()
                },
                str::to_owned,
            )
        };
        spec.fields.iter().map(cell).collect::<Vec<_>>().into()
    };
    let rows = rows.iter().enumerate().map(row).collect();
    let notices = rules.notices(&[Output { spec, rows }]);
    let note = SPEC.fields.iter().position(|(n, _)| *n == "note").unwrap();
    let notes = notices.rows.iter().map(|r| r.get(note).unwrap().to_owned());
    notes.collect()
}

/// The example rule `name`, raising an alert at the first row.
fn eager(name: &str) -> Rules {
    let start = EXAMPLES.find(&format!("rule {name} ")).unwrap();
    let rule = EXAMPLES[start..].split("\n}").next().unwrap();
    let lines = rule.lines().map(|l| {
        if l.trim().starts_with("above") {
            "above 0"
        } else {
            l
        }
    });
    let rule: Vec<&str> = lines.collect();
    Rules::parse(&format!("{}\n}}", rule.join("\n"))).unwrap()
}

#[test]
fn logins_that_do_not_get_through() {
    let rules = eager("SSH::Password_Guessing");
    let kex = ("kex_alg", "curve25519-sha256");
    for (row, want) in [
        (&[kex][..], true),
        (&[kex, ("auth_success", "F")], true),
        (&[kex, ("auth_success", "T")], false),
        // No key exchange: a connection that only read the banner.
        (&[("server", "SSH-2.0-x")], false),
    ] {
        assert_eq!(!fired("ssh", &[row], &rules).is_empty(), want, "{row:?}");
    }
}

#[test]
fn long_names() {
    let rules = eager("DNS::Many_Long_Names");
    let long = format!("{}.t.example", "a1".repeat(30));
    let reverse = format!("{}ip6.arpa", "0.".repeat(32));
    for (query, want) in [
        (long.as_str(), true),
        (&reverse, false),
        ("www.example.com", false),
    ] {
        let got = fired("dns", &[&[("query", query)]], &rules);
        assert_eq!(!got.is_empty(), want, "{query}");
    }
}

#[test]
fn sql_injection_attempts() {
    let start = EXAMPLES.find("rule HTTP::SQL_Injection").unwrap();
    let rule = EXAMPLES[start..]
        .split("\n}")
        .next()
        .unwrap()
        .replace("above    50", "above 0");
    let rules = Rules::parse(&format!("{rule}\n}}")).unwrap();
    for (uri, want) in [
        ("/item?id=1' or '1'='1", true),
        ("/item?id=1%27%20OR%201=1", true),
        // As the log shows it: decoded.
        ("/q?name=red shoe' or 1=1-- ", true),
        ("/q?name=x') and sleep(5)--", true),
        ("/odata?$filter=type+eq+'order'", false),
        ("/odata?$filter=a eq 'x' and b eq 'y'&$top=1", false),
        ("/q?a=b&name=x'+UNION+SELECT+user", true),
        ("/q?name=x'/**/and/**/1=1", true),
        ("/q?name=O'Brien", false),
        ("/q?name=O'Orlando", false),
        ("/search?q=select+a+dress+or+two", false),
        ("/it's or not", false),
        ("/", false),
    ] {
        let got = fired("http", &[&[("uri", uri)]], &rules);
        assert_eq!(!got.is_empty(), want, "{uri}");
    }
}

/// The combined examples go with the examples; alone, one of them names a rule that is not there.
#[test]
fn rules_over_the_alerts_of_another_file() {
    let run = |files: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_oxiwatch"));
        c.arg("-r").arg(common::root().join(CAPTURE));
        for f in files {
            c.arg("--rules")
                .arg(common::root().join("crates/oxiwatch/rules").join(f));
        }
        c.args(["--stdout", "--log", "notice"]).output().unwrap()
    };
    let (alone, both) = (
        run(&["examples.rules"]),
        run(&["combined.rules", "examples.rules"]),
    );
    assert!(both.status.success() && both.stderr.is_empty());
    let rows = |out: &std::process::Output| body(&String::from_utf8_lossy(&out.stdout), None).len();
    assert_eq!(rows(&alone), rows(&both));
    let out = run(&["combined.rules"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let want = "note: rule SSH::Login_By_Password_Guesser: there is no rule SSH::Password_Guessing in these files";
    assert!(out.status.success() && stderr.contains(want), "{stderr}");
}

#[test]
fn lists_from_files() {
    let dir = std::env::temp_dir().join(format!("oxiwatch-lists-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("intel")).unwrap();
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
    // Paths are relative to the rules file, not to the current directory.
    write(
        "my.rules",
        "set names zone from \"intel/feed.dat\"
         rule A::Name { log dns; where query in $names; group query; above 0; msg \"{query}\" }",
    );
    let feed = "#fields\tindicator\tindicator_type\tmeta.source\n";
    let nets = "10.0.0.0/8\tIntel::SUBNET\tx\n";
    write(
        "intel/feed.dat",
        &format!("{feed}example\tIntel::DOMAIN\tx\n{nets}"),
    );
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_oxiwatch"))
            .arg("-r")
            .arg(common::root().join(CAPTURE))
            .arg("--rules")
            .arg(dir.join("my.rules"))
            .args(["--stdout", "--log", "notice"])
            .output()
            .unwrap()
    };
    let out = run();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stderr.contains("1 entries of other types"), "{stderr}");
    let text = String::from_utf8_lossy(&out.stdout);
    let rows = body(&text, None);
    assert!(
        !rows.is_empty() && rows.iter().all(|r| r.contains(".example\t")),
        "{text}"
    );
    for (feed, want) in [
        (Some("a.test\nb test\n"), "feed.dat: line 2"),
        (None, "feed.dat: "),
    ] {
        match feed {
            Some(text) => write("intel/feed.dat", text),
            None => std::fs::remove_file(dir.join("intel/feed.dat")).unwrap(),
        }
        let out = run();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr.contains("my.rules: line 1: ") && stderr.contains(want),
            "{stderr}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The certificates in a capture and in Zeek's x509.log of it: which rules raise how many alerts.
#[test]
fn certificates() {
    const CASES: &str = "x509_cases.pcap.gz";
    let mut text = String::from(
        "rule C::Self { log x509; where certificate.subject == certificate.issuer
                        group fingerprint; above 0 }
         rule C::Soon { log x509; where certificate.not_valid_after < ts + 30d
                        group fingerprint; above 0 }\n",
    );
    text.push_str(&EXAMPLES[EXAMPLES.find("rule SSL::Certificate_Expired").unwrap()..]);
    let dir = std::env::temp_dir().join(format!("oxiwatch-x509-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let rules = dir.join("x509.rules");
    std::fs::write(&rules, text).unwrap();
    let zeek = data(&format!("tls/{CASES}.zeek-x509.log"));
    std::fs::write(dir.join("x509.log"), &zeek).unwrap();

    // The same, said in Rust.
    let spec = oxiwatch::analyzers::specs();
    let spec = spec.iter().find(|s| s.path == "x509").unwrap();
    let mut want = std::collections::BTreeMap::new();
    for row in &output(&zeek, spec).rows {
        let cell = |name: &str| {
            let at = spec.fields.iter().position(|(n, _)| *n == name).unwrap();
            row.get(at).filter(|c| !["-", "(empty)"].contains(c))
        };
        let time = |name: &str| cell(name).map(|c| c.parse::<f64>().unwrap());
        let (ts, day) = (time("ts").unwrap(), 86_400.0);
        let until = time("certificate.not_valid_after");
        let names = cell("certificate.subject").zip(cell("certificate.issuer"));
        for (rule, holds) in [
            ("C::Self", names.is_some_and(|(a, b)| a == b)),
            ("C::Soon", until.is_some_and(|t| t < ts + 30.0 * day)),
            ("SSL::Certificate_Expired", until.is_some_and(|t| t < ts)),
            (
                "SSL::Certificate_Not_Valid_Yet",
                time("certificate.not_valid_before").is_some_and(|t| t > ts),
            ),
        ] {
            *want.entry(rule.to_owned()).or_insert(0) += u32::from(holds);
        }
    }
    let counts: Vec<u32> = want.values().copied().collect();
    assert_eq!(counts, [12, 15, 15, 5], "of 158 certificates: {want:?}");

    let capture = common::root()
        .join("crates/oxiwatch/tests/data/tls")
        .join(CASES);
    let path = |p: &Path| p.to_str().unwrap().to_owned();
    for input in [["-r", &path(&capture)], ["--logs", &path(&dir)]] {
        let args = ["--rules", &path(&rules), "--stdout", "--log", "notice"];
        let (code, text, stderr) = oxiwatch(&[&input[..], &args].concat());
        assert_eq!((code, stderr.as_str()), (Some(0), ""));
        let mut got = std::collections::BTreeMap::new();
        for row in body(&text, None) {
            let note = row.split('\t').nth(10).unwrap().to_owned();
            *got.entry(note).or_insert(0) += 1;
        }
        assert_eq!(got, want, "{input:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Each condition with a row that raises an alert, and harmless ones that do not.
#[test]
fn conditions_on_two_columns() {
    let rule = |log: &str, cond: &str| {
        Rules::parse(&format!("rule A {{ log {log}; where {cond}; above 0 }}")).unwrap()
    };
    let until = "certificate.not_valid_after";
    let from = "certificate.not_valid_before";
    let (subject, issuer) = ("certificate.subject", "certificate.issuer");
    // `ts` is 1700000000.
    for (cond, bad, fine) in [
        (
            "certificate.not_valid_after < ts",
            vec![(until, "1699999999.999999")],
            [vec![(until, "1700000000.000000")], vec![(until, "-")]],
        ),
        (
            "certificate.not_valid_after < ts + 30d",
            vec![(until, "1702591999.999999")],
            [vec![(until, "1702592000.000000")], vec![]],
        ),
        (
            "certificate.not_valid_before > ts",
            vec![(from, "1700000000.000001")],
            [
                vec![(from, "1700000000.000000")],
                vec![(until, "1800000000.0")],
            ],
        ),
        (
            "certificate.subject == certificate.issuer",
            vec![(subject, "CN=a"), (issuer, "CN=a")],
            [vec![(subject, "CN=a"), (issuer, "CN=b")], vec![]],
        ),
    ] {
        let rules = rule("x509", cond);
        assert_eq!(fired("x509", &[&bad], &rules), ["A"], "{cond}");
        for row in fine {
            assert_eq!(fired("x509", &[&row], &rules), [""; 0], "{cond}: {row:?}");
        }
    }

    // Faster than 50 Mbit/s: 10 MB in 1 s and in 2 s, on a conn.log.
    let rules = rule("conn", "orig_bytes * 8 / duration > 50000000");
    let conn = |bytes: &str, duration: &str| {
        let text =
            format!("#fields\tts\tduration\torig_bytes\n1700000000.000000\t{duration}\t{bytes}\n");
        let log = oxiwatch::read::log(&oxiwatch::log::SPEC, text.as_bytes()).unwrap();
        rules.notices(&[log]).rows.len()
    };
    assert_eq!(conn("10000000", "1.000000"), 1);
    for (bytes, duration) in [
        ("10000000", "2.000000"),
        ("10000000", "0.000000"),
        ("10000000", "-"),
        ("-", "0.000001"),
    ] {
        assert_eq!(conn(bytes, duration), 0, "{bytes} {duration}");
    }

    // Both steps of a sequence.
    let text = "rule A { first x509 where certificate.not_valid_after < ts
                         then x509 where certificate.subject == certificate.issuer
                         by fingerprint; within 1h }";
    let rules = Rules::parse(text).unwrap();
    let old = [("fingerprint", "f"), (until, "1.0")];
    let own = [("fingerprint", "f"), (subject, "CN=a"), (issuer, "CN=a")];
    assert_eq!(fired("x509", &[&old, &own], &rules), ["A"]);
    assert_eq!(fired("x509", &[&own, &old], &rules), [""; 0]);
}

/// Mistakes stop with file and line, words that may be meant as texts are noted.
#[test]
fn messages_about_columns() {
    let dir = std::env::temp_dir().join(format!("oxiwatch-columns-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let rules = dir.join("my.rules");
    let run = |cond: &str| {
        let text = format!("rule A {{\n  log http\n  where {cond}\n  above 0\n}}\n");
        std::fs::write(&rules, text).unwrap();
        let capture = common::root().join("web/examples/small.pcap");
        let (code, _, stderr) = oxiwatch(&[
            "-r",
            capture.to_str().unwrap(),
            "--rules",
            rules.to_str().unwrap(),
            "--stdout",
            "--log",
            "notice",
        ]);
        (code, stderr)
    };
    let (code, stderr) = run("host - 1 > 2");
    let want =
        "my.rules: line 3: in where: host is a text: it cannot be calculated with (http.log)";
    assert!(code == Some(1) && stderr.contains(want), "{stderr}");
    let (code, stderr) = run("username == password");
    let want = "note: ";
    assert!(code == Some(0) && stderr.contains(want), "{stderr}");
    let want = "my.rules: line 3: in where: 'password' is the column here";
    assert!(stderr.contains(want), "{stderr}");
    assert_eq!(run("username == \"password\""), (Some(0), String::new()));
    std::fs::remove_dir_all(&dir).unwrap();

    let rules = Rules::parse("rule A { log http\n where username == password; above 0 }").unwrap();
    assert!(rules.notes()[0].starts_with("line 2: in where: 'password'"));
}

#[cfg(unix)]
#[test]
fn non_utf8_argument_fails_without_panic() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let bad = OsStr::from_bytes(b"a\xff.pcap");
    let out = Command::new(env!("CARGO_BIN_EXE_oxiwatch"))
        .arg("-r")
        .arg(bad)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("is not valid UTF-8"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
}
