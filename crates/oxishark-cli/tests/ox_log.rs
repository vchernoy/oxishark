//! `--ox-log`: the logs are the ones `oxiwatch` writes, whatever the packet output is, and they
//! change nothing of that output.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use oxiwatch::Logs;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const VARIED: &str = "web/examples/varied.pcap";

/// A fresh directory under the system's temporary directory.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oxishark-oxlog-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn oxishark(capture: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_oxishark"));
    command.arg("-r").arg(capture).args(args);
    command.output().unwrap()
}

fn varied() -> PathBuf {
    Path::new(ROOT).join(VARIED)
}

type Texts = BTreeMap<String, String>;

/// The logs of the first `count` frames, as JSON lines (they have no time of
/// writing), from the library behind `oxiwatch`.
fn expected(capture: &Path, count: usize) -> Texts {
    let path = capture.to_str().unwrap();
    let compat = oxishark_core::Compat::default();
    let Ok(mut reader) = oxishark_input::open_capture(path, true, compat) else {
        return Texts::new();
    };
    let mut logs = Logs::default();
    for _ in 0..count {
        match reader.next_frame() {
            Ok(Some(frame)) => logs.frame(&frame),
            _ => break,
        }
    }
    let text = |o: &oxiwatch::Output| {
        let mut out = Vec::new();
        o.write(&mut out, "", true).unwrap();
        (o.spec.path.to_owned(), String::from_utf8(out).unwrap())
    };
    logs.finish()
        .iter()
        .filter(|log| !log.rows.is_empty())
        .map(text)
        .collect()
}

fn written(dir: &Path) -> Texts {
    let file = |e: std::io::Result<fs::DirEntry>| {
        let path = e.unwrap().path();
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        (name, fs::read_to_string(&path).unwrap())
    };
    fs::read_dir(dir).unwrap().map(file).collect()
}

fn captures(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            captures(&path, found);
        } else if path
            .extension()
            .is_some_and(|e| ["pcap", "pcapng", "cap"].iter().any(|x| e == *x))
            && path.metadata().unwrap().len() < 300_000
        {
            found.push(path);
        }
    }
}

#[test]
fn every_capture_gives_the_same_packets_and_the_logs_of_oxiwatch() {
    let mut found = Vec::new();
    for dir in ["corpus", "web/examples", "crates/oxiwatch/tests/data"] {
        captures(&Path::new(ROOT).join(dir), &mut found);
    }
    found.sort();
    assert!(found.len() > 100, "{}", found.len());
    let fields = ["-T", "fields", "-e", "ip.src", "-e", "tcp.stream", "-Y"];
    let fields = [&fields[..], &["tcp.port == 80 || udp"]].concat();
    for capture in &found {
        let dir = scratch("all");
        let plain = oxishark(capture, &fields);
        let logs = ["--ox-log", "all", "--ox-log-format=json", "--ox-log-dir"];
        let args = [&fields[..], &logs, &[dir.to_str().unwrap()]].concat();
        let logged = oxishark(capture, &args);
        assert_eq!(logged.status, plain.status, "{}", capture.display());
        assert!(logged.stdout == plain.stdout, "{}", capture.display());
        assert_eq!(logged.stderr, plain.stderr, "{}", capture.display());
        // A capture that cannot be read gives no logs in either program.
        if plain.status.success() {
            assert!(
                written(&dir) == expected(capture, usize::MAX),
                "{}",
                capture.display()
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn counted_filtered_and_two_pass_runs() {
    let dir = scratch("runs");
    let logs = |extra: &[&str]| {
        for entry in fs::read_dir(&dir).unwrap() {
            fs::remove_file(entry.unwrap().path()).unwrap();
        }
        let base = ["--ox-log=all", "--ox-log-format", "json", "--ox-log-dir"];
        let args = [&base[..], &[dir.to_str().unwrap()], extra].concat();
        let out = oxishark(&varied(), &args);
        assert!(out.status.success(), "{out:?}");
        written(&dir)
    };
    let all = expected(&varied(), usize::MAX);
    assert!(all.len() > 3);
    for extra in [
        &["-q"][..],
        &["-q", "-z", "conv,tcp"],
        &["-T", "fields", "-e", "ip.src", "-Y", "udp", "-2"],
        &["-T", "json", "-e", "ip.src", "-d", "udp.port==53,data"],
        &["-T", "fields", "-e", "ip.src", "-M", "10"],
    ] {
        assert!(logs(extra) == all, "{extra:?}");
    }
    assert_eq!(logs(&["-q", "-c", "40"]), expected(&varied(), 40));
    // `-R` decides which packets are read at all.
    let read = ["-2", "-R", "ip.proto == 1", "-T", "fields", "-e", "ip.src"];
    let read = logs(&read);
    assert!(
        read["conn"]
            .lines()
            .all(|l| l.contains(r#""proto":"icmp""#))
    );
    let icmp = |l: &&str| l.contains(r#""proto":"icmp""#);
    let (want, got) = (all["conn"].lines().filter(icmp), read["conn"].lines());
    assert_eq!(got.count(), want.count());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn chosen_logs_on_the_standard_output() {
    let args = ["-q", "--ox-log", "http,conn", "--ox-log-dir", "-"];
    let out = String::from_utf8(oxishark(&varied(), &args).stdout).unwrap();
    let paths: Vec<_> = out.lines().filter(|l| l.starts_with("#path")).collect();
    assert_eq!(paths, ["#path\tconn", "#path\thttp"]);
    // Behind the statistics.
    let args = [&args[..], &["-z", "conv,udp"]].concat();
    let out = String::from_utf8(oxishark(&varied(), &args).stdout).unwrap();
    assert!(out.find("UDP Conversations").unwrap() < out.find("#path").unwrap());
}

#[test]
fn the_logs_are_complete_when_the_output_is_closed_early() {
    let dir = scratch("closed");
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark"))
        .arg("-r")
        .arg(varied())
        .args(["-l", "-T", "fields", "-e", "ip.src", "--ox-log", "all"])
        .args(["--ox-log-format", "json", "--ox-log-dir"])
        .arg(&dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    assert!(child.wait().unwrap().success());
    assert_eq!(written(&dir), expected(&varied(), usize::MAX));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn damaged_captures_and_failed_runs() {
    let dir = scratch("cut");
    let whole = fs::read(varied()).unwrap();
    let cut = dir.join("cut.pcap");
    fs::write(&cut, &whole[..whole.len() / 2]).unwrap();
    let logs = dir.join("logs");
    fs::create_dir(&logs).unwrap();
    let args = ["--ox-log=all", "--ox-log-format=json", "--ox-log-dir"];
    let args = [&args[..], &[logs.to_str().unwrap()]].concat();
    // Cut short: the same exit code as without logs, and the logs of what is there.
    let plain = oxishark(&cut, &["-q"]);
    let logged = oxishark(&cut, &[&args[..], &["-q"]].concat());
    assert!(!plain.status.success());
    assert_eq!((plain.status, plain.stderr), (logged.status, logged.stderr));
    assert_eq!(written(&logs), expected(&cut, usize::MAX));
    fs::remove_dir_all(&logs).unwrap();
    fs::create_dir(&logs).unwrap();
    // The packets cannot be written: no logs of a part of the capture.
    #[cfg(target_os = "linux")]
    {
        let full = fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
            .arg("-r")
            .arg(varied())
            .args(["-l", "-T", "fields", "-e", "ip.src"])
            .args(&args)
            .stdout(full)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("no logs written"));
        assert!(written(&logs).is_empty());
    }
    fs::remove_dir_all(dir).unwrap();
}

/// notice.log equals `oxiwatch --rules`'s, with and without other logs, in a file and printed.
#[test]
fn alerts_of_rules() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let capture = root.join("crates/oxiwatch/tests/data/rules_events.pcap");
    let examples = root.join("crates/oxiwatch/rules/examples.rules");
    let want = fs::read_to_string(capture.with_extension("pcap.notice.log")).unwrap();
    let rows = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|l| !l.starts_with('#'))
            .map(str::to_owned)
            .collect()
    };
    let rules = ["--ox-rules", examples.to_str().unwrap()];
    let out = oxishark(&capture, &[&rules[..], &["-q", "--ox-log-dir=-"]].concat());
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(rows(&text), rows(&want));
    assert_eq!(text.matches("#path").count(), 1);

    let dir = scratch("rules");
    let mine = scratch("rules-files");
    let list = mine.join("nets.txt");
    fs::write(&list, "0.0.0.0/0\n").unwrap();
    let own = mine.join("own.rules");
    let text = "set nets addr from \"nets.txt\"
                rule A::Any { where id.orig_h in $nets; above 0 }";
    fs::write(&own, text).unwrap();
    let logs = ["--ox-log=dns", "--ox-log-dir", dir.to_str().unwrap()];
    let more = [
        "--ox-rules",
        own.to_str().unwrap(),
        "-T",
        "fields",
        "-e",
        "ip.src",
    ];
    let out = oxishark(&capture, &[&rules[..], &logs, &more].concat());
    assert!(out.status.success());
    let plain = oxishark(&capture, &["-T", "fields", "-e", "ip.src"]);
    assert_eq!(out.stdout, plain.stdout);
    let names: Vec<String> = written(&dir).into_keys().collect();
    assert_eq!(names, ["dns", "notice"]);
    let notices = fs::read_to_string(dir.join("notice.log")).unwrap();
    assert!(notices.contains("A::Any") && notices.contains("Scan::Port_Scan"));

    // The rules' own files are not replaced.
    fs::copy(&list, mine.join("notice.log")).unwrap();
    let from_log = text.replace("nets.txt", "notice.log");
    fs::write(mine.join("log.rules"), from_log).unwrap();
    let file = mine.join("log.rules");
    let args = [
        "-q",
        "--ox-rules",
        file.to_str().unwrap(),
        "--ox-log-dir",
        mine.to_str().unwrap(),
    ];
    let out = oxishark(&capture, &args);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        fs::read(mine.join("notice.log")).unwrap(),
        fs::read(&list).unwrap()
    );

    // No file for no alert, and mistakes stop the run before the capture is opened.
    fs::remove_file(dir.join("notice.log")).unwrap();
    let out = oxishark(&varied(), &[&rules[..], &logs[1..], &["-q"]].concat());
    assert!(out.status.success() && !dir.join("notice.log").exists());
    fs::write(&list, "x\n").unwrap();
    let out = oxishark(
        Path::new("no such file"),
        &["-q", "--ox-rules", own.to_str().unwrap()],
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr.contains("own.rules: line 1: nets.txt: line 1"),
        "{stderr}"
    );
    fs::remove_dir_all(dir).unwrap();
    fs::remove_dir_all(mine).unwrap();
}

#[test]
fn wrong_options() {
    // The names are checked before the capture is opened.
    let none = Path::new("no such file");
    for (args, code, text) in [
        (&["-q", "--ox-log", "conn,weird"][..], 1, "\"weird\""),
        (&["-q", "--ox-log"], 1, "requires an argument"),
        (&["-q", "--ox-logs", "all"], 1, "unrecognized"),
        (&["-q", "--ox-log-dir", "."], 1, "require --ox-log"),
        (&["-q", "--ox-log", "notice"], 1, "--ox-rules"),
        (&["-q", "--ox-rules"], 1, "requires an argument"),
        (&["-q", "--ox-rules", "no.rules"], 1, "no.rules: "),
        (&["-q", "--ox-rule", "x"], 1, "unrecognized"),
        (
            &["-q", "--ox-log=all", "--ox-log-dir", "Cargo.toml"],
            1,
            "no directory",
        ),
        (
            &[
                "-T",
                "fields",
                "-e",
                "ip.src",
                "--ox-log=all",
                "--ox-log-dir=-",
            ],
            1,
            "requires -q",
        ),
        (
            &["-q", "-z", "follow,tcp,ascii,0", "--ox-log=all"],
            1,
            "follow",
        ),
    ] {
        let out = oxishark(none, args);
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(code), "{args:?} {stderr}");
        assert!(stderr.contains(text), "{args:?} {stderr}");
    }
    // The run's own files are not replaced.
    let dir = scratch("own");
    let capture = dir.join("conn.log");
    let own = capture.to_str().unwrap();
    let logs = ["--ox-log=all", "--ox-log-dir", dir.to_str().unwrap()];
    let out = oxishark(&varied(), &[&logs[..], &["-w", own]].concat());
    assert_eq!(out.status.code(), Some(1));
    assert!(!capture.exists());
    fs::copy(varied(), &capture).unwrap();
    let out = oxishark(&capture, &[&logs[..], &["-q"]].concat());
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read(&capture).unwrap(), fs::read(varied()).unwrap());
    fs::remove_dir_all(dir).unwrap();
    // A log that cannot be written fails the run only when nothing else was asked for.
    let dir = scratch("blocked");
    fs::create_dir(dir.join("conn.log")).unwrap();
    let logs = ["--ox-log=all", "--ox-log-dir", dir.to_str().unwrap()];
    let alone = oxishark(&varied(), &[&logs[..], &["-q"]].concat());
    assert_eq!(alone.status.code(), Some(2));
    let packets = ["-T", "fields", "-e", "ip.src"];
    let both = oxishark(&varied(), &[&logs[..], &packets].concat());
    assert!(both.status.success());
    assert!(String::from_utf8_lossy(&both.stderr).contains("warning: cannot write a log"));
    // The others are written.
    assert!(dir.join("dns.log").is_file());
    fs::remove_dir_all(dir).unwrap();
}

/// Conditions on two columns, with what `--ox-rules` says about them.
#[test]
fn rules_that_calculate() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let capture = root.join("web/examples/tls.pcap");
    let dir = scratch("rules-calculate");
    let file = dir.join("my.rules");
    let run = |cond: &str| {
        let text = format!("rule A {{\n log x509\n where {cond}\n above 0 }}");
        fs::write(&file, text).unwrap();
        let args = ["-q", "--ox-log-dir=-", "--ox-rules", file.to_str().unwrap()];
        let out = oxishark(&capture, &args);
        let alerts = String::from_utf8(out.stdout).unwrap();
        let alerts = alerts.lines().filter(|l| !l.starts_with('#')).count();
        let stderr = String::from_utf8(out.stderr).unwrap();
        (out.status.code(), alerts, stderr)
    };
    let quiet = String::new();
    for (cond, alerts) in [
        ("certificate.not_valid_before > ts", 1),
        ("certificate.not_valid_before - 10000d > ts", 0),
        ("certificate.not_valid_after < ts", 0),
    ] {
        assert_eq!(run(cond), (Some(0), alerts, quiet.clone()), "{cond}");
    }
    let (code, _, stderr) = run("certificate.subject - 1 > ts");
    let want = "my.rules: line 3: in where: certificate.subject is a text: it cannot be";
    assert!(code == Some(1) && stderr.contains(want), "{stderr}");
    let (code, _, stderr) = run("certificate.subject == fingerprint");
    let want = "note: ";
    assert!(code == Some(0) && stderr.contains(want), "{stderr}");
    assert!(stderr.contains("my.rules: line 3: in where: 'fingerprint' is the column"));
    fs::remove_dir_all(dir).unwrap();
}

/// The text of a log that is printed, as rows of cells by column name.
fn printed(out: &Output) -> Vec<BTreeMap<String, String>> {
    let text = String::from_utf8_lossy(&out.stdout);
    let mut names = Vec::new();
    let mut rows = Vec::new();
    for line in text.lines() {
        if let Some(fields) = line.strip_prefix("#fields\t") {
            names = fields.split('\t').map(str::to_owned).collect();
        } else if !line.starts_with('#') {
            let cells = line.split('\t').map(str::to_owned);
            rows.push(names.iter().cloned().zip(cells).collect());
        }
    }
    rows
}

/// `--ox-fingerprints`: JA3, JA3S and JA4 of `ssl.log` are the values of the packet fields, on every
/// TLS capture of the repository.
#[test]
fn fingerprints_are_the_packet_fields() {
    const RETRY: &str = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";
    let mut found = Vec::new();
    for dir in ["corpus", "web/examples", "crates/oxiwatch/tests/data"] {
        captures(&Path::new(ROOT).join(dir), &mut found);
    }
    let log = ["-q", "--ox-log=ssl", "--ox-fingerprints", "--ox-log-dir=-"];
    let fields = [
        "ip.src",
        "ipv6.src",
        "tcp.srcport",
        "ip.dst",
        "ipv6.dst",
        "tcp.dstport",
        "tls.handshake.random",
        "tls.handshake.ja3",
        "tls.handshake.ja4",
        "tls.handshake.ja3s",
    ];
    let fields = [
        "-T",
        "fields",
        "-Y",
        "tls.handshake.ja3 || tls.handshake.ja3s",
    ]
    .into_iter()
    .chain(fields.iter().flat_map(|f| ["-e", *f]))
    .collect::<Vec<_>>();
    let (mut clients, mut servers) = (0, 0);
    for capture in &found {
        let rows = printed(&oxishark(capture, &log));
        if rows.is_empty() {
            continue;
        }
        // The first hello of each side, by (client, server); a retry is no answer.
        let mut hellos: BTreeMap<[String; 4], [Option<String>; 3]> = BTreeMap::new();
        let packets = oxishark(capture, &fields);
        for line in String::from_utf8_lossy(&packets.stdout).lines() {
            let c: Vec<&str> = line.split('\t').collect();
            let from = [c[0], c[1]].concat();
            let to = [c[3], c[4]].concat();
            let first = |cell: &str| cell.split(',').next().map(str::to_owned);
            if !c[7].is_empty() {
                let key = [from.clone(), c[2].into(), to.clone(), c[5].into()];
                let of = hellos.entry(key).or_default();
                of[0] = of[0].take().or_else(|| first(c[7]));
                of[1] = of[1].take().or_else(|| first(c[8]));
            }
            let answers = c[9].split(',').zip(c[6].split(','));
            for (ja3s, _) in answers.filter(|(j, r)| !j.is_empty() && *r != RETRY) {
                let of = hellos.entry([to.clone(), c[5].into(), from.clone(), c[2].into()]);
                of.or_default()[2].get_or_insert(ja3s.to_owned());
            }
        }
        for row in rows {
            let key = ["id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"].map(|k| row[k].clone());
            let want = hellos.get(&key).cloned().unwrap_or_default();
            let want = want.map(|v| v.unwrap_or_else(|| "-".into()));
            let name = capture.display();
            assert_eq!([&row["ja3"], &row["ja4"]], [&want[0], &want[1]], "{name}");
            // Like Zeek, ssl.log has nothing of a server whose SYN-ACK is missing.
            if row["version"] != "-" || row["ssl_history"] != "C" {
                assert_eq!(row["ja3s"], want[2], "{name}");
            }
            clients += usize::from(row["ja3"] != "-");
            servers += usize::from(row["ja3s"] != "-");
        }
    }
    assert!(clients > 200 && servers > 100, "{clients} {servers}");
}

/// The columns are there with the option or a rule that names one, and not otherwise.
#[test]
fn fingerprints_only_on_request() {
    let capture = Path::new(ROOT).join("crates/oxiwatch/tests/data/fingerprints.pcap");
    let dir = scratch("fingerprints");
    let rules = dir.join("ja3.rules");
    let text = "rule A { log ssl; where ja3 == \"11138d9933242c3a03b6aad35a296476\"; above 0 }";
    fs::write(&rules, text).unwrap();
    let both = ["-q", "--ox-log=ssl,ssh", "--ox-log-dir=-"];
    let run = |more: &[&str]| oxishark(&capture, &[&both[..], more].concat());
    let has = |out: &Output| {
        let rows = printed(out);
        ["ja3", "ja3s", "ja4", "hassh", "hasshServer"]
            .map(|c| rows.iter().filter(|r| r.contains_key(c)).count())
    };
    assert_eq!(has(&run(&[])), [0; 5]);
    let columns = [6, 6, 6, 1, 1];
    assert_eq!(has(&run(&["--ox-fingerprints"])), columns);
    let out = run(&["--ox-rules", rules.to_str().unwrap()]);
    assert_eq!(has(&out), columns);
    let notices = printed(&out).into_iter().filter(|r| r.contains_key("note"));
    assert_eq!(notices.count(), 1);
    fs::remove_dir_all(dir).unwrap();

    for (args, message) in [
        (&["--ox-fingerprints", "-q"][..], "requires --ox-log"),
        (&["--ox-fingerprints=1", "-q"], "unrecognized"),
    ] {
        let out = oxishark(&capture, args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains(message), "{stderr}");
    }
}

#[test]
fn an_empty_connection_log_preserves_previous_rows() {
    let root = Path::new(ROOT);
    let dns = root.join("web/examples/nxdomain.pcap");
    let arp = root.join("web/examples/arp.pcap");
    for format in ["tsv", "json"] {
        let dir = scratch(&format!("empty-conn-{format}"));
        let path = dir.join("conn.log");
        let args = [
            "-q",
            "--ox-log",
            "conn",
            "--ox-log-format",
            format,
            "--ox-log-dir",
            dir.to_str().unwrap(),
        ];
        let strict = [&args[..], &["--ox-log-strict"]].concat();
        let fresh = oxishark(&arp, &strict);
        assert!(fresh.status.success() && fresh.stderr.is_empty());
        assert!(!path.exists());

        assert!(oxishark(&dns, &args).status.success());
        let old = fs::read_to_string(&path).unwrap();
        assert!(old.lines().any(|line| !line.starts_with('#')));
        let warning = oxishark(&arp, &args);
        assert!(warning.status.success());
        let err = String::from_utf8_lossy(&warning.stderr);
        assert!(err.contains("warning: conn.log has no rows"), "{err}");
        assert_eq!(fs::read_to_string(&path).unwrap(), old);
        let failed = oxishark(&arp, &strict);
        assert_eq!(failed.status.code(), Some(2));
        let err = String::from_utf8_lossy(&failed.stderr);
        assert!(err.contains("error: conn.log has no rows"), "{err}");
        assert_eq!(fs::read_to_string(&path).unwrap(), old);

        let stdout = [&args[..6], &["-"]].concat();
        let out = oxishark(&arp, &stdout);
        assert!(out.status.success() && out.stderr.is_empty());
        if format == "json" {
            assert_eq!(out.stdout, Vec::<u8>::new());
        } else {
            assert!(String::from_utf8_lossy(&out.stdout).contains("#path\tconn"));
        }
        fs::remove_dir_all(dir).unwrap();
    }
}

/// A requested log without rows leaves the file of an earlier run alone, says so, and fails the run in
/// strict mode; the logs with rows are replaced.
#[test]
fn a_requested_log_without_rows_next_to_an_older_file() {
    let root = Path::new(ROOT);
    let first = root.join("web/examples/nxdomain.pcap");
    let second = root.join("web/examples/small.pcap");
    for (format, json) in [("tsv", false), ("json", true)] {
        let dir = scratch(&format!("stale-{format}"));
        let to = dir.to_str().unwrap();
        let args = [
            "-q",
            "--ox-log",
            "conn,dns",
            "--ox-log-format",
            format,
            "--ox-log-dir",
            to,
        ];
        // A fresh directory: the empty log has no file and nothing to say.
        let out = oxishark(&second, &args);
        assert!(out.status.success());
        assert!(
            out.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!dir.join("dns.log").exists());
        fs::remove_file(dir.join("conn.log")).unwrap();
        // Two runs: the older dns.log stays as it was, with a warning.
        assert!(oxishark(&first, &args).status.success());
        let old = fs::read_to_string(dir.join("dns.log")).unwrap();
        // The older file is a real log of the first capture.
        assert!(
            old.contains(if json { "\"query\"" } else { "#path\tdns" }),
            "{old}"
        );
        fs::write(dir.join("unrelated.txt"), "keep").unwrap();
        let out = oxishark(&second, &args);
        assert!(out.status.success());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("warning: dns.log has no rows in this run"),
            "{err}"
        );
        assert!(!err.contains("conn.log"), "{err}");
        assert_eq!(fs::read_to_string(dir.join("dns.log")).unwrap(), old);
        assert_eq!(
            fs::read_to_string(dir.join("unrelated.txt")).unwrap(),
            "keep"
        );
        let conn = fs::read_to_string(dir.join("conn.log")).unwrap();
        assert!(conn.contains(if json { "\"id.orig_h\"" } else { "#path\tconn" }));
        // Strict: the same files, exit code 2 and an error.
        let strict = [&args[..], &["--ox-log-strict"]].concat();
        let out = oxishark(&second, &strict);
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("error: dns.log has no rows"));
        assert_eq!(fs::read_to_string(dir.join("dns.log")).unwrap(), old);
        // Strict with nothing stale, and a log that has rows, succeeds.
        assert!(oxishark(&first, &strict).status.success());
        // Strict does not hide another failure: a cut capture keeps its own status.
        let whole = fs::read(&second).unwrap();
        let cut = dir.join("cut.pcap");
        fs::write(&cut, &whole[..whole.len() - 10]).unwrap();
        let plain = oxishark(&cut, &["-q"]);
        assert!(!plain.status.success());
        let out = oxishark(&cut, &strict);
        assert_eq!(out.status, plain.status);
        // A directory in the place of the log has its own wording.
        fs::remove_file(dir.join("dns.log")).unwrap();
        fs::create_dir(dir.join("dns.log")).unwrap();
        let out = oxishark(&second, &args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("dns.log is a directory") && !err.contains("earlier run"),
            "{err}"
        );
        // The standard output is unchanged and checks no files.
        let out = oxishark(
            &second,
            &[
                "-q",
                "--ox-log=dns,conn",
                "--ox-log-dir=-",
                "--ox-log-strict",
            ],
        );
        assert!(out.status.success() && out.stderr.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn a_notice_log_without_alerts_next_to_an_older_one_and_failed_writes() {
    let root = Path::new(ROOT);
    let capture = root.join("crates/oxiwatch/tests/data/rules_events.pcap");
    let examples = root.join("crates/oxiwatch/rules/examples.rules");
    let mine = scratch("stale-rules");
    let list = mine.join("nets.txt");
    fs::write(&list, "192.0.2.0/24\n").unwrap();
    let quiet = mine.join("quiet.rules");
    let text = "set nets addr from \"nets.txt\"
                rule A::None { where id.orig_h in $nets; above 0 }";
    fs::write(&quiet, text).unwrap();
    let dir = scratch("stale-notice");
    let to = dir.to_str().unwrap();
    let rules = |file: &Path| {
        [
            "-q",
            "--ox-rules",
            file.to_str().unwrap(),
            "--ox-log-dir",
            to,
        ]
        .map(str::to_owned)
    };
    let args = rules(&examples);
    assert!(
        oxishark(&capture, &args.each_ref().map(String::as_str))
            .status
            .success()
    );
    let old = fs::read_to_string(dir.join("notice.log")).unwrap();
    assert!(old.lines().any(|l| !l.starts_with('#')));
    // Without matches the older notice.log stays, with a warning; strict fails.
    let args = rules(&quiet);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = oxishark(&capture, &args);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("warning: notice.log has no rows"));
    assert_eq!(fs::read_to_string(dir.join("notice.log")).unwrap(), old);
    let out = oxishark(&capture, &[&args[..], &["--ox-log-strict"]].concat());
    assert_eq!(out.status.code(), Some(2));
    // A fresh directory has no notice.log and no complaint.
    let fresh = scratch("stale-fresh");
    let out = oxishark(
        &capture,
        &[
            "-q",
            "--ox-rules",
            quiet.to_str().unwrap(),
            "--ox-log-dir",
            fresh.to_str().unwrap(),
            "--ox-log-strict",
        ],
    );
    assert!(out.status.success() && out.stderr.is_empty());
    assert!(!fresh.join("notice.log").exists());
    // A failed write is its own message, not the one of an empty log.
    let blocked = scratch("stale-blocked");
    fs::create_dir(blocked.join("conn.log")).unwrap();
    let out = oxishark(
        &capture,
        &[
            "-q",
            "--ox-log=conn",
            "--ox-log-dir",
            blocked.to_str().unwrap(),
        ],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        err.contains("cannot write a log") && !err.contains("no rows"),
        "{err}"
    );
    // The option needs logs.
    let out = oxishark(&capture, &["-q", "--ox-log-strict"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for d in [dir, mine, fresh, blocked] {
        fs::remove_dir_all(d).unwrap();
    }
}

/// A missing `--ox-log-dir` is made, with its parents, as `oxiwatch -d` does; a file is no directory.
#[test]
fn a_missing_log_directory_is_made() {
    let base = scratch("mkdir");
    let dir = base.join("a/b/logs");
    let out = oxishark(
        &varied(),
        &["-q", "--ox-log=conn", "--ox-log-dir", dir.to_str().unwrap()],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dir.join("conn.log").is_file());
    // Again, with the directory there.
    let out = oxishark(
        &varied(),
        &["-q", "--ox-log=conn", "--ox-log-dir", dir.to_str().unwrap()],
    );
    assert!(out.status.success());
    // A file, and a path below a file: no directory is made.
    let file = base.join("file");
    fs::write(&file, "x").unwrap();
    for path in [file.clone(), file.join("sub")] {
        let out = oxishark(
            &varied(),
            &[
                "-q",
                "--ox-log=conn",
                "--ox-log-dir",
                path.to_str().unwrap(),
            ],
        );
        assert_eq!(out.status.code(), Some(1));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("--ox-log-dir")
                && (err.contains("no directory") || err.contains("cannot create")),
            "{err}"
        );
    }
    assert_eq!(fs::read_to_string(&file).unwrap(), "x");
    // The standard output makes no directory.
    let out = oxishark(&varied(), &["-q", "--ox-log=conn", "--ox-log-dir=-"]);
    assert!(out.status.success());
    fs::remove_dir_all(base).unwrap();
}
