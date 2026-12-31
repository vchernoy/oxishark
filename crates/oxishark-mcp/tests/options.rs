//! The options that say how captures are read (`-d`, `-o`, `--compat`, `--rules`): what each one
//! changes, and what it leaves alone. The cells are those of `oxishark -T fields` with the same
//! option; `tools/agents/packets.py` compares the two programs on every capture.

#![allow(clippy::panic, clippy::expect_used, clippy::indexing_slicing)]

use oxishark_mcp::files::Root;
use oxishark_mcp::pass::Limits;
use oxishark_mcp::settings::Settings;
use oxishark_mcp::tools;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

fn folder(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(name)
}

const EXAMPLES: &str = "web/examples";
const SYNTHETIC: &str = "corpus/synthetic";

fn settings(options: &[(&str, &str)]) -> Settings {
    let mut s = Settings::default();
    for (option, value) in options {
        s.set(option, value).expect("an option");
    }
    s
}

fn ask(settings: &Settings, dir: &str, tool: &str, arguments: &Value) -> Value {
    let root = Root::new(&folder(dir)).expect("root");
    let answer = tools::call(&root, settings, &Limits::default(), tool, arguments);
    Value::Object(answer.unwrap_or_else(|e| panic!("{tool} {arguments}: {e}")))
}

/// The cells of the first packets that a filter selects.
fn cells(settings: &Settings, dir: &str, capture: &str, filter: &str, fields: &[&str]) -> Value {
    let arguments = json!({"capture": capture, "filter": filter, "fields": fields, "limit": 2});
    ask(settings, dir, "packets", &arguments)["rows"].clone()
}

#[test]
fn decode_as() {
    let usual = Settings::default();
    let data = settings(&[("-d", "udp.port==53,data")]);
    let fields = ["protocols", "dns.qry.name"];
    let ask_dns = |s| cells(s, SYNTHETIC, "dns_basic.pcap", "udp", &fields);
    assert_eq!(ask_dns(&usual)[0], json!(["eth:ip:udp:dns", "example.com"]));
    assert_eq!(ask_dns(&data)[0], json!(["eth:ip:udp:data", null]));
    // The later rule wins, and a range has both ends.
    let back = settings(&[("-d", "udp.port==50-60,data"), ("-d", "udp.port==53:1,dns")]);
    assert_eq!(ask_dns(&back), ask_dns(&usual));

    let one = json!({"capture": "dns_basic.pcap", "frame": 1, "names": "dns."});
    assert_eq!(ask(&data, SYNTHETIC, "packet", &one)["rows"], json!([]));

    // The logs do not follow tshark's options.
    let log = json!({"capture": "dns_basic.pcap", "log": "dns"});
    let logs = [&usual, &data].map(|s| ask(s, SYNTHETIC, "log", &log));
    assert_eq!(logs[0], logs[1]);
    assert!(logs[0]["matched"].as_u64().is_some_and(|n| n > 0));

    let summary = json!({"capture": "dns_basic.pcap"});
    let [plain, changed] = [&usual, &data].map(|s| ask(s, SYNTHETIC, "summary", &summary));
    let last = |a: &Value| {
        a["protocols"]["rows"]
            .as_array()
            .expect("rows")
            .last()
            .cloned()
    };
    let last = [last(&plain), last(&changed)].map(|r| r.expect("a row")[0].clone());
    assert_eq!(last, ["eth/ip/udp/dns", "eth/ip/udp/data"]);
    assert_eq!(plain["log_rows"], changed["log_rows"]);
    assert_eq!(plain.get("options"), None);
    assert_eq!(changed["options"], json!(["-d udp.port==53,data"]));
}

#[test]
fn preferences() {
    let usual = Settings::default();
    let whole = ["frame.number", "ip.reassembled.length"];
    let ask_whole = |s| cells(s, EXAMPLES, "fragments.pcap", "udp.dstport == 7", &whole);
    assert_eq!(ask_whole(&usual)[0], json!([3, 3008]));
    // The ports are in the first fragment then.
    let parts = settings(&[("-o", "ip.defragment:FALSE")]);
    assert_eq!(ask_whole(&parts)[0], json!([1, null]));

    let seq = |s| cells(s, EXAMPLES, "retransmission.pcap", "tcp", &["tcp.seq"]);
    assert_eq!(seq(&usual), json!([[0], [0]]));
    let absolute = settings(&[("-o", "tcp.relative_sequence_numbers:FALSE")]);
    assert_eq!(seq(&absolute), json!([[2000], [9000]]));

    let status = |s| {
        let filter = "http.response";
        cells(s, EXAMPLES, "reassembly.pcap", filter, &["frame.number"])
    };
    assert_eq!(status(&usual), json!([[16], [24]]));
    let single = settings(&[("-o", "tcp.desegment_tcp_streams:FALSE")]);
    assert_ne!(status(&single), status(&usual));

    // An empty part of a summary could mean that there was nothing: the options tell.
    let off = "tcp.analyze_sequence_numbers:FALSE";
    let summary = json!({"capture": "retransmission.pcap"});
    let problems = |s| ask(s, EXAMPLES, "summary", &summary);
    assert_ne!(problems(&usual)["tcp_problems"], json!({}));
    let quiet = problems(&settings(&[("-o", off)]));
    assert_eq!(quiet["tcp_problems"], json!({}));
    assert_eq!(quiet["options"], json!([format!("-o {off}")]));
}

#[test]
fn releases() {
    let ask_for = |release: Option<&str>, filter: &str, fields: &[&str]| {
        let s = settings(
            &release
                .map(|r| ("--compat", r))
                .into_iter()
                .collect::<Vec<_>>(),
        );
        cells(&s, EXAMPLES, "reassembly.pcap", filter, fields)[0].clone()
    };
    // Before 4.4 a response has no URI, and before 4.6 the first packet a time since the one before.
    let fields = ["http.request.uri", "http.response"];
    let new = json!(["/reports/summary.html", true]);
    assert_eq!(ask_for(None, "http.response", &fields), new);
    assert_eq!(ask_for(Some("4.6"), "http.response", &fields), new);
    // Flags are flags, also those of 4.0, which writes 1.
    for old in ["4.0", "4.2.2", "4.4"] {
        let uri = if old == "4.4" {
            new[0].clone()
        } else {
            Value::Null
        };
        let row = ask_for(Some(old), "http.response", &fields);
        assert_eq!(row, json!([uri, true]), "{old}");
        let delta = ask_for(Some(old), "", &["frame.time_delta"]);
        assert_eq!(delta, json!(["0.000000000"]), "{old}");
    }
    assert_eq!(ask_for(None, "", &["frame.time_delta"]), json!([null]));
}

#[test]
fn a_cursor_belongs_to_its_options() {
    let first = json!({"capture": "varied.pcap", "limit": 1});
    let cursor = |s| ask(s, EXAMPLES, "packets", &first)["next_cursor"].clone();
    let old = settings(&[("--compat", "4.2")]);
    let given = cursor(&old);
    assert_ne!(given, cursor(&Settings::default()));
    let next = json!({"capture": "varied.pcap", "limit": 1, "cursor": given});
    assert_eq!(ask(&old, EXAMPLES, "packets", &next)["complete"], true);
    let root = Root::new(&folder(EXAMPLES)).expect("root");
    let limits = Limits::default();
    let e = tools::call(&root, &Settings::default(), &limits, "packets", &next);
    assert!(e.expect_err("no page").contains("cursor does not fit"));
}

#[test]
fn rules() {
    let dir = std::env::temp_dir().join(format!("oxishark-mcp-rules-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("directory");
    let write = |name: &str, text: &str| {
        let path = dir.join(name);
        std::fs::write(&path, text).expect("write");
        path
    };
    let notes = |settings: &Settings, capture: &str| {
        let answer = ask(settings, EXAMPLES, "summary", &json!({"capture": capture}));
        // Nothing tells the client where the files are.
        assert!(!answer.to_string().contains("oxishark-mcp-rules"));
        let rows = answer["alerts"]["rows"].as_array().expect("rows").clone();
        rows.iter().map(|r| r[1].clone()).collect::<Vec<Value>>()
    };
    let with = |files: &[PathBuf]| {
        let mut s = Settings::default();
        s.add_rules(files).map(|()| s)
    };
    let builtin = ["Scan::Port_Scan", "Conn::Repeated_Failures"];
    assert_eq!(notes(&Settings::default(), "portscan.pcap"), builtin);

    // A model is told that the thresholds of the built-in rules are low, when one of them has fired.
    let told = |settings: &Settings, capture: &str| {
        let answer = ask(settings, EXAMPLES, "summary", &json!({"capture": capture}));
        answer["alerts"].get("low_thresholds").is_some()
    };
    assert!(told(&Settings::default(), "portscan.pcap"));
    assert!(told(&Settings::default(), "nxdomain.pcap"));
    assert!(!told(&Settings::default(), "reassembly.pcap"));

    // Own rules are added.
    let own = "rule Own::Any {\n log conn\n group id.orig_h\n count rows\n above 0\n window 60s\n msg \"any\"\n}\n";
    let file = write("own.rules", own);
    let s = with(std::slice::from_ref(&file)).expect("rules");
    let found = notes(&s, "portscan.pcap");
    assert!(found.contains(&json!("Own::Any")), "{found:?}");
    assert!(builtin.iter().all(|b| found.contains(&json!(b))));
    assert_eq!(s.notes(), [] as [String; 0]);

    // One with the name of a built-in rule takes its place, and the person is told.
    let same = own
        .replace("Own::Any", "Scan::Port_Scan")
        .replace("above 0", "above 1000");
    let s = with(&[write("same.rules", &same)]).expect("rules");
    assert_eq!(notes(&s, "portscan.pcap"), ["Conn::Repeated_Failures"]);
    let note = "rule Scan::Port_Scan takes the place of the built-in one";
    assert_eq!(s.notes(), [note]);
    let scan = same.replace("above 1000", "above 5");
    let quiet = scan.replace("Scan::Port_Scan", "Conn::Repeated_Failures") + &scan;
    let s = with(&[write("quiet.rules", &quiet)]).expect("rules");
    assert_eq!(notes(&s, "portscan.pcap").len(), 2);
    assert!(!told(&s, "portscan.pcap"), "both are the user's rules now");

    // A rule may use the fingerprints of TLS clients, and a list from a file next to it.
    write("names.txt", "example.com\n");
    let tls = "set names text from \"names.txt\"\nrule Own::Client {\n log ssl\n where server_name in $names and ja3 != \"\"\n group id.orig_h, ja3\n count rows\n above 0\n window 60s\n msg \"{ja3}\"\n}\n";
    let s = with(&[write("tls.rules", tls)]).expect("rules");
    assert!(notes(&s, "tls.pcap").contains(&json!("Own::Client")));

    let missing = with(&[dir.join("none.rules")]).expect_err("no file");
    assert!(missing.contains("none.rules"), "{missing}");
    let twice = with(&[file.clone(), file]).expect_err("twice");
    assert!(twice.contains("Own::Any is in an earlier rules file already"));
    let wrong = with(&[write("wrong.rules", "\nrule X {\n log nolog\n}\n")]).expect_err("wrong");
    assert!(
        wrong.contains("wrong.rules") && wrong.contains("line 3"),
        "{wrong}"
    );
    std::fs::remove_dir_all(&dir).expect("remove");
}

/// Runs the program: exit code, standard output and standard error.
fn run(options: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_oxishark-mcp"))
        .arg("--root")
        .arg(folder(SYNTHETIC))
        .args(options)
        // Not read: it would change the answers without being seen in the client's configuration.
        .env("OXISHARK_COMPAT", "4.0")
        .output()
        .expect("run");
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    (out.status.code(), text(&out.stdout), text(&out.stderr))
}

#[test]
fn command_line() {
    let call = [
        "call",
        "packets",
        r#"{"capture":"dns_basic.pcap","fields":["protocols","frame.time_delta"],"limit":1}"#,
    ];
    let row = |options: &[&str]| {
        let (code, out, err) = run(&[options, &call].concat());
        assert_eq!((code, err.as_str()), (Some(0), ""), "{options:?}");
        let answer: Value = serde_json::from_str(&out).expect("JSON");
        answer["rows"][0].clone()
    };
    assert_eq!(row(&[]), json!(["eth:ip:udp:dns", null]));
    let data = json!(["eth:ip:udp:data", null]);
    // As on the command line of tshark, the value can stand behind the letter.
    assert_eq!(row(&["-d", "udp.port==53,data"]), data);
    assert_eq!(row(&["-dudp.port==53,data", "-oip.defragment:FALSE"]), data);
    let old = json!(["eth:ip:udp:dns", "0.000000000"]);
    assert_eq!(row(&["--compat", "4.2"]), old);

    let ports = "supported Decode As rules: udp.port==N,dns, udp.port==N,mdns, udp.port==N,llmnr, udp.port==N,dhcp, udp.port==N,ntp, udp.port==N,ssdp, udp.port==N,vxlan or udp.port==N,data";
    let release = "'4.8' is no release of tshark that --compat knows: 4.0, 4.2, 4.4 or 4.6, also with a patch version, such as 4.6.4";
    for (options, expected) in [
        (vec!["-d", "tcp.port==80,http"], ports),
        (vec!["-dudp.port==0x35,dns"], "expected a decimal UDP port"),
        (
            vec!["-o", "ip.defragment"],
            "Invalid -o flag \"ip.defragment\"",
        ),
        (vec!["-o"], "-o needs a value"),
        (vec!["--compat", "4.8"], release),
        // What the server does not take is no option of it.
        (vec!["-n"], "unknown option '-n'"),
        (vec!["-Y", "dns"], "unknown option '-Y'"),
        (vec!["-C", "x"], "unknown option '-C'"),
        (vec!["-"], "unknown option '-'"),
        (vec!["-é"], "unknown option '-é'"),
        (vec!["--ox-rules", "x"], "unknown option '--ox-rules'"),
    ] {
        let expected = format!("oxishark-mcp: {expected}; see oxishark-mcp -h\n");
        assert_eq!(run(&options), (Some(1), String::new(), expected));
    }
    // A name that tshark has and oxishark does not: the message names those there are.
    let (code, _, err) = run(&["-o", "tls.keylog_file:x"]);
    assert_eq!(code, Some(1));
    assert!(err.starts_with(
        "oxishark-mcp: -o tls.keylog_file:x: supported Boolean preferences are ip.defragment, "
    ));
    let (code, _, err) = run(&["--rules", "none.rules", "call"]);
    assert_eq!(code, Some(1));
    assert!(
        err.starts_with("oxishark-mcp: --rules: none.rules: "),
        "{err}"
    );
}
