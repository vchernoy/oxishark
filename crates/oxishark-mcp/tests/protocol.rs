//! The program as a client sees it: both eras of the protocol, errors, cancelling, the end.

#![allow(clippy::panic, clippy::expect_used, clippy::indexing_slicing)]

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/examples")
}

struct Client {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl Client {
    fn new(root: &Path, options: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_oxishark-mcp"))
            .arg("--root")
            .arg(root)
            .args(options)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("the server starts");
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().expect("stdout"));
        Self {
            child,
            input,
            output,
        }
    }

    fn write(&mut self, line: &str) {
        let input = self.input.as_mut().expect("open");
        writeln!(input, "{line}").expect("the server reads");
    }

    fn send(&mut self, message: &Value) {
        self.write(&message.to_string());
    }

    fn read(&mut self) -> Value {
        let mut line = String::new();
        self.output.read_line(&mut line).expect("the server writes");
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("{line:?}: {e}"))
    }

    fn ask(&mut self, message: &Value) -> Value {
        self.send(message);
        self.read()
    }

    /// A request as clients since `2026-07-28` write it.
    fn modern(&mut self, id: u64, method: &str, mut params: Value) -> Value {
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
            "io.modelcontextprotocol/clientCapabilities": {},
        });
        self.ask(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
    }

    fn end(mut self) {
        self.input = None;
        let mut rest = String::new();
        self.output.read_line(&mut rest).expect("read");
        assert_eq!(rest, "");
        assert!(self.child.wait().expect("ends").success());
    }
}

#[test]
fn a_modern_client() {
    let mut c = Client::new(&root(), &[]);
    let r = c.modern(1, "server/discover", json!({}));
    assert_eq!(r["id"], 1);
    let r = &r["result"];
    assert_eq!(r["supportedVersions"], json!(["2026-07-28"]));
    assert_eq!(r["resultType"], "complete");
    assert!(r["capabilities"]["tools"].is_object() && r["ttlMs"].is_u64());
    assert_eq!(
        r["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "oxishark-mcp"
    );

    let r = c.modern(2, "tools/list", json!({}));
    let tools = r["result"]["tools"].as_array().expect("tools").clone();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(
        names,
        ["list_captures", "summary", "log", "packets", "packet"]
    );
    for t in &tools {
        assert_eq!(t["annotations"]["readOnlyHint"], true);
        assert_eq!(t["inputSchema"]["type"], "object");
    }

    let arguments = json!({"capture": "varied.pcap", "log": "http", "where": "status_code == 404", "distinct": ["uri"]});
    let r = c.modern(
        3,
        "tools/call",
        json!({"name": "log", "arguments": arguments}),
    );
    let r = &r["result"];
    assert_eq!(r["isError"], false);
    assert_eq!(r["structuredContent"]["rows"], json!([[8, 2]]));
    let text = r["content"][0]["text"].as_str().expect("text");
    let same: Value = serde_json::from_str(text).expect("JSON");
    assert_eq!(same, r["structuredContent"]);
    c.end();
}

#[test]
fn a_client_that_initializes() {
    let mut c = Client::new(&root(), &[]);
    // Before it: nothing says how the client speaks.
    let r = c.ask(&json!({"jsonrpc": "2.0", "id": 0, "method": "tools/list"}));
    assert_eq!(r["error"]["code"], -32602);
    for (asked, given) in [("2025-06-18", "2025-06-18"), ("1999-01-01", "2025-11-25")] {
        let params = json!({"protocolVersion": asked, "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}});
        let r =
            c.ask(&json!({"jsonrpc": "2.0", "id": "a", "method": "initialize", "params": params}));
        assert_eq!(r["id"], "a");
        assert_eq!(r["result"]["protocolVersion"], given);
        assert_eq!(r["result"]["serverInfo"]["name"], "oxishark-mcp");
    }
    c.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let r = c.ask(&json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}));
    assert_eq!(r, json!({"jsonrpc": "2.0", "id": 2, "result": {}}));
    let r = c.ask(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}));
    assert!(r["result"].get("resultType").is_none());
    let call = |id: u64| json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "list_captures"}});
    let r = c.ask(&json!([call(4), {"jsonrpc": "2.0", "method": "notifications/x"}, call(5)]));
    assert_eq!(
        (&r[0]["id"], &r[1]["id"], r.as_array().map(Vec::len)),
        (&json!(4), &json!(5), Some(2))
    );
    c.end();
}

#[test]
fn mistakes() {
    let mut c = Client::new(&root(), &[]);
    let code = |r: &Value| r["error"]["code"].as_i64();
    c.write("{nonsense");
    let r = c.read();
    assert_eq!((code(&r), &r["id"]), (Some(-32700), &Value::Null));
    assert_eq!(code(&c.ask(&json!([]))), Some(-32600));
    assert_eq!(
        code(&c.ask(&json!({"id": 1, "method": "ping"}))),
        Some(-32600)
    );
    assert_eq!(
        code(&c.ask(&json!({"jsonrpc": "2.0", "id": null, "method": "ping"}))),
        Some(-32600)
    );
    assert_eq!(code(&c.modern(1, "no/such", json!({}))), Some(-32601));
    assert_eq!(
        code(&c.modern(1, "resources/list", json!({}))),
        Some(-32601)
    );
    assert_eq!(
        code(&c.modern(1, "tools/call", json!({"name": "rm"}))),
        Some(-32602)
    );
    let old = json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "1900-01-01"}});
    let r = c.ask(&json!({"jsonrpc": "2.0", "id": 7, "method": "server/discover", "params": old}));
    assert_eq!(code(&r), Some(-32022));
    assert_eq!(
        r["error"]["data"],
        json!({"supported": ["2026-07-28"], "requested": "1900-01-01"})
    );
    let half = json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}});
    let r = c.ask(&json!({"jsonrpc": "2.0", "id": 8, "method": "tools/list", "params": half}));
    assert_eq!(code(&r), Some(-32602));
    // A mistake in the arguments is for the model to read.
    let r = c.modern(
        9,
        "tools/call",
        json!({"name": "summary", "arguments": {"capture": "no.pcap"}}),
    );
    assert_eq!(r["result"]["isError"], true);
    let text = r["result"]["content"][0]["text"].as_str().expect("text");
    assert!(text.contains("list_captures"), "{text}");
    // A message that is too long does not stop the server.
    c.write(&"x".repeat((1 << 20) + 10));
    assert_eq!(code(&c.read()), Some(-32600));
    c.write("");
    assert_eq!(
        c.ask(&json!({"jsonrpc": "2.0", "id": 10, "method": "ping"}))["result"],
        json!({})
    );
    c.end();
}

/// A capture in which reading takes a while: many small frames.
fn large(frames: u32) -> Vec<u8> {
    let mut data = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    data.extend([0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    for i in 0..frames {
        data.extend((i / 1000).to_le_bytes());
        data.extend((i % 1000 * 1000).to_le_bytes());
        data.extend([42, 0, 0, 0, 42, 0, 0, 0]);
        data.extend([2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0]);
        data.extend([
            0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ]);
        data.extend([0x9c, 0x40, 0x27, 0x0f, 0, 8, 0, 0]);
    }
    data
}

#[test]
fn a_call_can_be_cancelled_and_others_go_on() {
    let dir = std::env::temp_dir().join(format!("oxishark-mcp-cancel-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("directory");
    std::fs::write(dir.join("large.pcap"), large(1_500_000)).expect("write");
    let mut c = Client::new(&dir, &[]);
    c.modern(1, "tools/list", json!({}));
    let meta = json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}});
    let call = |id: u64, tool: &str, arguments: Value| json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": arguments, "_meta": meta}});
    c.send(&call(2, "summary", json!({"capture": "large.pcap"})));
    c.send(&call(3, "summary", json!({"capture": "large.pcap"})));
    c.send(&call(
        4,
        "packets",
        json!({"capture": "large.pcap", "limit": 1}),
    ));
    // Answered during the call.
    assert_eq!(c.modern(5, "tools/list", json!({}))["id"], 5);
    for id in [2, 3] {
        c.send(&json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": id}}));
    }
    // No answer to 2 and 3.
    let r = c.read();
    assert_eq!(
        (&r["id"], &r["result"]["isError"]),
        (&json!(4), &json!(false))
    );
    // One of a batch (which clients of 2025-03-26 may send); a batch that is too long is refused.
    c.send(&json!([
        call(6, "summary", json!({"capture": "large.pcap"})),
        call(7, "packets", json!({"capture": "large.pcap", "limit": 1}))
    ]));
    c.send(
        &json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 6}}),
    );
    let r = c.read();
    assert_eq!(r.as_array().map(Vec::len), Some(1), "{r}");
    assert_eq!(r[0]["id"], 7);
    let many: Vec<Value> = (0..100)
        .map(|id| call(id, "list_captures", json!({})))
        .collect();
    assert_eq!(c.ask(&json!(many))["error"]["code"], -32603);
    c.end();

    let mut c = Client::new(&dir, &["--max-mib", "1"]);
    let r = c.modern(
        1,
        "tools/call",
        json!({"name": "summary", "arguments": {"capture": "large.pcap"}}),
    );
    let r = &r["result"]["structuredContent"];
    assert_eq!(r["complete"], false);
    assert!(
        r["problem"]
            .as_str()
            .is_some_and(|p| p.contains("--max-mib")),
        "{r}"
    );
    assert!(
        r["totals"]["packets"]
            .as_u64()
            .is_some_and(|n| n > 20_000 && n < 30_000)
    );
    c.end();
    std::fs::remove_dir_all(&dir).expect("remove");
}

#[test]
fn the_options_hold_for_every_call() {
    let mut c = Client::new(&root(), &["-otcp.relative_sequence_numbers:FALSE"]);
    for id in 1..3 {
        let arguments = json!({"capture": "retransmission.pcap", "limit": 1, "fields": "tcp.seq"});
        let call = json!({"name": "packets", "arguments": arguments});
        let r = c.modern(id, "tools/call", call);
        let rows = &r["result"]["structuredContent"]["rows"];
        assert_eq!(rows, &json!([[2000]]), "{r}");
    }
    c.end();
}

#[test]
fn option_errors_are_one_line_and_point_to_help() {
    let bin = env!("CARGO_BIN_EXE_oxishark-mcp");
    for (args, expected) in [
        (
            vec!["--rot", "x"],
            "oxishark-mcp: unknown option '--rot'; see oxishark-mcp -h\n",
        ),
        (
            vec![],
            "oxishark-mcp: --root is missing; see oxishark-mcp -h\n",
        ),
    ] {
        let out = Command::new(bin).args(&args).output().expect("run");
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), expected, "{args:?}");
    }
    let help = Command::new(bin).arg("-h").output().expect("run -h");
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("usage: oxishark-mcp"));
}
