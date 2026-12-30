//! The Model Context Protocol over standard input and output: one JSON-RPC message per line.
//!
//! Both eras of the protocol are spoken. Since `2026-07-28` every request names its version in
//! `_meta` and nothing is remembered between requests; clients of the versions before begin with
//! `initialize`. Written from the specification at <https://modelcontextprotocol.io/specification>.

use crate::files::Root;
use crate::pass::Limits;
use crate::settings::Settings;
use crate::tools;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::Duration;

/// The version with the metadata in each request.
pub const MODERN: &str = "2026-07-28";
/// The versions that begin with `initialize`, newest first.
pub const LEGACY: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_KEY: &str = "io.modelcontextprotocol/serverInfo";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const NO_METHOD: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const INTERNAL: i64 = -32603;
const UNSUPPORTED_VERSION: i64 = -32022;

/// The longest message that is read.
const MAX_MESSAGE: usize = 1 << 20;
/// The most calls that wait.
const MAX_WAITING: usize = 64;
/// How long calls may still run when the client has closed the input.
const GRACE: Duration = Duration::from_secs(10);
/// How long a client may keep the list of tools.
const KEEP_MS: u64 = 3_600_000;

/// How a request speaks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Era {
    Modern,
    Legacy,
}

struct Failure {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl Failure {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }
}

fn respond(id: &Value, result: Result<Map<String, Value>, Failure>) -> Value {
    let mut m = Map::new();
    m.insert("jsonrpc".into(), "2.0".into());
    m.insert("id".into(), id.clone());
    match result {
        Ok(result) => m.insert("result".into(), result.into()),
        Err(f) => {
            let mut e = Map::new();
            e.insert("code".into(), f.code.into());
            e.insert("message".into(), f.message.into());
            e.extend(f.data.map(|d| ("data".to_owned(), d)));
            m.insert("error".into(), e.into())
        }
    };
    m.into()
}

/// What the program tells about itself.
fn server_info() -> Value {
    json!({"name": "oxishark-mcp", "title": "oxishark packet captures", "version": env!("CARGO_PKG_VERSION")})
}

/// The server without its streams.
pub struct Server {
    root: Root,
    settings: Settings,
    limits: Limits,
    /// Whether a client has begun with `initialize`.
    initialized: AtomicBool,
}

impl Server {
    /// A server for the captures in `root`.
    #[must_use]
    pub fn new(root: Root, settings: Settings, limits: Limits) -> Self {
        Self {
            root,
            settings,
            limits,
            initialized: AtomicBool::new(false),
        }
    }

    /// The era of a request; it says the version or comes after `initialize`.
    fn era(&self, method: &str, params: &Value) -> Result<Era, Failure> {
        let meta = params.get("_meta");
        let Some(version) = meta.and_then(|m| m.get(VERSION_KEY)) else {
            if self.initialized.load(Ordering::Relaxed) || matches!(method, "initialize" | "ping") {
                return Ok(Era::Legacy);
            }
            return Err(Failure::new(
                INVALID_PARAMS,
                format!("_meta has no {VERSION_KEY} ({MODERN}), and there was no initialize"),
            ));
        };
        if version != MODERN {
            return Err(Failure {
                code: UNSUPPORTED_VERSION,
                message: "Unsupported protocol version".into(),
                data: Some(json!({"supported": [MODERN], "requested": version})),
            });
        }
        if !meta
            .and_then(|m| m.get(CAPABILITIES_KEY))
            .is_some_and(Value::is_object)
        {
            return Err(Failure::new(
                INVALID_PARAMS,
                format!("_meta has no {CAPABILITIES_KEY}"),
            ));
        }
        Ok(Era::Modern)
    }

    fn result(
        &self,
        method: &str,
        params: &Value,
        cancelled: &Arc<AtomicBool>,
    ) -> Result<Map<String, Value>, Failure> {
        let era = self.era(method, params)?;
        let mut keep = false;
        let result = match (method, era) {
            ("initialize", Era::Legacy) => {
                let asked = params.get("protocolVersion").and_then(Value::as_str);
                let version = LEGACY.into_iter().find(|v| Some(*v) == asked);
                self.initialized.store(true, Ordering::Relaxed);
                json!({
                    "protocolVersion": version.unwrap_or(LEGACY[0]),
                    "capabilities": {"tools": {}},
                    "serverInfo": server_info(),
                    "instructions": tools::INSTRUCTIONS,
                })
            }
            ("ping", Era::Legacy) => json!({}),
            ("server/discover", Era::Modern) => {
                keep = true;
                json!({
                    "supportedVersions": [MODERN],
                    "capabilities": {"tools": {}},
                    "instructions": tools::INSTRUCTIONS,
                })
            }
            ("tools/list", _) => {
                keep = true;
                json!({"tools": tools::list()})
            }
            ("tools/call", _) => self.call(params, cancelled)?,
            _ => {
                let method = crate::text::visible(crate::text::head(method, 100));
                return Err(Failure::new(
                    NO_METHOD,
                    format!("Method not found: {method}"),
                ));
            }
        };
        let Value::Object(mut result) = result else {
            return Err(Failure::new(INTERNAL, "no result"));
        };
        if era == Era::Modern {
            result.insert("resultType".into(), "complete".into());
            result.insert("_meta".into(), json!({SERVER_KEY: server_info()}));
            if keep {
                result.insert("ttlMs".into(), KEEP_MS.into());
                result.insert("cacheScope".into(), "public".into());
            }
        }
        Ok(result)
    }

    fn call(&self, params: &Value, cancelled: &Arc<AtomicBool>) -> Result<Value, Failure> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !tools::is_tool(name) {
            let name = crate::text::visible(crate::text::head(name, 100));
            return Err(Failure::new(
                INVALID_PARAMS,
                format!("Unknown tool: {name}"),
            ));
        }
        let arguments = params.get("arguments").unwrap_or(&Value::Null);
        let limits = Limits {
            cancelled: cancelled.clone(),
            ..self.limits.clone()
        };
        Ok(
            match tools::call(&self.root, &self.settings, &limits, name, arguments) {
                Ok(answer) => {
                    let answer = Value::Object(answer);
                    // The same as text, for clients that do not read structured content.
                    let text = answer.to_string();
                    json!({"content": [{"type": "text", "text": text}], "structuredContent": answer, "isError": false})
                }
                Err(message) => {
                    json!({"content": [{"type": "text", "text": message}], "isError": true})
                }
            },
        )
    }

    /// Answers one message; `None` for a notification, or for a call that was cancelled.
    #[must_use]
    pub fn answer(&self, message: &Value, cancelled: &Arc<AtomicBool>) -> Option<Value> {
        let id = message.get("id");
        let method = message.get("method").and_then(Value::as_str);
        let (Some(method), Some("2.0"), true) = (
            method,
            message.get("jsonrpc").and_then(Value::as_str),
            message.is_object(),
        ) else {
            // An answer to a request that was never made is not answered.
            let is_answer = message.get("result").or(message.get("error")).is_some();
            let failure = Failure::new(INVALID_REQUEST, "Invalid request");
            return (!is_answer).then(|| respond(id.unwrap_or(&Value::Null), Err(failure)));
        };
        let id = id?;
        if !(id.is_string() || id.is_number()) {
            let failure = Failure::new(INVALID_REQUEST, "the id has to be a string or a number");
            return Some(respond(&Value::Null, Err(failure)));
        }
        let params = message.get("params").unwrap_or(&Value::Null);
        let result = self.result(method, params, cancelled);
        (!cancelled.load(Ordering::Relaxed)).then(|| respond(id, result))
    }

    /// Answers a message or a batch of them (`2025-03-26` has batches), each with what cancels it.
    fn answer_all(&self, message: &Value, flags: &Flags) -> Option<Value> {
        let one = |m: &Value| {
            let flag = m.get("id").and_then(|id| flags.get(&id.to_string()));
            self.answer(m, &flag.cloned().unwrap_or_default())
        };
        let Value::Array(batch) = message else {
            return one(message);
        };
        if batch.is_empty() {
            let failure = Failure::new(INVALID_REQUEST, "Invalid request");
            return Some(respond(&Value::Null, Err(failure)));
        }
        let answers: Vec<Value> = batch.iter().filter_map(one).collect();
        (!answers.is_empty()).then_some(Value::Array(answers))
    }
}

/// A line of the input.
enum Line {
    Message(Vec<u8>),
    TooLong,
}

/// The next line without its end, without keeping one that is too long.
fn line(input: &mut impl BufRead) -> io::Result<Option<Line>> {
    let mut out = Vec::new();
    let (mut any, mut long) = (false, false);
    loop {
        let part = input.fill_buf()?;
        if part.is_empty() {
            break;
        }
        any = true;
        let end = part.iter().position(|b| *b == b'\n');
        let text = part.get(..end.unwrap_or(part.len())).unwrap_or_default();
        long |= out.len() + text.len() > MAX_MESSAGE;
        if !long {
            out.extend_from_slice(text);
        }
        let used = end.map_or(part.len(), |e| e + 1);
        input.consume(used);
        if end.is_some() {
            break;
        }
    }
    Ok(match (any, long) {
        (false, _) => None,
        (true, true) => Some(Line::TooLong),
        (true, false) => Some(Line::Message(out)),
    })
}

/// What cancels the requests with these ids.
type Flags = HashMap<String, Arc<AtomicBool>>;
/// The calls that wait or run.
type Waiting = Arc<Mutex<Flags>>;

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn send(output: &Mutex<impl Write>, message: &Value) -> io::Result<()> {
    let mut text = message.to_string();
    text.push('\n');
    let mut out = locked(output);
    out.write_all(text.as_bytes())?;
    out.flush()
}

/// The ids of the requests in a message.
fn ids(message: &Value) -> Vec<String> {
    let id = |m: &Value| m.get("id").map(Value::to_string);
    match message {
        Value::Array(batch) => batch.iter().filter_map(id).collect(),
        one => id(one).into_iter().collect(),
    }
}

/// Whether answering takes a while: everything else is answered at once, also during a call.
fn is_call(message: &Value) -> bool {
    let call = |m: &Value| m.get("method").is_some_and(|m| m == "tools/call");
    match message {
        Value::Array(batch) => batch.iter().any(call),
        one => call(one),
    }
}

/// Serves a client until it closes the input. One capture is read at a time; the other calls wait.
///
/// # Errors
/// When the input cannot be read or the output not be written.
pub fn serve(
    server: Server,
    mut input: impl BufRead,
    output: impl Write + Send + 'static,
) -> io::Result<()> {
    let server = Arc::new(server);
    let output = Arc::new(Mutex::new(output));
    let waiting = Waiting::default();
    let (calls, queue) = mpsc::channel::<(Value, Flags)>();
    let (done, finished) = mpsc::channel::<io::Result<()>>();
    let worker = {
        let (server, output, waiting) = (server.clone(), output.clone(), waiting.clone());
        move || {
            for (message, flags) in queue {
                let answer = server.answer_all(&message, &flags);
                let mut waiting = locked(&waiting);
                for id in flags.keys() {
                    waiting.remove(id);
                }
                drop(waiting);
                // Cancelled between the answer and here: too late, which the client has to expect.
                if let Some(answer) = answer {
                    if let Err(e) = send(&output, &answer) {
                        let _ = done.send(Err(e));
                        return;
                    }
                }
            }
            let _ = done.send(Ok(()));
        }
    };
    std::thread::Builder::new()
        .name("calls".into())
        .spawn(worker)?;
    let refuse =
        |id: &Value, code, text: &str| send(&output, &respond(id, Err(Failure::new(code, text))));
    while let Some(line) = line(&mut input)? {
        let text = match line {
            Line::Message(text) if text.iter().all(u8::is_ascii_whitespace) => continue,
            Line::Message(text) => text,
            Line::TooLong => {
                refuse(
                    &Value::Null,
                    INVALID_REQUEST,
                    "the message is longer than 1 MiB",
                )?;
                continue;
            }
        };
        let Ok(message) = serde_json::from_slice::<Value>(&text) else {
            refuse(&Value::Null, PARSE_ERROR, "Parse error")?;
            continue;
        };
        if message
            .get("method")
            .is_some_and(|m| m == "notifications/cancelled")
        {
            let id = message.get("params").and_then(|p| p.get("requestId"));
            if let Some(flag) = id.and_then(|id| locked(&waiting).get(&id.to_string()).cloned()) {
                flag.store(true, Ordering::Relaxed);
            }
            continue;
        }
        if !is_call(&message) {
            if let Some(answer) = server.answer_all(&message, &Flags::new()) {
                send(&output, &answer)?;
            }
            continue;
        }
        let mut waits = locked(&waiting);
        let flags: Flags = ids(&message)
            .into_iter()
            .map(|id| (id, Arc::default()))
            .collect();
        if waits.len() + flags.len() > MAX_WAITING {
            drop(waits);
            let id = message.get("id").unwrap_or(&Value::Null);
            refuse(id, INTERNAL, "too many calls are waiting")?;
            continue;
        }
        waits.extend(flags.clone());
        drop(waits);
        if calls.send((message, flags)).is_err() {
            break;
        }
    }
    drop(calls);
    finished.recv_timeout(GRACE).unwrap_or(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let long = [vec![b'x'; MAX_MESSAGE + 1], b"\nok".to_vec()].concat();
        let mut input = io::BufReader::with_capacity(16, &long[..]);
        assert!(matches!(line(&mut input), Ok(Some(Line::TooLong))));
        assert!(matches!(line(&mut input), Ok(Some(Line::Message(m))) if m == b"ok"));
        assert!(matches!(line(&mut input), Ok(None)));
    }
}
