//! HTTP messages, and SSDP.

use super::Out;
use crate::dissect::Ssdp;
use std::borrow::Cow;
use std::fmt::Write as _;

/// The start lines of the messages in the frame, each with a blank behind it.
fn lines(out: &mut Out<'_>) -> bool {
    let mut any = false;
    let fields = out.fields;
    for (name, value) in &fields.0 {
        match *name {
            "(http.line)" | "(http.head)" => {
                any = true;
                out.push(value);
                out.info.push(' ');
            }
            "(http.rest)" => {
                any = true;
                out.info.push_str("Continuation");
                // (which kind of message names the protocol is not followed)
                out.exact &= matches!(&*out.protocol, "" | "TCP" | "HTTP");
                // (nor whether tshark took a message with lost or late segments for one of HTTP)
                out.exact &= !out.fields.list_hint().was_messy;
            }
            "(http.media)" => out.exact = false,
            "(http.type)" => body(value, out),
            "(http.last)" if out.context.tree => out.info.push_str(" [Last Chunk]"),
            _ => {}
        }
    }
    any
}

/// The types whose bodies are shown by name, as observed.
const NAMED: &[&str] = &[
    "application/csp-report",
    "application/ecmascript",
    "application/font-woff",
    "application/font-woff2",
    "application/graphql",
    "application/gzip",
    "application/javascript",
    "application/ld+json",
    "application/manifest+json",
    "application/msgpack",
    "application/pdf",
    "application/vnd.api+json",
    "application/vnd.apple.mpegurl",
    "application/vnd.debian.binary-package",
    "application/wasm",
    "application/x-binary",
    "application/x-debian-package",
    "application/x-font-ttf",
    "application/x-gzip",
    "application/x-javascript",
    "application/x-mpegurl",
    "application/x-pkcs12",
    "application/x-rpm",
    "application/x-shockwave-flash",
    "application/x-tar",
    "application/x-www-form-urlencoded",
    "application/xhtml+xml",
    "application/zip",
    "audio/ogg",
    "binary/octet-stream",
    "font/woff",
    "font/woff2",
    "image/avif",
    "image/bmp",
    "image/vnd.microsoft.icon",
    "image/webp",
    "image/x-icon",
    "text",
    "text/cache-manifest",
    "text/css",
    "text/csv",
    "text/event-stream",
    "text/html",
    "text/javascript",
    "text/markdown",
    "text/plain",
    "text/vnd.graphviz",
    "text/x-component",
    "video/mp4",
    "video/webm",
];
const JSON: [&str; 2] = ["application/json", "application/problem+json"];
const XML: [&str; 6] = [
    "application/atom+xml",
    "application/rss+xml",
    "application/soap+xml",
    "application/xml",
    "image/svg+xml",
    "text/xml",
];

/// What a body of this type adds. The dissector that reads it may name itself as well.
fn body(kind: &str, out: &mut Out<'_>) {
    // (from 4.4 on the ending counts for types that nobody owns)
    let modern = !out.fields.compat().is_40_or_42();
    let inner = if JSON.contains(&kind) {
        let _ = write!(out.info, ", JSON ({kind})");
        "HTTP/JSON"
    } else if modern && kind.ends_with("+json") {
        out.info.push_str(", JSON (json)");
        "HTTP/JSON"
    } else if XML.contains(&kind) || modern && kind == "application/xhtml+xml" {
        "HTTP/XML"
    } else {
        if kind != "application/octet-stream" {
            out.exact &= NAMED.binary_search(&kind).is_ok();
            out.info.push_str(" (");
            out.push(kind);
            out.info.push(')');
        }
        "HTTP"
    };
    // (of messages of several kinds only one is in the column)
    out.exact &= out.protocol.is_empty() || out.protocol == "TCP" || out.protocol == inner;
    out.protocol = Cow::Borrowed(inner);
}

/// The start line of a message that waits for the rest of its body.
pub(super) fn head(out: &mut Out<'_>) -> bool {
    let fields = out.fields;
    let mut any = false;
    for (_, line) in fields.0.iter().filter(|(n, _)| *n == "(http.head)") {
        any = true;
        out.push(line);
        out.info.push(' ');
    }
    any
}

/// Whether there is anything to say: data that starts no message, in a conversation that had none
/// yet, is still shown as a segment of TCP.
pub(super) fn over_tcp(out: &mut Out<'_>) -> bool {
    let any = lines(out);
    if any && out.protocol == "TCP" {
        out.protocol = Cow::Borrowed("HTTP");
    }
    any
}

pub(super) fn ssdp(out: &mut Out<'_>) {
    out.protocol = Cow::Borrowed("SSDP");
    let udp = out.fields.5.udp.last();
    let (carried, ssdp) = udp.map_or((0, Ssdp::No), |udp| (udp.payload_len, udp.ssdp));
    if !lines(out) {
        // Data of a conversation that a message made SSDP (#1327). Headers alone are in the list
        // as UDP in any other.
        out.info.push_str("Continuation");
        out.exact &= matches!(ssdp, Ssdp::Data(_));
        return;
    }
    // A start line that is cut or has no version is not SSDP to tshark, or not only. One that
    // ends with the datagram is there for the fields and not for the list.
    let blank = usize::from(out.fields.fieldless_protocol("_ws.malformed")) * 2;
    out.exact &= out.info.ends_with(" HTTP/1.1 ") && carried > out.info.len() + blank;
}
