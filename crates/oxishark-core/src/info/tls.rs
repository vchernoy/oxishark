//! The records of TLS.

use super::Out;
use crate::tls::version_name;
use crate::tls_handshake::draft;
use std::borrow::Cow;
use std::fmt::Write as _;

fn handshake(ty: u32) -> Option<&'static str> {
    Some(match ty {
        0 => "Hello Request",
        1 => "Client Hello",
        2 => "Server Hello",
        3 => "Hello Verify Request",
        4 => "New Session Ticket",
        5 => "End of Early Data",
        6 => "Hello Retry Request",
        8 => "Encrypted Extensions",
        11 => "Certificate",
        12 => "Server Key Exchange",
        13 => "Certificate Request",
        14 => "Server Hello Done",
        15 => "Certificate Verify",
        16 => "Client Key Exchange",
        20 => "Finished",
        22 => "Certificate Status",
        23 => "Supplemental Data",
        24 => "Key Update",
        25 => "Compressed Certificate",
        _ => return None,
    })
}

/// The descriptions of alerts seen in tshark's output or named by RFC 8446 in the same words.
fn alert(desc: u32) -> Option<&'static str> {
    Some(match desc {
        0 => "Close Notify",
        10 => "Unexpected Message",
        20 => "Bad Record MAC",
        21 => "Decryption Failed",
        22 => "Record Overflow",
        30 => "Decompression Failure",
        40 => "Handshake Failure",
        42 => "Bad Certificate",
        43 => "Unsupported Certificate",
        44 => "Certificate Revoked",
        45 => "Certificate Expired",
        46 => "Certificate Unknown",
        47 => "Illegal Parameter",
        48 => "Unknown CA",
        49 => "Access Denied",
        50 => "Decode Error",
        51 => "Decrypt Error",
        70 => "Protocol Version",
        71 => "Insufficient Security",
        80 => "Internal Error",
        90 => "User Canceled",
        112 => "Unrecognized Name",
        _ => return None,
    })
}

/// A random of the `ServerHello` that makes it a `HelloRetryRequest` (RFC 8446, 4.1.3).
const RETRY: &str = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";

#[allow(clippy::too_many_lines)]
pub(super) fn describe(out: &mut Out<'_>) {
    let mut parts: Vec<Cow<'static, str>> = Vec::new();
    let (mut level, mut known) = (0, true);
    let mut version = "";
    for (name, value) in &out.fields.0 {
        let number = value.parse::<u32>().unwrap_or(u32::MAX);
        match *name {
            "(tls.version)" => version = value,
            "tls.record.content_type" | "tls.record.opaque_type" => match number {
                20 => parts.push("Change Cipher Spec".into()),
                21 => parts.push("Encrypted Alert".into()),
                22 => parts.push("Encrypted Handshake Message".into()),
                23 => parts.push("Application Data".into()),
                24 => parts.push("Encrypted Heartbeat".into()),
                _ => known = false,
            },
            "tls.handshake.type" => {
                if parts
                    .last()
                    .is_some_and(|p| p == "Encrypted Handshake Message")
                {
                    parts.pop();
                }
                match handshake(number) {
                    Some(text) => parts.push(text.into()),
                    None => known = false,
                }
            }
            "tls.handshake.random" if value.replace(':', "") == RETRY => {
                if let Some(last) = parts.last_mut() {
                    *last = "Hello Retry Request".into();
                }
            }
            "tls.handshake.extensions_server_name" => {
                if let Some(last) = parts.last_mut() {
                    let _ = write!(last.to_mut(), " (SNI={value})");
                }
            }
            "tls.alert_message.level" => level = number,
            "tls.alert_message.desc" => {
                let level = match level {
                    1 => "Warning",
                    2 => "Fatal",
                    _ => {
                        known = false;
                        "?"
                    }
                };
                let text = alert(number).unwrap_or_else(|| {
                    known = false;
                    "?"
                });
                parts.pop();
                parts.push(format!("Alert (Level: {level}, Description: {text})").into());
            }
            "tls.heartbeat_message.type" => {
                parts.pop();
                parts.push(
                    if number == 1 {
                        "Heartbeat Request"
                    } else {
                        "Heartbeat Response"
                    }
                    .into(),
                );
            }
            "tls.handshake.fragment.count" | "tls.ignored_unknown_record" => known = false,
            _ => {}
        }
    }
    out.exact &= known;
    if parts.first().is_some_and(|p| p.starts_with("Client Hello")) {
        // (what is behind one that came in several segments may tell the version or not)
        let legacy = out.fields.compat().is_40_or_42();
        out.exact &= parts.len() == 1 || legacy && !out.has("tcp.segments");
        // What a client offers says nothing of the version, except from 4.4 on as long as the server has
        // not chosen: there the last version of the list counts.
        let chosen = out.fields.get("(tls.chosen)");
        let last = out
            .fields
            .get_all("tls.handshake.extensions.supported_version")
            .last();
        if let Some(chosen) = chosen {
            version = chosen;
        } else if let Some(last) = last.filter(|_| !out.fields.compat().is_40_or_42()) {
            let last = last.strip_prefix("0x").unwrap_or(last);
            let last = u16::from_str_radix(last, 16).unwrap_or(0);
            match version_name(last) {
                "" if draft(last).is_some() => version = "TLS",
                // (the version of the record stays when the list ends with one that is not known)
                "" => {}
                name => version = name,
            }
        } else if version == "TLSv1.3" {
            out.exact = false; // early data
        }
    }
    if parts.is_empty() {
        if out.fields.list_hint().waits {
            // (what a part of the first five bytes shows depends on what came before)
            out.exact &= out.number("tcp.len").is_some_and(|n| n >= 5);
            out.exact &= !version.is_empty();
            // Only the start of a record is here: tshark has emptied the text by then, except for
            // what the analysis wrote.
            if out.fields.compat().is_40_or_42() {
                return;
            }
            out.protocol = Cow::Owned(if version.is_empty() { "SSL" } else { version }.to_owned());
            return;
        }
        if version.is_empty() {
            out.protocol = Cow::Borrowed("SSL");
            parts.push("Continuation Data".into());
        } else {
            out.exact = false;
        }
    }
    if !version.is_empty() {
        out.protocol = Cow::Owned(version.to_owned());
    }
    if !out.info.is_empty() {
        out.info.push_str(", ");
    }
    let text = parts.join(", ");
    out.push(&text);
}
