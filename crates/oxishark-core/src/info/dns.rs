//! DNS, mDNS and LLMNR messages.

use super::Out;
use std::borrow::Cow;

fn opcode(op: u32) -> Option<&'static str> {
    Some(match op {
        0 => "Standard query",
        1 => "Inverse query",
        2 => "Server status request",
        4 => "Zone change notification",
        5 => "Dynamic update",
        6 => "DNS Stateful operations (DSO)",
        _ => return None,
    })
}

fn rcode(code: u32) -> Option<&'static str> {
    Some(match code {
        0 => "",
        1 => " Format error",
        2 => " Server failure",
        3 => " No such name",
        4 => " Not implemented",
        5 => " Refused",
        6 => " Name exists",
        7 => " RRset exists",
        8 => " RRset does not exist",
        9 => " Not authoritative",
        10 => " Name out of zone",
        11 => " DSO-Type not implemented",
        _ => return None,
    })
}

/// The name of a record type, and the fields that tshark shows of such a record.
fn record(ty: u32) -> Option<(&'static str, &'static [&'static str])> {
    Some(match ty {
        1 => ("A", &["dns.a"]),
        2 => ("NS", &["dns.ns"]),
        5 => ("CNAME", &["dns.cname"]),
        6 => ("SOA", &["dns.soa.mname"]),
        12 => ("PTR", &["dns.ptr.domain_name"]),
        13 => ("HINFO", &["dns.hinfo.cpu", "dns.hinfo.os"]),
        15 => ("MX", &["dns.mx.preference", "dns.mx.mail_exchange"]),
        16 => ("TXT", &[]),
        28 => ("AAAA", &["dns.aaaa"]),
        33 => (
            "SRV",
            &[
                "dns.srv.priority",
                "dns.srv.weight",
                "dns.srv.port",
                "dns.srv.target",
            ],
        ),
        35 => (
            "NAPTR",
            &["dns.naptr.order", "dns.naptr.preference", "dns.naptr.flags"],
        ),
        41 => ("OPT", &[]),
        43 => ("DS", &[]),
        46 => ("RRSIG", &[]),
        47 => ("NSEC", &["dns.nsec.next_domain_name"]),
        48 => ("DNSKEY", &[]),
        50 => ("NSEC3", &[]),
        59 => ("CDS", &[]),
        60 => ("CDNSKEY", &[]),
        64 => ("SVCB", &[]),
        65 => ("HTTPS", &[]),
        99 => ("SPF", &[]),
        255 => ("ANY", &[]),
        257 => ("CAA", &[]),
        _ => return None,
    })
}

pub(super) fn over_tcp(top: &str, out: &mut Out<'_>) {
    if !out.info.is_empty() {
        out.info.push_str(", ");
    }
    if out.fields.get("dns.id").is_none() {
        out.info.truncate(out.info.len().saturating_sub(2));
        return; // still a segment of TCP
    }
    describe(top, out);
}

pub(super) fn describe(top: &str, out: &mut Out<'_>) {
    out.protocol = Cow::Owned(top.to_uppercase());
    let mdns = top == "mdns";
    let fields = out.fields;
    let mut id = "";
    let mut first = true;
    let mut wanted: &[&str] = &[];
    // The class of a question or a record follows its type.
    let mut plain_class = true;
    let mut bit_map = false;
    // Every message has its four counts, and as many entries as they say.
    let (mut messages, mut whole, mut announced, mut entries) = (0, 0, 0u32, 0u32);
    for (name, value) in &fields.0 {
        match *name {
            "dns.id" => id = value,
            "dns.count.add_rr" => {
                whole += 1;
                announced += value.parse::<u32>().unwrap_or(0);
            }
            "dns.count.queries"
            | "dns.count.zones"
            | "dns.count.answers"
            | "dns.count.prerequisites"
            | "dns.count.auth_rr"
            | "dns.count.updates" => announced += value.parse::<u32>().unwrap_or(0),
            "dns.flags" => {
                messages += 1;
                if !first {
                    out.info.push_str(", ");
                }
                first = false;
                let flags = value
                    .strip_prefix("0x")
                    .and_then(|v| u32::from_str_radix(v, 16).ok())
                    .unwrap_or(0);
                let op = opcode(flags >> 11 & 15);
                out.exact &= op.is_some();
                out.push(op.unwrap_or("Unknown operation"));
                if flags >> 15 != 0 {
                    out.push(" response ");
                    out.push(id);
                    let code = rcode(flags & 15);
                    out.exact &= code.is_some();
                    out.push(code.unwrap_or(" Unknown error"));
                } else {
                    out.push(" ");
                    out.push(id);
                }
            }
            "dns.qry.type" => {
                entries += 1;
                let text = value.parse().ok().and_then(record).map(|r| r.0);
                out.exact &= text.is_some();
                out.push(" ");
                out.push(text.unwrap_or("Unknown"));
                let question = question_name(fields, name, value);
                out.push(" ");
                out.push(if question == "<Root>" {
                    "<Root>"
                } else {
                    question
                });
            }
            "dns.qry.qu" => out.push(if value == "1" || value == "True" {
                ", \"QU\" question"
            } else {
                ", \"QM\" question"
            }),
            "dns.resp.name" | "dns.srv.name" | "dns.srv.instance" => bit_map = false,
            // (the types in the bit map of an NSEC record have the same field)
            "dns.resp.type" if !bit_map => {
                entries += 1;
                bit_map = matches!(value.as_str(), "47" | "50" | "62");
                let found = value.parse().ok().and_then(record);
                out.exact &= found.is_some();
                let (text, shown) = found.unwrap_or(("Unknown", &[]));
                out.push(" ");
                out.push(text);
                wanted = shown;
                plain_class = true;
            }
            "dns.resp.class" => {
                plain_class = value == "0x0001";
                out.exact &= plain_class || wanted.is_empty();
            }
            "dns.resp.cache_flush" if mdns && (value == "1" || value == "True") => {
                out.push(", cache flush");
            }
            name if wanted.first() == Some(&name) && plain_class => {
                out.push(" ");
                out.push(value);
                wanted = wanted.get(1..).unwrap_or(&[]);
            }
            _ => {}
        }
    }
    out.exact &= !first && messages == whole && announced == entries;
}

/// The name in front of this value of the type of a question.
fn question_name<'a>(fields: &'a crate::Fields, name: &str, value: &'a String) -> &'a str {
    let mut last = "";
    for (n, v) in &fields.0 {
        if *n == "dns.qry.name" {
            last = v;
        } else if *n == name && std::ptr::eq(v, value) {
            break;
        }
    }
    last
}
