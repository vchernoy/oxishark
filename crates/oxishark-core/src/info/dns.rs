//! DNS, mDNS and LLMNR messages.

use super::Out;
use crate::Compat;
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

/// The names of the record types, in order.
const TYPES: [(u16, &str); 94] = [
    (0, "Unused"),
    (1, "A"),
    (2, "NS"),
    (3, "MD"),
    (4, "MF"),
    (5, "CNAME"),
    (6, "SOA"),
    (7, "MB"),
    (8, "MG"),
    (9, "MR"),
    (10, "NULL"),
    (11, "WKS"),
    (12, "PTR"),
    (13, "HINFO"),
    (14, "MINFO"),
    (15, "MX"),
    (16, "TXT"),
    (17, "RP"),
    (18, "AFSDB"),
    (19, "X25"),
    (20, "ISDN"),
    (21, "RT"),
    (22, "NSAP"),
    (23, "NSAP-PTR"),
    (24, "SIG"),
    (25, "KEY"),
    (26, "PX"),
    (27, "GPOS"),
    (28, "AAAA"),
    (29, "LOC"),
    (30, "NXT"),
    (31, "EID"),
    (32, "NIMLOC"),
    (33, "SRV"),
    (34, "ATMA"),
    (35, "NAPTR"),
    (36, "KX"),
    (37, "CERT"),
    (38, "A6"),
    (39, "DNAME"),
    (40, "SINK"),
    (41, "OPT"),
    (42, "APL"),
    (43, "DS"),
    (44, "SSHFP"),
    (45, "IPSECKEY"),
    (46, "RRSIG"),
    (47, "NSEC"),
    (48, "DNSKEY"),
    (49, "DHCID"),
    (50, "NSEC3"),
    (51, "NSEC3PARAM"),
    (52, "TLSA"),
    (55, "HIP"),
    (57, "RKEY"),
    (58, "TALINK"),
    (59, "CDS"),
    (60, "CDNSKEY"),
    (61, "OPENPGPKEY"),
    (62, "CSYNC"),
    (63, "ZONEMD"),
    (64, "SVCB"),
    (65, "HTTPS"),
    (66, "DSYNC"),
    (99, "SPF"),
    (100, "UINFO"),
    (101, "UID"),
    (102, "GID"),
    (103, "UNSPEC"),
    (104, "NID"),
    (105, "L32"),
    (106, "L64"),
    (107, "LP"),
    (108, "EUI48"),
    (109, "EUI64"),
    (249, "TKEY"),
    (250, "TSIG"),
    (251, "IXFR"),
    (252, "AXFR"),
    (253, "MAILB"),
    (254, "MAILA"),
    (255, "ANY"),
    (256, "URI"),
    (257, "CAA"),
    (258, "AVC"),
    (259, "DOA"),
    (260, "AMTRELAY"),
    (261, "RESINFO"),
    (262, "WALLET"),
    (32768, "TA"),
    (32769, "DLV"),
    (65281, "WINS"),
    (65282, "WINS-R"),
    (65422, "XPF"),
];

fn type_name(ty: u16, compat: Compat) -> Option<&'static str> {
    match (ty, compat) {
        // (4.0 has these two the wrong way round)
        (253, Compat::V40) => return Some("MAILA"),
        (254, Compat::V40) => return Some("MAILB"),
        (258..=262, Compat::V40)
        | (261 | 262, Compat::V42)
        | (66, Compat::V40 | Compat::V42 | Compat::V44) => return None,
        _ => {}
    }
    let at = TYPES.binary_search_by_key(&ty, |known| known.0).ok()?;
    TYPES.get(at).map(|known| known.1)
}

/// What follows the name of its type in the text of a record.
enum Shown {
    /// The values of these fields, in this order. A record whose data is not read has none.
    Fields(&'static [&'static str]),
    /// The name that the record belongs to, if it has data.
    Owner,
    /// Values that have no field here.
    Unread,
}

fn shown(ty: u16, compat: Compat) -> Shown {
    Shown::Fields(match ty {
        1 => &["dns.a"],
        2 => &["dns.ns"],
        5 => &["dns.cname"],
        6 => &["dns.soa.mname"],
        11 => &["dns.wks.address"],
        12 => &["dns.ptr.domain_name"],
        13 => &["dns.hinfo.cpu", "dns.hinfo.os"],
        15 => &["dns.mx.preference", "dns.mx.mail_exchange"],
        28 => &["dns.aaaa"],
        33 => &[
            "dns.srv.priority",
            "dns.srv.weight",
            "dns.srv.port",
            "dns.srv.target",
        ],
        35 => &["dns.naptr.order", "dns.naptr.preference", "dns.naptr.flags"],
        39 => &["dns.dname"],
        47 => &["dns.nsec.next_domain_name"],
        3 | 4 | 7 | 8 | 9 | 10 | 14 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 26 | 27 | 42 | 49 | 51
        | 52 | 55 => return Shown::Owner,
        30 | 36 | 38 | 65282 => return Shown::Unread,
        256 if compat != Compat::V40 => return Shown::Unread,
        _ => &[],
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
    let mut question = "";
    let mut first = true;
    let mut owner = "";
    let mut wanted = Shown::Fields(&[]);
    let (mut bit_map, mut empty) = (false, true);
    // Every message has its four counts, and as many entries as they say.
    let (mut messages, mut whole, mut announced, mut entries) = (0, 0, 0u32, 0u32);
    for (name, value) in &fields.0 {
        match *name {
            "dns.id" => id = value,
            "dns.qry.name" => question = value,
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
                push_head(value, id, out);
            }
            "dns.qry.type" => {
                entries += 1;
                push_type(value, out);
                out.push(" ");
                out.push(question);
            }
            "dns.qry.qu" => out.push(if value == "1" || value == "True" {
                ", \"QU\" question"
            } else {
                ", \"QM\" question"
            }),
            "dns.resp.name" | "dns.srv.name" | "dns.srv.instance" => {
                bit_map = false;
                owner = value;
            }
            // (the types in the bit map of an NSEC record have the same field)
            "dns.resp.type" if !bit_map => {
                entries += 1;
                bit_map = matches!(value.as_str(), "47" | "50" | "62");
                push_type(value, out);
                wanted = shown(value.parse().unwrap_or_default(), fields.compat());
            }
            "dns.resp.len" => {
                empty = value == "0";
                // (the cache flush of mDNS comes first)
                if !mdns && !empty {
                    push_owner(&wanted, owner, out);
                }
            }
            "dns.resp.cache_flush" if mdns => {
                if value == "1" || value == "True" {
                    out.push(", cache flush");
                }
                if !empty {
                    push_owner(&wanted, owner, out);
                }
            }
            "dns.a.ch.domain" => {
                out.push(" ");
                out.push(value);
            }
            "dns.a.ch.addr" => {
                out.push(&format!("/0{:o}", value.parse::<u16>().unwrap_or_default()));
            }
            name => {
                let Shown::Fields([next, rest @ ..]) = wanted else {
                    continue;
                };
                if *next == name {
                    // (`::1.2.3.4` in tshark)
                    let low = value.strip_prefix("::").filter(|_| name == "dns.aaaa");
                    out.exact &= low.is_none_or(|low| {
                        low.matches(':').count() != 1 || low.starts_with("ffff:")
                    });
                    out.push(" ");
                    out.push(value);
                    wanted = Shown::Fields(rest);
                }
            }
        }
    }
    out.exact &= !first && messages == whole && announced == entries;
}

/// What a message is: its operation, its number, and the code of a response.
fn push_head(flags: &str, id: &str, out: &mut Out<'_>) {
    let flags = flags
        .strip_prefix("0x")
        .and_then(|v| u32::from_str_radix(v, 16).ok())
        .unwrap_or(0);
    let (operation, code) = (flags >> 11 & 15, flags & 15);
    match opcode(operation) {
        Some(text) => out.push(text),
        None => out.push(&format!("Unknown operation ({operation})")),
    }
    out.push(if flags >> 15 != 0 { " response " } else { " " });
    out.push(id);
    if flags >> 15 != 0 {
        match rcode(code) {
            Some(text) => out.push(text),
            None => out.push(&format!(" Unknown error ({code})")),
        }
    }
}

/// What a record with data shows before its values are read.
fn push_owner(wanted: &Shown, owner: &str, out: &mut Out<'_>) {
    match wanted {
        Shown::Owner => {
            out.push(" ");
            out.push(owner);
        }
        Shown::Unread => out.exact = false,
        Shown::Fields(_) => {}
    }
}

fn push_type(number: &str, out: &mut Out<'_>) {
    let name = number
        .parse()
        .ok()
        .and_then(|ty| type_name(ty, out.fields.compat()));
    out.push(" ");
    match name {
        Some(name) => out.push(name),
        None => out.push(&format!("Unknown ({number})")),
    }
}
