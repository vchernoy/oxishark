//! `DNS` `OPT` record data: the EDNS(0) options (RFC 6891). Each option is a code, a length and
//! that many bytes; tshark shows the bytes as `dns.opt.data` and reads the known kinds out of them.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::Compat;
use crate::dissect::{Fields, be16, be32, byte, slice};
use crate::dns::name_labels;
use crate::dns_rr::{hex, text};

/// The options of an `OPT` record whose data is `rdlen` bytes long at `at`; false when the
/// dissection ends inside them. Each kind of option reads what it reads from the message and the
/// next option starts where that ended, which is the end of the option for well formed data.
pub(crate) fn options(d: &[u8], (at, rdlen): (usize, usize), f: &mut Fields) -> bool {
    // The next option starts where the last one was read to: an option that reads more or less
    // than it declares shifts the options after it. The data of a record that runs past the
    // message ends with the message.
    let end = (at + rdlen).min(d.len());
    let mut pos = at;
    while pos < end {
        if f.tree_full() {
            f.exception(false);
            return false;
        }
        let (Some(code), Some(len)) = (be16(d, pos), be16(d, pos + 2)) else {
            return false;
        };
        f.set("dns.opt", 1);
        f.set("dns.opt.code", code);
        f.set("dns.opt.len", len);
        let len = usize::from(len);
        let Some(data) = f.take(d, pos + 4, len) else {
            return false;
        };
        f.set("dns.opt.data", bytes(data));
        let Some(next) = known(d, (pos + 4, len), code, f) else {
            return false;
        };
        pos = next;
    }
    f.check((d.len(), f.12), at + rdlen)
}

/// What a kind of option reads: the position after it, or `None` when the dissection ends inside it.
fn known(d: &[u8], (at, len): (usize, usize), code: u16, f: &mut Fields) -> Option<usize> {
    let data = d.get(at..at + len).unwrap_or_default();
    let end = at + len;
    match code {
        5 => list(data, "dns.opt.dau", f),
        6 => list(data, "dns.opt.dhu", f),
        7 => list(data, "dns.opt.n3u", f),
        8 | 20730 => return subnet(d, (at, len), f),
        10 => return cookie(d, (at, len), f),
        11 => {
            if let Some(t) = be16(data, 0).filter(|_| len == 2) {
                f.set("dns.opt.edns_tcp_keepalive.timeout", t);
            }
        }
        12 => f.set("dns.opt.padding", bytes(data)),
        13 => {
            // An empty name is no field at all.
            if !data.is_empty() {
                f.set("dns.opt.chain.fqdn", text(data));
            }
        }
        15 => {
            // Data shorter than the code reads nothing and is not skipped.
            let Some(info) = be16(data, 0) else {
                return Some(at);
            };
            f.set("dns.opt.ext_error.info_code", info);
            if let Some(rest) = data.get(2..).filter(|r| !r.is_empty()) {
                let rest = rest.split(|&b| b == 0).next().unwrap_or_default();
                f.set(
                    "dns.opt.ext_error.extra_text",
                    String::from_utf8_lossy(rest).into_owned(),
                );
            }
        }
        18 if f.compat() != Compat::V40 && f.compat() != Compat::V42 => {
            let (n, _, _, _) = name_labels(d, at)?;
            f.set("dns.opt.agent_domain", n);
        }
        19 if matches!(f.compat(), Compat::V46 | Compat::V46Early) => {
            return zone_version(d, (at, len), f);
        }
        _ => {}
    }
    Some(end)
}

/// A byte string field: an empty one reads `<MISSING>`.
fn bytes(raw: &[u8]) -> String {
    if raw.is_empty() {
        "<MISSING>".to_string()
    } else {
        hex(raw)
    }
}

fn list(data: &[u8], field: &'static str, f: &mut Fields) {
    for b in data {
        if f.tree_full() {
            break;
        }
        f.set(field, *b);
    }
}

/// The client cookie is 8 bytes read from the message, the server cookie what is left of the
/// option; an option shorter than 8 bytes ends the dissection after the client cookie.
fn cookie(d: &[u8], (at, len): (usize, usize), f: &mut Fields) -> Option<usize> {
    let client = slice(d, at, 8)?;
    f.set("dns.opt.cookie.client", hex(client));
    let server = slice(d, at + 8, len.checked_sub(8)?)?;
    f.set("dns.opt.cookie.server", bytes(server));
    Some(at + len)
}

/// Zone version: nothing for empty data; the label count, the type and then, for type 0 (an SOA
/// serial), four bytes, for any other type the rest of the data.
fn zone_version(d: &[u8], (at, len): (usize, usize), f: &mut Fields) -> Option<usize> {
    if len < 2 {
        return Some(at);
    }
    let labels = byte(d, at)?;
    f.set("dns.opt.zoneversion.labelcount", labels);
    let kind = byte(d, at + 1)?;
    f.set("dns.opt.zoneversion.type", kind);
    let rest = len - 2;
    if kind == 0 && rest > 0 {
        // The serial is read from the message whatever the size of the option.
        f.set("dns.opt.zoneversion.soa", be32(d, at + 2)?);
        return Some(at + 6);
    }
    if kind != 0 && rest > 0 {
        f.set(
            "dns.opt.zoneversion.version",
            bytes(slice(d, at + 2, rest)?),
        );
    }
    Some(at + len)
}

fn subnet(d: &[u8], (at, len): (usize, usize), f: &mut Fields) -> Option<usize> {
    if len > 4 + 16 {
        // ("Length too long for any type of IP address", also of an unknown family)
        f.malformed_item();
    }
    let family = be16(d, at)?;
    f.set("dns.opt.client.family", family);
    f.set("dns.opt.client.netmask", byte(d, at + 2)?);
    f.set("dns.opt.client.scope", byte(d, at + 3)?);
    let addr = slice(d, at + 4, len.checked_sub(4)?)?;
    match family {
        1 => {
            let mut a = [0u8; 4];
            a.iter_mut().zip(addr).for_each(|(x, y)| *x = *y);
            f.set("dns.opt.client.addr4", Ipv4Addr::from(a));
        }
        2 => {
            let mut a = [0u8; 16];
            a.iter_mut().zip(addr).for_each(|(x, y)| *x = *y);
            f.set("dns.opt.client.addr6", Ipv6Addr::from(a));
        }
        _ => f.set("dns.opt.client.addr", bytes(addr)),
    }
    Some(at + len)
}
