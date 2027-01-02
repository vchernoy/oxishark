//! `DNS` resource record data of the `SVCB` (64) and `HTTPS` (65) types (RFC 9460).
//! The parameters are read as tshark reads them: each kind of parameter takes what it reads
//! from the message and the next parameter starts where that ended, whatever the value length of
//! the parameter says; only a list inside one parameter (`alpn`, the hints, the mandatory keys)
//! and the parameters of unknown kinds are cut at the value length.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::Compat;
use crate::dissect::{Fields, be16};
use crate::dns::owner;
use crate::dns_rr::{hex, text};

/// The data of a record of type `rtype`, when this module reads it.
pub(crate) fn rdata(
    d: &[u8],
    rtype: u16,
    (at, rdlen): (usize, usize),
    f: &mut Fields,
) -> Option<bool> {
    matches!(rtype, 64 | 65).then(|| record(d, (at, rdlen), f))
}

fn record(d: &[u8], (at, rdlen): (usize, usize), f: &mut Fields) -> bool {
    let Some(priority) = be16(d, at) else {
        return false;
    };
    f.set("dns.svcb.svcpriority", priority);
    let Some((target, mut pos, _, _)) = owner(d, at + 2, f) else {
        return false;
    };
    f.set("dns.svcb.targetname", target);
    while pos < at + rdlen {
        if f.tree_full() {
            f.exception(false);
            return false;
        }
        match param(d, pos, f) {
            Some(next) => pos = next,
            None => return false,
        }
    }
    // (a parameter may take more than the record)
    true
}

/// One parameter at `pos`: where the next one starts.
fn param(d: &[u8], pos: usize, f: &mut Fields) -> Option<usize> {
    f.take(d, pos, 1)?;
    f.set("dns.svcb.svcparam", 1);
    let key = number(d, pos, f)?;
    f.set("dns.svcb.svcparam.key", key);
    let len = number(d, pos + 2, f)?;
    f.set("dns.svcb.svcparam.value.length", len);
    let start = pos + 4;
    let end = start + usize::from(len);
    match key {
        0 => list(
            d,
            start,
            end,
            |d, p, f| {
                let key = number(d, p, f)?;
                f.set("dns.svcb.svcparam.mandatory.key", key);
                Some(p + 2)
            },
            f,
        ),
        1 => list(
            d,
            start,
            end,
            |d, p, f| {
                let n = *f.take(d, p, 1)?.first()?;
                f.set("dns.svcb.svcparam.alpn.length", n);
                let s = f.take(d, p + 1, usize::from(n))?;
                f.set("dns.svcb.svcparam.alpn", text(s));
                Some(p + 1 + usize::from(n))
            },
            f,
        ),
        2 => Some(start),
        // (`ohttp`, RFC 9540: a parameter without a value)
        8 if matches!(f.compat(), Compat::V46 | Compat::V46Early) => Some(start),
        3 => {
            let port = number(d, start, f)?;
            f.set("dns.svcb.svcparam.port", port);
            Some(start + 2)
        }
        4 => list(
            d,
            start,
            end,
            |d, p, f| {
                let a = <[u8; 4]>::try_from(f.take(d, p, 4)?).ok()?;
                f.set("dns.svcb.svcparam.ipv4hint.ip", Ipv4Addr::from(a));
                Some(p + 4)
            },
            f,
        ),
        // (4.0 shows the bytes of the configurations of Encrypted Client Hello, later releases read
        // them as they do in TLS)
        5 if f.compat() == Compat::V40 => {
            let v = f.take(d, start, usize::from(len))?;
            f.set("dns.svcb.svcparam.echconfig", bytes(v));
            Some(end)
        }
        5 => crate::tls_handshake::ech_configs(d, (start, end), f),
        6 => list(
            d,
            start,
            end,
            |d, p, f| {
                let a = <[u8; 16]>::try_from(f.take(d, p, 16)?).ok()?;
                f.set("dns.svcb.svcparam.ipv6hint.ip", Ipv6Addr::from(a));
                Some(p + 16)
            },
            f,
        ),
        7 if f.compat() != Compat::V40 => {
            let v = f.take(d, start, usize::from(len))?;
            f.set("dns.svcb.svcparam.dohpath", text(v));
            Some(end)
        }
        32769 => {
            let v = f.take(d, start, usize::from(len))?;
            f.set("dns.svcb.svcparam.odohconfig", bytes(v));
            Some(end)
        }
        _ => {
            let v = f.take(d, start, usize::from(len))?;
            if !v.is_empty() {
                f.set("dns.svcb.svcparam.value", hex(v));
            }
            Some(end)
        }
    }
}

/// The number at `at`, when the message has it.
fn number(d: &[u8], at: usize, f: &mut Fields) -> Option<u16> {
    be16(f.take(d, at, 2)?, 0)
}

/// A byte string field: an empty one reads `<MISSING>`.
fn bytes(raw: &[u8]) -> String {
    if raw.is_empty() {
        "<MISSING>".to_string()
    } else {
        hex(raw)
    }
}

/// Elements read one after the other while the position is before `end`.
fn list(
    d: &[u8],
    start: usize,
    end: usize,
    mut element: impl FnMut(&[u8], usize, &mut Fields) -> Option<usize>,
    f: &mut Fields,
) -> Option<usize> {
    let mut pos = start;
    while pos < end {
        if f.tree_full() {
            f.exception(false);
            return None;
        }
        pos = element(d, pos, f)?;
    }
    Some(pos)
}
