//! `DNS` resource record data of the `SVCB` (64) and `HTTPS` (65) types (RFC 9460).
//! The parameters are read as tshark reads them: each kind of parameter takes what it reads
//! from the message and the next parameter starts where that ended, whatever the value length of
//! the parameter says; only a list inside one parameter (`alpn`, the hints, the mandatory keys)
//! and the parameters of unknown kinds are cut at the value length.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::Compat;
use crate::dissect::{Fields, be16, byte, slice};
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
    // The data of a record that runs past the message ends with the message.
    let end = (at + rdlen).min(d.len());
    while pos < end {
        if f.tree_full() {
            f.exception(false);
            return false;
        }
        match param(d, pos, f) {
            Some(next) => pos = next,
            None => return false,
        }
    }
    f.check((d.len(), f.12), at + rdlen)
}

/// One parameter at `pos`: where the next one starts.
fn param(d: &[u8], pos: usize, f: &mut Fields) -> Option<usize> {
    f.set("dns.svcb.svcparam", 1);
    let key = be16(d, pos)?;
    f.set("dns.svcb.svcparam.key", key);
    let len = be16(d, pos + 2)?;
    f.set("dns.svcb.svcparam.value.length", len);
    let start = pos + 4;
    let end = start + usize::from(len);
    match key {
        0 => list(
            d,
            start,
            end,
            |d, p, f| {
                f.set("dns.svcb.svcparam.mandatory.key", be16(d, p)?);
                Some(p + 2)
            },
            f,
        ),
        1 => list(
            d,
            start,
            end,
            |d, p, f| {
                let n = byte(d, p)?;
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
            f.set("dns.svcb.svcparam.port", be16(d, start)?);
            Some(start + 2)
        }
        4 => list(
            d,
            start,
            end,
            |d, p, f| {
                let a = <[u8; 4]>::try_from(slice(d, p, 4)?).ok()?;
                f.set("dns.svcb.svcparam.ipv4hint.ip", Ipv4Addr::from(a));
                Some(p + 4)
            },
            f,
        ),
        6 => list(
            d,
            start,
            end,
            |d, p, f| {
                let a = <[u8; 16]>::try_from(slice(d, p, 16)?).ok()?;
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
            f.set(
                "dns.svcb.svcparam.odohconfig",
                if v.is_empty() {
                    "<MISSING>".to_string()
                } else {
                    hex(v)
                },
            );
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
