//! The payload of a TCP segment: which protocol its ports and its first bytes select (HTTP, TLS,
//! NTP, DNS and the others by port), and the entries `tunnelled` and `reads_on` that the flow
//! table uses.

use super::super::udp::ntp_udp;
use super::super::{Compat, FieldPlan, Fields, Quote, UdpProtocol, Waits, be32, byte};
use crate::flow::TcpSeg;

/// Whether the dissector of ports 30013 and 30015 takes a payload: 14 bytes, or a header of 32 with
/// zeros at 23 and from 28 on (swept byte by byte on 4.2.2).
fn saphdb_takes(d: &[u8]) -> bool {
    d.len() == 14 || (d.len() >= 32 && byte(d, 23) == Some(0) && be32(d, 28) == Some(0))
}

/// Hands a TCP payload to TLS; the flow table redoes this with the conversation's state.
/// `wire`: its bytes before the capture cut it.
fn tls_payload(payload: &[u8], wire: usize, registered: bool, ports: (u16, u16), f: &mut Fields) {
    let app_port = [ports.0, ports.1]
        .into_iter()
        .find(|&p| registered && crate::tls::port_app(p).is_some())
        .unwrap_or(0);
    if let Some(sg) = f.2.as_deref_mut() {
        sg.tls = Some(registered);
        sg.tls_app = app_port;
    }
    let mut state = crate::tls::State::on_port(app_port, f.compat());
    state.alone = true;
    let short = crate::tls::dissect(
        payload,
        wire,
        &mut state,
        crate::tls::Origin {
            dir: 0,
            server: registered.then_some(usize::from(app_port != ports.0)),
            frame: 0,
        },
        &mut crate::tls::Sink::Frame(f),
    );
    if let Some(short) = short {
        f.exception(short);
    }
}

/// What a port says about the protocol of a payload.
#[derive(PartialEq, Eq)]
enum PortOwner {
    Named(&'static str),
    /// A dissector whose name was not observed.
    Unnamed,
    None,
}

/// The protocol the first port of a segment that has one selects, if a port selects any: a port
/// that another dissector owns without a known name ends the search.
fn tcp_name(src: u16, dst: u16, compat: Compat, ntp: bool) -> PortOwner {
    let order = if src < dst {
        [(src, false), (dst, true)]
    } else {
        [(dst, true), (src, false)]
    };
    for (port, is_dst) in order {
        if port == 123 && !ntp {
            continue;
        }
        if let Some(name) = crate::protoports::name(crate::protoports::TCP, port, is_dst, compat) {
            return PortOwner::Named(name);
        }
        if crate::http::claimed(port, is_dst, compat) {
            return PortOwner::Unnamed;
        }
    }
    PortOwner::None
}

/// The segment `seg` as the protocol inside a CONNECT tunnel sees it: dissected again with the
/// ports in `seg`, its fields and layers alone.
pub(crate) fn tunnelled(payload: &[u8], seg: TcpSeg, compat: Compat, plan: &FieldPlan) -> Fields {
    let mut f = Fields::scratch_for(compat, plan);
    let (ports, rep) = ((seg.sport, seg.dport), seg.seglen);
    f.2 = Some(Box::new(seg));
    tcp_app(payload, ports, rep.map(|n| n as usize), Quote::No, &mut f);
    f
}

/// Whether HTTP reads a segment on port 80 to its end, whatever it makes of its start: it does if
/// the first byte is printable, behind one blank line if there is one (4.2.2, 4.4.7 and 4.6.4,
/// thirteen starts in front of seven contents, cut in several places). `reported`: its length.
pub(crate) fn reads_on(d: &[u8], reported: usize) -> bool {
    let rest = match d {
        [] => return false,
        // (the blank line is looked for in four bytes and more)
        [_] if reported >= 4 => return true,
        [b'\r', b'\n', rest @ ..] if reported >= 4 => rest,
        _ => d,
    };
    rest.first().is_none_or(|b| matches!(b, 0x20..=0x7e))
}

/// A TCP payload that goes to the protocol of its port, or to TLS by its heuristic. `rep`: its bytes
/// on the wire; `ntp`: whether NTP is enabled.
#[inline]
fn tcp_by_port(
    payload: &[u8],
    (src, dst): (u16, u16),
    rep: usize,
    (owner, ntp): (crate::http::Owner, bool),
    quote: Quote,
    f: &mut Fields,
) {
    let wire = rep.max(payload.len());
    match tcp_name(src, dst, f.compat(), ntp) {
        PortOwner::Named("tls") if quote == Quote::No && crate::tls::is_text(payload) => {
            // The flow table needs to know the port is TLS's: the bytes may be the
            // middle of a record.
            tls_payload(&[], 0, true, (src, dst), f);
            if crate::tls::cut_text(payload, wire) {
                f.exception(true);
            } else {
                f.proto("data");
            }
        }
        PortOwner::Named(name) => {
            let takes = name != "saphdb" || saphdb_takes(payload);
            f.proto(if takes { name } else { "data" });
            if name == "tls" {
                tls_payload(payload, wire, true, (src, dst), f);
            } else if let Some(sg) = f.2.as_deref_mut() {
                sg.waits = Waits::of(name);
            }
            // Observed: the SSH dissector wants more than four bytes.
            if name == "ssh" && rep <= 4 {
                f.exception(false);
            } else if payload.len() < rep && crate::protoports::reads_all(name, true, f.compat()) {
                f.exception(true);
            }
        }
        // (one byte of two or three is `data` all the same)
        _ if rep >= 4 && payload.len() < 4 => {
            if owner == crate::http::Owner::Other {
                if let Some(sg) = f.2.as_deref_mut() {
                    sg.tls_data = true;
                }
            }
            f.exception(true);
        }
        // An unclaimed payload inside an ICMP quote is not a hierarchy node.
        _ if quote != Quote::No => {}
        _ if owner == crate::http::Owner::Other && crate::tls::heuristic(payload) => {
            f.proto("tls");
            tls_payload(payload, wire, false, (src, dst), f);
        }
        port => {
            if owner == crate::http::Owner::Other {
                if let Some(sg) = f.2.as_deref_mut() {
                    sg.tls_data = true;
                }
            }
            // (RDP is on no port table, its heuristic waits on 3389 only)
            if port == PortOwner::Unnamed || [src, dst].contains(&3389) {
                if let Some(sg) = f.2.as_deref_mut() {
                    sg.waits = Waits::Maybe;
                }
            }
            f.proto("data");
        }
    }
}

/// The payload of a segment. `reported`: its length on the wire.
#[inline]
pub(super) fn tcp_app(
    payload: &[u8],
    (src, dst): (u16, u16),
    reported: Option<usize>,
    quote: Quote,
    f: &mut Fields,
) {
    let cut = reported.is_some_and(|r| r > payload.len());
    let ntp = !f
        .10
        .as_ref()
        .is_some_and(|binding| binding.ports.disabled(UdpProtocol::Ntp));
    let owner = crate::http::segment_owner(src, dst, payload, f.compat(), ntp);
    let candidate = owner == crate::http::Owner::Http;
    let hart = crate::http::hart_reached(src, dst, f.compat());
    if let Some(sg) = f.2.as_deref_mut() {
        // Where the payload is, for the reassembly (which sees it again, through the frame).
        sg.app = true;
        sg.http_candidate = candidate;
        sg.alljoyn = owner == crate::http::Owner::Alljoyn;
        sg.dns = owner == crate::http::Owner::Dns;
        sg.mdns = [src, dst].contains(&5353);
        sg.hart = hart;
        sg.cut = cut;
        sg.payload_at = payload.as_ptr() as usize;
        sg.payload_len = payload.len();
    }
    if owner == crate::http::Owner::Http2 {
        if let Some(sg) = f.2.as_deref_mut() {
            sg.http_switch = true;
        }
    }
    if candidate {
        crate::http::dissect(payload, false, cut, f);
        if cut && reads_on(payload, reported.unwrap_or(0)) {
            f.exception(true);
        }
        let read = f.7;
        if let Some(sg) = f.2.as_deref_mut() {
            sg.http_switch = read.switched;
            sg.http_read = read.read;
        }
    }
    if owner == crate::http::Owner::Ntp && !payload.is_empty() {
        ntp_udp(payload, reported.unwrap_or(payload.len()), f);
    }
    if owner == crate::http::Owner::Dns {
        let wire = reported.unwrap_or(payload.len());
        crate::dns::dissect_tcp(payload, 0, wire, [src, dst].contains(&5353), f);
    }
    if matches!(
        owner,
        crate::http::Owner::Other | crate::http::Owner::Alljoyn | crate::http::Owner::Http2
    ) && !payload.is_empty()
    {
        let rep = reported.unwrap_or(payload.len());
        match owner {
            crate::http::Owner::Http2 => f.proto("http2"),
            crate::http::Owner::Alljoyn => {
                f.proto("ardp");
                if let Some(sg) = f.2.as_deref_mut() {
                    sg.waits = Waits::Maybe;
                }
            }
            _ => tcp_by_port(payload, (src, dst), rep, (owner, ntp), quote, f),
        }
    }
}
