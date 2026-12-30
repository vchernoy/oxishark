//! `tshark -z io,phs[,<filter>]`: protocol hierarchy statistics.
//!
//! Every frame contributes its chain of protocols (see `Dissected::chain`) to a tree: one node per
//! distinct path from the first protocol, with the number of frames and the bytes (the reported
//! frame length) that went through it. [`Hierarchy::add`] is the whole accumulation, so memory
//! depends on the number of distinct paths seen, never on the number of frames.
//!
//! The layout follows what tshark prints (see `docs/tshark-behaviour.md`, "Statistics: -z
//! io,phs"): children are listed in the order their path was first met, a line is the name
//! indented by two spaces per level, padded to 40 columns, and a path deeper than 16 levels keeps
//! the indentation of the 16th and marks the name with a leading `...`.

use crate::dissect::Compat;
use crate::flow::Addr;
use std::collections::HashSet;
use std::fmt::Write as _;

/// SSDP selection shared by all hierarchy filters in one pass.
/// Observe complete dissections before applying any tap filters.
#[derive(Debug, Default)]
pub struct SsdpConversations(HashSet<[(Addr, u16); 2]>);

impl SsdpConversations {
    /// Returns false if another remembered conversation would exceed the limit.
    pub fn observe(&mut self, fields: &mut crate::Fields, limit: usize) -> bool {
        let Some(udp) = fields.5.udp.last() else {
            return true;
        };
        if udp.error || udp.payload_len == 0 || !fields.uses_ssdp(udp.sport, udp.dport) {
            return true;
        }
        let mut pair = [(udp.src, udp.sport), (udp.dst, udp.dport)];
        pair.sort_unstable();
        if fields.chain().last() == Some(&"udp") && self.0.contains(&pair) {
            fields.proto("ssdp");
        } else if fields.chain().contains(&"ssdp") && remembers_ssdp(fields) {
            if self.0.len() >= limit && !self.0.contains(&pair) {
                return false;
            }
            self.0.insert(pair);
        }
        true
    }
}

// 4.0 remembers requests including NOTIFY. From 4.2, responses
// establish the conversation too, but event subscriptions do not.
fn remembers_ssdp(fields: &crate::Fields) -> bool {
    let method = fields.get("http.request.method");
    if fields.compat() == Compat::V40 {
        return method.is_some();
    }
    fields.get("http.response.code").is_some()
        || method.is_some_and(|m| !matches!(m, "NOTIFY" | "SUBSCRIBE" | "UNSUBSCRIBE"))
}

/// One node of the tree.
#[derive(Debug, Clone)]
struct Node {
    name: &'static str,
    frames: u64,
    bytes: u64,
    children: Vec<usize>,
}

/// A streaming protocol hierarchy.
#[derive(Debug, Clone)]
pub struct Hierarchy {
    /// `nodes[0]` is the root, which has no name and is never printed.
    nodes: Vec<Node>,
    filter: Option<String>,
    first_fragments: bool,
}

/// The deepest indentation, in levels: tshark stops indenting there and shows `...` instead.
const MAX_LEVEL: usize = 16;

impl Hierarchy {
    /// An empty tree for the statistic with this tap filter.
    #[must_use]
    pub fn new(filter: Option<String>) -> Self {
        Self {
            nodes: vec![Node {
                name: "",
                frames: 0,
                bytes: 0,
                children: Vec::new(),
            }],
            filter,
            first_fragments: false,
        }
    }

    /// Show first-fragment extension dissection (`ip.defragment:FALSE`).
    #[must_use]
    pub fn first_fragments(mut self, enabled: bool) -> Self {
        self.first_fragments = enabled;
        self
    }

    /// The tap filter text, if any.
    #[must_use]
    pub fn filter(&self) -> Option<&str> {
        self.filter.as_deref().filter(|f| !f.is_empty())
    }

    /// Add one matching frame as seen by the protocol hierarchy tap.
    pub fn add_frame(&mut self, fields: &crate::Fields, bytes: u32, compat: Compat) {
        if fields.io_tap_skipped() {
            return;
        }
        // A whole first fragment waiting for the rest is opaque by default.
        if let Some(prefix) = fields
            .5
            .pending_extension
            .filter(|_| !self.first_fragments)
            .and_then(|at| fields.chain().get(..at))
        {
            self.count(prefix.iter().copied().chain(["data"]), u64::from(bytes));
            return;
        }
        // The exception of an ICMP error that ends behind its quote stays when the quote goes.
        let behind = fields
            .chain()
            .last()
            .filter(|n| fields.5.past_end && **n == "_ws.malformed");
        // A whole first fragment quoted in an ICMP error is opaque by default, and not counted.
        if let Some(prefix) = fields
            .5
            .quoted_fragment
            .filter(|_| !self.first_fragments)
            .and_then(|(start, _)| fields.chain().get(..start.1))
        {
            self.count(prefix.iter().chain(behind).copied(), u64::from(bytes));
            return;
        }
        // The payload of a TCP segment quoted in an ICMP error has fields, but no node here.
        let quoted = fields
            .segment()
            .filter(|segment| segment.in_error)
            .and_then(|segment| fields.chain().get(..segment.chain_at));
        let v46 = compat.is_46();
        // Nor has the one of a quoted UDP datagram on 4.6 (observed on 4.6.4 and, for `data`, 4.6.10).
        let quoted = quoted.or_else(|| {
            fields.5.udp.last().filter(|udp| v46 && udp.error)?;
            let chain = fields.chain();
            let icmp = chain
                .iter()
                .rposition(|p| matches!(*p, "icmp" | "icmpv6"))?;
            chain.get(..=icmp)
        });
        // 4.6 has no tcp.segments pseudo-protocol; IPv6 AH has no node in io,phs
        // (observed on 4.0.17, 4.2.2 and 4.6.10, #1113).
        let mut in_v6 = false;
        let chain = match quoted {
            Some(own) => own.iter().chain(behind),
            None => fields.chain().iter().chain(None),
        };
        let chain = chain.copied().filter(|name| {
            if *name == "ipv6" {
                in_v6 = true;
            } else if *name == "ip" {
                in_v6 = false;
            }
            (!v46 || *name != "tcp.segments") && !(in_v6 && *name == "ah")
        });
        self.count(chain, u64::from(bytes));
    }

    /// Number of distinct paths, excluding the optional frame root.
    #[must_use]
    pub fn paths(&self) -> usize {
        self.nodes.len().saturating_sub(1)
    }

    /// Counts one frame of `bytes` bytes whose protocols are `chain`, outermost first.
    pub fn add(&mut self, chain: &[&'static str], bytes: u64) {
        self.count(chain.iter().copied(), bytes);
    }

    fn count(&mut self, chain: impl Iterator<Item = &'static str>, bytes: u64) {
        let mut at = 0usize;
        for name in chain {
            let found = self
                .nodes
                .get(at)
                .into_iter()
                .flat_map(|n| n.children.iter().copied())
                .find(|&c| self.nodes.get(c).is_some_and(|n| n.name == name));
            at = if let Some(c) = found {
                c
            } else {
                let id = self.nodes.len();
                self.nodes.push(Node {
                    name,
                    frames: 0,
                    bytes: 0,
                    children: Vec::new(),
                });
                if let Some(parent) = self.nodes.get_mut(at) {
                    parent.children.push(id);
                }
                id
            };
            if let Some(n) = self.nodes.get_mut(at) {
                n.frames += 1;
                n.bytes += bytes;
            }
        }
    }

    /// tshark's table. `compat` and `shows_frame` decide whether the `frame` node is printed (see
    /// [`shows_frame`]); the chain given to [`Hierarchy::add`] never contains it.
    #[must_use]
    pub fn render(&self, compat: Compat, shows_frame: bool) -> String {
        let mut out = String::from(
            "\n===================================================================\n\
             Protocol Hierarchy Statistics\n",
        );
        let _ = write!(out, "Filter: {}\n\n", self.filter.as_deref().unwrap_or(""));
        self.visit(compat, shows_frame, |level, name, frames, bytes| {
            line(&mut out, level, name, frames, bytes);
        });
        out.push_str("===================================================================\n");
        out
    }

    /// Visit rows in display order, with depth, protocol, frames and reported bytes.
    pub fn visit(
        &self,
        compat: Compat,
        shows_frame: bool,
        mut emit: impl FnMut(usize, &str, u64, u64),
    ) {
        let frame = frame_line(self, compat, shows_frame);
        if let Some((frames, bytes)) = frame {
            emit(0, "frame", frames, bytes);
        }
        // A frame can hold tens of thousands of layers, too many for a recursion. Each entry is the
        // children of one node that are still to come.
        let children = |at: usize| self.nodes.get(at).map_or(&[][..], |n| &n.children).iter();
        let top = usize::from(frame.is_some());
        let mut open = vec![children(0)];
        while let Some(rest) = open.last_mut() {
            let Some(&at) = rest.next() else {
                open.pop();
                continue;
            };
            if let Some(node) = self.nodes.get(at) {
                emit(top + open.len() - 1, node.name, node.frames, node.bytes);
                open.push(children(at));
            }
        }
    }
}

/// The totals of the `frame` line, if it is printed: every frame that has a protocol counts.
fn frame_line(h: &Hierarchy, _compat: Compat, shows_frame: bool) -> Option<(u64, u64)> {
    if !shows_frame {
        return None;
    }
    let root = h.nodes.first()?;
    let (mut frames, mut bytes) = (0, 0);
    for &c in &root.children {
        let n = h.nodes.get(c)?;
        frames += n.frames;
        bytes += n.bytes;
    }
    // Nothing to show (a filter that no frame passes): the root is not printed either.
    (frames > 0).then_some((frames, bytes))
}

/// Whether tshark prints a `frame` line as the root of the tree: 4.6 always does; 4.2 and 4.4
/// only when something in the command line (a display filter, a tap filter, an output field)
/// refers to a `frame` field, because the `frame` item is built only then.
#[must_use]
pub fn shows_frame(compat: Compat, mentions_frame: bool) -> bool {
    !matches!(compat, Compat::V40 | Compat::V42 | Compat::V44) || mentions_frame
}

fn line(out: &mut String, level: usize, name: &str, frames: u64, bytes: u64) {
    let (indent, dots) = if level > MAX_LEVEL {
        (MAX_LEVEL * 2, "...")
    } else {
        (level * 2, "")
    };
    let label = format!("{:indent$}{dots}{name}", "");
    let _ = writeln!(out, "{label:<40} frames:{frames} bytes:{bytes}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_paths_in_first_seen_order() {
        let mut h = Hierarchy::new(None);
        h.add(&["eth", "ip", "udp", "dns"], 100);
        h.add(&["eth", "ip", "tcp"], 60);
        h.add(&["eth", "ip", "udp"], 40);
        let out = h.render(Compat::V42, false);
        let body: Vec<&str> = out.lines().skip(5).collect();
        assert_eq!(body[0], format!("{:<40} frames:3 bytes:200", "eth"));
        assert_eq!(body[1], format!("{:<40} frames:3 bytes:200", "  ip"));
        assert_eq!(body[2], format!("{:<40} frames:2 bytes:140", "    udp"));
        assert_eq!(body[3], format!("{:<40} frames:1 bytes:100", "      dns"));
        assert_eq!(body[4], format!("{:<40} frames:1 bytes:60", "    tcp"));
    }

    #[test]
    fn frame_root_depends_on_version() {
        let mut h = Hierarchy::new(Some("tcp".into()));
        h.add(&["eth", "ip"], 50);
        assert!(
            h.render(Compat::V46, shows_frame(Compat::V46, false))
                .contains("\nframe ")
        );
        assert!(
            !h.render(Compat::V42, shows_frame(Compat::V42, false))
                .contains("frame ")
        );
        assert!(
            h.render(Compat::V42, shows_frame(Compat::V42, true))
                .contains("\nframe ")
        );
    }

    #[test]
    fn empty_capture_prints_header_and_footer() {
        let out = Hierarchy::new(None).render(Compat::V42, false);
        assert!(out.starts_with("\n====="));
        assert!(out.contains("Filter: \n\n====="));
    }

    fn ah_header(next: u8, len_words: u8) -> Vec<u8> {
        let size = ((len_words as usize) + 2) * 4;
        let mut h = vec![next, len_words, 0, 0, 0, 0, 0, 7, 0, 0, 0, 9];
        h.resize(size, 0xab);
        h
    }

    fn eth_ipv6(nh: u8, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x86, 0xdd];
        let plen = u16::try_from(payload.len()).unwrap_or(0).to_be_bytes();
        pkt.extend([0x60, 0, 0, 0, plen[0], plen[1], nh, 64]);
        pkt.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        pkt.extend(payload);
        pkt
    }

    fn eth_ipv4(proto: u8, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
        let total = u16::try_from(20 + payload.len()).unwrap_or(0).to_be_bytes();
        pkt.extend([0x45, 0, total[0], total[1], 0, 1, 0, 0, 64, proto, 0, 0]);
        pkt.extend([10, 0, 0, 1, 10, 0, 0, 2]);
        pkt.extend(payload);
        pkt
    }

    fn phs_paths(pkt: &[u8], compat: Compat) -> Vec<String> {
        let fr = crate::Frame {
            number: 1,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: u32::try_from(pkt.len()).unwrap_or(0),
            linktype: 1,
            data: pkt,
        };
        let fields = crate::dissect::dissect_as(&fr, compat);
        let mut h = Hierarchy::new(None);
        h.add_frame(&fields, fr.orig_len, compat);
        let mut names = Vec::new();
        h.visit(compat, false, |_, name, _, _| names.push(name.to_string()));
        names
    }

    #[test]
    fn ipv6_ah_is_omitted_from_io_phs_but_ipv4_ah_is_kept() {
        let udp = [0x03, 0xe8, 0x07, 0xd0, 0, 12, 0, 0, b'a', b'b', b'c', b'd'];
        let icmpv6 = [128, 0, 0, 0, 0, 1, 0, 2, b'p', b'i', b'n', b'g'];

        let v6_udp = eth_ipv6(51, &[ah_header(17, 4), udp.to_vec()].concat());
        let v6_chain = eth_ipv6(
            51,
            &[ah_header(51, 4), ah_header(17, 2), udp.to_vec()].concat(),
        );
        let v6_icmp = eth_ipv6(51, &[ah_header(58, 4), icmpv6.to_vec()].concat());
        let v4_udp = eth_ipv4(51, &[ah_header(17, 4), udp.to_vec()].concat());

        // IPv4-in-IPv6 with AH under IPv4 keeps the inner `ah` node.
        let inner_v4 = eth_ipv4(51, &[ah_header(17, 4), udp.to_vec()].concat());
        let v6_in_v4_ah = eth_ipv6(4, &inner_v4[14..]);
        // IPv6-in-IPv4 with AH under IPv6 omits the inner `ah` node.
        let inner_v6 = eth_ipv6(51, &[ah_header(17, 4), udp.to_vec()].concat());
        let v4_in_v6_ah = eth_ipv4(41, &inner_v6[14..]);

        for compat in [Compat::V40, Compat::V42, Compat::V44, Compat::V46] {
            assert_eq!(phs_paths(&v6_udp, compat), ["eth", "ipv6", "udp", "data"]);
            assert_eq!(phs_paths(&v6_chain, compat), ["eth", "ipv6", "udp", "data"]);
            assert_eq!(phs_paths(&v6_icmp, compat), ["eth", "ipv6", "icmpv6"]);
            assert_eq!(
                phs_paths(&v4_udp, compat),
                ["eth", "ip", "ah", "udp", "data"]
            );
            assert_eq!(
                phs_paths(&v6_in_v4_ah, compat),
                ["eth", "ipv6", "ip", "ah", "udp", "data"]
            );
            assert_eq!(
                phs_paths(&v4_in_v6_ah, compat),
                ["eth", "ip", "ipv6", "udp", "data"]
            );
        }
    }
}
