//! TCP: the segment header and the flow fields behind it. The options and SACK blocks are in
//! `options`, the hand-over of the payload to the protocol of its port in `app`.
//!
//! `tcp` is called by the IPv4 and IPv6 layers (also for a segment quoted in an ICMP error, see
//! `Quote`); it writes into `&mut Fields`, records what the flow table needs in `Fields.2`
//! and then calls `app::tcp_app`. `tunnelled` and `reads_on` are the entries of the flow table.

use super::{Fields, HeaderPresence, OptionWalk, Quote, be16, be32, byte, hex_number, hex_text};
use crate::flow::TcpSeg;

mod app;
mod options;

use app::tcp_app;
pub(crate) use app::{reads_on, tunnelled};
use options::tcp_options;

/// Records where the conversation fields go: right after the TCP ones.
fn mark_end(f: &mut Fields) {
    let (at, chain_at) = (f.0.len(), f.11.len());
    if let Some(sg) = f.2.as_deref_mut() {
        sg.at = at;
        sg.chain_at = chain_at;
    }
}

/// The twelve flag bits as tshark's `tcp.flags.str` shows them: one place per bit, its letter when
/// the bit is set and a middle dot when not (`·······AP···` for ACK and PSH). With `counts` (accurate
/// ECN, see `Conv::counts_ce`) the places of AE, CWR and ECE hold the counter instead: `-5-`.
pub(crate) fn flags_text(v: u16, counts: bool) -> String {
    const LETTERS: &[u8; 12] = b"RRRACEUAPRSF";
    let mut text = String::with_capacity(12 * 2);
    for (i, letter) in LETTERS.iter().enumerate() {
        if counts && i == 3 {
            text.push('-');
            text.push(char::from(b'0' + (v >> 6 & 7) as u8));
            text.push('-');
        } else if counts && (i == 4 || i == 5) {
            // (the counter took these places)
        } else if v & (0x800 >> i) != 0 {
            text.push(char::from(*letter));
        } else {
            text.push('\u{b7}');
        }
    }
    text
}

/// `fragmented`: IPv4 first fragment (MF set) -- tshark cannot know the segment length then.
#[allow(clippy::too_many_lines)]
pub(super) fn tcp(
    d: &[u8],
    reported: Option<usize>,
    fragmented: bool,
    quote: Quote,
    f: &mut Fields,
) {
    if quote == Quote::No {
        let rep = reported.unwrap_or(d.len());
        // A cut header still shows the fields it has; the exception is already in the chain. A
        // header length below 20 ends the dissection before the rest of the header is read, and
        // one that is not all there is an exception only if an option needs the missing bytes.
        let end = if byte(d, 12).is_some_and(|b| b >> 4 < 5) {
            if f.compat().is_46() { 14 } else { 16 }
        } else {
            20
        };
        // Where the reads of the header end: the first one that does not fit tells a cut
        // capture from a segment that is too short.
        let need = if d.len() >= 20 {
            end
        } else {
            [2, 4, 8, 12, 13, 14, 16, 18]
                .into_iter()
                .find(|&at| at > d.len())
                .map_or(end, |at| at.min(end))
        };
        f.layer("tcp", (d.len(), rep), 4, need);
    } else {
        f.listed_layer("tcp");
    }
    if let (Some(src), Some(dst)) = (be16(d, 0), be16(d, 2)) {
        if f.reads_layers() {
            f.note_tcp(d);
        }
        f.set("tcp.srcport", src);
        f.set("tcp.dstport", dst);
    }
    // A TCP header quoted in an IPv4 error shows its sequence number right away (as it is, the
    // conversation does not exist for it unless the quote is long enough, see below).
    if quote == Quote::InV4 {
        if let Some(v) = be32(d, 4) {
            f.set("tcp.seq", v);
        }
    }
    // 4.2 reads the window (bytes 14-16) before it adds seq/ack: ports only below 16 bytes.
    // 4.6 gets as far as the flags with 14 bytes.
    let least = if f.compat().dissects_like_42() {
        16
    } else {
        14
    };
    if d.len() < least {
        return;
    }
    // From here on there is a conversation (and so a stream number) for the segment.
    if let (Some((src, dst)), Some(sport), Some(dport)) = (f.3, be16(d, 0), be16(d, 2)) {
        let mut seg = TcpSeg::new(
            src,
            dst,
            (sport, dport),
            (be32(d, 4).unwrap_or(0), be32(d, 8).unwrap_or(0)),
            be16(d, 12).map_or(0, |v| v & 0x0fff),
            be16(d, 14),
            quote == Quote::InV4,
        );
        seg.compat = f.compat();
        seg.has_window = d.len() >= 16;
        seg.in_error = quote != Quote::No;
        f.put_segment(seg);
    }
    // tshark leaves the raw sequence number out of a TCP segment quoted inside an IPv4 packet.
    if let Some(v) = be32(d, 4).filter(|_| quote != Quote::InV4) {
        f.set("tcp.seq_raw", v);
    }
    let hl = byte(d, 12).map(|b| ((b >> 4) as usize) * 4);
    // "Short segment": the header is longer than the segment, whatever part of it is captured. An
    // expert item, which leaves the hierarchy as it is (#726). Not for a fragment.
    if quote == Quote::No && !fragmented && reported.zip(hl).is_some_and(|(r, h)| h > r) {
        f.9.mark(HeaderPresence::MALFORMED);
    }
    let tcp_len = |hl: usize| {
        reported
            .and_then(|r| r.checked_sub(hl))
            .filter(|_| !fragmented && quote == Quote::No)
    };
    // A header length below 20 is "bogus": tshark stops right after the field (but has already
    // worked out the segment length), without ack, flags, window, checksum and the rest.
    if let Some(h) = hl.filter(|h| *h < 20) {
        if let Some(r) = tcp_len(h) {
            f.set("tcp.len", r);
        }
        f.set("tcp.hdr_len", h);
        if let Some(sg) = f.2.as_deref_mut() {
            sg.bogus_header = true;
            sg.seglen = tcp_len(h).and_then(|r| u32::try_from(r).ok());
        }
        mark_end(f);
        return;
    }
    if let Some(sg) = f.2.as_deref_mut() {
        sg.seglen = hl.and_then(tcp_len).and_then(|r| u32::try_from(r).ok());
    }
    if let Some(v) = be32(d, 8) {
        f.set("tcp.ack_raw", v);
    }
    if let Some(h) = hl {
        f.set("tcp.hdr_len", h);
    }
    if let Some(v) = be16(d, 12) {
        f.set_text("tcp.flags", || hex_number(v & 0x0fff, 4));
        f.set_text("tcp.flags.str", || flags_text(v, false));
    }
    if let Some(v) = be16(d, 14) {
        f.set("tcp.window_size_value", v);
    }
    if let Some(v) = be16(d, 16) {
        f.set_text("tcp.checksum", || hex_number(v, 4));
        // 2 is "Unverified": tshark does not check the TCP checksum unless asked to.
        f.set("tcp.checksum.status", 2);
    }
    if let Some(v) = be16(d, 18) {
        f.set("tcp.urgent_pointer", v);
        if let Some(sg) = f.2.as_deref_mut() {
            sg.timed = true;
        }
    }
    let Some(hl) = hl else {
        mark_end(f);
        return;
    };
    if let Some(r) = tcp_len(hl) {
        f.set("tcp.len", r);
    }
    // An exception in the options (also one from the end of the capture) means the sequence
    // analysis, which is shown after them, and the payload dissectors are not reached.
    if d.len() < 20 {
        mark_end(f);
        return;
    }
    let area = d.get(20..hl).unwrap_or_default();
    f.6.options = (area.as_ptr() as usize, area.len());
    let options = tcp_options(d, hl, reported.unwrap_or(d.len()), f);
    if options != OptionWalk::Done {
        let cut =
            options == OptionWalk::Cut && d.len() < hl && reported.is_some_and(|r| r > d.len());
        if quote == Quote::No {
            f.exception(cut);
        } else if cut {
            // The statistics do not see the frame, as when its fixed header is cut (#1345).
            f.5.io_skipped = !f.5.disabled;
            f.9.mark(HeaderPresence::SHORT);
        }
        mark_end(f);
        return;
    }
    if let Some(sg) = f.2.as_deref_mut() {
        sg.options_ok = true;
    }
    // A segment with RST set is not handed to the application protocols.
    let reset = byte(d, 13).is_some_and(|b| b & 0x04 != 0);
    if f.wants_on_request() && !reset {
        if let Some(payload) = d.get(hl..).filter(|payload| !payload.is_empty()) {
            f.set_text("tcp.payload", || hex_text(payload));
        }
    }
    mark_end(f);
    if f.segment().is_some_and(|sg| sg.late_throw) {
        // The payload is there, for no application protocol.
        if quote == Quote::No && d.len() > hl {
            f.proto("data");
        }
        return;
    }
    if let (Some(data), Some(sg)) = (d.get(hl..), f.2.as_deref_mut()) {
        // What the follow tap sees: every captured byte after the header, RST included.
        sg.follow = true;
        sg.data_at = data.as_ptr() as usize;
        sg.data_len = data.len();
    }
    if let (Some(src), Some(dst), Some(payload), false) =
        (be16(d, 0), be16(d, 2), d.get(hl..), reset)
    {
        let rep = reported.and_then(|r| r.checked_sub(hl));
        let above = f.11.len();
        tcp_app(payload, (src, dst), rep, quote, f);
        if fragmented || rep.is_some_and(|rep| rep > payload.len()) {
            f.unreassembled_from(above);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::flags_text;

    #[test]
    fn flag_strings_follow_the_bits() {
        // Observed on tshark 4.2.2 to 4.6.10 (`-e tcp.flags.str`).
        assert_eq!(flags_text(0x000, false), "\u{b7}".repeat(12));
        assert_eq!(
            flags_text(0x018, false),
            "\u{b7}\u{b7}\u{b7}\u{b7}\u{b7}\u{b7}\u{b7}AP\u{b7}\u{b7}\u{b7}"
        );
        assert_eq!(flags_text(0x002, false), "\u{b7}".repeat(10) + "S\u{b7}");
        // (accurate ECN: the counter 5 is CWR and AE; the three places hold it)
        assert_eq!(
            flags_text(0x150, true),
            "\u{b7}\u{b7}\u{b7}-5-\u{b7}A\u{b7}\u{b7}\u{b7}\u{b7}"
        );
        assert_eq!(
            flags_text(0x000, true),
            "\u{b7}\u{b7}\u{b7}-0-\u{b7}\u{b7}\u{b7}\u{b7}\u{b7}\u{b7}"
        );
        assert_eq!(flags_text(0x0ff, false), "\u{b7}\u{b7}\u{b7}\u{b7}CEUAPRSF");
        assert_eq!(
            flags_text(0xf00, false),
            "RRRA\u{b7}\u{b7}\u{b7}\u{b7}\u{b7}\u{b7}\u{b7}\u{b7}"
        );
    }
}
