//! `HTTP/1.x` messages inside one TCP segment (no stream reassembly, like tshark with
//! `tcp.desegment_tcp_streams` off): request line, status code, `Host` and `Content-Length`.

use crate::dissect::Fields;

/// Request methods tshark recognises (identical on 4.2 and 4.6).
const METHODS: &[&str] = &[
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "DELETE",
    "TRACE",
    "CONNECT",
    "OPTIONS",
    "PATCH",
    "COPY",
    "LOCK",
    "MKCOL",
    "MOVE",
    "PROPFIND",
    "PROPPATCH",
    "UNLOCK",
    "REPORT",
    "NOTIFY",
    "SUBSCRIBE",
    "UNSUBSCRIBE",
    "M-SEARCH",
    "BCOPY",
    "BDELETE",
    "BMOVE",
    "BPROPFIND",
    "BPROPPATCH",
    "POLL",
    "SEARCH",
    "CHECKIN",
    "CHECKOUT",
    "UNCHECKOUT",
    "VERSION-CONTROL",
    "LABEL",
    "MERGE",
    "MKACTIVITY",
    "MKWORKSPACE",
    "UPDATE",
    "BASELINE-CONTROL",
];

/// A value as tshark shows an ASCII string: cut at a NUL, the C escapes for `\a \b \t \n \v \f \r`
/// (other control characters stay as they are), bytes above 0x7f become U+FFFD.
fn ascii(b: &[u8]) -> String {
    let mut out = String::new();
    for &c in b.iter().take_while(|&&c| c != 0) {
        match c {
            0x07 => out.push_str("\\a"),
            0x08 => out.push_str("\\b"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            0x0b => out.push_str("\\v"),
            0x0c => out.push_str("\\f"),
            b'\r' => out.push_str("\\r"),
            0x80.. => out.push('\u{fffd}'),
            _ => out.push(char::from(c)),
        }
    }
    out
}

/// One line without its terminator, and the offset after it. The line ends at the first CR or LF
/// (CRLF counts as one terminator) or at the end of the data.
fn line(d: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let rest = d.get(at..).filter(|r| !r.is_empty())?;
    let end = rest.iter().position(|&c| c == b'\r' || c == b'\n');
    let text = rest.get(..end.unwrap_or(rest.len()))?;
    let next = match end {
        None => rest.len(),
        Some(e) if rest.get(e..e + 2) == Some(b"\r\n") => e + 2,
        Some(e) => e + 1,
    };
    Some((text, at + next))
}

/// Request method of a request line: the token before the first space (or the whole line).
fn method(l: &[u8]) -> Option<&[u8]> {
    let m = l.split(|&c| c == b' ').next().unwrap_or(&[]);
    METHODS.iter().any(|k| k.as_bytes() == m).then_some(m)
}

/// Whether a line opens a new message (request or status line).
fn is_start(l: &[u8]) -> bool {
    method(l).is_some() || l.starts_with(b"HTTP/") || l.starts_with(b"ICY")
}

/// Request line `METHOD SP URI SP VERSION`; the fields are split at the first two spaces and the
/// URI and version are emitted even when empty.
fn request_line(l: &[u8], f: &mut Fields) -> bool {
    let Some(m) = method(l) else { return false };
    let mut parts = l.splitn(3, |&c| c == b' ');
    parts.next();
    f.set("http.request.method", ascii(m));
    f.set("http.request.uri", ascii(parts.next().unwrap_or(&[])));
    f.set("http.request.version", ascii(parts.next().unwrap_or(&[])));
    true
}

/// Status line `HTTP/x.y SP code ...` (or shoutcast `ICY code`). Any such line starts a response
/// and its headers are read (the result says whether the code means no body: 1xx, 204, 304); the code is `strtoul` of the three characters after the first space
/// (spaces skipped), and a space among them (a code shorter than three digits) means no code field.
fn status_line(l: &[u8], f: &mut Fields) -> Option<bool> {
    let prefix = if l.starts_with(b"HTTP/") {
        5
    } else if l.starts_with(b"ICY") {
        3
    } else {
        return None;
    };
    let rest = l.get(prefix..).unwrap_or(&[]);
    let rest = rest
        .iter()
        .position(|&c| c == b' ')
        .map_or(&[][..], |i| rest.get(i..).unwrap_or(&[]));
    let skipped = rest.iter().take_while(|&&c| c == b' ').count();
    let Some(code) = rest
        .get(skipped..skipped + 3)
        .filter(|c| !c.contains(&b' '))
    else {
        return Some(false);
    };
    let (negative, digits) = match code.split_first() {
        Some((b'-', tail)) => (true, tail),
        Some((b'+', tail)) => (false, tail),
        _ => (false, code),
    };
    let value = digits
        .iter()
        .take_while(|c| c.is_ascii_digit())
        .fold(0u32, |acc, &c| acc * 10 + u32::from(c - b'0'));
    let code = if negative {
        value.wrapping_neg()
    } else {
        value
    };
    f.set("http.response.code", code);
    Some((100..200).contains(&code) || code == 204 || code == 304)
}

/// The first line of a message with no request or status line: `name:` with a non-empty name of
/// the characters tshark accepts in header names.
fn valid_header_start(l: &[u8]) -> bool {
    let Some(colon) = l.iter().position(|&c| c == b':') else {
        return false;
    };
    colon > 0
        && l.get(..colon).is_some_and(|n| {
            n.iter()
                .all(|&c| c.is_ascii_alphanumeric() || b"!#$%&*+-.\\^_`|~".contains(&c))
        })
}

/// How a header section ended.
enum End {
    /// A blank line; the offset after it.
    Blank(usize),
    /// A request or status line: a new message starts at this offset.
    Next(usize),
    /// A line that is no header, or the end of the data.
    Stop,
}

/// Headers of one message. Returns the content length (the first valid one), whether the body is
/// chunked, and how the section ended.
fn headers(
    d: &[u8],
    mut pos: usize,
    mut first: Option<&[u8]>,
    f: &mut Fields,
) -> (Option<u64>, bool, End) {
    let (mut length, mut chunked, mut folded) = (None, false, false);
    loop {
        let start = pos;
        let (text, next) = match first.take() {
            Some(t) => (t, pos),
            None => match line(d, pos) {
                Some(l) => l,
                None => return (length, chunked, End::Stop),
            },
        };
        pos = next;
        if text.is_empty() {
            return (length, chunked, End::Blank(pos));
        }
        if is_start(text) {
            return (length, chunked, End::Next(start));
        }
        if text.first().is_some_and(|c| *c == b' ' || *c == b'\t') {
            folded = true; // tshark stops looking at headers after a folded line
        }
        let Some(colon) = text.iter().position(|&c| c == b':') else {
            // not a header: the headers end here and the body starts at this very line
            return (length, chunked, End::Blank(start));
        };
        if folded {
            continue;
        }
        let (name, value) = (text.get(..colon).unwrap_or(&[]), text.get(colon + 1..));
        let value = value.unwrap_or(&[]);
        let lead = value
            .iter()
            .take_while(|&&c| c == b' ' || c == b'\t')
            .count();
        let value = value.get(lead..).unwrap_or(&[]);
        if name.eq_ignore_ascii_case(b"host") {
            f.set("http.host", ascii(value));
        } else if name.eq_ignore_ascii_case(b"content-length") {
            let digits = value.trim_ascii_end();
            let parsed = std::str::from_utf8(digits)
                .ok()
                .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok());
            if let Some(n) = parsed {
                f.set("http.content_length", n);
            }
            length = parsed; // a bad value cancels an earlier good one
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            chunked |= String::from_utf8_lossy(value)
                .to_ascii_lowercase()
                .contains("chunked");
        }
    }
}

/// Offset just after a chunked body that starts at `pos` (the end of data if it is cut short). The
/// chunk size is the leading hex digits of the line (none: zero, which ends the body).
fn chunked_end(d: &[u8], mut pos: usize) -> usize {
    loop {
        let Some((size_line, next)) = line(d, pos) else {
            return d.len();
        };
        if size_line.is_empty() {
            return d.len();
        }
        let size = size_line
            .iter()
            .map_while(|&c| char::from(c).to_digit(16))
            .try_fold(0usize, |acc, v| {
                acc.checked_mul(16)?.checked_add(v as usize)
            });
        let Some(size) = size else { return d.len() };
        if size == 0 {
            // trailers up to a blank line
            let mut at = next;
            while let Some((t, after)) = line(d, at) {
                at = after;
                if t.is_empty() {
                    break;
                }
            }
            return at;
        }
        pos = next.saturating_add(size);
        // the line end after the chunk data
        pos = match line(d, pos) {
            Some((_, after)) => after,
            None => return d.len(),
        };
    }
}

/// `single`: only the first message (a UDP datagram, SSDP); TCP segments may hold several.
/// `cut`: the capture ends before the end of the payload (snaplen).
pub(crate) fn dissect(d: &[u8], single: bool, cut: bool, f: &mut Fields) {
    let mut pos = 0usize;
    while pos < d.len() {
        // a single blank line before a message is skipped
        if d.get(pos..).is_some_and(|r| r.starts_with(b"\r\n")) {
            pos += 2;
        } else if d.get(pos..).is_some_and(|r| r.starts_with(b"\n")) {
            pos += 1;
        }
        let Some((first, after_first)) = line(d, pos) else {
            return;
        };
        if cut && after_first == d.len() && d.ends_with(b"\r") {
            return; // the line may go on with the missing LF: tshark waits for more data
        }
        let (kind_request, status) = (request_line(first, f), status_line(first, f));
        let kind_response = status.is_some();
        let no_body = status == Some(true);
        let notify = kind_request
            && matches!(
                method(first),
                Some(b"NOTIFY" | b"SUBSCRIBE" | b"UNSUBSCRIBE")
            );
        let (length, chunked, end) = if kind_request || kind_response {
            headers(d, after_first, None, f)
        } else if valid_header_start(first) {
            headers(d, after_first, Some(first), f)
        } else {
            return; // not a message: the rest is payload
        };
        let body = match end {
            End::Stop => return,
            End::Next(at) => {
                pos = at;
                continue;
            }
            End::Blank(body) => body,
        };
        if single {
            return;
        }
        pos = if no_body {
            body
        } else if chunked {
            if cut {
                return; // the chunks cannot be walked to their end: the body takes the rest
            }
            chunked_end(d, body)
        } else if let Some(n) = length {
            body.saturating_add(usize::try_from(n).unwrap_or(usize::MAX))
        } else if kind_request && !notify {
            body
        } else {
            return; // no length: the body runs to the end of the data
        };
    }
}

/// TCP ports that other tshark dissectors own (found by scanning tshark 4.2.2 and 4.6.10 with one
/// request per port): the HTTP heuristic does not run there.
const OTHER_PORTS: &[u16] = &[
    7, 9, 13, 19, 20, 21, 22, 23, 25, 37, 42, 43, 49, 53, 70, 79, 88, 102, 110, 111, 119, 123, 139,
    143, 161, 162, 210, 323, 389, 427, 445, 464, 502, 512, 513, 514, 515, 524, 547, 548, 554, 564,
    587, 639, 647, 674, 705, 854, 862, 873, 925, 988, 1080, 1090, 1099, 1102, 1153, 1194, 1213,
    1433, 1533, 1547, 1723, 1755, 1861, 1863, 1883, 1935, 2099, 2123, 2126, 2152, 2234, 2240, 2269,
    2321, 2322, 2345, 2401, 2404, 2433, 2501, 2502, 2571, 2575, 2812, 2905, 2944, 2945, 3014, 3016,
    3017, 3018, 3019, 3200, 3245, 3246, 3247, 3248, 3268, 3288, 3300, 3306, 3357, 3369, 3452, 3478,
    3632, 3671, 3724, 3804, 3860, 3863, 3868, 3918, 4002, 4059, 4155, 4189, 4223, 4342, 4420, 4551,
    4555, 4556, 4712, 4730, 4739, 4788, 4840, 4880, 5010, 5060, 5084, 5201, 5222, 5253, 5353, 5432,
    5445, 5500, 5501, 5534, 5672, 5683, 5701, 5900, 5901, 5997, 6000, 6001, 6002, 6003, 6004, 6005,
    6006, 6007, 6008, 6009, 6010, 6011, 6012, 6013, 6014, 6015, 6016, 6017, 6018, 6019, 6020, 6021,
    6022, 6023, 6024, 6025, 6026, 6027, 6028, 6029, 6030, 6031, 6032, 6033, 6034, 6035, 6036, 6037,
    6038, 6039, 6040, 6041, 6042, 6043, 6044, 6045, 6046, 6047, 6048, 6049, 6050, 6051, 6052, 6053,
    6054, 6055, 6056, 6057, 6058, 6059, 6060, 6061, 6062, 6063, 6068, 6084, 6121, 6160, 6346, 6379,
    6417, 6566, 6653, 6667, 6668, 6881, 6882, 6883, 6884, 6885, 6886, 6887, 6888, 6889, 7000, 7075,
    7171, 7172, 7236, 7275, 7276, 7680, 7871, 7911, 8009, 8023, 8074, 8554, 8567, 8600, 9009, 9042,
    9092, 9300, 9389, 9418, 9956, 10288, 10809, 11211, 13400, 14001, 15740, 16321, 17500, 17755,
    17756, 19006, 19042, 19043, 19506, 19543, 21064, 22222, 24800, 29418, 34980, 40000, 44321,
    44322, 44818, 48049, 48898, 57000,
];

/// Whether tshark's heuristic takes a TCP segment on a port nobody owns for HTTP: the first line
/// is terminated and is either a request (`METHOD SP ... HTTP/1.x`) or a status line
/// (`HTTP/1.x` with a three-character code).
pub(crate) fn heuristic(src: u16, dst: u16, d: &[u8]) -> bool {
    if OTHER_PORTS.binary_search(&src).is_ok() || OTHER_PORTS.binary_search(&dst).is_ok() {
        return false;
    }
    let Some(end) = d.iter().position(|&c| c == b'\r' || c == b'\n') else {
        return false;
    };
    // a CR at the very end may be the start of CRLF: tshark waits for more
    if d.get(end) == Some(&b'\r') && end + 1 == d.len() {
        return false;
    }
    let Some(l) = d.get(..end) else { return false };
    let version = l.len() >= 8
        && l.get(l.len() - 8..).is_some_and(|v| {
            v.get(..7)
                .is_some_and(|h| h.eq_ignore_ascii_case(b"HTTP/1."))
        });
    if let Some(m) = method(l) {
        return l.len() >= m.len() + 1 + 8 && version;
    }
    // A status line: `HTTP/1.x` at the start; the odd ones (`HTTP/2`, `ICY`) only when the line
    // also ends in `HTTP/1.x` like a request does. The status code is not checked.
    l.starts_with(b"HTTP/1.") || ((l.starts_with(b"HTTP/") || l.starts_with(b"ICY")) && version)
}
