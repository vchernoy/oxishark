use super::{Addr, Fields, Frame, HashMap, Table};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Key {
    endpoints: (Addr, Addr),
    id: u16,
    seq: u16,
    reply_sum: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Echo {
    key: Key,
    request: bool,
    v6: bool,
}

impl Echo {
    /// Whether this is an echo request, and in which IP version.
    pub(crate) fn request_of(&self) -> Option<bool> {
        self.request.then_some(self.v6)
    }

    pub(crate) fn new((a, b): (Addr, Addr), kind: u8, sum: u16, id: u16, seq: u16) -> Self {
        let v6 = kind >= 128;
        let request = matches!(kind, 8 | 128);
        // Adjust the Internet checksum with end-around carry. IPv4 changes
        // type 8 to 0, IPv6 changes 128 to 129 (subtract 0x0100).
        let reply_sum = if request {
            let (value, carry) = sum.overflowing_add(if v6 { 0xfeff } else { 0x0800 });
            value.wrapping_add(u16::from(carry))
        } else if sum == 0 {
            // Both encodings of zero match the adjusted request checksum.
            u16::MAX
        } else {
            sum
        };
        Self {
            key: Key {
                endpoints: (a.min(b), a.max(b)),
                id,
                seq,
                reply_sum,
            },
            request,
            v6,
        }
    }
}

fn remember<T>(pending: &mut HashMap<Key, T>, key: Key, value: T, limit: usize) -> bool {
    if pending.len() >= limit && !pending.contains_key(&key) {
        return false;
    }
    pending.insert(key, value);
    true
}

/// Outstanding ICMP and `ICMPv6` echo frame numbers for packet summaries.
#[derive(Default)]
pub struct EchoHistory(HashMap<Key, u64>);

impl EchoHistory {
    /// Observe every frame with taps enabled before applying display filters.
    /// Return the matching request number on a reply.
    ///
    /// # Errors
    /// Returns an error when another request would exceed the pending limit.
    pub fn observe(
        &mut self,
        number: u64,
        fields: &Fields,
        limit: usize,
    ) -> Result<Option<u64>, &'static str> {
        let Some(echo) = fields.5.echo else {
            return Ok(None);
        };
        if echo.request {
            if !remember(&mut self.0, echo.key, number, limit) {
                return Err("too many pending echo requests for packet summaries");
            }
            Ok(None)
        } else {
            Ok(self.0.remove(&echo.key))
        }
    }
}

/// What an echo reply shows about its request: `icmp.resp_to` and `icmp.resptime` (the
/// `icmpv6` pair for `ICMPv6`). Only the reply carries it; with one pass `tshark` never shows
/// `resp_in` or `no_resp` on the request.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Reply {
    /// The request of a reply; for [`Reply::request_side`] the frame of its reply (0: none).
    request: u32,
    /// Reply time minus request time (negative when the reply came first in the file).
    nanos: i64,
    v6: bool,
    /// Print the time with the fewest digits that read back (tshark 4.6).
    shortest: bool,
    /// The note of a request in a two-pass run: `resp_in` or `no_resp` instead of the reply's
    /// fields.
    of_request: bool,
}

impl Reply {
    /// What the second pass of `-2` adds to an echo request: the frame of its reply, or that
    /// there is none.
    pub(crate) fn request_side(v6: bool, reply: Option<u32>) -> Self {
        Self {
            request: reply.unwrap_or(0),
            v6,
            of_request: true,
            ..Self::default()
        }
    }

    /// The request that this reply answers, for the table of the first pass.
    pub(crate) fn answered_request(&self) -> Option<u32> {
        (!self.of_request).then_some(self.request)
    }

    /// Adds the fields right after the echo identifier and sequence number.
    pub(crate) fn apply(&self, f: &mut Fields) {
        let (anchor, to, time) = if self.v6 {
            (
                "icmpv6.echo.sequence_number",
                "icmpv6.resp_to",
                "icmpv6.resptime",
            )
        } else {
            ("icmp.seq_le", "icmp.resp_to", "icmp.resptime")
        };
        let at =
            f.0.iter()
                .rposition(|(name, _)| *name == anchor)
                .map_or(f.0.len(), |i| i + 1);
        if self.of_request {
            let (name, value) = match (self.request, self.v6) {
                (0, false) => ("icmp.no_resp", "1".to_string()),
                (0, true) => ("icmpv6.no_resp", "1".to_string()),
                (n, false) => ("icmp.resp_in", n.to_string()),
                (n, true) => ("icmpv6.resp_in", n.to_string()),
            };
            f.0.insert(at, (name, value));
            return;
        }
        f.0.splice(
            at..at,
            [
                (to, self.request.to_string()),
                (time, milliseconds(self.nanos, self.shortest)),
            ],
        );
    }
}

/// `nanos` as milliseconds: whole seconds and the rest, both truncated toward zero, then summed as
/// doubles.
#[allow(clippy::cast_precision_loss)] // The value is a double on tshark's side too.
fn duration(nanos: i64) -> f64 {
    let seconds = nanos / 1_000_000_000;
    let rest = nanos % 1_000_000_000;
    seconds as f64 * 1000.0 + rest as f64 / 1e6
}

/// The number behind the text of `icmp.resptime` or `icmpv6.resptime`, of which up to 4.4 the text
/// does not have all digits. `None` if the text is not a number.
#[must_use]
#[allow(clippy::cast_possible_truncation)] // A whole number that fits.
pub fn response_time(text: &str) -> Option<f64> {
    let value: f64 = text.parse().ok()?;
    let nanos = (value * 1e6).round();
    // (from here on a double does not hold every nanosecond: 104 days)
    Some(if nanos.abs() < 9e15 {
        duration(nanos as i64)
    } else {
        value
    })
}

/// `nanos` as milliseconds. Up to 4.4 the text has fifteen digits.
fn milliseconds(nanos: i64, shortest: bool) -> String {
    number_text(duration(nanos), (!shortest).then_some(15))
}

/// A finite number the way `tshark` writes a double: with up to `digits` significant digits without
/// trailing zeros, or, as 4.6 does, the fewest digits that read back as the same double. Both use an
/// exponent below `1e-4` and for many zeros behind the digits, 4.6 for six (`1e+06`, but `1100000`).
#[must_use]
pub fn number_text(value: f64, digits: Option<usize>) -> String {
    if value == 0.0 {
        return "0".into();
    }
    let text = match digits {
        None => format!("{:e}", value.abs()),
        Some(n) => format!("{:.*e}", n.saturating_sub(1), value.abs()),
    };
    let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let mantissa: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let digits_kept = mantissa.trim_end_matches('0');
    let digits_kept = if digits_kept.is_empty() {
        "0"
    } else {
        digits_kept
    };
    let sign = if value < 0.0 { "-" } else { "" };
    let limit = i32::try_from(digits.unwrap_or(digits_kept.len() + 5)).unwrap_or(i32::MAX);
    if exponent < -4 || exponent >= limit {
        let (first, rest) = digits_kept.split_at(1);
        let point = if rest.is_empty() { "" } else { "." };
        let exponent_sign = if exponent < 0 { '-' } else { '+' };
        return format!(
            "{sign}{first}{point}{rest}e{exponent_sign}{:02}",
            exponent.abs()
        );
    }
    if exponent < 0 {
        let zeros = "0".repeat(usize::try_from(-exponent - 1).unwrap_or(0));
        return format!("{sign}0.{zeros}{digits_kept}");
    }
    let whole = usize::try_from(exponent).unwrap_or(0) + 1;
    if digits_kept.len() <= whole {
        format!(
            "{sign}{digits_kept}{}",
            "0".repeat(whole - digits_kept.len())
        )
    } else {
        format!("{sign}{}.{}", &digits_kept[..whole], &digits_kept[whole..])
    }
}

/// Echo requests waiting for their reply, over every frame of a capture.
#[derive(Debug, Default)]
pub(crate) struct Pairs {
    pending: HashMap<Key, (u32, i64)>,
    /// The most requests kept; the oldest tenth goes when it is passed.
    limit: usize,
    /// Requests dropped because of the limit (a reply may have found them).
    dropped: u64,
}

impl Pairs {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            pending: HashMap::new(),
            limit: limit.max(1),
            dropped: 0,
        }
    }

    /// Requests dropped so far to stay within the limit.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Takes the next echo frame in file order: a request waits for its reply (a later request
    /// with the same key replaces it), a reply takes its request away.
    pub(crate) fn observe(
        &mut self,
        frame: &Frame<'_>,
        echo: &Echo,
        shortest: bool,
    ) -> Option<Reply> {
        let number = u32::try_from(frame.number).unwrap_or(u32::MAX);
        let time = Table::time(frame);
        if echo.request {
            self.pending.insert(echo.key, (number, time));
            if self.pending.len() > self.limit {
                let mut seen: Vec<u32> = self.pending.values().map(|v| v.0).collect();
                let drop = (seen.len() / 10).max(1);
                let (_, cut, _) = seen.select_nth_unstable(drop - 1);
                let cut = *cut;
                let before = self.pending.len();
                self.pending.retain(|_, v| v.0 > cut);
                self.dropped += (before - self.pending.len()) as u64;
            }
            return None;
        }
        let (request, start) = self.pending.remove(&echo.key)?;
        Some(Reply {
            request,
            nanos: time.saturating_sub(start),
            v6: echo.v6,
            shortest,
            of_request: false,
        })
    }
}

/// Echo response times for one ICMP address family.
#[derive(Default)]
pub struct IcmpSrt {
    v6: bool,
    filter: Option<String>,
    pending: HashMap<Key, i64>,
    requests: u64,
    samples: Vec<f64>,
    min: (f64, u64),
    max: (f64, u64),
}

impl IcmpSrt {
    /// Keep the original tap filter for display, including an explicit empty filter.
    #[must_use]
    pub fn new(filter: Option<String>) -> Self {
        Self {
            filter,
            ..Self::default()
        }
    }

    /// Select an `ICMPv6` table instead of the default `ICMPv4` table.
    #[must_use]
    pub fn ipv6(filter: Option<String>) -> Self {
        Self {
            v6: true,
            ..Self::new(filter)
        }
    }

    /// Feed a frame in capture order with statistics taps enabled. Returns false
    /// if the number of pending keys would exceed `max_pending` or the number
    /// of timings would exceed one million. Stop processing on failure.
    #[must_use]
    pub fn add(&mut self, frame: &Frame<'_>, fields: &Fields, max_pending: usize) -> bool {
        self.add_filtered(frame, fields, max_pending, true)
    }

    /// Like [`Self::add`], matching both sides of each exchange before
    /// counting only those frames that pass the tap filter.
    #[must_use]
    #[allow(clippy::cast_precision_loss)] // Milliseconds as displayed by tshark.
    pub fn add_filtered(
        &mut self,
        frame: &Frame<'_>,
        fields: &Fields,
        max_pending: usize,
        passes: bool,
    ) -> bool {
        let Some(echo) = fields.5.echo.filter(|echo| echo.v6 == self.v6) else {
            return true;
        };
        let time = Table::time(frame);
        if echo.request {
            if !remember(&mut self.pending, echo.key, time, max_pending) {
                return false;
            }
            self.requests = self.requests.saturating_add(u64::from(passes));
        } else if let Some(start) = self.pending.remove(&echo.key) {
            if !passes {
                return true;
            }
            if self.samples.len() >= 1_000_000 {
                return false;
            }
            let ms = time.saturating_sub(start) as f64 / 1e6;
            // (no frame yet; tshark leaves the minimum empty for times of 2^32 - 1 ms and more)
            let least = if self.min.1 == 0 {
                f64::from(u32::MAX)
            } else {
                self.min.0
            };
            if ms < least {
                self.min = (ms, frame.number);
            }
            if ms > self.max.0 {
                self.max = (ms, frame.number);
            }
            self.samples.push(ms);
        }
        true
    }

    /// Render the summary, sorting stored timings in place for the median.
    #[must_use]
    #[allow(clippy::cast_precision_loss)] // Percentages and time statistics use doubles.
    pub fn render(&mut self) -> String {
        let filter = self.filter.as_deref().unwrap_or("<none>");
        let requests = self.requests;
        // Without a visible request TShark prints an empty table, even for matched replies.
        let samples = if requests == 0 {
            &mut [][..]
        } else {
            self.samples.as_mut_slice()
        };
        let replies = samples.len();
        // A filter can hide a request but keep its reply. The displayed
        // loss count wraps modulo 2^32 on all supported releases.
        let missing = requests.wrapping_sub(replies as u64) & u64::from(u32::MAX);
        let loss = 100.0 * missing as f64 / requests.max(1) as f64;
        let mean = if replies == 0 {
            0.0
        } else {
            samples.iter().sum::<f64>() / replies as f64
        };
        let variance = samples.iter().map(|x| (x - mean).powi(2)).sum::<f64>()
            / replies.saturating_sub(1).max(1) as f64;
        let sd = if replies < 2 { 0.0 } else { variance.sqrt() };
        samples.sort_unstable_by(f64::total_cmp);
        let center = |n: usize| samples.get(n / 2).copied().unwrap_or_default();
        let median = f64::midpoint(center(replies.saturating_sub(1)), center(replies));
        let (min, first) = if replies == 0 { (0.0, 0) } else { self.min };
        let (max, last) = if replies == 0 { (0.0, 0) } else { self.max };
        let width = if requests == 0 { 0 } else { 10 };
        let protocol = if self.v6 { "ICMPv6" } else { "ICMP" };
        let rule = "=".repeat(74);
        format!(
            "
{rule}
{protocol} Service Response Time (SRT) Statistics (all times in ms):
Filter: {filter}

Requests  Replies   Lost      % Loss
{requests:<10}{replies:<10}{missing:<10}{loss:5.1}%

Minimum   Maximum   Mean      Median    SDeviation     Min Frame Max Frame
{min:<10.3}{max:<10.3}{mean:<10.3}{median:<10.3}{sd:<10.3}     {first:<10}{last:<width$}
{rule}
"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_number_behind_the_text() {
        // 1.1 and 123456789.123457 ms have more digits than the text.
        for nanos in [0, 1, -1, 100, 33_300_000, -64_000_000, 123_456_789_123_457] {
            for shortest in [false, true] {
                let text = milliseconds(nanos, shortest);
                assert_eq!(response_time(&text), Some(duration(nanos)), "{text}");
            }
        }
        assert_eq!(response_time("1e+300"), Some(1e300));
        assert_eq!(response_time("none"), None);
        assert_eq!(number_text(33.3, Some(17)), "33.299999999999997");
        assert_eq!(number_text(-0.1, None), "-0.1");
        assert_eq!(number_text(0.5, Some(17)), "0.5");
    }

    #[test]
    fn response_time_prints_like_a_double() {
        for (nanos, text) in [
            (0, "0"),
            (1, "1e-06"),
            (-1, "-1e-06"),
            (15, "1.5e-05"),
            (100, "0.0001"),
            (15_000, "0.015"),
            (1_000_000, "1"),
            (123_456_789_012, "123456.789012"),
            (100_000_000_000, "100000"),
            (123_456_789_012_345, "123456789.012345"),
            (100_000_000_000_000_005, "100000000000"),
            (4_000_000_000_000_000, "4000000000"),
            (-1_000_000, "-1"),
        ] {
            assert_eq!(milliseconds(nanos, false), text, "{nanos} ns");
        }
    }

    #[test]
    fn response_time_of_4_6_has_the_shortest_digits() {
        for (nanos, text) in [
            (1_841_830_143, "1841.8301430000001"),
            (100_000_000_000, "100000"),
            (1_000_000_000_000, "1e+06"),
            (1_100_000_000_000, "1100000"),
            (11_000_000_000_000, "1.1e+07"),
            (-1_700_000_000_400_000_000, "-1700000000400"),
            (1_500_000_000, "1500"),
            (123_456_789_012, "123456.789012"),
            (2_000_000_000_000_000, "2e+09"),
            (-1, "-1e-06"),
        ] {
            assert_eq!(milliseconds(nanos, true), text, "{nanos} ns");
        }
    }

    #[test]
    fn a_request_of_the_second_pass_shows_its_reply_or_none() {
        for (v6, reply, name, value) in [
            (false, Some(4), "icmp.resp_in", "4"),
            (false, None, "icmp.no_resp", "1"),
            (true, Some(9), "icmpv6.resp_in", "9"),
            (true, None, "icmpv6.no_resp", "1"),
        ] {
            let mut f = Fields::default();
            f.0.push((
                if v6 {
                    "icmpv6.echo.sequence_number"
                } else {
                    "icmp.seq_le"
                },
                "1".into(),
            ));
            f.0.push(("data", "x".into()));
            Reply::request_side(v6, reply).apply(&mut f);
            assert_eq!(f.0.get(1), Some(&(name, value.to_string())));
            assert_eq!(Reply::request_side(v6, reply).answered_request(), None);
        }
    }

    #[test]
    fn reply_takes_its_request_and_a_duplicate_gets_nothing() {
        let mut pairs = Pairs::new(2);
        let ends = (Addr::default(), Addr::default());
        let request = Echo::new(ends, 8, 0xff00, 42, 1);
        let reply = Echo::new(ends, 0, 0x0701, 42, 1);
        let mut frame = Frame {
            number: 1,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: 0,
            linktype: 1,
            data: &[],
        };
        assert_eq!(pairs.observe(&frame, &request, false), None);
        frame.number = 2;
        frame.ts_nsec = 1500;
        let got = pairs.observe(&frame, &reply, false).unwrap();
        assert_eq!((got.request, got.nanos), (1, 1500));
        assert_eq!(pairs.observe(&frame, &reply, false), None);
    }

    #[test]
    fn replacement_at_capacity_and_one_reply_per_key() {
        let mut stats = IcmpSrt::default();
        let mut fields = Fields::default();
        let mut frame = Frame {
            number: 1,
            ts_sec: 1,
            ts_nsec: 0,
            orig_len: 0,
            linktype: 1,
            data: &[],
        };
        let endpoints = (Addr::default(), Addr::default());
        fields.5.echo = Some(Echo::new(endpoints, 8, 0xff00, 42, 1));
        assert!(stats.add(&frame, &fields, 1));
        frame.ts_nsec = 500_000;
        assert!(stats.add(&frame, &fields, 1));
        fields.5.echo = Some(Echo::new(endpoints, 8, 0xff00, 42, 2));
        assert!(!stats.add(&frame, &fields, 1));
        frame.number = 4;
        frame.ts_nsec = 2_000_000;
        fields.5.echo = Some(Echo::new(endpoints, 0, 0x0701, 42, 1));
        assert!(stats.add(&frame, &fields, 1));
        assert!(stats.add(&frame, &fields, 1));
        assert_eq!(stats.samples, [1.5]);
        assert_eq!(stats.requests, 2);
        assert!(stats.pending.is_empty());
    }
}
