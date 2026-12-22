use super::{Addr, Fields, Frame, HashMap, Table};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Key {
    endpoints: (Addr, Addr),
    id: u16,
    seq: u16,
    reply_sum: u16,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Echo {
    key: Key,
    request: bool,
    v6: bool,
}

impl Echo {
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
            if self.samples.is_empty() || ms < self.min.0 {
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
{min:<10.3}{max:<10.3}{mean:<10.3}{median:<10.3}{sd:<15.3}{first:<10}{last:<width$}
{rule}
"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
