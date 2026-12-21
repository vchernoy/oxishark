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
}

impl Echo {
    pub(crate) fn new((a, b): (Addr, Addr), request: bool, sum: u16, id: u16, seq: u16) -> Self {
        // Removing the type byte (8 -> 0) adds 0x0800 to the Internet checksum
        // with end-around carry. No payload bytes need to be retained.
        let reply_sum = if request {
            let (value, carry) = sum.overflowing_add(0x0800);
            value.wrapping_add(u16::from(carry))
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
        }
    }
}

/// Unfiltered `ICMPv4` echo response times for `-z icmp,srt`.
#[derive(Default)]
pub struct IcmpSrt {
    pending: HashMap<Key, i64>,
    requests: u64,
    samples: Vec<f64>,
    min: (f64, u64),
    max: (f64, u64),
}

impl IcmpSrt {
    /// Feed a frame in capture order with statistics taps enabled. Returns false
    /// if the number of pending keys would exceed `max_pending` or the number
    /// of timings would exceed one million. Stop processing on failure.
    #[must_use]
    #[allow(clippy::cast_precision_loss)] // Milliseconds as displayed by tshark.
    pub fn add(&mut self, frame: &Frame<'_>, fields: &Fields, max_pending: usize) -> bool {
        let Some(echo) = fields.5.echo else {
            return true;
        };
        let time = Table::time(frame);
        if echo.request {
            if self.pending.len() >= max_pending && !self.pending.contains_key(&echo.key) {
                return false;
            }
            self.pending.insert(echo.key, time);
            self.requests = self.requests.saturating_add(1);
        } else if let Some(start) = self.pending.remove(&echo.key) {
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
        let requests = self.requests;
        let replies = self.samples.len();
        let missing = requests.saturating_sub(replies as u64);
        let loss = 100.0 * missing as f64 / requests.max(1) as f64;
        let mean = if replies == 0 {
            0.0
        } else {
            self.samples.iter().sum::<f64>() / replies as f64
        };
        let variance = self.samples.iter().map(|x| (x - mean).powi(2)).sum::<f64>()
            / replies.saturating_sub(1).max(1) as f64;
        let sd = if replies < 2 { 0.0 } else { variance.sqrt() };
        self.samples.sort_unstable_by(f64::total_cmp);
        let center = |n: usize| self.samples.get(n / 2).copied().unwrap_or_default();
        let median = f64::midpoint(center(replies.saturating_sub(1)), center(replies));
        let (min, first) = self.min;
        let (max, last) = self.max;
        let width = if requests == 0 { 0 } else { 10 };
        let rule = "=".repeat(74);
        format!(
            "
{rule}
ICMP Service Response Time (SRT) Statistics (all times in ms):
Filter: <none>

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
        fields.5.echo = Some(Echo::new(endpoints, true, 0xff00, 42, 1));
        assert!(stats.add(&frame, &fields, 1));
        frame.ts_nsec = 500_000;
        assert!(stats.add(&frame, &fields, 1));
        fields.5.echo = Some(Echo::new(endpoints, true, 0xff00, 42, 2));
        assert!(!stats.add(&frame, &fields, 1));
        frame.number = 4;
        frame.ts_nsec = 2_000_000;
        fields.5.echo = Some(Echo::new(endpoints, false, 0x0701, 42, 1));
        assert!(stats.add(&frame, &fields, 1));
        assert!(stats.add(&frame, &fields, 1));
        assert_eq!(stats.samples, [1.5]);
        assert_eq!(stats.requests, 2);
        assert!(stats.pending.is_empty());
    }
}
