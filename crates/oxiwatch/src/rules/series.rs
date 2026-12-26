//! The rows of one group of a rule with a sliding window, which arrive in any order of time.
//!
//! For each row it is known what the rule counts in the window that ends with it, so a late row only
//! changes the windows that hold it. The rows are kept in blocks, and a change that covers a whole
//! block is noted once for it: a row costs little even in a group with a hundred thousand others.

use std::collections::HashMap;
use std::ops::Range;

/// A block is split at twice this many rows.
const BLOCK: usize = 256;
/// From this many rows on, the times of each value are looked up and not searched.
const INDEXED: usize = 16;

/// A row, or a value that counts once in a window however often it is there.
#[derive(Debug)]
struct Event {
    t: i64,
    /// What it adds.
    x: f64,
    value: Option<Box<str>>,
    /// What the window that ends here holds, without [`Block::add`].
    held: f64,
    /// No new alert may have this time.
    quiet: bool,
}

#[derive(Debug)]
struct Block {
    events: Vec<Event>,
    /// Belongs to the `held` of every event.
    add: f64,
    /// The sum of `x`.
    sum: f64,
    /// The largest `held`, `add` included: of the events that are not quiet, and of the others.
    top: [f64; 2],
}

impl Block {
    fn new(events: Vec<Event>, add: f64) -> Self {
        let mut block = Self {
            events,
            add,
            sum: 0.0,
            top: [0.0; 2],
        };
        block.refresh();
        block
    }

    fn insert(&mut self, at: usize, mut event: Event) {
        self.sum += event.x;
        let [loud, quiet] = &mut self.top;
        let top = if event.quiet { quiet } else { loud };
        *top = top.max(event.held);
        event.held -= self.add;
        self.events.insert(at.min(self.events.len()), event);
    }

    fn refresh(&mut self) {
        self.sum = 0.0;
        self.top = [f64::NEG_INFINITY; 2];
        for e in &self.events {
            self.sum += e.x;
            let [loud, quiet] = &mut self.top;
            let top = if e.quiet { quiet } else { loud };
            *top = top.max(e.held + self.add);
        }
    }
}

/// The place of an event: its block, and where it is in the block.
type Place = (usize, usize);

/// The times at which a value was seen, near a time.
#[derive(Debug, Default, Clone, Copy)]
struct Around {
    /// The one before `last`.
    earlier: Option<i64>,
    /// The latest that is not after the time.
    last: Option<i64>,
    /// The first after it.
    next: Option<i64>,
}

#[derive(Debug, Default)]
pub(super) struct Series {
    blocks: Vec<Block>,
    len: usize,
    /// The times of each value, once there are many.
    times: Option<HashMap<Box<str>, Vec<i64>>>,
}

impl Series {
    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn events(&self) -> impl Iterator<Item = &Event> {
        self.blocks.iter().flat_map(|b| &b.events)
    }

    /// Gives the time of every event.
    pub(super) fn each_time(&self, take: &mut impl FnMut(i64)) {
        self.events().for_each(|e| take(e.t));
    }

    /// About how many bytes the events take.
    pub(super) fn cost(&self) -> usize {
        self.events().map(|e| cost(e.value.as_deref())).sum()
    }

    /// The first event of which `before` does not hold.
    fn place(&self, before: impl Fn(i64) -> bool) -> Place {
        let all = |b: &Block| b.events.last().is_some_and(|e| before(e.t));
        let block = self.blocks.partition_point(all);
        let at = |b: &Block| b.events.partition_point(|e| before(e.t));
        (block, self.blocks.get(block).map_or(0, at))
    }

    /// The first event at `t` or later.
    fn from(&self, t: i64) -> Place {
        self.place(|e| e < t)
    }

    /// The first event after `t`.
    fn after(&self, t: i64) -> Place {
        self.place(|e| e <= t)
    }

    fn previous(&self, (block, at): Place) -> Option<Place> {
        if at > 0 {
            return Some((block, at - 1));
        }
        let block = block.checked_sub(1)?;
        Some((block, self.blocks.get(block)?.events.len().checked_sub(1)?))
    }

    fn get(&self, (block, at): Place) -> Option<(&Event, f64)> {
        let block = self.blocks.get(block)?;
        block.events.get(at).map(|e| (e, e.held + block.add))
    }

    /// The part of block `b`, with `len` events, that lies between two places.
    fn part(b: usize, len: usize, from: Place, to: Place) -> Range<usize> {
        let start = if b == from.0 { from.1 } else { 0 };
        let end = if b == to.0 { to.1 } else { len };
        start.min(end)..end
    }

    fn parts(&self, from: Place, to: Place) -> impl Iterator<Item = (&Block, Range<usize>)> {
        let blocks = self.blocks.iter().enumerate();
        let blocks = blocks.take(to.0.saturating_add(1)).skip(from.0);
        blocks.map(move |(b, block)| (block, Self::part(b, block.events.len(), from, to)))
    }

    fn parts_mut(
        &mut self,
        from: Place,
        to: Place,
    ) -> impl Iterator<Item = (&mut Block, Range<usize>)> {
        let blocks = self.blocks.iter_mut().enumerate();
        let blocks = blocks.take(to.0.saturating_add(1)).skip(from.0);
        let parts = blocks.map(move |(b, block)| {
            let part = Self::part(b, block.events.len(), from, to);
            (block, part)
        });
        parts.filter(|(_, part)| !part.is_empty())
    }

    fn between(&self, from: Place, to: Place) -> impl Iterator<Item = &Event> {
        let parts = self.parts(from, to);
        parts.flat_map(|(block, part)| block.events.get(part).unwrap_or_default())
    }

    /// The windows that end between two places hold `x` more.
    fn add(&mut self, from: Place, to: Place, x: f64) {
        for (block, part) in self.parts_mut(from, to) {
            if part.len() == block.events.len() {
                block.add += x;
                block.top = block.top.map(|top| top + x);
            } else {
                let events = block.events.get_mut(part).unwrap_or_default();
                for e in events {
                    e.held += x;
                }
                block.refresh();
            }
        }
    }

    fn sum(&self, from: Place, to: Place) -> f64 {
        let part = |(block, part): (&Block, Range<usize>)| {
            if part.len() == block.events.len() {
                return block.sum;
            }
            let events = block.events.get(part).unwrap_or_default();
            events.iter().map(|e| e.x).sum()
        };
        self.parts(from, to).map(part).sum()
    }

    fn around(&self, value: &str, t: i64) -> Around {
        if let Some(times) = &self.times {
            let Some(times) = times.get(value) else {
                return Around::default();
            };
            let next = times.partition_point(|&at| at <= t);
            let back = |n: usize| next.checked_sub(n).and_then(|i| times.get(i)).copied();
            return Around {
                earlier: back(2),
                last: back(1),
                next: times.get(next).copied(),
            };
        }
        let mut out = Around::default();
        for e in self.events().filter(|e| e.value.as_deref() == Some(value)) {
            if e.t > t {
                out.next = Some(e.t);
                break;
            }
            out.earlier = out.last.replace(e.t);
        }
        out
    }

    fn note(&mut self, value: &str, t: i64) {
        if self.times.is_none() && self.len >= INDEXED {
            let mut times: HashMap<Box<str>, Vec<i64>> = HashMap::new();
            for e in self.events() {
                if let Some(v) = &e.value {
                    times.entry(v.clone()).or_default().push(e.t);
                }
            }
            self.times = Some(times);
        }
        if let Some(times) = &mut self.times {
            if let Some(all) = times.get_mut(value) {
                all.insert(all.partition_point(|&at| at <= t), t);
            } else {
                times.insert(value.into(), vec![t]);
            }
        }
    }

    /// Adds an event at `t`, after those of the same time. `window` is the length of the windows.
    /// Returns the event that ends the first window with it: itself, or the one before if a `value`
    /// adds nothing because it is in every window already that would hold this one.
    pub(super) fn insert(
        &mut self,
        t: i64,
        x: f64,
        value: Option<&str>,
        window: i64,
        quiet: bool,
    ) -> Place {
        let mut at = self.after(t);
        let (mut from, until) = (t, t.saturating_add(window));
        let mut next = None;
        let mut held = x;
        if let Some(value) = value {
            let near = self.around(value, t);
            if let Some(last) = near.last {
                from = from.max(last.saturating_add(window));
            }
            next = near.next.filter(|next| *next < until);
            if from >= until || next.is_some_and(|next| from > next) {
                return self.previous(at).unwrap_or(at);
            }
            // The last one is between two others that are in one window: it adds nothing any more.
            if let (Some(last), Some(earlier)) = (near.last, near.earlier) {
                if t < earlier.saturating_add(window) && self.drop_one(value, last) {
                    at = self.after(t);
                }
            }
            if from > t {
                held = 0.0;
            }
            held += self.values_before(at, t, window);
        } else {
            held += self.sum(self.after(t.saturating_sub(window)), at);
        }
        let first = if from > t { self.from(from) } else { at };
        // From the next one on, a value is counted with that.
        let own = next.zip(value).and_then(|(next, v)| self.find(v, next));
        let end = own.unwrap_or_else(|| self.from(next.unwrap_or(until)));
        self.add(first, end, x);
        if let Some(value) = value {
            self.note(value, t);
        }
        self.len += 1;
        self.put(
            at,
            Event {
                t,
                x,
                value: value.map(Into::into),
                held,
                quiet,
            },
        )
    }

    /// What the values in the window of a new event at `t` add, which is to have the place `at`.
    fn values_before(&self, at: Place, t: i64, window: i64) -> f64 {
        let previous = self.previous(at).and_then(|p| self.get(p));
        let start = t.saturating_sub(window);
        let Some((previous, held)) = previous.filter(|(e, _)| e.t > start) else {
            return 0.0;
        };
        // The window of the event before, without the values that have left since.
        let left = |e: &&Event| {
            let next = e.value.as_deref().and_then(|v| self.around(v, e.t).next);
            next.is_none_or(|next| next > previous.t)
        };
        let begin = self.after(previous.t.saturating_sub(window));
        let gone = self.between(begin, self.after(start));
        held - gone.filter(left).map(|e| e.x).sum::<f64>()
    }

    /// Puts an event at a place that [`Series::after`] gave for its time.
    fn put(&mut self, mut at: Place, event: Event) -> Place {
        let full = |b: &Block| b.events.len() >= 2 * BLOCK;
        if at.0 >= self.blocks.len() {
            // After all others.
            if self.blocks.last().is_none_or(full) {
                if self.blocks.is_empty() {
                    self.blocks.reserve_exact(1);
                }
                self.blocks.push(Block::new(Vec::with_capacity(1), 0.0));
            }
            let last = self.blocks.len().saturating_sub(1);
            at = (last, self.blocks.get(last).map_or(0, |b| b.events.len()));
        } else if let Some(block) = self.blocks.get_mut(at.0).filter(|b| full(b)) {
            let second = Block::new(block.events.split_off(BLOCK), block.add);
            block.refresh();
            self.blocks.insert(at.0 + 1, second);
            if at.1 > BLOCK {
                at = (at.0 + 1, at.1 - BLOCK);
            }
        }
        if let Some(block) = self.blocks.get_mut(at.0) {
            block.insert(at.1, event);
        }
        at
    }

    /// Of the windows that end from `from` on and before `until`: the first one that holds more than
    /// `above` and does not end in a quiet time. Gives its end and what it holds.
    pub(super) fn first_over(
        &self,
        from: Place,
        until: i64,
        above: f64,
    ) -> Option<(Place, i64, f64)> {
        let to = self.from(until);
        let blocks = self.parts(from, to).enumerate();
        let mut blocks = blocks.filter(|(_, (b, _))| b.top.first().is_some_and(|t| *t > above));
        blocks.find_map(|(n, (block, part))| {
            let at = { part }.find(|&i| {
                let event = block.events.get(i);
                event.is_some_and(|e| !e.quiet && e.held + block.add > above)
            })?;
            let e = block.events.get(at)?;
            Some(((from.0 + n, at), e.t, e.held + block.add))
        })
    }

    /// Of the same windows, the end of the last one that ends in a quiet time.
    pub(super) fn last_over(&self, from: Place, until: i64, above: f64) -> Option<i64> {
        let to = self.from(until);
        let blocks = self.parts(from, to);
        let blocks = blocks.filter(|(b, _)| b.top.last().is_some_and(|t| *t > above));
        let last = |(block, part): (&Block, Range<usize>)| {
            let mut events = block.events.get(part).unwrap_or_default().iter().rev();
            let over = |e: &&Event| e.quiet && e.held + block.add > above;
            events.find(over).map(|e| e.t)
        };
        blocks.filter_map(last).last()
    }

    fn remove(&mut self, from: Place, to: Place) {
        let mut times = self.times.take();
        for (block, part) in self.parts_mut(from, to) {
            for e in block.events.drain(part) {
                if let Some((times, value)) = times.as_mut().zip(e.value) {
                    if let Some(all) = times.get_mut(&value) {
                        if let Ok(at) = all.binary_search(&e.t) {
                            all.remove(at);
                        }
                        if all.is_empty() {
                            times.remove(&value);
                        }
                    }
                }
            }
            block.refresh();
        }
        self.blocks.retain(|b| !b.events.is_empty());
        self.len = self.blocks.iter().map(|b| b.events.len()).sum();
        self.times = times.filter(|t| !t.is_empty());
        if self.is_empty() {
            self.blocks = Vec::new();
        }
    }

    /// The event of `value` at `t`, if it is found soon among those of its time.
    fn find(&self, value: &str, t: i64) -> Option<Place> {
        let from = self.from(t);
        let blocks = self.parts(from, (self.blocks.len(), 0)).zip(from.0..);
        let mut events = blocks.flat_map(|((block, part), b)| {
            let events = block.events.get(part.clone()).unwrap_or_default();
            part.zip(events).map(move |(at, e)| ((b, at), e))
        });
        let mut same = events.by_ref().take(BLOCK).take_while(|(_, e)| e.t == t);
        same.find(|(_, e)| e.value.as_deref() == Some(value))
            .map(|(place, _)| place)
    }

    /// Removes the event of `value` at `t`.
    fn drop_one(&mut self, value: &str, t: i64) -> bool {
        let at = self.find(value, t);
        if let Some(at) = at {
            self.remove(at, (at.0, at.1 + 1));
        }
        at.is_some()
    }

    /// Counts the windows that hold `cut` again, once everything in the window that ended there has
    /// been removed.
    fn count(&mut self, cut: i64, window: i64) {
        let from = self.from(cut);
        let to = self.from(cut.saturating_add(window));
        let old = cut.saturating_sub(window);
        let mut held = 0.0;
        let after = self.between(from, to).map(|e| {
            let before = |v: &str| self.around(v, e.t.saturating_sub(1)).last;
            let before = e.value.as_deref().and_then(before);
            if before.is_none_or(|before| before <= old) {
                held += e.x;
            }
            held
        });
        let mut after = after.collect::<Vec<_>>().into_iter();
        for (block, part) in self.parts_mut(from, to) {
            let events = block.events.get_mut(part).unwrap_or_default();
            for (e, held) in events.iter_mut().zip(&mut after) {
                e.held = held - block.add;
            }
            block.refresh();
        }
    }

    /// An alert was raised for the window that ends at `at`: what it holds counts for no other one.
    pub(super) fn take(&mut self, at: Place, window: i64) {
        let Some(t) = self.get(at).map(|(e, _)| e.t) else {
            return;
        };
        self.remove(self.after(t.saturating_sub(window)), (at.0, at.1 + 1));
        self.count(t, window);
    }

    /// No alert may have a time after `start` and before `end` any more.
    pub(super) fn quiet(&mut self, start: i64, end: i64) {
        let (from, to) = (self.after(start), self.from(end));
        for (block, part) in self.parts_mut(from, to) {
            let events = block.events.get_mut(part).unwrap_or_default();
            for e in events {
                e.quiet = true;
            }
            block.refresh();
        }
    }

    /// Removes the events after `start` up to `end`, which are a window at least.
    pub(super) fn clear(&mut self, start: i64, end: i64, window: i64) {
        let (from, to) = (self.after(start), self.after(end));
        if from < to {
            self.remove(from, to);
            self.count(end, window);
        }
    }
}

/// About how many bytes an event takes.
pub(super) fn cost(value: Option<&str>) -> usize {
    // With a value, also its entry in the list of times.
    value.map_or(64, |v| 200 + 2 * v.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small generator of numbers (xorshift).
    pub(crate) struct Random(pub(crate) u64);

    impl Random {
        pub(crate) fn below(&mut self, n: i64) -> i64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            i64::try_from(self.0 % u64::try_from(n).unwrap()).unwrap()
        }
    }

    /// What the window that ends with event `k` of the list holds.
    fn held(list: &[(i64, f64, String)], k: usize, window: i64, distinct: bool) -> f64 {
        let end = list[k].0;
        let mut seen = std::collections::HashSet::new();
        list[..=k]
            .iter()
            .filter(|(t, _, v)| *t > end - window && (!distinct || seen.insert(v)))
            .map(|(_, x, _)| x)
            .sum()
    }

    /// Every window is known after every change, whatever the order of the rows.
    #[test]
    #[allow(clippy::float_cmp)] // Small whole numbers.
    fn windows_against_counting() {
        let mut random = Random(88_172_645_463_325_252);
        for round in 0..300 {
            let distinct = round % 2 == 0;
            let window = 1 + random.below(60);
            let span = 1 + random.below(2000);
            let late = 1 + random.below(300);
            let values = 1 + random.below(40);
            let mut series = Series::default();
            // As the series has it: without the events that it found to add nothing.
            for step in 0..if round < 6 { 3000 } else { 400 } {
                let t = (step * span / 400 - random.below(late)).max(-50);
                let value = random.below(values).to_string();
                let x = if distinct {
                    1.0
                } else {
                    f64::from(i32::try_from(random.below(5)).unwrap())
                };
                let given = distinct.then_some(value.as_str());
                series.insert(t, x, given, window, false);
                match random.below(60) {
                    0 => {
                        let cut = t - random.below(late);
                        series.clear(i64::MIN, cut, window);
                    }
                    1 => {
                        let at = series.after(t - random.below(late));
                        if let Some(at) = series.previous(at) {
                            series.take(at, window);
                        }
                    }
                    _ => {}
                }
                if step % 7 != 0 && step < 395 {
                    continue;
                }
                let event =
                    |e: &Event| (e.t, e.x, e.value.as_deref().unwrap_or_default().to_owned());
                let list: Vec<_> = series.events().map(event).collect();
                assert!(list.windows(2).all(|p| p[0].0 <= p[1].0));
                assert_eq!(list.len(), series.len);
                let every = if list.len() > 500 { 37 } else { 1 };
                let mut k = 0;
                let mut top = f64::NEG_INFINITY;
                for block in &series.blocks {
                    let mut most = f64::NEG_INFINITY;
                    for e in &block.events {
                        most = most.max(e.held + block.add);
                        if k % every == 0 {
                            let want = held(&list, k, window, distinct);
                            assert_eq!(e.held + block.add, want, "{round} {step} {k} {list:?}");
                        }
                        k += 1;
                    }
                    assert_eq!(block.top[0], most);
                    top = top.max(most);
                }
                let over = series.first_over((0, 0), i64::MAX, top - 1.0);
                assert_eq!(over.is_some(), !list.is_empty());
            }
        }
    }

    /// A value that is seen again and again is kept twice a window.
    #[test]
    fn repeated_values_take_no_room() {
        let mut series = Series::default();
        for t in 0..100_000 {
            let value = if t % 2 == 0 { "a" } else { "b" };
            series.insert(t, 1.0, Some(value), 1000, false);
        }
        assert!(series.len <= 2 * 2 * 100 + 4, "{}", series.len);
    }
}
