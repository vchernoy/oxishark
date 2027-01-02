//! An exact, fast lookup from a field name to a small number.
//!
//! The dissectors name their fields with string literals, so `name_hash` is written to be folded
//! at compile time: it reads the length and the first and last eight bytes, without a loop.

/// Hash of a field name. Different names may share it: a lookup always compares the text too.
#[inline(always)]
#[allow(clippy::inline_always)] // with a literal the whole computation becomes a constant
pub(crate) const fn name_hash(name: &str) -> u32 {
    let b = name.as_bytes();
    let mix = if let (Some(head), Some(tail)) = (b.first_chunk::<8>(), b.last_chunk::<8>()) {
        u64::from_le_bytes(*head).rotate_left(23) ^ u64::from_le_bytes(*tail) ^ b.len() as u64
    } else {
        let (mut h, mut rest) = (b.len() as u64, b);
        while let [c, tail @ ..] = rest {
            h = h << 8 | *c as u64;
            rest = tail;
        }
        h.rotate_left(5)
    };
    (mix.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32) as u32
}

/// Text equality in words of eight bytes: names are short, and a call to `memcmp` for each costs
/// more than the comparison (musl's goes byte by byte).
#[inline]
fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    // For short names the first and last words cover every byte, even when they overlap.
    match a.len() {
        4..=7 => {
            return a.first_chunk::<4>() == b.first_chunk::<4>()
                && a.last_chunk::<4>() == b.last_chunk::<4>();
        }
        8..=16 => {
            return a.first_chunk::<8>() == b.first_chunk::<8>()
                && a.last_chunk::<8>() == b.last_chunk::<8>();
        }
        _ => {}
    }
    let word = |w: &[u8]| w.first_chunk::<8>().map(|w| u64::from_ne_bytes(*w));
    match (a.last_chunk::<8>(), b.last_chunk::<8>()) {
        // The last word covers what is left over after the whole ones.
        (Some(x), Some(y)) => {
            u64::from_ne_bytes(*x) == u64::from_ne_bytes(*y)
                && a.chunks_exact(8)
                    .zip(b.chunks_exact(8))
                    .all(|(x, y)| word(x) == word(y))
        }
        _ => a.iter().zip(b).all(|(x, y)| x == y),
    }
}

/// The names of a selection, numbered from 0 in the order they were given (a repeated name keeps
/// its first number).
#[derive(Debug, Clone, Default)]
pub struct NameTable {
    names: Vec<Box<str>>,
    /// Open addressing over a power of two: the hash and the number of the name plus one (0 for
    /// a free cell). At most a quarter of the cells are taken.
    cells: Box<[(u32, u32)]>,
}

impl NameTable {
    /// Builds the table.
    #[must_use]
    pub fn new<'a>(names: impl Iterator<Item = &'a str>) -> Self {
        let mut kept: Vec<Box<str>> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for name in names {
            if seen.insert(name) {
                kept.push(name.into());
            }
        }
        if kept.is_empty() {
            return Self::default();
        }
        let size = (kept.len() * 4).next_power_of_two();
        let mut cells = vec![(0u32, 0u32); size].into_boxed_slice();
        for (number, name) in (1u32..).zip(&kept) {
            let hash = name_hash(name);
            let mut at = hash as usize & (size - 1);
            while let Some(cell) = cells.get_mut(at) {
                if cell.1 == 0 {
                    *cell = (hash, number);
                    break;
                }
                at = (at + 1) & (size - 1);
            }
        }
        Self { names: kept, cells }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(|n| &**n)
    }

    /// How many different names there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// True without any name.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// The number of `name`, if it is in the table.
    #[must_use]
    pub fn number(&self, name: &str) -> Option<usize> {
        self.find(name_hash(name), name)
    }

    pub(crate) fn find(&self, hash: u32, name: &str) -> Option<usize> {
        let mask = self.cells.len().checked_sub(1)?;
        let mut at = hash as usize & mask;
        loop {
            let &(h, number) = self.cells.get(at)?;
            let number = (number as usize).checked_sub(1)?;
            if h == hash && self.names.get(number).is_some_and(|n| same(n, name)) {
                return Some(number);
            }
            at = (at + 1) & mask;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::COLUMNS;

    #[test]
    fn every_name_is_found_and_no_other() {
        for step in 1..5 {
            let picked: Vec<&str> = COLUMNS.iter().copied().step_by(step).collect();
            let table = NameTable::new(picked.iter().copied());
            assert_eq!(table.len(), picked.len());
            for name in COLUMNS {
                assert_eq!(
                    table.number(name),
                    picked.iter().position(|p| p == name),
                    "{name}"
                );
            }
            for absent in ["", "ip", "tcp.flag", "tcp.flagss", "no.such.field"] {
                assert_eq!(table.number(absent), None);
            }
        }
        assert!(NameTable::default().is_empty());
        assert_eq!(NameTable::default().number("ip.src"), None);
    }

    #[test]
    fn same_is_text_equality() {
        let texts = [
            "",
            "a",
            "b",
            "ab",
            "abc",
            "abcd",
            "abce",
            "abcde",
            "abcdf",
            "tcp.seq",
            "udp.seq",
            "tcp.ack",
            "abcdefgh",
            "abcdefgi",
            "bbcdefgh",
            "abcdefghi",
        ];
        let long = [
            "abcdefghijklmnop",
            "abcdefghijklmnoq",
            "abcdefgXijklmnop",
            "abcdefghijXlmnopqr",
        ];
        let all: Vec<&str> = texts.into_iter().chain(long).collect();
        for a in &all {
            for b in &all {
                assert_eq!(same(a, b), a == b, "{a} {b}");
            }
        }
    }

    #[test]
    fn every_byte_matters_even_with_the_same_hash() {
        for len in 1..=64 {
            let name = "a".repeat(len);
            let table = NameTable::new(std::iter::once(name.as_str()));
            let hash = name_hash(&name);
            assert_eq!(table.find(hash, &name), Some(0));
            for at in 0..len {
                let mut other = name.clone();
                other.replace_range(at..=at, "b");
                assert!(!same(&name, &other));
                // Force the hash to match so the lookup must compare the text.
                assert_eq!(table.find(hash, &other), None);
            }
        }
        // The first or last word can split a UTF-8 character.
        for name in ["abcéx", "xéabc", "abcdefgéx", "xéabcdefg"] {
            let other = name.replace('é', "è");
            assert!(same(name, name));
            assert!(!same(name, &other));
        }
    }

    #[test]
    fn names_that_share_the_hash_are_told_apart() {
        // Same length, same first and last eight bytes.
        let (a, b) = ("aaaaaaaa1bbbbbbbb", "aaaaaaaa2bbbbbbbb");
        assert_eq!(name_hash(a), name_hash(b));
        let one = NameTable::new([a].into_iter());
        assert_eq!((one.number(a), one.number(b)), (Some(0), None));
        let both = NameTable::new([a, b, a].into_iter());
        assert_eq!((both.number(a), both.number(b)), (Some(0), Some(1)));
        assert_eq!(both.len(), 2);
    }
}
