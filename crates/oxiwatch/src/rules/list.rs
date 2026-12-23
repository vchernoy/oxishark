//! Named lists of a rules file (`set <name> <kind> {a, b}` or `set <name> <kind> from "<file>"`),
//! for conditions such as `query in $bad_names`.
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;

/// The most entries that the lists of one rules file have together.
pub(super) const MAX_ENTRIES: usize = 1_000_000;

/// The longest entry, in bytes.
const MAX_ENTRY: usize = 8192;

/// What the entries of a list are, and so how a cell is compared with them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// Addresses and networks.
    Addr,
    /// Domain names, exactly.
    Domain,
    /// Domain names and every name under them.
    Zone,
    /// Hexadecimal digests; case and colons do not matter.
    Hash,
    /// Any text, exactly.
    Text,
}

impl Kind {
    pub(super) fn parse(word: &str) -> Option<Self> {
        Some(match word {
            "addr" => Kind::Addr,
            "domain" => Kind::Domain,
            "zone" => Kind::Zone,
            "hash" => Kind::Hash,
            "text" => Kind::Text,
            _ => return None,
        })
    }

    /// Whether an entry of this type of Zeek's Intel framework belongs in the list.
    fn takes(self, intel: &str) -> bool {
        let kind = intel.strip_prefix("Intel::").unwrap_or(intel);
        match self {
            Kind::Addr => matches!(kind, "ADDR" | "SUBNET"),
            Kind::Domain | Kind::Zone => kind == "DOMAIN",
            Kind::Hash => kind.ends_with("_HASH"),
            Kind::Text => !matches!(kind, "ADDR" | "SUBNET" | "DOMAIN") && !kind.ends_with("_HASH"),
        }
    }
}

/// The entries of a list.
#[derive(Clone, PartialEq)]
pub(super) struct List {
    kind: Kind,
    texts: HashSet<Box<str>>,
    addrs: HashSet<IpAddr>,
    /// Networks by prefix length: their leading bits.
    nets: HashMap<(bool, u32), HashSet<u128>>,
    len: usize,
}

impl fmt::Debug for List {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "List({:?}, {} entries)", self.kind, self.len)
    }
}

/// An address as a number, and how many bits it has.
fn bits(a: IpAddr) -> (u128, u32) {
    match a {
        IpAddr::V4(v) => (u128::from(u32::from(v)), 32),
        IpAddr::V6(v) => (u128::from(v), 128),
    }
}

/// The first `len` bits of an address.
fn prefix(a: IpAddr, len: u32) -> u128 {
    let (bits, width) = bits(a);
    bits.checked_shr(width.saturating_sub(len)).unwrap_or(0)
}

fn name(text: &str) -> String {
    text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase()
}

fn digest(text: &str) -> String {
    let digits = text.chars().filter(|c| *c != ':');
    digits.map(|c| c.to_ascii_lowercase()).collect()
}

impl List {
    pub(super) fn new(kind: Kind) -> Self {
        Self {
            kind,
            texts: HashSet::new(),
            addrs: HashSet::new(),
            nets: HashMap::new(),
            len: 0,
        }
    }

    /// The number of entries read, repeated ones too.
    pub(super) fn len(&self) -> usize {
        self.len
    }

    /// Adds one entry.
    pub(super) fn add(&mut self, entry: &str) -> Result<(), String> {
        if entry.len() > MAX_ENTRY {
            return Err(format!("an entry of more than {MAX_ENTRY} bytes"));
        }
        self.len += 1;
        match self.kind {
            Kind::Addr => {
                if let Ok(a) = entry.parse::<IpAddr>() {
                    self.addrs.insert(a);
                    return Ok(());
                }
                let net = entry.split_once('/').and_then(|(a, len)| {
                    let a = a.parse::<IpAddr>().ok()?;
                    let len = len.parse::<u32>().ok()?;
                    (len <= bits(a).1).then_some((a, len))
                });
                let (a, len) =
                    net.ok_or_else(|| format!("'{entry}' is no address and no network"))?;
                let nets = self.nets.entry((a.is_ipv6(), len)).or_default();
                nets.insert(prefix(a, len));
            }
            Kind::Domain | Kind::Zone => {
                let name = name(entry);
                let wrong = |c: char| c.is_whitespace() || c.is_control() || "/:*,".contains(c);
                if name.split('.').any(str::is_empty) || name.contains(wrong) {
                    return Err(format!("'{entry}' is no domain name"));
                }
                self.texts.insert(name.into());
            }
            Kind::Hash => {
                let digits = digest(entry);
                if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(format!("'{entry}' is no hexadecimal hash"));
                }
                self.texts.insert(digits.into());
            }
            Kind::Text => {
                self.texts.insert(entry.into());
            }
        }
        Ok(())
    }

    /// Adds the entries of a file: one on each line, or Zeek's Intel format when the file has a
    /// `#fields` line. Gives the number of Intel entries of other types, which are left out.
    ///
    /// The error has the line it is about.
    pub(super) fn add_file(&mut self, text: &str) -> Result<usize, (usize, String)> {
        // Where the Intel columns `indicator` and `indicator_type` are.
        let mut intel: Option<(usize, usize)> = None;
        let mut skipped = 0;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        for (at, line) in text.lines().enumerate() {
            let at = at + 1;
            if let Some(fields) = line.strip_prefix("#fields") {
                let names: Vec<&str> = fields.trim_start().split('\t').collect();
                let find = |name: &str| names.iter().position(|n| n.trim() == name);
                let columns = find("indicator").zip(find("indicator_type"));
                let missing =
                    "a #fields line needs indicator and indicator_type, with tabs between";
                intel = Some(columns.ok_or_else(|| (at, missing.to_string()))?);
                continue;
            }
            if line.trim_start().starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let entry = if let Some((indicator, kind)) = intel {
                let cell = |i: usize| line.split('\t').nth(i).map(str::trim);
                let (Some(entry), Some(kind)) = (cell(indicator), cell(kind)) else {
                    return Err((at, "an Intel line with too few columns".into()));
                };
                if !self.kind.takes(kind) {
                    skipped += 1;
                    continue;
                }
                entry
            } else if self.kind == Kind::Text {
                line.trim()
            } else {
                // Only a text can have a `#` of its own.
                line.split('#').next().unwrap_or_default().trim()
            };
            self.add(entry).map_err(|m| (at, m))?;
            if self.len > MAX_ENTRIES {
                return Err((at, format!("more than {MAX_ENTRIES} entries")));
            }
        }
        Ok(skipped)
    }

    /// Whether a cell, or an element of one, is in the list.
    pub(super) fn has(&self, cell: &str) -> bool {
        match self.kind {
            Kind::Addr => cell.parse::<IpAddr>().is_ok_and(|a| {
                self.addrs.contains(&a)
                    || self.nets.iter().any(|((v6, len), nets)| {
                        *v6 == a.is_ipv6() && nets.contains(&prefix(a, *len))
                    })
            }),
            Kind::Domain => self.texts.contains(name(cell).as_str()),
            Kind::Zone => {
                let name = name(cell);
                let dots = name.match_indices('.').map(|(i, _)| i + 1);
                let mut under = std::iter::once(0).chain(dots);
                under.any(|i| name.get(i..).is_some_and(|n| self.texts.contains(n)))
            }
            Kind::Hash => self.texts.contains(digest(cell).as_str()),
            Kind::Text => self.texts.contains(cell),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(kind: Kind, entries: &[&str]) -> List {
        let mut l = List::new(kind);
        for e in entries {
            l.add(e).unwrap();
        }
        l
    }

    #[test]
    fn kinds() {
        let addrs = list(
            Kind::Addr,
            &["10.1.0.0/16", "::1", "192.0.2.7", "2001:db8::/32"],
        );
        for (cell, want) in [
            ("10.1.255.3", true),
            ("10.2.0.0", false),
            ("0:0::1", true),
            ("192.0.2.7", true),
            ("192.0.2.8", false),
            ("2001:db8:1::5", true),
            ("0.0.0.1", false),
            ("name", false),
            ("-", false),
        ] {
            assert_eq!(addrs.has(cell), want, "{cell}");
        }
        assert!(list(Kind::Addr, &["0.0.0.0/0"]).has("1.2.3.4"));
        assert!(!list(Kind::Addr, &["0.0.0.0/0"]).has("::1"));
        let names = ["Example.com.", "a.b.test"];
        let (domains, zones) = (list(Kind::Domain, &names), list(Kind::Zone, &names));
        for (cell, domain, zone) in [
            ("EXAMPLE.com", true, true),
            ("www.example.com", false, true),
            ("badexample.com", false, false),
            ("b.test", false, false),
            ("com", false, false),
        ] {
            assert_eq!(
                (domains.has(cell), zones.has(cell)),
                (domain, zone),
                "{cell}"
            );
        }
        assert!(list(Kind::Hash, &["AB:cd:01"]).has("abcd01"));
        let texts = list(Kind::Text, &["curl/8.0"]);
        assert!(texts.has("curl/8.0") && !texts.has("CURL/8.0"));
    }

    #[test]
    fn wrong_entries() {
        for (kind, entry) in [
            (Kind::Addr, "10.0.0.0/33"),
            (Kind::Addr, "example.com"),
            (Kind::Domain, "http://example.com"),
            (Kind::Domain, "a..b"),
            (Kind::Zone, "*.example.com"),
            (Kind::Hash, "xyz"),
        ] {
            assert!(List::new(kind).add(entry).is_err(), "{entry}");
        }
    }

    #[test]
    fn files() {
        let mut l = List::new(Kind::Addr);
        let text = "# hosts\n10.0.0.1  # one\n\n192.0.2.0/24\r\n";
        assert_eq!(l.add_file(text), Ok(0));
        assert!(l.has("10.0.0.1") && l.has("192.0.2.200"));
        assert_eq!(l.len(), 2);
        // A byte order mark, and a comment after spaces.
        let mut l = List::new(Kind::Text);
        assert_eq!(l.add_file("\u{feff}one\n  # two\n"), Ok(0));
        assert!(l.has("one") && l.len() == 1);
        assert!(l.add_file(&"x".repeat(MAX_ENTRY + 1)).is_err());
        let wrong = List::new(Kind::Addr).add_file("10.0.0.1\nnope\n");
        assert_eq!(wrong.unwrap_err().0, 2);
        let mut texts = List::new(Kind::Text);
        texts.add_file("a #1\n").unwrap();
        assert!(texts.has("a #1"));
    }

    #[test]
    fn intel_files() {
        let text = "#fields\tindicator\tindicator_type\tmeta.source\n\
                    192.0.2.1\tIntel::ADDR\tfeed\n\
                    198.51.100.0/24\tIntel::SUBNET\tfeed\n\
                    bad.example\tIntel::DOMAIN\tfeed\n\
                    0123abcd\tIntel::FILE_HASH\tfeed\n\
                    evil.example/x\tIntel::URL\tfeed\n";
        for (kind, len, cell) in [
            (Kind::Addr, 2, "198.51.100.9"),
            (Kind::Domain, 1, "bad.example"),
            (Kind::Zone, 1, "www.bad.example"),
            (Kind::Hash, 1, "0123ABCD"),
            (Kind::Text, 1, "evil.example/x"),
        ] {
            let mut l = List::new(kind);
            assert_eq!(l.add_file(text), Ok(5 - len), "{kind:?}");
            assert!(l.has(cell) && l.len() == len, "{kind:?}");
        }
        assert!(
            List::new(Kind::Addr)
                .add_file("#fields\tindicator\n")
                .is_err()
        );
        let short = "#fields\tindicator\tindicator_type\n192.0.2.1\n";
        assert_eq!(List::new(Kind::Addr).add_file(short).unwrap_err().0, 2);
    }
}
