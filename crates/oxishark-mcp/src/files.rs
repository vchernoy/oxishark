//! The one folder that the server reads: which captures it holds, and opening one of them.

use std::fs::File;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

/// How deep [`Root::list`] goes, and how many directory entries it looks at.
const MAX_DEPTH: usize = 8;
const MAX_ENTRIES: usize = 20_000;

/// The folder given with `--root`.
#[derive(Debug, Clone)]
pub struct Root(PathBuf);

/// A capture of the folder.
#[derive(Debug)]
pub struct Found {
    /// The path below the folder, with `/` between the names.
    pub name: String,
    /// Bytes.
    pub size: u64,
    /// When it was changed last, in seconds since 1970.
    pub modified: u64,
    /// `pcap`, `pcapng`, or how it is compressed.
    pub format: &'static str,
}

/// What [`Root::list`] found.
#[derive(Debug, Default)]
pub struct Listing {
    /// The captures, by name.
    pub found: Vec<Found>,
    /// Whether the folder has more than the server looks at.
    pub partial: bool,
}

/// An opened capture.
#[derive(Debug)]
pub struct Opened {
    /// The file.
    pub file: File,
    /// The path below the folder, for messages.
    pub name: String,
    /// Changes when the file does: its size and time.
    pub stamp: String,
    /// Bytes.
    pub size: u64,
}

/// The kind of capture that a file seems to be, by its first bytes (and, when it is compressed, by its
/// name: what is inside is not looked at).
fn format(start: [u8; 4], name: &str) -> Option<&'static str> {
    let compressed = match start {
        [0x4d, 0x3c, 0xb2, 0xa1] | [0xa1, 0xb2, 0x3c, 0x4d] => return Some("pcap (nanoseconds)"),
        // The last two are Kuznetzov's variant.
        [0xd4, 0xc3, 0xb2, 0xa1]
        | [0xa1, 0xb2, 0xc3, 0xd4]
        | [0x34, 0xcd, 0xb2, 0xa1]
        | [0xa1, 0xb2, 0xcd, 0x34] => return Some("pcap"),
        [0x0a, 0x0d, 0x0d, 0x0a] => return Some("pcapng"),
        [b's', b'n', b'o', b'o'] => return Some("snoop"),
        [0x1f, 0x8b, ..] => "gzip",
        [0x28, 0xb5, 0x2f, 0xfd] => "zstd",
        [0x04, 0x22, 0x4d, 0x18] => "lz4",
        _ => return None,
    };
    let name = name.to_ascii_lowercase();
    let capture = [".pcap", ".pcapng", ".cap", ".snoop"];
    capture
        .iter()
        .any(|e| name.contains(e))
        .then_some(compressed)
}

impl Root {
    /// The folder at `path`, with links followed.
    ///
    /// # Errors
    /// With a message: it is not there, or no folder.
    pub fn new(path: &Path) -> Result<Self, String> {
        let real = path
            .canonicalize()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if real.is_dir() {
            Ok(Root(real))
        } else {
            Err(format!("{}: not a folder", path.display()))
        }
    }

    /// The folder.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Opens a capture. `name` is a path below the folder without `..`, or the folder's own whole path
    /// with such a path behind it.
    ///
    /// # Errors
    /// One message for everything that is not a regular file inside, so that nothing is told about
    /// files outside. Links are followed before the path is checked; who can change the folder
    /// meanwhile can still get past the check.
    pub fn open(&self, name: &str) -> Result<Opened, String> {
        let none = || {
            let name = crate::text::visible(crate::text::head(name, 200)).into_owned();
            format!("no capture \"{name}\" in the folder (list_captures gives the names)")
        };
        // By its text first: following a path through a folder outside would tell whether that is there.
        let path = Path::new(name);
        let inside = if path.is_absolute() {
            path.strip_prefix(&self.0).map_err(|_| none())?
        } else {
            path
        };
        let plain = |c| matches!(c, Component::Normal(_) | Component::CurDir);
        if !inside.components().all(plain) {
            return Err(none());
        }
        let real = self.0.join(inside).canonicalize().map_err(|_| none())?;
        let below = real.strip_prefix(&self.0).map_err(|_| none())?;
        let is_file = |m: std::io::Result<std::fs::Metadata>| m.is_ok_and(|m| m.is_file());
        // Before opening, too: opening a named pipe would wait for its writer.
        if !is_file(std::fs::metadata(&real)) {
            return Err(none());
        }
        let file = File::open(&real).map_err(|_| none())?;
        let meta = file.metadata().map_err(|_| none())?;
        if !meta.is_file() {
            return Err(none());
        }
        let nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        Ok(Opened {
            file,
            name: slashes(below).unwrap_or_else(|| "the capture".into()),
            stamp: format!("{}-{nanos}", meta.len()),
            size: meta.len(),
        })
    }

    /// The captures in the folder and the ones below it, without following links to other folders and
    /// without hidden files.
    #[must_use]
    pub fn list(&self) -> Listing {
        let mut out = Listing::default();
        let mut seen = 0;
        let mut open = vec![(self.0.clone(), 0)];
        while let Some((dir, depth)) = open.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                seen += 1;
                if seen > MAX_ENTRIES {
                    out.partial = true;
                    open.clear();
                    break;
                }
                let path = entry.path();
                if entry.file_name().to_string_lossy().starts_with('.') {
                    continue;
                }
                match entry.file_type() {
                    Ok(t) if t.is_dir() && depth < MAX_DEPTH => open.push((path, depth + 1)),
                    Ok(t) if t.is_dir() => out.partial = true,
                    Ok(_) => out.found.extend(self.look(&path)),
                    Err(_) => {}
                }
            }
        }
        out.found.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// A directory entry as a capture, if it is one that [`Root::open`] would open.
    fn look(&self, path: &Path) -> Option<Found> {
        let name = slashes(path.strip_prefix(&self.0).ok()?)?;
        let mut opened = self.open(&name).ok()?;
        let mut start = [0; 4];
        opened.file.read_exact(&mut start).ok()?;
        let format = format(start, &name)?;
        let modified = opened.file.metadata().ok()?.modified().ok()?;
        Some(Found {
            name,
            size: opened.size,
            modified: modified
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            format,
        })
    }
}

/// A relative path with `/` between its names; `None` when a name is no UTF-8 or has hidden characters.
fn slashes(path: &Path) -> Option<String> {
    let names: Option<Vec<&str>> = path.iter().map(|n| n.to_str()).collect();
    let name = names?.join("/");
    matches!(crate::text::visible(&name), std::borrow::Cow::Borrowed(_)).then_some(name)
}
