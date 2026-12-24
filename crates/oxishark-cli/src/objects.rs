//! `--export-objects http,<dir>`: writes the HTTP objects of the capture to files, with the names
//! and bytes tshark writes (see `oxishark_core::objects`).
//!
//! The directory is created (with its parents) when the first object is written, or at the end
//! when there is none. Each object goes to a new file: a name that is taken (by an earlier object
//! or by a file already in the directory) is numbered, and an existing file is never opened, so
//! nothing outside the directory and nothing already in it is written. Past the last number tshark
//! writes over the file with that number again and again; here only a file of this export is
//! replaced.

use oxishark_core::Frame;
use oxishark_core::objects::{HttpObject, HttpObjects, names};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

/// The object types tshark lists for `--export-objects`.
pub(crate) const TYPES: &[&str] = &["dicom", "ftp-data", "http", "imf", "smb", "tftp"];

/// The most bytes of objects held back because more of the same name may follow.
const MAX_HELD: usize = 16 << 20;

/// A parsed `--export-objects` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Spec {
    /// The output directory, as given.
    pub(crate) dir: String,
}

/// The export in progress.
pub(crate) struct Export {
    objects: HttpObjects,
    names: names::Names,
    dir: PathBuf,
    /// Whether the directory is there (`None` until it was first needed).
    ready: Option<bool>,
    /// The newest object of each name whose numbers ran out, and their size: each takes the place of
    /// the one before, so it is written only when no more of them are to be held.
    last: HashMap<Vec<u8>, Vec<u8>>,
    held: usize,
    /// Objects not written because a file that was there before has the last number.
    kept_out: u64,
}

/// A name as a path component.
fn component(name: &[u8]) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(name))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(name).into_owned())
    }
}

/// An I/O error as tshark words it (the system's message, without Rust's "(os error N)").
fn reason(error: &std::io::Error) -> String {
    let text = error.to_string();
    match text.rfind(" (os error ") {
        Some(at) => text.get(..at).unwrap_or(&text).to_owned(),
        None => text,
    }
}

impl Export {
    pub(crate) fn new(spec: &Spec, compat: oxishark_core::Compat) -> Self {
        Self {
            objects: HttpObjects::new(compat),
            names: names::Names::new(),
            dir: PathBuf::from(&spec.dir),
            ready: None,
            last: HashMap::new(),
            held: 0,
            kept_out: 0,
        }
    }

    /// Takes the next frame of the capture and writes the objects it completes.
    pub(crate) fn frame(&mut self, fr: &Frame<'_>) {
        self.objects.frame(fr);
        while let Some(object) = self.objects.pop() {
            self.write(object);
        }
    }

    /// Ends the export: creates the directory if no object did.
    pub(crate) fn finish(&mut self) {
        self.prepare();
        self.replace();
        if self.kept_out > 0 {
            eprintln!(
                "oxishark: {} HTTP objects were not written: all numbers of their names were taken by files already there",
                self.kept_out
            );
        }
        let dropped = self.objects.dropped();
        if dropped > 0 {
            eprintln!(
                "oxishark: {dropped} HTTP messages or conversations were too big or too many to export"
            );
        }
    }

    fn prepare(&mut self) -> bool {
        *self.ready.get_or_insert_with(|| {
            let made = if self.dir.as_os_str().is_empty() {
                Err("Invalid argument".to_owned())
            } else if self.dir.exists() && !self.dir.is_dir() {
                Err("Not a directory".to_owned())
            } else {
                std::fs::create_dir_all(&self.dir).map_err(|e| reason(&e))
            };
            if let Err(text) = &made {
                eprintln!(
                    "Failed to create export objects output directory \"{}\": {text}",
                    self.dir.display()
                );
            }
            made.is_ok()
        })
    }

    /// Writes the objects held back over the ones of the same name.
    fn replace(&mut self) {
        self.held = 0;
        for (name, data) in std::mem::take(&mut self.last) {
            let path = self.dir.join(component(&name));
            // (a new file each time: what is there now is not followed if it is a link)
            let made = std::fs::remove_file(&path).and_then(|()| create(&path, &data));
            if let Err(error) = made {
                complain(&path, &error);
            }
        }
    }

    fn write(&mut self, object: HttpObject) {
        if !self.prepare() {
            return;
        }
        let dir = self.dir.clone();
        let exists = |name: &[u8]| dir.join(component(name)).symlink_metadata().is_ok();
        let mut tried = None;
        for _ in 0..16 {
            let names::Unique { name, again } = self.names.unique(&object.name, exists);
            if again {
                self.held += name.len() + object.data.len();
                if let Some(old) = self.last.insert(name.clone(), object.data) {
                    self.held -= name.len() + old.len();
                }
                if self.held > MAX_HELD {
                    self.replace();
                }
                return;
            }
            if tried.as_ref() == Some(&name) {
                self.kept_out += 1;
                return;
            }
            if !names::is_safe(&name) {
                return;
            }
            let path = dir.join(component(&name));
            match create(&path, &object.data) {
                Ok(()) => return,
                // Someone made the file meanwhile: take the next name.
                Err(error) if error.kind() == ErrorKind::AlreadyExists => tried = Some(name),
                Err(error) => {
                    complain(&path, &error);
                    return;
                }
            }
        }
    }
}

fn complain(path: &Path, error: &std::io::Error) {
    eprintln!(
        "oxishark: cannot write export object \"{}\": {}",
        path.display(),
        reason(error)
    );
}

/// Writes a new file; an existing one (or a link) is an error, never overwritten.
fn create(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(data)
}
