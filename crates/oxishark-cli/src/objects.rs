//! `--export-objects http,<dir>`: writes the HTTP objects of the capture to files, with the names
//! and bytes tshark writes (see `oxishark_core::objects`).
//!
//! The directory is created (with its parents) when the first object is written, or at the end
//! when there is none. Each object goes to a new file: a name that is taken (by an earlier object
//! or by a file already in the directory) is numbered, and an existing file is never opened, so
//! nothing outside the directory and nothing already in it is written.

use oxishark_core::Frame;
use oxishark_core::objects::{HttpObject, HttpObjects, names};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

/// The object types tshark lists for `--export-objects`.
pub(crate) const TYPES: &[&str] = &["dicom", "ftp-data", "http", "imf", "smb", "tftp"];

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
        }
    }

    /// Takes the next frame of the capture and writes the objects it completes.
    pub(crate) fn frame(&mut self, fr: &Frame<'_>) {
        self.objects.frame(fr);
        while let Some(object) = self.objects.pop() {
            self.write(&object);
        }
    }

    /// Ends the export: creates the directory if no object did.
    pub(crate) fn finish(&mut self) {
        self.prepare();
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

    fn write(&mut self, object: &HttpObject) {
        if !self.prepare() {
            return;
        }
        let dir = self.dir.clone();
        let exists = |name: &[u8]| dir.join(component(name)).symlink_metadata().is_ok();
        for _ in 0..16 {
            let name = self.names.unique(&object.name, exists);
            if !names::is_safe(&name) {
                return;
            }
            let path = dir.join(component(&name));
            match create(&path, &object.data) {
                Ok(()) => return,
                // Someone made the file meanwhile: take the next name.
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => {
                    eprintln!(
                        "oxishark: cannot write export object \"{}\": {}",
                        path.display(),
                        reason(&error)
                    );
                    return;
                }
            }
        }
    }
}

/// Writes a new file; an existing one (or a link) is an error, never overwritten.
fn create(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(data)
}
