//! HTTP objects of the open capture (issue #704): the files `oxishark --export-objects http,<dir>`
//! writes, with the same names and bytes, listed and handed to the page one by one.
//!
//! The page walks every frame in small steps, like a statistics pass: [`Session::objects_begin`],
//! then [`Session::objects_step`] (memory mode) or [`Session::objects_plan`] and
//! [`Session::objects_step_bytes`] (spooled mode) until [`Session::objects_progress`] says it is
//! done. [`Session::objects_list`] then gives the table and [`Session::objects_data`] and
//! [`Session::objects_name`] the bytes of one file. The objects come from the CLI's code
//! ([`oxishark_core::objects`]) and are numbered with its [`names::Names`] as in a new, empty
//! directory, so names and bytes equal the CLI's. The display filter does not apply, as it does
//! not for the CLI.
//!
//! # Memory
//!
//! The bodies stay in Wasm memory until the next pass or [`Session::objects_cancel`]: at most
//! [`MAX_OBJECTS`] of them and [`MAX_BYTES`] in all. Past that the pass still runs (the names of
//! later objects do not depend on it) but keeps no more objects and says the list is cut.

use super::{Session, from_js, js_num};
use crate::push_json_str;
use oxishark_core::dissect::Compat;
use oxishark_core::objects::{HttpObject, HttpObjects, names};
use std::fmt::Write as _;
use wasm_bindgen::prelude::wasm_bindgen;

/// Most objects kept.
pub(super) const MAX_OBJECTS: usize = 20_000;
/// Most body bytes kept, in all.
pub(super) const MAX_BYTES: usize = 256 << 20;

/// One object of the list: as [`HttpObject`], with its final (numbered) file name.
struct Entry {
    frame: u64,
    host: Vec<u8>,
    content_type: Vec<u8>,
    name: Vec<u8>,
    data: Vec<u8>,
}

/// An object pass in progress, or finished.
pub(super) struct Run {
    objects: HttpObjects,
    names: names::Names,
    list: Vec<Entry>,
    bytes: usize,
    /// Objects found but not kept (past [`MAX_OBJECTS`] or [`MAX_BYTES`]).
    cut: u64,
    /// The next frame to read.
    next: usize,
    total: usize,
    error: Option<String>,
}

impl Run {
    fn new(total: usize) -> Self {
        Self {
            objects: HttpObjects::new(Compat::default()),
            names: names::Names::new(),
            list: Vec::new(),
            bytes: 0,
            cut: 0,
            next: 0,
            total,
            error: None,
        }
    }

    fn done(&self) -> bool {
        self.error.is_none() && self.next >= self.total
    }

    /// Takes the objects the last frame finished, naming them as the CLI does in an empty
    /// directory.
    fn take(&mut self) {
        while let Some(HttpObject {
            frame,
            host,
            content_type,
            name,
            data,
        }) = self.objects.pop()
        {
            let name = self.names.unique(&name, |_| false).name;
            // The CLI skips a name that could leave the directory (none does: see `names`).
            if !names::is_safe(&name) {
                continue;
            }
            if self.list.len() >= MAX_OBJECTS || self.bytes + data.len() > MAX_BYTES {
                self.cut += 1;
                continue;
            }
            self.bytes += data.len();
            self.list.push(Entry {
                frame,
                host,
                content_type,
                name,
                data,
            });
        }
    }

    fn result(&self) -> String {
        let mut out = String::from("{\"ok\":true,\"objects\":[");
        for (k, e) in self.list.iter().enumerate() {
            if k > 0 {
                out.push(',');
            }
            let _ = write!(out, "[{},", e.frame);
            push_json_str(&mut out, &String::from_utf8_lossy(&e.host));
            out.push(',');
            push_json_str(&mut out, &String::from_utf8_lossy(&e.content_type));
            let _ = write!(out, ",{},", e.data.len());
            push_json_str(&mut out, &String::from_utf8_lossy(&e.name));
            out.push(']');
        }
        let _ = write!(
            out,
            "],\"bytes\":{},\"cut\":{},\"dropped\":{}}}",
            self.bytes,
            self.cut,
            self.objects.dropped()
        );
        out
    }
}

/// `{"ok":false,"message":".."}`.
fn failure(message: &str) -> String {
    let mut out = String::from("{\"ok\":false,\"message\":");
    push_json_str(&mut out, message);
    out.push('}');
    out
}

impl Session {
    /// Reads frames from `run.next` while they are at hand (`bytes`: spooled mode, a piece of the
    /// stream read from `base`), at most `limit`; returns how many.
    fn advance_objects(&mut self, limit: usize, bytes: Option<(&[u8], u64)>) -> usize {
        let Some(mut run) = self.objects.take() else {
            return 0;
        };
        let mut done = 0;
        while done < limit && run.next < run.total && run.error.is_none() {
            let fr = match bytes {
                None => self.store.frame(run.next),
                Some((b, base)) => self.store.frame_in(run.next, b, base),
            };
            let Some(fr) = fr else {
                break;
            };
            run.objects.frame(&fr);
            run.take();
            run.next += 1;
            done += 1;
        }
        self.objects = Some(run);
        done
    }

    fn entry(&self, index: u32) -> Option<&Entry> {
        self.objects
            .as_ref()
            .filter(|r| r.done())?
            .list
            .get(index as usize)
    }
}

#[wasm_bindgen]
impl Session {
    /// Starts an HTTP object pass over every frame, dropping the one in progress or finished.
    /// Returns `{"ok":true,"total":N}` (frames to read).
    pub fn objects_begin(&mut self) -> String {
        self.objects = None;
        let total = self.store.len();
        self.objects = Some(Box::new(Run::new(total)));
        format!("{{\"ok\":true,\"total\":{total}}}")
    }

    /// Drops the pass and the objects it holds.
    pub fn objects_cancel(&mut self) {
        self.objects = None;
    }

    /// Memory mode: reads the next `budget` frames; returns how many it read.
    pub fn objects_step(&mut self, budget: u32) -> u32 {
        u32::try_from(self.advance_objects(budget as usize, None)).unwrap_or(u32::MAX)
    }

    /// Spooled mode: `[offset, bytes, n]`, the run of the next frames of the pass that fits
    /// `max_bytes` of the spooled stream (one frame at least), at most `max_frames` of them;
    /// `[0, 0, 0]` when none are left. Read the bytes and pass them to
    /// [`Session::objects_step_bytes`].
    #[must_use]
    pub fn objects_plan(&self, max_bytes: u32, max_frames: u32) -> Vec<f64> {
        let Some(run) = self.objects.as_ref().filter(|r| r.error.is_none()) else {
            return vec![0.0, 0.0, 0.0];
        };
        let left = run.total.saturating_sub(run.next);
        self.plan_range(run.next, left.min(max_frames as usize), max_bytes as usize)
            .to_vec()
    }

    /// Spooled mode: reads the frames whose bytes are in `bytes` (read at `base` of the stream,
    /// as planned by [`Session::objects_plan`]); returns how many.
    pub fn objects_step_bytes(&mut self, bytes: &[u8], base: f64) -> u32 {
        let done = self.advance_objects(usize::MAX, Some((bytes, from_js(base))));
        u32::try_from(done).unwrap_or(u32::MAX)
    }

    /// `[read, total, state]` of the pass: state 0 running, 1 done, 2 failed (see
    /// [`Session::objects_error`]), 3 none.
    #[must_use]
    pub fn objects_progress(&self) -> Vec<f64> {
        match self.objects.as_ref() {
            None => vec![0.0, 0.0, 3.0],
            Some(r) => {
                let state = if r.error.is_some() {
                    2.0
                } else if r.next >= r.total {
                    1.0
                } else {
                    0.0
                };
                vec![js_num(r.next as u64), js_num(r.total as u64), state]
            }
        }
    }

    /// Why the pass failed, or an empty text.
    #[must_use]
    pub fn objects_error(&self) -> String {
        self.objects
            .as_ref()
            .and_then(|r| r.error.clone())
            .unwrap_or_default()
    }

    /// The objects of a finished pass as JSON: `{"ok":true,"objects":[[frame, host, content
    /// type, size, file name], ..],"bytes":N,"cut":N,"dropped":N}` in the CLI's order (`cut`:
    /// objects not kept, see the module notes; `dropped`: messages too big or conversations too
    /// many, as the CLI counts them). Names are shown with U+FFFD for bytes that are not UTF-8;
    /// [`Session::objects_name`] gives them as they are.
    #[must_use]
    pub fn objects_list(&self) -> String {
        match self.objects.as_ref() {
            Some(r) if r.done() => r.result(),
            Some(r) => failure(r.error.as_deref().unwrap_or("the pass is not finished")),
            None => failure("no object pass"),
        }
    }

    /// The bytes of object `index` of the list (empty when there is none).
    #[must_use]
    pub fn objects_data(&self, index: u32) -> Vec<u8> {
        self.entry(index)
            .map(|e| e.data.clone())
            .unwrap_or_default()
    }

    /// The file name of object `index` as bytes, as the CLI writes it (empty when there is none).
    #[must_use]
    pub fn objects_name(&self, index: u32) -> Vec<u8> {
        self.entry(index)
            .map(|e| e.name.clone())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture(path: &str) -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
        std::fs::read(path).unwrap_or_default()
    }

    /// The state of the pass (see `objects_progress`).
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn state(s: &Session) -> u8 {
        s.objects_progress()[2] as u8
    }

    /// File names and bytes of the objects.
    type Files = Vec<(Vec<u8>, Vec<u8>)>;

    /// The list and the files, after a pass in memory mode in steps of `budget`.
    fn memory(s: &mut Session, budget: u32) -> (String, Files) {
        assert!(s.objects_begin().starts_with("{\"ok\":true"));
        while state(s) == 0 {
            assert!(s.objects_step(budget) > 0);
        }
        files(s)
    }

    fn files(s: &Session) -> (String, Files) {
        let out = (0..=u32::MAX)
            .map(|i| (s.objects_name(i), s.objects_data(i)))
            .take_while(|(name, _)| !name.is_empty())
            .collect();
        (s.objects_list(), out)
    }

    /// What the core gives, numbered as the CLI numbers names in an empty directory.
    fn cli(bytes: &[u8]) -> Files {
        let session = Session::from_bytes(bytes).unwrap_or_else(|_| unreachable!());
        let mut objects = HttpObjects::new(Compat::default());
        let mut names = names::Names::new();
        let mut out = Vec::new();
        for i in 0..session.store.len() {
            let Some(fr) = session.store.frame(i) else {
                continue;
            };
            objects.frame(&fr);
            while let Some(o) = objects.pop() {
                out.push((names.unique(&o.name, |_| false).name, o.data));
            }
        }
        out
    }

    #[test]
    fn memory_and_spooled_passes_give_the_cli_objects() {
        for path in [
            "../../web/examples/httppipe.pcap",
            "../../web/examples/reassembly.pcap",
            "../../web/examples/small.pcap",
            "../../web/examples/varied.pcap",
            "../oxishark-cli/tests/data/http_objects.pcap",
        ] {
            let bytes = capture(path);
            assert!(bytes.len() > 24, "{path}");
            let want = cli(&bytes);
            let mut whole = Session::from_bytes(&bytes).unwrap_or_else(|_| unreachable!());
            let (list, got) = memory(&mut whole, u32::MAX);
            assert_eq!(got, want, "{path}");
            assert!(list.starts_with("{\"ok\":true"), "{path}: {list}");
            assert_eq!(
                memory(&mut whole, 3),
                (list.clone(), want.clone()),
                "{path} in steps"
            );

            let mut spooled = Session::spooled();
            let mut stream = Vec::new();
            for c in bytes.chunks(4096) {
                assert!(spooled.push(c).is_ok());
                stream.extend(spooled.take_spool());
            }
            assert!(spooled.finish().is_ok());
            stream.extend(spooled.take_spool());
            assert!(spooled.objects_begin().starts_with("{\"ok\":true"));
            while state(&spooled) == 0 {
                let [off, n, frames] = [0, 1, 2].map(|k| spooled.objects_plan(3000, 50)[k]);
                assert!(frames >= 1.0);
                let run = &stream[from_js(off) as usize..(from_js(off) + from_js(n)) as usize];
                assert!(spooled.objects_step_bytes(run, off) >= 1);
            }
            assert_eq!(files(&spooled), (list, want), "{path} spooled");
        }
    }

    #[test]
    fn list_shape_and_lifecycle() {
        let mut s = Session::from_bytes(&capture("../../web/examples/httppipe.pcap"))
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(state(&s), 3);
        assert!(s.objects_list().contains("no object pass"));
        assert!(s.objects_begin().starts_with("{\"ok\":true,\"total\":"));
        assert!(s.objects_list().contains("not finished"));
        assert_eq!(s.objects_data(0), Vec::<u8>::new());
        while state(&s) == 0 {
            s.objects_step(1);
        }
        let list = s.objects_list();
        assert!(list.starts_with("{\"ok\":true,\"objects\":[["), "{list}");
        assert!(list.ends_with(",\"cut\":0,\"dropped\":0}"), "{list}");
        assert_ne!(s.objects_data(0), Vec::<u8>::new());
        assert_eq!(s.objects_data(u32::MAX), Vec::<u8>::new());
        assert_eq!(s.objects_name(u32::MAX), Vec::<u8>::new());
        s.objects_cancel();
        assert_eq!(state(&s), 3);
        assert_eq!(s.objects_data(0), Vec::<u8>::new());
    }

    #[test]
    fn a_capture_without_http_lists_nothing() {
        let mut s = Session::from_bytes(&capture("../../web/examples/arp.pcap"))
            .unwrap_or_else(|_| unreachable!());
        let (list, got) = memory(&mut s, 10);
        assert_eq!(
            list,
            "{\"ok\":true,\"objects\":[],\"bytes\":0,\"cut\":0,\"dropped\":0}"
        );
        assert_eq!(got, Files::new());
    }
}
