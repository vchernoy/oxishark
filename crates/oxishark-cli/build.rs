//! Sets `OXISHARK_COMMIT`, the commit that `--version` prints, for example `7004405f839a`.
//!
//! - From crates.io: the commit cargo recorded in `.cargo_vcs_info.json` when it was published.
//! - In a git checkout of this repository: `HEAD`, with `-modified` when the sources differ from it.
//! - Anywhere else (a source archive, no git installed): `unknown commit`.
//!
//! `crates/oxishark-cli/build.rs` and `crates/oxiwatch/build.rs` are the same file (each published
//! crate needs its own copy); a test in `crates/oxishark-cli/tests/version.rs` keeps them equal.

use std::path::Path;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let commit = published()
        .or_else(checkout)
        .unwrap_or_else(|| "unknown commit".to_owned());
    println!("cargo:rustc-env=OXISHARK_COMMIT={commit}");
}

/// The first 12 digits of a full commit hash.
fn short(hash: &str) -> Option<&str> {
    let hex = hash.len() >= 40 && hash.bytes().all(|b| b.is_ascii_hexdigit());
    if hex { hash.get(..12) } else { None }
}

fn suffix(modified: bool) -> &'static str {
    if modified { "-modified" } else { "" }
}

/// `{"git": {"sha1": "...", "dirty": true}, ...}`, written by `cargo package`.
fn published() -> Option<String> {
    let info = std::fs::read_to_string(".cargo_vcs_info.json").ok()?;
    let hash = info.split("\"sha1\"").nth(1)?.split('"').nth(1)?;
    let modified = info
        .split("\"dirty\"")
        .nth(1)
        .is_some_and(|rest| rest.trim_start_matches([':', ' ']).starts_with("true"));
    Some(format!("{}{}", short(hash)?, suffix(modified)))
}

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    out.status.success().then(|| text.trim().to_owned())
}

/// What goes into the programs, relative to this crate: not tests, docs or tools.
fn sources() -> Vec<String> {
    let mut paths = vec!["../../Cargo.toml".to_owned(), "../../Cargo.lock".to_owned()];
    for entry in std::fs::read_dir("..").into_iter().flatten().flatten() {
        let krate = entry.file_name();
        for part in ["Cargo.toml", "build.rs", "src"] {
            let path = format!("../{}/{part}", krate.to_string_lossy());
            if Path::new(&path).exists() {
                paths.push(path);
            }
        }
    }
    paths
}

fn checkout() -> Option<String> {
    // Not the commit of some other repository that these sources were copied into.
    let prefix = git(&["rev-parse", "--show-prefix"])?;
    if prefix != "crates/oxishark-cli/" && prefix != "crates/oxiwatch/" {
        return None;
    }
    let hash = git(&["rev-parse", "HEAD"])?;
    let sources = sources();
    let mut status = vec!["status", "--porcelain", "--untracked-files=no", "--"];
    status.extend(sources.iter().map(String::as_str));
    let modified = !git(&status)?.is_empty();
    // Commits and checkouts append to logs/HEAD; the sources decide `-modified`.
    for name in ["HEAD", "logs/HEAD"] {
        if let Some(path) = git(&["rev-parse", "--git-path", name]) {
            watch(&path);
        }
    }
    for source in &sources {
        watch(source);
    }
    Some(format!("{}{}", short(&hash)?, suffix(modified)))
}

/// A watched path that does not exist would make cargo run this script on every build.
fn watch(path: &str) {
    if Path::new(path).exists() {
        println!("cargo:rerun-if-changed={path}");
    }
}
