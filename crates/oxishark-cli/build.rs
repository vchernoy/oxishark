//! Sets `OXISHARK_COMMIT`, the commit that `--version` prints, for example `7004405f839a`.
//!
//! - From crates.io: the commit cargo recorded in `.cargo_vcs_info.json` when it was published.
//! - In a git checkout of this repository: `HEAD`, with `-modified` when the sources differ from it.
//! - Anywhere else (a source archive, no git installed): `unknown commit`.
//!
//! The `build.rs` of `oxishark-cli`, `oxiwatch` and `oxishark-mcp` are the same file (each published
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

/// What goes into this program, relative to its crate: not tests, docs or tools, and not the
/// crates of the workspace that it does not use (`oxishark-wasm`, the other program).
fn sources() -> Vec<String> {
    let mut paths = vec!["../../Cargo.toml".to_owned(), "../../Cargo.lock".to_owned()];
    let this = std::env::current_dir().unwrap_or_default();
    let mut crates: Vec<String> = this
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .into_iter()
        .collect();
    let mut next = 0;
    while let Some(name) = crates.get(next) {
        let dir = format!("../{name}");
        // `include_str!` reads the shell completions and the built-in rules.
        for part in [
            "Cargo.toml",
            "build.rs",
            "src",
            "completions",
            "rules/builtin.rules",
        ] {
            let path = format!("{dir}/{part}");
            if Path::new(&path).exists() {
                paths.push(path);
            }
        }
        let manifest = std::fs::read_to_string(format!("{dir}/Cargo.toml")).unwrap_or_default();
        for used in workspace_dependencies(&manifest) {
            if !crates.contains(&used) {
                crates.push(used);
            }
        }
        next += 1;
    }
    paths
}

/// The crates of this workspace that a manifest depends on (`name.workspace = true` or
/// `name = { workspace = true, ... }`), development dependencies left out.
fn workspace_dependencies(manifest: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut inside = false;
    for line in manifest.lines() {
        if line.starts_with('[') {
            inside = line.ends_with("dependencies]") && !line.contains("dev-dependencies");
        }
        let name = line.split(['.', ' ', '=']).next().unwrap_or_default();
        if inside && Path::new(&format!("../{name}/Cargo.toml")).exists() && !name.is_empty() {
            names.push(name.to_owned());
        }
    }
    names
}

fn checkout() -> Option<String> {
    // Not the commit of some other repository that these sources were copied into.
    let prefix = git(&["rev-parse", "--show-prefix"])?;
    if !matches!(
        prefix.as_str(),
        "crates/oxishark-cli/" | "crates/oxiwatch/" | "crates/oxishark-mcp/"
    ) {
        return None;
    }
    let hash = git(&["rev-parse", "HEAD"])?;
    let sources = sources();
    let mut status = vec!["status", "--porcelain", "--untracked-files=no", "--"];
    status.extend(sources.iter().map(String::as_str));
    let modified = !git(&status)?.is_empty();
    // The commit: HEAD, and logs/HEAD, to which commits and checkouts append. Without reflogs
    // (`core.logAllRefUpdates false`), the branch.
    let git_path = |name: &str| git(&["rev-parse", "--git-path", name]);
    for path in ["HEAD", "logs/HEAD"].into_iter().filter_map(git_path) {
        watch(&path);
    }
    if !git_path("logs/HEAD").is_some_and(|path| Path::new(&path).exists()) {
        if let Some(path) = git(&["symbolic-ref", "-q", "HEAD"]).and_then(|name| git_path(&name)) {
            // A packed branch has no file of its own until the next commit makes one: watch the
            // directory it will appear in (cargo looks at everything below a directory).
            let file = Path::new(&path);
            if let Some(found) = file.ancestors().find(|p| p.exists()).and_then(Path::to_str) {
                watch(found);
            }
        }
    }
    // The sources decide `-modified`.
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
