//! `oxishark --version` names the commit the program was built from (`build.rs`).

#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn version_names_the_commit() {
    for flag in ["-v", "--version"] {
        let out = Command::new(env!("CARGO_BIN_EXE_oxishark"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flag}");
        let text = String::from_utf8(out.stdout).unwrap();
        let commit = text
            .strip_prefix(concat!("oxishark ", env!("CARGO_PKG_VERSION"), " ("))
            .and_then(|rest| rest.strip_suffix(")\n"))
            .unwrap_or_default();
        let hash = commit.strip_suffix("-modified").unwrap_or(commit);
        let hex = hash.len() == 12 && hash.bytes().all(|b| b.is_ascii_hexdigit());
        assert!(hex || commit == "unknown commit", "{text:?}");
    }
}

#[test]
fn the_build_scripts_are_the_same() {
    let read = |path| std::fs::read_to_string(path).ok();
    // Absent when the crate is tested outside the workspace.
    for path in ["../oxiwatch/build.rs", "../oxishark-mcp/build.rs"] {
        if let Some(other) = read(path) {
            assert_eq!(read("build.rs"), Some(other), "{path}");
        }
    }
}

/// A small checkout with the shape of this repository: the build script, a program that prints the
/// commit, a crate it uses and one it does not.
struct Checkout(PathBuf);

impl Checkout {
    /// `None` without git.
    fn new(name: &str) -> Option<Self> {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = std::fs::remove_dir_all(&dir);
        let repo = Self(dir);
        repo.write(
            "Cargo.toml",
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\n\
             [workspace.dependencies]\noxishark-core = { path = \"crates/oxishark-core\" }\n",
        );
        for (krate, dependencies) in [
            ("oxishark-cli", "oxishark-core.workspace = true"),
            ("oxishark-core", ""),
            ("oxishark-wasm", ""),
        ] {
            let manifest = format!(
                "[package]\nname = \"{krate}\"\nedition = \"2024\"\n[dependencies]\n{dependencies}\n"
            );
            repo.write(&format!("crates/{krate}/Cargo.toml"), &manifest);
            repo.write(&format!("crates/{krate}/src/lib.rs"), "");
        }
        repo.write("crates/oxishark-cli/completions/a.bash", "");
        repo.add_program("oxishark-cli");
        repo.write(".gitignore", "target\n");
        Command::new("git").arg("--version").output().ok()?;
        repo.git(&["init", "-q"]);
        Some(repo)
    }

    fn add_program(&self, name: &str) {
        self.write(
            &format!("crates/{name}/src/main.rs"),
            "fn main() { print!(\"{}\", env!(\"OXISHARK_COMMIT\")); }",
        );
        let script = include_str!("../build.rs");
        self.write(&format!("crates/{name}/build.rs"), script);
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.0.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn run(&self, program: &str, args: &[&str]) -> String {
        let out = Command::new(program)
            .args(args)
            .current_dir(&self.0)
            .env("CARGO_TARGET_DIR", self.0.join("target"))
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{program} {args:?}: {err}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn git(&self, args: &[&str]) -> String {
        let mut all = vec!["-c", "user.name=t", "-c", "user.email=t@example.com"];
        all.extend(["-c", "commit.gpgsign=false"]);
        all.extend(args);
        self.run("git", &all)
    }

    fn commit(&self) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", "x"]);
    }

    /// The commit the program prints after `cargo build`, and the one `HEAD` names.
    fn printed_and_head(&self) -> (String, String) {
        let printed = self.run(
            env!("CARGO"),
            &["run", "-q", "--offline", "-p", "oxishark-cli"],
        );
        let head = self.git(&["rev-parse", "HEAD"]);
        (printed, head.get(..12).unwrap().to_owned())
    }
}

/// All three programs recognize checkout builds. A copy in another crate still falls back.
#[test]
fn checkout_prefixes_identify_the_programs() {
    let Some(repo) = Checkout::new("version-prefixes") else {
        return;
    };
    for name in ["oxiwatch", "oxishark-mcp", "other"] {
        repo.write(
            &format!("crates/{name}/Cargo.toml"),
            &format!("[package]\nname = \"{name}\"\nedition = \"2024\"\n"),
        );
        repo.add_program(name);
    }
    repo.run(env!("CARGO"), &["generate-lockfile", "--offline"]);
    repo.commit();
    let (printed, head) = repo.printed_and_head();
    assert_eq!(printed, head);
    let version = |name: &str| repo.run(env!("CARGO"), &["run", "-q", "--offline", "-p", name]);
    assert_eq!(version("oxiwatch"), head);
    assert_eq!(version("oxishark-mcp"), head);
    assert_eq!(version("other"), "unknown commit");
}

/// Only what goes into the program makes it `-modified` (#808).
#[test]
fn only_the_sources_of_the_program_count_as_modified() {
    let Some(repo) = Checkout::new("version-sources") else {
        return;
    };
    repo.run(env!("CARGO"), &["generate-lockfile", "--offline"]);
    repo.commit();
    let (printed, head) = repo.printed_and_head();
    assert_eq!(printed, head);
    repo.write("crates/oxishark-wasm/src/lib.rs", "// changed");
    assert_eq!(repo.printed_and_head().0, head);
    for source in [
        "oxishark-core/src/lib.rs",
        "oxishark-cli/completions/a.bash",
    ] {
        let path = format!("crates/{source}");
        repo.write(&path, "// changed");
        assert_eq!(
            repo.printed_and_head().0,
            format!("{head}-modified"),
            "{source}"
        );
        repo.git(&["checkout", "-q", "--", &path]);
        assert_eq!(repo.printed_and_head().0, head, "{source}");
    }
}

/// The commit follows the branch in a checkout without reflogs, packed branches included (#808).
#[test]
fn the_commit_is_current_without_reflogs() {
    let Some(repo) = Checkout::new("version-reflogs") else {
        return;
    };
    repo.git(&["config", "core.logAllRefUpdates", "false"]);
    repo.git(&["checkout", "-q", "-b", "some/branch"]);
    repo.run(env!("CARGO"), &["generate-lockfile", "--offline"]);
    repo.commit();
    assert!(!repo.0.join(".git/logs").exists());
    let check = |stage: &str| {
        let (printed, head) = repo.printed_and_head();
        assert_eq!(printed, head, "{stage}");
    };
    check("first build");
    repo.commit();
    check("a commit");
    repo.git(&["pack-refs", "--all"]);
    check("packed");
    repo.commit();
    check("a commit on a packed branch");
    repo.git(&["checkout", "-q", "--detach", "HEAD~1"]);
    check("detached");
    repo.commit();
    check("a commit on a detached HEAD");
}
