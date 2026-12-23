//! `oxishark --version` names the commit the program was built from (`build.rs`).

#![allow(clippy::unwrap_used)]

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
fn both_build_scripts_are_the_same() {
    let read = |path| std::fs::read_to_string(path).ok();
    // Absent when the crate is tested outside the workspace.
    if let Some(other) = read("../oxiwatch/build.rs") {
        assert_eq!(read("build.rs"), Some(other));
    }
}
