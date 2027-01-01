//! Rules and their lists from files.

use super::{Rules, parse};
use std::io::Read as _;
use std::path::{Path, PathBuf};

/// The largest list file that is read.
const MAX_LIST: u64 = 64 * 1024 * 1024;

/// The text of a list file (`set .. from "<path>"`).
fn list(path: &Path) -> Result<String, String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_LIST + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_LIST {
        return Err(format!("the file is larger than {} MiB", MAX_LIST >> 20));
    }
    String::from_utf8(bytes).map_err(|_| "the file is no UTF-8 text".into())
}

/// The rules of every file, in order. The paths of lists are relative to the file that names them.
///
/// # Errors
/// With the path, and the line where there is one: a file that cannot be read, a mistake in it, or
/// a rule whose name an earlier file has already. Without: what [`Rules::check`] finds.
pub fn load(paths: &[PathBuf]) -> Result<Rules, String> {
    checked(read(paths)?)
}

/// The built-in rules ([`Rules::builtin`]), then those of every file, as [`load`]. A rule with the
/// name of a built-in one takes its place, and a note says so.
///
/// # Errors
/// As [`load`].
pub fn load_with_builtin(paths: &[PathBuf]) -> Result<Rules, String> {
    let own = read(paths)?;
    let mut rules = Rules::builtin();
    let mut replaced = Vec::new();
    rules.list.retain(|r| {
        let keep = !own.list.iter().any(|o| o.name() == r.name());
        if !keep {
            let name = r.name();
            replaced.push(format!("rule {name} takes the place of the built-in one"));
        }
        keep
    });
    rules.notes.extend(replaced);
    let kept = &rules.list;
    rules.builtin.retain(|b| kept.iter().any(|r| r.name() == b));
    rules.extend(own)?;
    checked(rules)
}

/// The rules with the remarks of [`Rules::check`].
fn checked(mut rules: Rules) -> Result<Rules, String> {
    let remarks = rules.check()?;
    rules.notes.extend(remarks);
    Ok(rules)
}

fn read(paths: &[PathBuf]) -> Result<Rules, String> {
    let mut rules = Rules::default();
    for path in paths {
        std::fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|text| {
                let dir = path.parent().unwrap_or(Path::new(""));
                let mut files = vec![path.clone()];
                let mut load = |file: &str| {
                    files.push(dir.join(file));
                    list(&dir.join(file))
                };
                let (mut r, remarks) = parse::parse(&text, &mut load).map_err(|e| e.to_string())?;
                let remarks = remarks.iter().map(|e| format!("{}: {e}", path.display()));
                r.notes.extend(remarks);
                if r.is_empty() {
                    r.notes
                        .push(format!("{}: no rules in the file", path.display()));
                }
                r.files = files;
                Ok(r)
            })
            .and_then(|r| {
                rules
                    .extend(r)
                    .map_err(|name| format!("rule {name} is in an earlier rules file already"))
            })
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(rules)
}
