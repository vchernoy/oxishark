//! Log-only imports have no capture, packet filters or packet index.

use crate::push_json_str;
use std::fmt::Write as _;
use wasm_bindgen::prelude::wasm_bindgen;

/// Validate a complete selection with the `oxiwatch` reader. Return source coordinates
/// and the original schema as JSON. Keep the original TSV in the worker for paging,
/// including extension columns that are absent from the canonical rule projection.
///
/// # Errors
/// Reject invalid file boundaries and any selection rejected by the shared reader.
#[wasm_bindgen]
pub fn inspect_logs(bytes: &[u8], sizes: &[u32]) -> Result<String, String> {
    if !(1..=16).contains(&sizes.len()) {
        return Err("select 1 to 16 logs".into());
    }
    let mut rest = bytes;
    let mut files = Vec::new();
    for &size in sizes {
        let (file, tail) = rest
            .split_at_checked(size as usize)
            .ok_or("incomplete log selection")?;
        files.push(file);
        rest = tail;
    }
    if !rest.is_empty() {
        return Err("extra bytes after log selection".into());
    }

    let logs = oxiwatch::read::inspect_selection(&files)?;
    let mut out = String::from("[");
    for (i, log) in logs.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        let standard = log.spec.map_or(&[][..], |spec| spec.fields);
        out.push_str("{\"path\":");
        push_json_str(&mut out, log.path);
        let _ = write!(out, ",\"closed\":{},\"columns\":[", log.closed);
        for (j, (name, kind)) in log.columns.iter().enumerate() {
            if j != 0 {
                out.push(',');
            }
            let known = standard.iter().any(|(field, _)| *field == name);
            out.push('[');
            push_json_str(&mut out, name);
            out.push(',');
            push_json_str(&mut out, kind);
            let _ = write!(out, ",{known}]");
        }
        out.push_str("],\"flavor\":");
        push_json_str(
            &mut out,
            if log.spec.is_some() {
                "known"
            } else {
                "generic"
            },
        );
        out.push_str(",\"missing\":[");
        let mut comma = "";
        for &(field, _) in standard {
            if !log.columns.iter().any(|(name, _)| name == field) {
                out.push_str(comma);
                push_json_str(&mut out, field);
                comma = ",";
            }
        }
        out.push_str("],\"lines\":[");
        for (j, line) in log.lines.iter().enumerate() {
            if j != 0 {
                out.push(',');
            }
            let _ = write!(out, "{line}");
        }
        out.push_str("]}");
    }
    out.push(']');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DNS: &[u8] = b"#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n\
                         #unset_field\t-\n#path\tdns\n#fields\tcustom\tts\n\
                         #types\tstring\ttime\nexample.org\t1.5\n#close\tnow\n";

    #[test]
    fn metadata_only_and_atomic_rejection() {
        let size = DNS.len() as u32;
        let json = inspect_logs(DNS, &[size]).unwrap();
        assert!(json.contains(r#""path":"dns","closed":true"#));
        assert!(json.contains(r#"["custom","string",false],["ts","time",true]"#));
        assert!(json.contains(r#""lines":[8]"#));
        assert!(json.contains(r#""uid""#));
        assert!(!json.contains("example.org"));
        assert!(inspect_logs(DNS, &[size + 1]).is_err());
        assert!(inspect_logs(DNS, &[size - 1]).is_err());
        assert!(inspect_logs(DNS, &[size, 0]).is_err());
        assert!(inspect_logs(&[DNS, DNS].concat(), &[size, size]).is_err());
    }
}
