//! Fields that the dissectors emit and that a filter may name by type alone: each one reads the
//! values the dissector recorded under its own name (`tls.handshake.random`, `x509ce.notBefore`).
//!
//! The table is `emitted.txt`, one `name|kind` per line, kept in sorted order. The kinds are the
//! tshark types as `tshark -G fields` reports them: `bytes` (`FT_BYTES`), `str` (`FT_STRING`), `none`
//! (`FT_NONE`: a test can only say that the field is there), `reltime` (`FT_RELATIVE_TIME`), `abstime`
//! (`FT_ABSOLUTE_TIME`: a literal is a date, as for `frame.time`) and `bool` (`FT_BOOLEAN`). `tools/oracle/filter_emitted.py` compares every
//! line with tshark: the type, and the frames that a test of the field selects.

use crate::registry::{FieldDef, Source};
use crate::value::FieldType;
use std::sync::LazyLock;

static TABLE: &str = include_str!("emitted.txt");

static FIELDS: LazyLock<Vec<FieldDef>> = LazyLock::new(|| {
    TABLE
        .lines()
        .filter(|line| !line.is_empty())
        .filter_map(|line| {
            let (name, kind) = line.split_once('|')?;
            let (ty, source) = match kind {
                "bytes" => (FieldType::Bytes, Source::Direct(name)),
                "str" => (FieldType::Str, Source::Direct(name)),
                "abstime" | "reltime" => (FieldType::Time, Source::Direct(name)),
                "bool" => (FieldType::Bool, Source::Direct(name)),
                "none" => (FieldType::Bool, Source::Present(name)),
                // (the test below reads every line)
                _ => return None,
            };
            Some(FieldDef { name, ty, source })
        })
        .collect()
});

/// Whether the field is an absolute time: its literals are dates.
pub(crate) fn is_absolute(name: &str) -> bool {
    TABLE
        .lines()
        .any(|l| l.strip_suffix("|abstime") == Some(name))
}

/// The fields of the table.
pub(crate) fn fields() -> &'static [FieldDef] {
    &FIELDS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_and_read_by_the_dissector() {
        let names: Vec<&str> = TABLE
            .lines()
            .map(|l| l.split('|').next().unwrap())
            .collect();
        assert!(names.windows(2).all(|w| w[0] < w[1]), "sort emitted.txt");
        assert_eq!(
            fields().len(),
            names.len(),
            "a line of emitted.txt is not name|kind"
        );
        for f in fields() {
            assert!(
                crate::registry::FIELDS.iter().all(|g| g.name != f.name),
                "{} is in both tables",
                f.name
            );
            assert!(
                oxishark_core::table::is_supported_field(f.name),
                "{} is not emitted",
                f.name
            );
        }
    }
}
