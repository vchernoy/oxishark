//! Plain text dump of the original frame data source.
use std::io::Write as _;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ascii {
    #[default]
    Plain,
    Delimited,
    Hidden,
}

pub(crate) fn packet(out: &mut Vec<u8>, data: &[u8], ascii: Ascii, separator: &str) {
    let significant = usize::BITS - data.len().saturating_sub(1).leading_zeros();
    let width = usize::try_from(significant.div_ceil(4)).unwrap_or(4).max(4);
    for (line, bytes) in data.chunks(16).enumerate() {
        let _ = write!(out, "{:0width$x} ", line * 16);
        for b in bytes {
            let _ = write!(out, " {b:02x}");
        }
        out.resize(out.len() + (16 - bytes.len()) * 3 + 3, b' ');
        if ascii != Ascii::Hidden {
            if ascii == Ascii::Delimited {
                out.push(b'|');
            }
            out.extend(
                bytes
                    .iter()
                    .map(|&b| if matches!(b, b' '..=b'~') { b } else { b'.' }),
            );
            if ascii == Ascii::Delimited {
                out.push(b'|');
            }
        }
        out.push(b'\n');
    }
    out.extend_from_slice(separator.as_bytes());
    out.push(b'\n');
}
