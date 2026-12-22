//! Read-only compatibility for incomplete first LZ4 blocks (#389, #421).
//! Limit this to observed single-block layouts on the read-only CLI path.
use oxishark_core::compress::{self, Compression};
use std::cell::Cell;
use std::io::{self, Read};
use std::rc::Rc;

struct Cut(io::Cursor<Vec<u8>>, bool);

impl Read for Cut {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buf)?;
        if n == 0 && !buf.is_empty() && !self.1 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short LZ4 stored block",
            ));
        }
        Ok(n)
    }
}

/// Inspect at most the first independent 64 KiB stored block. Only the
/// exact descriptor (including header checksum) without block/content
/// checksums can be read as plain bytes. Replay everything else verbatim.
pub(crate) fn reader(
    mut src: Box<dyn Read>,
    legacy: bool,
) -> io::Result<(Compression, Box<dyn Read>)> {
    let mut head = Vec::with_capacity(11);
    src.by_ref().take(4).read_to_end(&mut head)?;
    if compress::detect(&head) == Compression::Lz4 {
        src.by_ref().take(7).read_to_end(&mut head)?;
        if let [4, 34, 77, 24, 0x60, 0x40, 0x82, a, b, c, 0x80] = head.as_slice() {
            let size = u64::from(u32::from_le_bytes([*a, *b, *c, 0]));
            if (1..=65536).contains(&size) {
                let n = src.by_ref().take(size).read_to_end(&mut head)?;
                if (n as u64) < size {
                    let mut bytes = io::Cursor::new(head);
                    bytes.set_position(11);
                    return Ok((Compression::Lz4, Box::new(Cut(bytes, legacy))));
                }
            }
        }
    }
    let src: Box<dyn Read> = Box::new(io::Cursor::new(head).chain(src));
    if !legacy {
        return compress::reader(src);
    }
    let state = Rc::default();
    let (kind, decoded) = compress::reader(Count(src, Rc::clone(&state)))?;
    if kind == Compression::Lz4 {
        return Ok((kind, Box::new(Legacy(decoded, state))));
    }
    Ok((kind, decoded))
}

#[derive(Default, Clone, Copy)]
struct Prefix {
    bytes: [u8; 11],
    read: u64,
}

impl Prefix {
    fn quiet(self) -> bool {
        // Magic already checked by the core reader. Independent blocks,
        // no optional header fields or checksums. Other partial
        // stored blocks must not silently lose their payload.
        let [_, _, _, _, 0x60, _, _, a, b, c, d] = self.bytes else {
            return false;
        };
        let length = u32::from_le_bytes([a, b, c, d]);
        let end = 11 + u64::from(length & 0x7fff_ffff);
        self.read >= 11 && self.read < end + 4 && (length >> 31 == 0 || self.read >= end)
    }
}

struct Count(Box<dyn Read>, Rc<Cell<Prefix>>);

impl Read for Count {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buf)?;
        let mut state = self.1.get();
        if let Ok(at) = usize::try_from(state.read) {
            if let Some(room) = state.bytes.get_mut(at..) {
                for (dst, src) in room.iter_mut().zip(buf.iter().take(n)) {
                    *dst = *src;
                }
            }
        }
        state.read = state.read.saturating_add(n as u64);
        self.1.set(state);
        Ok(n)
    }
}

struct Legacy(Box<dyn Read>, Rc<Cell<Prefix>>);

impl Read for Legacy {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && self.1.get().quiet() => Ok(0),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_only_at_a_known_boundary_or_inside_compressed_data() {
        let mut prefix = Prefix {
            bytes: [4, 34, 77, 24, 0x60, 0x40, 0x82, 10, 0, 0, 0],
            read: 10,
        };
        assert!(!prefix.quiet());
        prefix.read = 17;
        assert!(prefix.quiet());
        prefix.bytes[10] = 0x80;
        assert!(!prefix.quiet());
        prefix.read = 21;
        assert!(prefix.quiet());
        prefix.read = 25;
        assert!(!prefix.quiet());
        prefix.read = 21;
        prefix.bytes[4] = 0x64;
        assert!(!prefix.quiet());
    }

    #[test]
    fn recover_only_unchecked_independent_stored_bytes() -> io::Result<()> {
        let header = [4, 34, 77, 24, 0x60, 0x40, 0x82];
        let valid = [header.as_slice(), &[0, 0, 1, 0x80], b"cut"].concat();
        for legacy in [true, false] {
            let (_, mut src) = reader(Box::new(io::Cursor::new(valid.clone())), legacy)?;
            let mut out = Vec::new();
            let result = src.read_to_end(&mut out);
            assert_eq!(out, b"cut");
            assert_eq!(result.is_ok(), legacy);
        }
        // Valid content and block checksum descriptors, bad descriptor
        // checksum and a stored size greater than the declared maximum.
        for (flags, check, low) in [
            (0x64, 0xa7, 0),
            (0x70, 0xad, 0),
            (0x60, 0, 0),
            (0x60, 0x82, 1),
        ] {
            let bytes = [4, 34, 77, 24, flags, 0x40, check, low, 0, 1, 0x80, 1].to_vec();
            let (_, mut src) = reader(Box::new(io::Cursor::new(bytes)), false)?;
            let mut out = Vec::new();
            assert!(src.read_to_end(&mut out).is_err());
            assert_eq!(out, b"");
        }
        Ok(())
    }
}
