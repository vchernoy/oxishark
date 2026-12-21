//! Older tshark readers accept a short compressed block as EOF (#389).
//! Limit this to observed single-block layouts on the read-only CLI path.
use std::cell::Cell;
use std::io::{self, Read};
use std::rc::Rc;

#[derive(Default, Clone, Copy)]
pub(crate) struct Prefix {
    bytes: [u8; 11],
    read: u64,
}

impl Prefix {
    fn quiet(self) -> bool {
        // Magic already checked by the core reader. Independent blocks,
        // no optional header fields or checksums. Keep partial stored
        // blocks as errors: the decoder cannot return their prefix (#421).
        let [_, _, _, _, 0x60, _, _, a, b, c, d] = self.bytes else {
            return false;
        };
        let length = u32::from_le_bytes([a, b, c, d]);
        let end = 11 + u64::from(length & 0x7fff_ffff);
        self.read >= 11 && self.read < end + 4 && (length >> 31 == 0 || self.read >= end)
    }
}

pub(crate) struct Count(pub Box<dyn Read>, pub Rc<Cell<Prefix>>);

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

pub(crate) struct Legacy(pub Box<dyn Read>, pub Rc<Cell<Prefix>>);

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
}
