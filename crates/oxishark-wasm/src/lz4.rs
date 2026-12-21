//! The CLI frame reader uses `read_exact` internally. Do not interrupt it
//! mid-header or mid-block when a browser slice ends.
use oxishark_core::compress::Lz4;
use std::io::{self, Read};
use wasm_bindgen::prelude::wasm_bindgen;

#[derive(Default)]
struct Input {
    bytes: Vec<u8>,
    pos: usize,
    ready: usize,
    flags: Option<u8>,
    last: bool,
}

impl Input {
    // Only frame the input here. The CLI decoder performs all validation,
    // checksum verification and decompression, including linked blocks.
    fn prepare(&mut self) -> io::Result<()> {
        let rest = self.bytes.get(self.pos..).unwrap_or_default();
        let (length, flags) = if let Some(flags) = self.flags {
            let Some(header) = rest.first_chunk::<4>() else {
                return Ok(());
            };
            let size = u32::from_le_bytes(*header);
            let n = (size & 0x7fff_ffff) as usize;
            if n > 4 * 1024 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid lz4 block size",
                ));
            }
            if size == 0 {
                (4 + usize::from(flags & 4 != 0) * 4, None)
            } else {
                (4 + n + usize::from(flags & 16 != 0) * 4, Some(flags))
            }
        } else {
            let Some(&flags) = rest.get(4) else {
                return Ok(());
            };
            (
                7 + usize::from(flags & 8 != 0) * 8 + usize::from(flags & 1 != 0) * 4,
                Some(flags),
            )
        };
        if rest.len() >= length {
            self.ready = self.pos + length;
            self.flags = flags;
        }
        Ok(())
    }
}

impl Read for Input {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.ready == self.pos {
            self.prepare()?;
            if self.ready == self.pos {
                return if !self.last {
                    Err(io::ErrorKind::WouldBlock.into())
                } else if self.pos < self.bytes.len() || self.flags.is_some() {
                    Err(io::ErrorKind::UnexpectedEof.into())
                } else {
                    Ok(0)
                };
            }
        }
        let n = self
            .bytes
            .get(self.pos..self.ready)
            .unwrap_or_default()
            .read(out)?;
        self.pos += n;
        Ok(n)
    }
}

/// Streaming LZ4 frame decompressor. Drain after each input slice.
#[wasm_bindgen]
pub struct Lz4Stream(Lz4<Input>);

impl Default for Lz4Stream {
    fn default() -> Self {
        Self(Lz4::from_reader(Input::default()))
    }
}

#[wasm_bindgen]
impl Lz4Stream {
    /// Start an archive identified by its LZ4 signature.
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Supply the next slice after draining the previous one.
    ///
    /// # Errors
    /// More input after the final slice or before draining a complete block.
    pub fn feed(&mut self, bytes: &[u8], last: bool) -> Result<(), String> {
        let input = self.0.source_mut();
        if input.last || input.ready != input.pos {
            return Err("unexpected lz4 input".into());
        }
        input.bytes.drain(..input.pos);
        input.pos = 0;
        input.ready = 0;
        input.bytes.extend_from_slice(bytes);
        input.last = last;
        Ok(())
    }

    /// Return up to 128 KiB, or an empty vector when the slice is drained.
    ///
    /// # Errors
    /// Invalid, corrupt or incomplete input.
    pub fn drain(&mut self) -> Result<Vec<u8>, String> {
        let mut bytes = vec![0; 128 * 1024];
        match self.0.read(&mut bytes) {
            Ok(n) => bytes.truncate(n),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => bytes.clear(),
            Err(e) => return Err(format!("cannot read lz4 capture: {e}")),
        }
        Ok(bytes)
    }
}
