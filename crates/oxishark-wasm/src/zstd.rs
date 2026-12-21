//! Feed a local Blob to the same bounded decoder as the CLI.
use oxishark_core::compress::Zstd;
use std::io::{self, Read};
use wasm_bindgen::prelude::wasm_bindgen;

#[derive(Default)]
struct Input {
    chunk: io::Cursor<Vec<u8>>,
    last: bool,
}

impl Read for Input {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self.chunk.read(out)? {
            0 if !self.last && !out.is_empty() => Err(io::ErrorKind::WouldBlock.into()),
            n => Ok(n),
        }
    }
}

/// Streaming Zstandard decompressor. Drain after each input slice.
#[wasm_bindgen]
pub struct ZstdStream(Zstd<Input>);

#[wasm_bindgen]
impl ZstdStream {
    /// Start a fresh archive.
    ///
    /// # Errors
    /// The decoder could not be allocated.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<Self, String> {
        Zstd::from_reader(Input::default())
            .map(Self)
            .map_err(|e| e.to_string())
    }

    /// Supply a compressed chunk. Mark only the final chunk as last.
    ///
    /// # Errors
    /// More input after EOF or before the previous chunk was consumed.
    pub fn feed(&mut self, bytes: Vec<u8>, last: bool) -> Result<(), String> {
        let src = self.0.source_mut();
        if src.last || src.chunk.position() < src.chunk.get_ref().len() as u64 {
            return Err("unexpected zstd input".into());
        }
        src.chunk = io::Cursor::new(bytes);
        src.last = last;
        Ok(())
    }

    /// Return up to one block. Empty means to supply more input, or
    /// successful completion if the last slice has already been supplied.
    ///
    /// # Errors
    /// Invalid, corrupt or incomplete compressed input.
    pub fn drain(&mut self) -> Result<Vec<u8>, String> {
        let mut output = vec![0; 128 * 1024];
        match self.0.read(&mut output) {
            Ok(n) => output.truncate(n),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => output.clear(),
            Err(e) => return Err(e.to_string()),
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::ZstdStream;

    #[test]
    fn one_byte_chunks_and_final_eof() -> Result<(), String> {
        let compressed = include_bytes!("../../oxishark-core/tests/data/edge_seed100.pcap.zst");
        let expected = include_bytes!("../../../corpus/synthetic/edge_seed100.pcap");
        let mut decoder = ZstdStream::new()?;
        let mut output = Vec::new();
        for byte in compressed {
            decoder.feed(vec![*byte], false)?;
            loop {
                let bytes = decoder.drain()?;
                if bytes.is_empty() {
                    break;
                }
                output.extend(bytes);
            }
        }
        decoder.feed(Vec::new(), true)?;
        assert_eq!(decoder.drain()?, Vec::<u8>::new());
        assert_eq!(output, expected);
        assert!(decoder.feed(Vec::new(), true).is_err());
        Ok(())
    }

    #[test]
    fn partial_header_does_not_end_a_stream() -> Result<(), String> {
        let mut decoder = ZstdStream::new()?;
        decoder.feed(vec![0x28, 0xb5, 0x2f, 0xfd], false)?;
        assert!(decoder.feed(vec![0], true).is_err());
        assert_eq!(decoder.drain()?, Vec::<u8>::new());
        decoder.feed(Vec::new(), true)?;
        assert!(decoder.drain().is_err());
        Ok(())
    }
}
