//! Field presence for the optional local review before saving a capture.

use super::{Compat, FieldPlan, Fields, Session};
use wasm_bindgen::prelude::wasm_bindgen;

#[wasm_bindgen]
impl Session {
    /// Review one zero-based frame. In spooled mode pass the bytes from `locate`.
    /// Bits 0–3 indicate HTTP host, request URI, DNS question and answer owner.
    /// Bit 4 marks a truncated frame. Bits 5–8 indicate HTTP referer, cookie,
    /// set-cookie and authorization. An unavailable frame returns no mask.
    #[must_use]
    pub fn share_indicators(&self, index: u32, bytes: &[u8]) -> Option<u32> {
        let frame = self.store.selected(index as usize, bytes)?;
        // Deliberately ignore annotations and reassembly. A selected frame must
        // never inherit a finding from another frame outside the selection.
        let mut fields = Fields::default();
        let plan = FieldPlan::all_but_unread([]);
        plan.extract(&frame, Compat::default(), &mut fields, false);
        let mut mask = 0;
        let names = [
            ("http.host", 1),
            ("http.request.uri", 2),
            ("dns.qry.name", 4),
            ("dns.resp.name", 8),
            ("http.referer", 32),
            ("http.cookie", 64),
            ("http.set_cookie", 128),
            ("http.authorization", 256),
        ];
        for (name, bit) in names {
            if fields.get(name).is_some() {
                mask |= bit;
            }
        }
        if frame.data.len() < frame.orig_len as usize {
            mask |= 16;
        }
        Some(mask)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_presence_in_the_selected_frame_crosses_the_boundary() {
        let bytes = include_bytes!("../../../../web/examples/small.pcap");
        let session = Session::new(bytes).unwrap();
        assert_eq!(session.share_indicators(0, &[]), Some(0));
        assert_eq!(session.share_indicators(3, &[]), Some(3));
        assert_eq!(session.share_indicators(4, &[]), Some(0));
        assert_eq!(session.share_indicators(5, &[]), None);

        // First record of this little-endian classic PCAP has 54 captured bytes.
        let mut cut = bytes.to_vec();
        cut[36..40].copy_from_slice(&60_u32.to_le_bytes());
        let partial = Session::new(&cut).unwrap();
        assert_eq!(partial.share_indicators(0, &[]), Some(16));

        let mut spooled = Session::spooled();
        spooled.push(bytes).unwrap();
        let mut spool = spooled.take_spool();
        spooled.finish().unwrap();
        spool.extend(spooled.take_spool());
        let span = spooled.locate(&[3]);
        let start = super::super::from_js(span[0]) as usize;
        let len = super::super::from_js(span[1]) as usize;
        let data = &spool[start..start + len];
        assert_eq!(spooled.share_indicators(3, data), Some(3));
        assert_eq!(spooled.share_indicators(3, &[]), None);

        let dns = include_bytes!("../../../../docs/samples/dns_basic.pcap");
        let session = Session::new(dns).unwrap();
        assert_eq!(session.share_indicators(0, &[]), Some(4));
        assert_eq!(session.share_indicators(1, &[]), Some(0));
        assert_eq!(session.share_indicators(2, &[]), Some(4));
    }

    #[test]
    fn referers_and_cookies_have_their_own_bits() {
        let head = b"HTTP/1.1 200 OK\r\n";
        for (header, bits) in [
            ("Referer: http://a.example/b", 32),
            ("Cookie: id=1", 64),
            ("Set-Cookie: id=1", 128),
            ("Authorization: Bearer tok", 256),
            ("User-Agent: x", 0),
        ] {
            let payload = [head, header.as_bytes(), b"\r\n\r\n"].concat();
            let mut frame = vec![0; 12];
            frame.extend([
                8,
                0,
                0x45,
                0,
                0,
                40 + payload.len() as u8,
                0,
                1,
                0,
                0,
                64,
                6,
            ]);
            frame.extend([0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0, 80, 0x9c, 0x40]);
            frame.extend([0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 1, 0, 0, 0, 0, 0]);
            frame.extend(payload);
            let len = (frame.len() as u32).to_le_bytes();
            let mut capture = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            capture.extend([0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            capture.extend(len.iter().chain(&len));
            capture.extend(frame);
            let session = Session::new(&capture).unwrap();
            assert_eq!(session.share_indicators(0, &[]), Some(bits), "{header}");
        }
    }
}
