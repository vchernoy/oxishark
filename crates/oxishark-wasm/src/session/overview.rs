//! Presentation of the shared whole-read capture facts.

use oxishark_core::{Frame, overview::CaptureFacts as Facts};
use std::fmt::Write as _;

#[derive(Default)]
pub(super) struct CaptureFacts(Facts);

impl CaptureFacts {
    pub(super) fn observe(&mut self, frame: &Frame<'_>, precision: Option<u8>) {
        self.0.observe(frame, precision.map(u32::from));
    }

    pub(super) fn push_json(&self, out: &mut String) {
        // Strings preserve exact integer values in JavaScript, even at very large epochs.
        let _ = write!(
            out,
            "{{\"captured_bytes\":\"{}\",\"timed_frames\":{},\"span_ns\":",
            self.0.bytes(),
            self.0.timed_frames()
        );
        if let Some(span) = self.0.span_ns() {
            let _ = write!(out, "\"{span}\"");
        } else {
            out.push_str("null");
        }
        out.push('}');
    }
}

#[cfg(test)]
mod tests {
    use super::super::Session;

    #[test]
    fn overview_of_open_and_restored_capture() {
        let input = include_bytes!("../../../../web/examples/nxdomain.pcap");
        let session = Session::from_bytes(input).unwrap();
        let facts = "\"overview\":{\"captured_bytes\":\"1662\",\"timed_frames\":16,\"span_ns\":\"7117000000\"}";
        assert!(session.info().contains(facts));

        let mut spooled = Session::spooled();
        spooled.push(input).unwrap();
        spooled.finish().unwrap();
        let data = spooled.take_spool();
        assert!(spooled.info().contains(facts));
        let mut restored = Session::spooled();
        for chunk in data.chunks(7) {
            restored.restore(chunk).unwrap();
        }
        restored.finish_restore(None).unwrap();
        assert!(restored.info().contains(facts));
    }

    #[test]
    fn legacy_and_untimed_frames_do_not_create_a_zero_epoch_duration() {
        use super::super::spool::{EXTRA_PRECISION, NO_TIME, SPOOL_HDR};
        let mut restored = Session::spooled();
        let mut header = [0u8; SPOOL_HDR];
        restored.restore(&header).unwrap();
        header[20..].copy_from_slice(&EXTRA_PRECISION.to_le_bytes());
        restored.restore(&header).unwrap();
        restored.restore(&[NO_TIME]).unwrap();
        restored.finish_restore(None).unwrap();
        assert!(
            restored
                .info()
                .contains("\"captured_bytes\":\"0\",\"timed_frames\":0,\"span_ns\":null")
        );
    }

    #[test]
    fn out_of_order_timestamps_do_not_change_the_span() {
        let mut input = super::super::tests::capture();
        // Two 42-byte frames in a little-endian microsecond PCAP. Only their record timestamps
        // and original lengths change: captured lengths must remain 42 bytes each.
        input[24..28].copy_from_slice(&10_u32.to_le_bytes());
        input[36..40].copy_from_slice(&100_u32.to_le_bytes());
        input[82..86].copy_from_slice(&7_u32.to_le_bytes());
        let session = Session::from_bytes(&input).unwrap();
        assert!(
            session.info().contains(
                "\"captured_bytes\":\"84\",\"timed_frames\":2,\"span_ns\":\"3000000000\""
            )
        );
    }
}
