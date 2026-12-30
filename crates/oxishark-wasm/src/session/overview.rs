//! Whole-read capture facts, accumulated when the frame index is built or restored. No second
//! packet scan, no sampling, and no per-frame fields allocated for the overview.

use oxishark_core::Frame;
use std::fmt::Write as _;

#[derive(Default)]
pub(super) struct CaptureFacts {
    bytes: u64,
    timed: usize,
    first: Option<(u64, u32)>,
    last: Option<(u64, u32)>,
}

impl CaptureFacts {
    /// Count captured bytes, not packet wire lengths, file headers, or on-disk compressed bytes.
    /// An untimed or legacy record must not make the measured time span start at epoch zero.
    pub(super) fn observe(&mut self, frame: &Frame<'_>, precision: Option<u8>) {
        self.bytes += frame.data.len() as u64;
        if matches!(precision, Some(0..=9)) && frame.ts_nsec < 1_000_000_000 {
            let t = (frame.ts_sec, frame.ts_nsec);
            self.timed += 1;
            self.first = Some(self.first.map_or(t, |previous| previous.min(t)));
            self.last = Some(self.last.map_or(t, |previous| previous.max(t)));
        }
    }

    pub(super) fn push_json(&self, out: &mut String) {
        // Strings for exact integer arithmetic in the browser, including very large timestamps.
        let _ = write!(
            out,
            "{{\"captured_bytes\":\"{}\",\"timed_frames\":{},\"span_ns\":",
            self.bytes, self.timed
        );
        if let Some((first, last)) = self.first.zip(self.last) {
            let ns = |(sec, nano)| u128::from(sec) * 1_000_000_000 + u128::from(nano);
            let _ = write!(out, "\"{}\"", ns(last) - ns(first));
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
