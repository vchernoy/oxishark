//! Field aggregates for io,stat columns.
use crate::{Fields, Frame};

#[derive(Clone, Copy, Debug)]
pub(super) enum Aggregate {
    Count,
    Sum,
    Min,
    Max,
    Avg,
}

impl Aggregate {
    pub(super) fn parse(column: &str) -> Option<(Self, &str, &str)> {
        let (op, rest) = column.split_once('(')?;
        let (field, filter) = rest.split_once(')')?;
        let filter = filter.trim();
        // The CLI checks the compiled filter dependencies as well. Avoid
        // accepting partial names or aliases for the measured field here.
        // IPv4 lengths can also be requested by another filter or by packet output.
        if field != "ip.len"
            && !filter
                .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '.'))
                .any(|part| part == field)
        {
            return None;
        }
        if !crate::table::is_supported_field(field) {
            return None;
        }
        let numeric = matches!(
            field,
            "frame.number"
                | "frame.len"
                | "frame.cap_len"
                | "eth.type"
                | "arp.opcode"
                | "sll.pkttype"
                | "sll.hatype"
                | "sll.halen"
                | "sll.etype"
                | "sll.ltype"
                | "sll.ifindex"
                | "null.family"
                | "null.type"
                | "ppp.address"
                | "ppp.control"
                | "ppp.protocol"
                | "radiotap.version"
                | "radiotap.length"
                | "radiotap.flags"
                | "ip.hdr_len"
                | "ip.id"
                | "ip.flags"
                | "ip.frag_offset"
                | "ip.checksum"
                | "ipv6.version"
                | "ipv6.nxt"
                | "ip.len"
                | "ip.ttl"
                | "ip.proto"
                | "ipv6.plen"
                | "ipv6.hlim"
                | "udp.srcport"
                | "udp.dstport"
                | "udp.length"
        );
        let op = match op {
            "COUNT" => Self::Count,
            "SUM" if numeric => Self::Sum,
            "MIN" if numeric => Self::Min,
            "MAX" if numeric => Self::Max,
            "AVG" if numeric => Self::Avg,
            _ => return None,
        };
        Some((op, field, filter))
    }

    pub(super) fn title(self) -> &'static str {
        match self {
            Self::Count => "COUNT",
            Self::Sum => "SUM",
            Self::Min => "MIN",
            Self::Max => "MAX",
            Self::Avg => "AVG",
        }
    }

    pub(super) fn update(self, cell: &mut [u64; 2], fr: &Frame<'_>, fields: &Fields, name: &str) {
        match name {
            "frame.number" => self.add(cell, fr.number),
            "frame.len" => self.add(cell, u64::from(fr.orig_len)),
            "frame.cap_len" => self.add(cell, fr.data.len() as u64),
            _ => {
                // The filter selects a frame. Every occurrence on that frame contributes.
                for text in crate::table::output_values(fields, name) {
                    if matches!(self, Self::Count) {
                        self.add(cell, 1);
                    } else if let Ok(number) = match text.strip_prefix("0x") {
                        Some(hex) => u64::from_str_radix(hex, 16),
                        None => text.parse(),
                    } {
                        self.add(cell, number);
                    }
                }
            }
        }
    }

    fn add(self, cell: &mut [u64; 2], number: u64) {
        let [value, samples] = cell;
        match self {
            Self::Count => *value += 1,
            Self::Sum | Self::Avg => *value = value.wrapping_add(number),
            Self::Min if *samples == 0 => *value = number,
            Self::Min => *value = (*value).min(number),
            Self::Max => *value = (*value).max(number),
        }
        *samples += 1;
    }

    pub(super) fn value(self, [value, samples]: [u64; 2]) -> u64 {
        if matches!(self, Self::Avg) {
            value.checked_div(samples).unwrap_or_default()
        } else {
            value
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_numbers_require_their_own_filter_operand() {
        assert!(Aggregate::parse("SUM(eth.type)eth.type == 0x0806").is_some());
        assert!(Aggregate::parse("AVG(radiotap.length)radiotap.length").is_some());
        assert!(Aggregate::parse("MAX(sll.ifindex)sll.hatype").is_none());
        assert!(Aggregate::parse("MIN(sll.src.eth)sll.src.eth").is_none());
    }

    #[test]
    fn repeated_decimal_and_hexadecimal_values_contribute_to_numeric_columns() {
        let frame = Frame {
            number: 1,
            ts_sec: 0,
            ts_nsec: 0,
            linktype: 1,
            orig_len: 70,
            data: &[],
        };
        let mut fields = Fields::default();
        fields.0.extend([
            ("ip.id", "0x00ff".to_owned()),
            ("ip.id", "0x0001".to_owned()),
        ]);
        let mut ids = [0, 0];
        Aggregate::Sum.update(&mut ids, &frame, &fields, "ip.id");
        assert_eq!(ids, [256, 2]);
        fields
            .0
            .extend([("ip.len", "56".to_owned()), ("ip.len", "28".to_owned())]);
        for (op, expected) in [
            (Aggregate::Count, 2),
            (Aggregate::Sum, 84),
            (Aggregate::Min, 28),
            (Aggregate::Max, 56),
            (Aggregate::Avg, 42),
        ] {
            let mut cell = [0, 0];
            op.update(&mut cell, &frame, &fields, "ip.len");
            assert_eq!(op.value(cell), expected);
        }
        assert_eq!(
            super::super::column_filter("SUM(ip.len)ip.len == 28"),
            "ip.len == 28"
        );
        assert!(Aggregate::parse("SUM(ip.len)udp && (ip.len > 0)").is_some());
        assert!(Aggregate::parse("SUM(ip.len)udp").is_some());
        assert!(Aggregate::parse("SUM(ip.ttl)ip.ttlx").is_none());
    }
}
