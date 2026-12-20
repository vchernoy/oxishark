//! Field aggregates for the explicit FIELD filter form.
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
    pub(super) fn parse(column: &str) -> Option<(Self, &str)> {
        let (op, rest) = column.split_once('(')?;
        let (field, filter) = rest.split_once(')')?;
        if field != filter.trim() || !crate::table::is_supported_field(field) {
            return None;
        }
        let op = match op {
            "COUNT" => Self::Count,
            "SUM" if field == "frame.len" => Self::Sum,
            "MIN" if field == "frame.len" => Self::Min,
            "MAX" if field == "frame.len" => Self::Max,
            "AVG" if field == "frame.len" => Self::Avg,
            _ => return None,
        };
        Some((op, field))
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
        let len = u64::from(fr.orig_len);
        let [value, samples] = cell;
        match self {
            Self::Count => {
                *value += if name == "frame.number" {
                    1
                } else {
                    fields.get_all(name).count() as u64
                }
            }
            Self::Sum | Self::Avg => *value += len,
            Self::Min if *samples == 0 => *value = len,
            Self::Min => *value = (*value).min(len),
            Self::Max => *value = (*value).max(len),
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
