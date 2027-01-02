//! The times of a statistic's table, as `-t` asks for them.

/// Writes a time, given in nanoseconds since 1970, with so many digits after the second.
pub type WriteTime<'a> = &'a dyn Fn(i128, u32) -> String;

/// How a table shows its times.
#[derive(Clone, Copy, Default)]
pub enum Times<'a> {
    /// Seconds since the first frame of the capture.
    #[default]
    Relative,
    /// Seconds since 1970. (`io,stat` has no such table.)
    Epoch,
    /// The time of day of the zone.
    Local(WriteTime<'a>),
    /// The time of day of UTC.
    Utc(WriteTime<'a>),
    /// The date and the time of day of the zone.
    LocalDate(WriteTime<'a>),
    /// The date and the time of day of UTC.
    UtcDate(WriteTime<'a>),
}

impl<'a> Times<'a> {
    /// What writes a time that is no number of seconds.
    pub(crate) fn write(self) -> Option<WriteTime<'a>> {
        match self {
            Self::Relative | Self::Epoch => None,
            Self::Local(text) | Self::Utc(text) | Self::LocalDate(text) | Self::UtcDate(text) => {
                Some(text)
            }
        }
    }

    pub(crate) fn is_date(self) -> bool {
        matches!(self, Self::LocalDate(_) | Self::UtcDate(_))
    }

    pub(crate) fn is_utc(self) -> bool {
        matches!(self, Self::Utc(_) | Self::UtcDate(_))
    }
}

impl std::fmt::Debug for Times<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Relative => "Relative",
            Self::Epoch => "Epoch",
            Self::Local(_) => "Local",
            Self::Utc(_) => "Utc",
            Self::LocalDate(_) => "LocalDate",
            Self::UtcDate(_) => "UtcDate",
        })
    }
}
