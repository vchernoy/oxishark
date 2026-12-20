//! Errors from parsing a filter.

use std::fmt;

/// What went wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Not a valid expression.
    Syntax,
    /// A name that is neither a field nor a protocol (or one oxishark does not dissect yet).
    UnknownField,
    /// A literal or operator that does not fit the field's type.
    Type,
    /// Valid Wireshark syntax that is not implemented yet.
    Unsupported,
}

/// A parse error with the byte offset in the expression where it was noticed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterError {
    /// Category.
    pub kind: ErrorKind,
    /// Byte offset into the expression.
    pub offset: usize,
    /// Human-readable text.
    pub message: String,
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for FilterError {}
