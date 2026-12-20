//! Wireshark-style display filters for oxishark.
//!
//! ```
//! use oxishark_filter::Filter;
//! let f = Filter::parse("tcp.port in {80, 443} and not ip.src == 10.0.0.0/8").unwrap();
//! # let _ = f;
//! ```
//!
//! The crate has no dependencies besides `oxishark-core`. It is organised as:
//! - [`parser`] turns text into an [`Expr`] (types checked while parsing, unknown fields refused),
//! - [`registry`] lists the filterable fields and reads their values from dissected `Fields`,
//! - [`eval`] is the *reference* evaluator: dumb, complete, and the definition of correct.
//!
//! Optimized evaluators (issue #35) must agree with the reference on every filter and frame.

pub mod ast;
pub mod error;
pub mod eval;
pub mod parser;
pub mod regex;
pub mod registry;
pub mod value;

pub use ast::Expr;
pub use error::{ErrorKind, FilterError};

use oxishark_core::Fields;

/// A parsed display filter.
#[derive(Debug, Clone)]
pub struct Filter {
    expr: Expr,
}

impl Filter {
    /// Parses a display filter in Wireshark syntax.
    ///
    /// # Errors
    ///
    /// [`FilterError`] describing the first problem found.
    pub fn parse(src: &str) -> Result<Self, FilterError> {
        parser::parse(src).map(|expr| Self { expr })
    }

    /// The syntax tree.
    #[must_use]
    pub fn expr(&self) -> &Expr {
        &self.expr
    }

    /// Reference evaluation: does the frame with this number and these (fully dissected)
    /// fields pass the filter?
    #[must_use]
    pub fn matches_reference(&self, number: u64, fields: &Fields) -> bool {
        eval::eval(&self.expr, &eval::Frame { number, fields })
    }
}
