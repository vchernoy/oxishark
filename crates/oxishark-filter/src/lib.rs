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
//! - [`partial`] answers a filter from a partial view of a frame (issue #94), or says it cannot.
//!
//! Optimized evaluators (issue #35) must agree with the reference on every filter and frame.

pub mod ast;
pub mod error;
pub mod eval;
pub mod parser;
pub mod partial;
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

    /// Evaluates the filter from a partial view of a frame (see [`partial`]): `Some(answer)`,
    /// equal to [`Filter::matches_reference`] on the whole frame, or `None` when the view does
    /// not hold what the filter needs to decide.
    #[must_use]
    pub fn matches_partial(
        &self,
        number: u64,
        fields: &Fields,
        view: &impl partial::View,
    ) -> Option<bool> {
        partial::eval(&self.expr, &eval::Frame { number, fields }, view)
    }

    /// Every dissector field name the filter reads (sorted, no repeats): what a view must hold
    /// for [`Filter::matches_partial`] to decide on fields (protocol tests are asked of the
    /// view by name instead).
    #[must_use]
    pub fn field_names(&self) -> Vec<&'static str> {
        partial::field_names(&self.expr)
    }

    /// Reference evaluation: does the frame with this number and these (fully dissected)
    /// fields pass the filter?
    #[must_use]
    pub fn matches_reference(&self, number: u64, fields: &Fields) -> bool {
        eval::eval(&self.expr, &eval::Frame { number, fields })
    }
}
