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
//! - [`compiled`](Filter::matches) is the optimized evaluator (issue #35), lowered once from the tree,
//! - [`partial`] answers a filter from a partial view of a frame (issue #94), or says it cannot.
//!
//! Optimized evaluators (issue #35) must agree with the reference on every filter and frame.

pub mod ast;
pub mod closures;
mod compiled;
pub mod error;
pub mod eval;
pub mod parser;
pub mod partial;
pub mod problems;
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
    node: compiled::Node,
    fast: std::sync::Arc<closures::Closure>,
}

impl Filter {
    /// Parses a display filter in Wireshark syntax.
    ///
    /// # Errors
    ///
    /// [`FilterError`] describing the first problem found.
    pub fn parse(src: &str) -> Result<Self, FilterError> {
        Self::parse_as(src, oxishark_core::Compat::default())
    }

    /// Parses with the same release profile as the packet dissector.
    ///
    /// # Errors
    ///
    /// Returns the first syntax or type error as in [`Self::parse`].
    pub fn parse_as(src: &str, compat: oxishark_core::Compat) -> Result<Self, FilterError> {
        parser::parse_as(src, compat, registry::CaptureFields::None).map(Self::compile)
    }

    /// Parses a filter with [`registry::CAPTURE_TIMES`] enabled. The caller must
    /// supply these values before evaluation and update displayed history only
    /// when the filter accepts a frame.
    ///
    /// # Errors
    ///
    /// Returns the first syntax or type error as in [`Self::parse`].
    pub fn parse_with_times(src: &str, compat: oxishark_core::Compat) -> Result<Self, FilterError> {
        parser::parse_as(src, compat, registry::CaptureFields::Times).map(Self::compile)
    }

    /// Parses a statistics filter with packet options and no displayed time history.
    /// Call [`oxishark_core::capture::RecordInfo::add_packet_fields`] before evaluation.
    ///
    /// # Errors
    ///
    /// Returns the first syntax or type error as in [`Self::parse`].
    pub fn parse_with_options(
        src: &str,
        compat: oxishark_core::Compat,
    ) -> Result<Self, FilterError> {
        parser::parse_as(src, compat, registry::CaptureFields::Options).map(Self::compile)
    }

    /// Like [`Self::parse_with_times`], also accepting pcapng packet options.
    /// Call [`oxishark_core::capture::RecordInfo::add_packet_fields`] before evaluation.
    ///
    /// # Errors
    ///
    /// Returns the first syntax or type error as in [`Self::parse`].
    pub fn parse_with_record(
        src: &str,
        compat: oxishark_core::Compat,
    ) -> Result<Self, FilterError> {
        parser::parse_as(src, compat, registry::CaptureFields::Record).map(Self::compile)
    }

    fn compile(expr: Expr) -> Self {
        let node = compiled::Node::lower(&expr);
        Self {
            fast: std::sync::Arc::new(closures::Closure::new(&node)),
            node,
            expr,
        }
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
        // Large alert selectors are standalone frame sets. The frame number is always
        // known, so a summary scan can use the same index as a full dissection.
        match &self.node {
            compiled::Node::Leaf(compiled::Leaf::InUint(d, set)) if d.name == "frame.number" => {
                Some(set.contains(number))
            }
            _ => partial::eval(&self.expr, &eval::Frame { number, fields }, view),
        }
    }

    /// Whether a test explicitly names this field, including frame.number.
    /// Unlike [`Self::field_names`], this does not expand aliases.
    #[must_use]
    pub fn references_field(&self, name: &str) -> bool {
        partial::references(&self.expr, name)
    }

    /// Every dissector field name the filter reads (sorted, no repeats): what a view must hold
    /// for [`Filter::matches_partial`] to decide on fields (protocol tests are asked of the
    /// view by name instead).
    #[must_use]
    pub fn field_names(&self) -> Vec<&'static str> {
        partial::field_names(&self.expr)
    }

    /// What a frame must be dissected with for this filter to be decided on it: the field names
    /// and protocols it reads, and whether the conversation table matters (lazy dissection,
    /// issue #35).
    #[must_use]
    pub fn needs(&self) -> partial::Needs {
        partial::needs(&self.expr)
    }

    /// Reference evaluation: does the frame with this number and these (fully dissected)
    /// fields pass the filter?
    #[must_use]
    pub fn matches_reference(&self, number: u64, fields: &Fields) -> bool {
        eval::eval(&self.expr, &eval::Frame { number, fields })
    }

    /// Optimized evaluation: the answer of [`Filter::matches_reference`] for every filter and
    /// frame (held by `tests/differential.rs` and the fuzz target), without allocating and with
    /// the cheapest tests of every `and` / `or` first. Runs the closure back end, which the
    /// benchmark in `docs/benchmarks.md` found slightly faster than the `enum` one.
    #[must_use]
    pub fn matches(&self, number: u64, fields: &Fields) -> bool {
        self.fast.matches(number, fields)
    }

    /// The same evaluation by the `enum` back end (a `match` over the lowered tree). Kept, with
    /// [`Filter::compile_closure`], to benchmark and cross-check the two designs.
    #[must_use]
    pub fn matches_enum(&self, number: u64, fields: &Fields) -> bool {
        self.node.eval(&compiled::Ctx { number, fields })
    }

    /// The closure back end as a value of its own (what [`Filter::matches`] runs).
    #[must_use]
    pub fn compile_closure(&self) -> closures::Closure {
        closures::Closure::new(&self.node)
    }
}
