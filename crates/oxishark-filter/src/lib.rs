//! Wireshark-style display filters for oxishark.
//!
//! **API stability.** The Rust API is experimental and may change between 0.x minor releases.
//!
//! ## Select frames from a capture
//!
//! For a small capture in memory, parse the filter once and return the frame numbers
//! whose Ethernet type is IPv4. This example uses only packet-local fields. It rejects
//! incomplete input so a partial list cannot be mistaken for a complete result.
//!
//! ```
//! use oxishark_core::{dissect, read_capture};
//! use oxishark_filter::Filter;
//!
//! fn ipv4_frames(bytes: &[u8]) -> Result<Vec<u64>, Box<dyn std::error::Error>> {
//!     let capture = read_capture(bytes)?;
//!     if let Some(warning) = capture.warning {
//!         return Err(warning.into());
//!     }
//!     let filter = Filter::parse("eth.type == 0x0800")?;
//!     let mut selected = Vec::new();
//!     for frame in &capture.frames {
//!         if filter.matches(frame, &dissect(frame)) {
//!             selected.push(frame.number);
//!         }
//!     }
//!     Ok(selected)
//! }
//! # // Classic pcap with just the Ethernet headers of three packets.
//! # let mut bytes = vec![212, 195, 178, 161, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0,
//! #                      14, 0, 0, 0, 1, 0, 0, 0];
//! # for kind in [0x0800_u16, 0x0806, 0x0800] {
//! #     bytes.extend([0, 0, 0, 0, 0, 0, 0, 0, 14, 0, 0, 0, 60, 0, 0, 0]);
//! #     bytes.extend([0; 12]);
//! #     bytes.extend(kind.to_be_bytes());
//! # }
//! # assert_eq!(ipv4_frames(&bytes).unwrap(), [1, 3]);
//! # assert!(ipv4_frames(&bytes[..bytes.len() - 1]).is_err());
//! ```
//!
//! ## Filter syntax and implementation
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

pub mod addresses;
pub mod ast;
mod calc;
pub mod closures;
mod compiled;
pub mod dates;
mod emitted;
pub mod error;
pub mod eval;
pub mod layers;
pub mod names;
pub mod number;
pub mod parser;
pub mod partial;
pub mod problems;
pub mod regex;
pub mod registry;
pub mod slice;
pub mod value;

pub use ast::Expr;
pub use error::{ErrorKind, FilterError};

use oxishark_core::{Compat, Fields, Frame};

/// What the caller of [`Filter::parse_with`] supplies besides the fields of the dissector. The
/// default is nothing, and UTC.
#[derive(Clone, Copy)]
pub struct Supplied<'a> {
    /// The times that need the frames before: [`registry::CAPTURE_TIMES`].
    pub times: bool,
    /// The packet options of pcapng:
    /// [`PACKET_COLUMNS`](oxishark_core::capture::RecordInfo::PACKET_COLUMNS).
    pub packet: bool,
    /// The columns of the packet list: [`registry::COLUMNS`].
    pub columns: bool,
    /// The zone of dates that do not name one (`frame.time > "2023-11-14 22:13:20"`).
    pub zone: dates::Zone<'a>,
}

impl Default for Supplied<'_> {
    fn default() -> Self {
        Self {
            times: false,
            packet: false,
            columns: false,
            zone: &dates::utc,
        }
    }
}

/// A parsed display filter.
#[derive(Debug, Clone)]
pub struct Filter {
    expr: Expr,
    node: compiled::Node,
    fast: std::sync::Arc<closures::Closure>,
    /// The release whose rules the filter follows, whatever release a field list was made for.
    compat: Compat,
}

impl Filter {
    /// Parses a display filter in Wireshark syntax.
    ///
    /// # Errors
    ///
    /// [`FilterError`] describing the first problem found.
    pub fn parse(src: &str) -> Result<Self, FilterError> {
        Self::parse_as(src, Compat::default())
    }

    /// Parses with the same release profile as the packet dissector.
    ///
    /// # Errors
    ///
    /// Returns the first syntax or type error as in [`Self::parse`].
    pub fn parse_as(src: &str, compat: Compat) -> Result<Self, FilterError> {
        Self::parse_with(src, compat, Supplied::default())
    }

    /// Parses a filter with [`registry::CAPTURE_TIMES`] enabled. The caller must
    /// supply these values before evaluation and update displayed history only
    /// when the filter accepts a frame.
    ///
    /// # Errors
    ///
    /// Returns the first syntax or type error as in [`Self::parse`].
    pub fn parse_with_times(src: &str, compat: Compat) -> Result<Self, FilterError> {
        let supplied = Supplied {
            times: true,
            ..Supplied::default()
        };
        Self::parse_with(src, compat, supplied)
    }

    /// Parses a statistics filter with packet options and no displayed time history.
    /// Call [`oxishark_core::capture::RecordInfo::add_packet_fields`] before evaluation.
    ///
    /// # Errors
    ///
    /// Returns the first syntax or type error as in [`Self::parse`].
    pub fn parse_with_options(src: &str, compat: Compat) -> Result<Self, FilterError> {
        let supplied = Supplied {
            packet: true,
            ..Supplied::default()
        };
        Self::parse_with(src, compat, supplied)
    }

    /// Like [`Self::parse_with_times`], also accepting pcapng packet options.
    /// Call [`oxishark_core::capture::RecordInfo::add_packet_fields`] before evaluation.
    ///
    /// # Errors
    ///
    /// Returns the first syntax or type error as in [`Self::parse`].
    pub fn parse_with_record(src: &str, compat: Compat) -> Result<Self, FilterError> {
        let supplied = Supplied {
            times: true,
            packet: true,
            ..Supplied::default()
        };
        Self::parse_with(src, compat, supplied)
    }

    /// Parses a filter that also knows what the caller supplies, which must then be among the
    /// fields of each frame before it is evaluated.
    ///
    /// # Errors
    ///
    /// Returns the first syntax or type error as in [`Self::parse`].
    pub fn parse_with(
        src: &str,
        compat: Compat,
        supplied: Supplied<'_>,
    ) -> Result<Self, FilterError> {
        parser::parse_as(src, compat, supplied).map(|e| Self::compile(e, compat))
    }

    fn compile(expr: Expr, compat: Compat) -> Self {
        let node = compiled::Node::lower(&expr);
        Self {
            fast: std::sync::Arc::new(closures::Closure::new(&node, compat)),
            node,
            expr,
            compat,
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
            compiled::Node::Leaf(compiled::Leaf::InUint(d, set))
                if d.name == "frame.number" && !d.has_layers() =>
            {
                Some(set.contains(number))
            }
            _ => partial::eval(&self.expr, &self.frame(number, &[], fields), view),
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

    /// Whether the frame with these (fully dissected) fields passes the filter: the optimized
    /// evaluation. It gives the answer of [`Filter::matches_reference`] for every filter and frame
    /// (held by `tests/differential.rs` and the fuzz target), without allocating and with the
    /// cheapest tests of every `and` / `or` first. Runs the closure back end, which the benchmark in
    /// `docs/benchmarks.md` found slightly faster than the `enum` one.
    #[must_use]
    pub fn matches(&self, frame: &Frame<'_>, fields: &Fields) -> bool {
        self.fast.matches(frame, fields)
    }

    /// Reference evaluation of the frame with these (fully dissected) fields.
    #[must_use]
    pub fn matches_reference(&self, frame: &Frame<'_>, fields: &Fields) -> bool {
        eval::eval(&self.expr, &self.frame(frame.number, frame.data, fields))
    }

    /// The optimized evaluation by the `enum` back end (a `match` over the lowered tree). Kept, with
    /// [`Filter::compile_closure`], to benchmark and cross-check the two designs.
    #[must_use]
    pub fn matches_enum(&self, frame: &Frame<'_>, fields: &Fields) -> bool {
        self.node.eval(&compiled::Ctx {
            number: frame.number,
            data: frame.data,
            fields,
            compat: self.compat,
        })
    }

    /// The closure back end as a value of its own (what [`Filter::matches`] runs).
    #[must_use]
    pub fn compile_closure(&self) -> closures::Closure {
        closures::Closure::new(&self.node, self.compat)
    }

    /// The frame as the reference evaluation sees it.
    fn frame<'a>(&self, number: u64, data: &'a [u8], fields: &'a Fields) -> eval::Frame<'a> {
        eval::Frame {
            number,
            data,
            fields,
            compat: self.compat,
        }
    }
}

/// A frame with this number and no bytes.
#[cfg(test)]
pub(crate) fn empty_frame(number: u64) -> Frame<'static> {
    Frame {
        number,
        ts_sec: 0,
        ts_nsec: 0,
        orig_len: 0,
        linktype: 1,
        data: &[],
    }
}
