//! The closure back end: the lowered tree (`compiled::Node`) turned into nested boxed
//! closures, with the kind of every leaf (and the operator of a comparison with a literal) chosen
//! once at compile time. Compared with the `enum` back end in `docs/benchmarks.md`.

use crate::ast::CmpOp;
use crate::compiled::{self as c, Ctx, Leaf, Node};
use crate::value::val_eq;
use oxishark_core::{Compat, Frame};

type Fun = Box<dyn Fn(&Ctx<'_>) -> bool + Send + Sync>;

/// A filter compiled to closures, for a release.
pub struct Closure(Fun, Compat);

impl std::fmt::Debug for Closure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Closure(..)")
    }
}

impl Closure {
    pub(crate) fn new(n: &Node, compat: Compat) -> Self {
        Self(build(n), compat)
    }

    /// Evaluates the filter on the frame with these fields.
    #[must_use]
    pub fn matches(&self, frame: &Frame<'_>, fields: &oxishark_core::Fields) -> bool {
        (self.0)(&Ctx {
            number: frame.number,
            data: frame.data,
            fields,
            compat: self.1,
        })
    }
}

fn build(n: &Node) -> Fun {
    match n {
        Node::Const(b) => {
            let b = *b;
            Box::new(move |_| b)
        }
        Node::Not(x) => {
            let x = build(x);
            Box::new(move |cx| !x(cx))
        }
        Node::And(v) => {
            let fs: Vec<Fun> = v.iter().map(build).collect();
            match <[Fun; 2]>::try_from(fs) {
                Ok([a, b]) => Box::new(move |cx| a(cx) && b(cx)),
                Err(fs) => Box::new(move |cx| fs.iter().all(|f| f(cx))),
            }
        }
        Node::Or(v) => {
            let fs: Vec<Fun> = v.iter().map(build).collect();
            match <[Fun; 2]>::try_from(fs) {
                Ok([a, b]) => Box::new(move |cx| a(cx) || b(cx)),
                Err(fs) => Box::new(move |cx| fs.iter().any(|f| f(cx))),
            }
        }
        Node::Xor(p) => {
            let (a, b) = (build(&p.0), build(&p.1));
            Box::new(move |cx| a(cx) != b(cx))
        }
        Node::Leaf(l) => leaf(l),
    }
}

fn leaf(l: &Leaf) -> Fun {
    match l.clone() {
        Leaf::Proto(p) => Box::new(move |cx| crate::registry::protocol_present(p, cx.fields)),
        Leaf::Present(d) => Box::new(move |cx| c::present(&d, cx)),
        Leaf::BitAnd(d, m) => Box::new(move |cx| c::bit_and(&d, m, cx)),
        Leaf::CmpConst {
            def,
            mask: None,
            op: CmpOp::AnyEq,
            rhs,
        } => Box::new(move |cx| {
            let same = |r| def.any_value(cx.number, cx.fields, &mut |v| val_eq(&v, &r));
            rhs.borrowed().is_some_and(same)
        }),
        Leaf::CmpConst { def, mask, op, rhs } => {
            Box::new(move |cx| c::cmp_const(&def, mask, op, &rhs, cx))
        }
        Leaf::CmpFields(a, op, b) => Box::new(move |cx| c::cmp_fields(a, op, b, cx)),
        Leaf::Contains(d, n) => Box::new(move |cx| c::contains(&d, &n, cx)),
        Leaf::Matches(d, re) => Box::new(move |cx| c::matches_re(&d, &re, cx)),
        Leaf::FrameContains(n) => Box::new(move |cx| c::bytes_contain(cx.data, &n)),
        Leaf::FrameMatches(re) => Box::new(move |cx| c::frame_matches(&re, cx)),
        Leaf::InUint(d, s) => Box::new(move |cx| c::in_uint(&d, &s, cx)),
        Leaf::In(d, items) => Box::new(move |cx| c::in_items(&d, &items, cx)),
        Leaf::Other(t) => Box::new(move |cx| c::other(&t, cx)),
    }
}
