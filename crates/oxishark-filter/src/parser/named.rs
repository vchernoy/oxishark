//! Names instead of numbers: `ip.proto == TCP`, `dns.qry.type in {A, AAAA}`,
//! `tcp.flags.syn == "Set"`, `ip.proto matches "udp"`.
//!
//! Only a literal that is compared with a field can be a name. Up to tshark 4.2 it stands for the
//! first value with that name. From 4.4 on a name of several values is compared as a text with the
//! names of the values that the frame has.

use super::terms::{Kind, Term};
use super::{Parser, Tok, err};
use crate::ast::{CmpOp, Operand};
use crate::error::{ErrorKind, FilterError};
use crate::layers::FieldRef;
use crate::names::{Found, Names, choices, find};
use crate::registry::PROTOCOLS;
use crate::value::{FieldType, LiteralError, Value, literal_as};
use oxishark_core::Compat;

/// Protocols and fields of tshark that oxishark does not know and that read like the name of a
/// value: `ip.proto == pim` is an error there, `ip.proto == PIM` and `== "pim"` are not.
const WORDS: &[&str] = &[
    "6lowpan",
    "aarp",
    "arcnet",
    "atm",
    "bat",
    "can",
    "crtp",
    "data",
    "discard",
    "ecpri",
    "eigrp",
    "epl_v1",
    "hip",
    "homeplug",
    "idp",
    "igrp",
    "infiniband",
    "ipcomp",
    "ipx",
    "isdn",
    "isi",
    "lapb",
    "mctp",
    "netlink",
    "ns",
    "nsh",
    "ocsp",
    "osi",
    "pgm",
    "pim",
    "ptp",
    "rohc",
    "rsvp",
    "sm",
    "smp",
    "sna",
    "srp",
    "stp",
    "swipe",
    "sync",
    "ttp",
    "udplite",
    "vines",
    "x25",
    "xtp",
];

/// What a name stands for.
pub(super) enum Named {
    /// One value.
    One(Operand),
    /// The names of the field's values and the one to look for.
    Several(Operand, Operand),
}

/// The field whose names a comparison with `a` takes: on 4.0 also the first one of a calculation.
fn named_field(a: &Operand, compat: Compat) -> Option<&FieldRef> {
    match a {
        Operand::Field(def) => Some(def),
        Operand::Calc(_, a, ..) | Operand::Neg(a) if compat == Compat::V40 => {
            named_field(a, compat)
        }
        _ => None,
    }
}

/// The values of a field that have a name, for a release whose `contains` or `matches` takes them.
fn searched(a: Operand, compat: Compat) -> Operand {
    match &a {
        Operand::Field(def) if def.ty != FieldType::Str => match Names::of(def, compat) {
            Some(names) => Operand::Name(def.clone(), names),
            None => a,
        },
        _ => a,
    }
}

/// What `contains` searches.
pub(super) fn for_contains(a: Operand, compat: Compat) -> Operand {
    match compat {
        Compat::V46Early | Compat::V46 => searched(a, compat),
        _ => a,
    }
}

/// What `matches` searches.
pub(super) fn for_matches(a: Operand, compat: Compat) -> Operand {
    if compat.is_40_or_42() {
        return a;
    }
    searched(a, compat)
}

/// The error for a name of several values where only one fits.
fn no_order<T>(name: &Operand, pos: usize) -> Result<T, FilterError> {
    let name = match name {
        Operand::Const(Value::Str(s)) => String::from_utf8_lossy(s).into_owned(),
        _ => "it".to_owned(),
    };
    err(
        ErrorKind::Type,
        pos,
        format!("\"{name}\" is the name of several values: only ==, != and in {{ }} can follow"),
    )
}

impl Parser<'_> {
    /// What the term `t` stands for next to `like`, if it is the name of a value; `None` for
    /// everything else, also for a word that is no name. `left`: it is on the left of `like`.
    fn named(&self, t: &Term, like: &Operand, left: bool) -> Result<Option<Named>, FilterError> {
        let t = t.bare();
        let Some(def) = named_field(like, self.compat) else {
            return Ok(None);
        };
        let (true, Some((token, pos))) = (matches!(t.kind, Kind::Literal), self.toks.get(t.at))
        else {
            return Ok(None);
        };
        let quoted = matches!(token, Tok::Str(_));
        let text = match token {
            // (what is a number is one)
            Tok::Word(w) => match literal_as(self.compat, def.ty, w) {
                Err(LiteralError(_)) => w.clone().into_bytes(),
                _ if def.ty == FieldType::Bool && !w.starts_with(|c: char| c.is_ascii_digit()) => {
                    w.clone().into_bytes()
                }
                _ => return Ok(None),
            },
            Tok::Str(s) => s.split(|&b| b == 0).next().unwrap_or_default().to_vec(),
            _ => return Ok(None),
        };
        if matches!(
            def.ty,
            FieldType::Str
                | FieldType::Bytes
                | FieldType::Time
                | FieldType::Mac
                | FieldType::Double
        ) {
            return Ok(None);
        }
        let Ok(text) = String::from_utf8(text) else {
            return Ok(None);
        };
        // (on the left a text in quotes is looked up like a word)
        let found = find(def, self.compat, quoted && !left, &text);
        if !quoted && self.is_protocol(&text) {
            let hint = match found {
                None | Some(Found::Unknown) => String::new(),
                _ => format!(": write \"{text}\" for the value with this name"),
            };
            return err(
                ErrorKind::Type,
                *pos,
                format!("{text} is a protocol and not of a compatible type{hint}."),
            );
        }
        let value = |n| match def.ty {
            FieldType::Bool => Value::Bool(n != 0),
            _ => Value::Uint(n),
        };
        let prefixes = matches!(self.compat, Compat::V42 | Compat::V44);
        match (found, def.ty) {
            (Some(Found::One(n)), _) => Ok(Some(Named::One(Operand::Const(value(n))))),
            (Some(Found::Several), _) => Ok(Names::of(def, self.compat).map(|names| {
                let text = Value::Str(text.into_bytes());
                Named::Several(Operand::Name(def.clone(), names), Operand::Const(text))
            })),
            // (4.2 and 4.4 also take "True", "False" and their beginnings)
            (_, FieldType::Bool) if quoted && !prefixes => err(
                ErrorKind::Type,
                *pos,
                format!("expected {}, not \"{text}\"", choices(def, self.compat)),
            ),
            (_, FieldType::Bool) | (None, _) => Ok(None),
            (Some(Found::Unknown), _) => err(
                ErrorKind::Type,
                *pos,
                format!(
                    "\"{text}\" is not the name of a value of {} (see oxishark -G values).",
                    def.name
                ),
            ),
        }
    }

    /// Whether tshark takes this word for a protocol or a field.
    fn is_protocol(&self, word: &str) -> bool {
        // (three came with 4.2)
        let old = self.compat == Compat::V40 && matches!(word, "discard" | "mctp" | "ttp");
        PROTOCOLS.contains(&word) || WORDS.contains(&word) && !old
    }

    /// The sides of `l <op> r` if one of them is the name of a value; the literal is on the left
    /// if `left` is set.
    pub(super) fn named_sides(
        &mut self,
        (l, r): (&Term, &Term),
        op: CmpOp,
        left: bool,
    ) -> Result<Option<(Operand, Operand)>, FilterError> {
        let (literal, other) = if left { (l, r) } else { (r, l) };
        if !matches!(literal.bare().kind, Kind::Literal) {
            return Ok(None);
        }
        let other = self.resolve(other, None)?;
        let (other, name) = match self.named(literal, &other, left)? {
            None => return Ok(None),
            Some(Named::One(v)) => (other, v),
            Some(Named::Several(names, name)) => {
                if !matches!(
                    op,
                    CmpOp::AnyEq | CmpOp::AllEq | CmpOp::AnyNe | CmpOp::AllNe
                ) {
                    return no_order(&name, self.offset(literal.at));
                }
                (names, name)
            }
        };
        Ok(Some(if left { (name, other) } else { (other, name) }))
    }

    /// An element of a set that is the name of a value. The first one can be the name of several
    /// values, which makes `lhs` a list of names and the other elements texts.
    pub(super) fn named_element(
        &self,
        t: &Term,
        lhs: &mut Operand,
        first: bool,
    ) -> Result<Option<Operand>, FilterError> {
        match self.named(t, lhs, false)? {
            None => Ok(None),
            Some(Named::One(v)) => Ok(Some(v)),
            Some(Named::Several(names, name)) if first => {
                if matches!(self.peek(), Some(Tok::DotDot)) {
                    return no_order(&name, self.offset(t.at));
                }
                *lhs = names;
                Ok(Some(name))
            }
            Some(_) => err(
                ErrorKind::Type,
                self.offset(t.at),
                "the name of several values has to be the first element, and the others names too",
            ),
        }
    }

    /// `vals(field)`: the names of its values.
    pub(super) fn vals(&self, def: FieldRef, pos: usize) -> Result<Operand, FilterError> {
        match Names::of(&def, self.compat) {
            Some(names) => Ok(Operand::Name(def, names)),
            None => err(
                ErrorKind::Type,
                pos,
                format!("{} has no names for its values", def.name),
            ),
        }
    }
}
