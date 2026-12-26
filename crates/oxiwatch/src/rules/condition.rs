//! One condition of the rule language on its own, for programs that select rows of a log.
use super::{cells, expr};
use crate::writer::{LogSpec, Row};
use std::collections::HashMap;

/// The condition of a `where` line, for the rows of one log. Named lists (`in $list`) belong to a
/// rules file, so they are not known here.
#[derive(Debug, Clone)]
pub struct Condition {
    log: &'static LogSpec,
    expr: expr::Expr,
    /// The columns that the condition reads.
    shown: Vec<bool>,
}

impl Condition {
    /// Parses what stands after `where` in a rule. Also gives remarks on words that may be meant in
    /// another way.
    ///
    /// # Errors
    /// What is wrong with the text, naming the log where a column is unknown.
    pub fn parse(log: &'static LogSpec, text: &str) -> Result<(Self, Vec<String>), String> {
        let mut notes = Vec::new();
        let names = expr::Names {
            columns: log.fields,
            lists: &HashMap::new(),
        };
        let expr = expr::parse(text, names, &mut notes)?;
        let mut shown = vec![false; log.fields.len()];
        expr.columns(&mut |i| {
            if let Some(shown) = shown.get_mut(i) {
                *shown = true;
            }
        });
        Ok((Self { log, expr, shown }, notes))
    }

    /// Whether the condition holds for a row of its log.
    #[must_use]
    pub fn matches(&self, row: &Row) -> bool {
        let mut read = Vec::with_capacity(self.shown.len());
        cells(self.log, row, &self.shown, &mut read);
        self.expr.matches(&read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(state: &str, port: &str, duration: &str) -> Row {
        let spec = &crate::log::SPEC;
        let cell = |(name, _): &(&str, &str)| match *name {
            "conn_state" => state.to_owned(),
            "id.resp_p" => port.to_owned(),
            "duration" => duration.to_owned(),
            _ => "-".to_owned(),
        };
        Row::from(spec.fields.iter().map(cell).collect::<Vec<_>>())
    }

    #[test]
    fn selects_rows() {
        let log = &crate::log::SPEC;
        let (c, notes) =
            Condition::parse(log, "conn_state in {REJ, S0} and id.resp_p < 1024").unwrap();
        assert_eq!(notes, Vec::<String>::new());
        assert!(c.matches(&conn("REJ", "22", "-")));
        assert!(!c.matches(&conn("REJ", "8080", "-")));
        assert!(!c.matches(&conn("SF", "22", "-")));
        let (c, _) = Condition::parse(log, "duration > 1m").unwrap();
        assert!(c.matches(&conn("SF", "22", "61.5")));
        assert!(!c.matches(&conn("SF", "22", "-")));
    }

    #[test]
    fn mistakes_are_explained() {
        for (text, want) in [
            ("state == SF", "unknown column 'state'"),
            ("conn_state ==", "end"),
            ("id.orig_h in $bad", "bad"),
            ("", ""),
        ] {
            let e = Condition::parse(&crate::log::SPEC, text).unwrap_err();
            assert!(e.contains(want), "{text}: {e}");
        }
    }
}
