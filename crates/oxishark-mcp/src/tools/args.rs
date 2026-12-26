//! The arguments of a call.

use crate::answer::{BYTES, LEAST_BYTES, ROWS};
use crate::text::{head, visible};
use serde_json::{Map, Value, json};

/// The longest text argument, in bytes.
const MAX_TEXT: usize = 8192;
/// The most entries of a list argument.
const MAX_LIST: usize = 40;

/// The arguments of a call, checked against the names in the tool's schema.
pub(super) struct Args<'a>(Option<&'a Map<String, Value>>);

/// Some text of the client for a message.
pub(super) fn quoted(text: &str) -> String {
    format!("\"{}\"", visible(head(text, 200)))
}

impl<'a> Args<'a> {
    /// # Errors
    /// With a message: not an object, or an argument that the tool does not have.
    pub(super) fn new(arguments: &'a Value, schema: &Value) -> Result<Self, String> {
        let map = match arguments {
            Value::Null => None,
            Value::Object(map) => Some(map),
            _ => return Err("the arguments have to be an object".into()),
        };
        let known = schema.get("properties").and_then(Value::as_object);
        for name in map.into_iter().flat_map(Map::keys) {
            if !known.is_some_and(|k| k.contains_key(name)) {
                let known: Vec<&str> = known
                    .into_iter()
                    .flat_map(Map::keys)
                    .map(String::as_str)
                    .collect();
                let name = quoted(name);
                return Err(format!(
                    "unknown argument {name}; there are: {}",
                    known.join(", ")
                ));
            }
        }
        Ok(Self(map))
    }

    fn get(&self, name: &str) -> Option<&'a Value> {
        self.0?.get(name).filter(|v| !v.is_null())
    }

    /// A text.
    pub(super) fn text(&self, name: &str) -> Result<Option<&'a str>, String> {
        match self.get(name) {
            None => Ok(None),
            Some(Value::String(s)) if s.len() <= MAX_TEXT => Ok(Some(s)),
            Some(Value::String(_)) => Err(format!("{name} is longer than {MAX_TEXT} bytes")),
            Some(_) => Err(format!("{name} has to be a string")),
        }
    }

    /// A text that has to be there.
    pub(super) fn needed(&self, name: &str) -> Result<&'a str, String> {
        self.text(name)?.ok_or_else(|| format!("{name} is missing"))
    }

    /// A whole number.
    pub(super) fn number(&self, name: &str) -> Result<Option<u64>, String> {
        let Some(value) = self.get(name) else {
            return Ok(None);
        };
        // Some clients send every argument as text.
        let number = value.as_u64().or_else(|| match value {
            Value::String(s) => s.parse().ok(),
            // 50.0 is a whole number, too.
            v => format!("{:.0}", v.as_f64().filter(|f| f.fract() == 0.0)?)
                .parse()
                .ok(),
        });
        number
            .map(Some)
            .ok_or_else(|| format!("{name} has to be a whole number"))
    }

    /// Yes or no.
    pub(super) fn flag(&self, name: &str) -> Result<bool, String> {
        match self.get(name) {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(format!("{name} has to be true or false")),
        }
    }

    /// A list of texts, each once; one text counts as a list, with commas between its parts.
    pub(super) fn list(&self, name: &str) -> Result<Vec<&'a str>, String> {
        let list: Option<Vec<&str>> = match self.get(name) {
            None => Some(Vec::new()),
            Some(Value::String(s)) => Some(
                s.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect(),
            ),
            Some(Value::Array(a)) => a.iter().map(Value::as_str).collect(),
            Some(_) => None,
        };
        let mut list = list.ok_or_else(|| format!("{name} has to be a list of strings"))?;
        let mut seen = std::collections::HashSet::new();
        list.retain(|s| seen.insert(*s));
        if list.len() > MAX_LIST {
            return Err(format!("{name} has more than {MAX_LIST} entries"));
        }
        Ok(list)
    }

    /// `limit` and `max_bytes`.
    pub(super) fn bounds(&self) -> Result<(usize, usize), String> {
        let within = |name, (default, most): (usize, usize), least| {
            let asked = self
                .number(name)?
                .map_or(default, |n| usize::try_from(n).unwrap_or(most));
            Ok::<usize, String>(asked.clamp(least, most))
        };
        Ok((
            within("limit", ROWS, 1)?,
            within("max_bytes", BYTES, LEAST_BYTES)?,
        ))
    }
}

/// The schema of a tool that reads a capture, with `limit`, `max_bytes` and `cursor`.
pub(super) fn schema(own: Value, required: &[&str]) -> Value {
    let mut all = Map::new();
    all.insert(
        "capture".into(),
        json!({"type": "string", "description": "name from list_captures"}),
    );
    if let Value::Object(own) = own {
        all.extend(own);
    }
    all.insert(
        "limit".into(),
        json!({"type": "integer", "minimum": 1, "maximum": ROWS.1, "description": format!("rows (default {})", ROWS.0)}),
    );
    all.insert(
        "max_bytes".into(),
        json!({"type": "integer", "minimum": LEAST_BYTES, "maximum": BYTES.1, "description": format!("size of the answer (default {})", BYTES.0)}),
    );
    all.insert(
        "cursor".into(),
        json!({"type": "string", "description": "next_cursor of the answer before, with the same arguments"}),
    );
    let required: Vec<&str> = std::iter::once("capture")
        .chain(required.iter().copied())
        .collect();
    json!({"type": "object", "properties": all, "required": required, "additionalProperties": false})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_checked() {
        let schema = schema(json!({"where": {}, "fields": {}}), &[]);
        let bad = json!({"wher": "x"});
        let e = Args::new(&bad, &schema).err().unwrap();
        assert!(e.contains("\"wher\"") && e.contains("where"), "{e}");
        assert!(Args::new(&json!([1]), &schema).is_err());
        let v = json!({"limit": 9999, "max_bytes": "5", "fields": "a, b,a,", "where": 3, "cursor": null});
        let a = Args::new(&v, &schema).unwrap();
        assert_eq!(a.bounds(), Ok((ROWS.1, LEAST_BYTES)));
        assert_eq!(a.list("fields").unwrap(), ["a", "b"]);
        assert!(a.text("where").is_err() && a.text("cursor") == Ok(None));
        assert_eq!(a.needed("capture"), Err("capture is missing".into()));
    }
}
