//! Import and export of key *details* (never secret values) as a JSON file.
//!
//! This lets anyone fill the vault with the list of keys they already track, then paste each
//! value in the app. The format is a JSON array of objects; every field is optional except
//! `name`. See `examples/keys-example.json`.
#![forbid(unsafe_code)]

use crate::error::{Error, Result};
use crate::model::EntryMeta;

/// Fields that must never appear in a details file, so nobody puts values there by mistake.
const FORBIDDEN_FIELDS: [&str; 5] = ["secret", "value", "token_value", "password", "private_key"];

/// Parse a details file. Rejects files that look like they carry secret values.
pub fn parse_details_json(text: &str) -> Result<Vec<EntryMeta>> {
    let raw: serde_json::Value =
        serde_json::from_str(text).map_err(|e| Error::Format(format!("JSON: {e}")))?;
    let items = match &raw {
        serde_json::Value::Array(a) => a.clone(),
        serde_json::Value::Object(o) => match o.get("entries") {
            Some(serde_json::Value::Array(a)) => a.clone(),
            _ => {
                return Err(Error::Format(
                    "expected a JSON array or {\"entries\": [...]}".into(),
                ));
            }
        },
        _ => return Err(Error::Format("expected a JSON array".into())),
    };
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.into_iter().enumerate() {
        if let serde_json::Value::Object(o) = &item
            && let Some(f) = FORBIDDEN_FIELDS.iter().find(|f| o.contains_key(**f))
        {
            return Err(Error::Format(format!(
                "item {} has a \"{f}\" field: details files must not contain secret values",
                i + 1
            )));
        }
        let m: EntryMeta = serde_json::from_value(item)
            .map_err(|e| Error::Format(format!("item {}: {e}", i + 1)))?;
        if m.name.trim().is_empty() {
            return Err(Error::Format(format!("item {} has no name", i + 1)));
        }
        out.push(m);
    }
    Ok(out)
}

/// Export details (no secret values) so a list can be shared or moved.
pub fn details_to_json(items: &[EntryMeta]) -> String {
    serde_json::to_string_pretty(items).unwrap_or_else(|_| "[]".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_array_and_wrapped_forms() {
        let a = parse_details_json(r#"[{"name":"A","kind":"api_key","tags":"x, y"}]"#).unwrap();
        assert_eq!(a[0].name, "A");
        assert_eq!(a[0].tag_list().collect::<Vec<_>>(), ["x", "y"]);
        let b = parse_details_json(r#"{"entries":[{"name":"B"}]}"#).unwrap();
        assert_eq!(b[0].name, "B");
    }

    #[test]
    fn rejects_values_and_nameless_items() {
        assert!(parse_details_json(r#"[{"name":"A","secret":"x"}]"#).is_err());
        assert!(parse_details_json(r#"[{"service":"S"}]"#).is_err());
        assert!(parse_details_json("nope").is_err());
    }

    #[test]
    fn export_roundtrips() {
        let items = vec![EntryMeta {
            name: "N".into(),
            notes: "ไทย".into(),
            ..Default::default()
        }];
        assert_eq!(parse_details_json(&details_to_json(&items)).unwrap(), items);
    }

    #[test]
    fn bundled_example_parses() {
        let text = include_str!("../examples/keys-example.json");
        assert!(!parse_details_json(text).unwrap().is_empty());
    }
}
