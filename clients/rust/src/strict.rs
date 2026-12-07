//! Reading a verdict as strictly as the server reads a request (`doors/wire.py`): a key
//! that repeats in one object is refused, since serde_json's map keeps the last of two
//! and `{"decision":"deny","decision":"allow"}` would read as an allow.

use std::collections::HashSet;
use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::types::{Verdict, VERDICT_SCHEMA};

/// Any JSON value with no key repeated in any object; nothing is kept.
struct NoRepeats;

impl<'de> Deserialize<'de> for NoRepeats {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(NoRepeatsVisitor)
    }
}

struct NoRepeatsVisitor;

impl<'de> Visitor<'de> for NoRepeatsVisitor {
    type Value = NoRepeats;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<NoRepeats, E> {
        Ok(NoRepeats)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<NoRepeats, E> {
        Ok(NoRepeats)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<NoRepeats, E> {
        Ok(NoRepeats)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<NoRepeats, E> {
        Ok(NoRepeats)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<NoRepeats, E> {
        Ok(NoRepeats)
    }

    fn visit_unit<E: de::Error>(self) -> Result<NoRepeats, E> {
        Ok(NoRepeats)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<NoRepeats, A::Error> {
        while seq.next_element::<NoRepeats>()?.is_some() {}
        Ok(NoRepeats)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<NoRepeats, A::Error> {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(de::Error::custom("a key repeats in one object"));
            }
            map.next_value::<NoRepeats>()?;
        }
        Ok(NoRepeats)
    }
}

/// Refuses a document with a key repeated in any object, or that is not one JSON value.
pub(crate) fn read_strict(body: &[u8]) -> Result<(), String> {
    serde_json::from_slice::<NoRepeats>(body)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Reads an `airlock.verdict/v1` answer: one JSON object, no repeated key, the required
/// fields present with the right types, and no other schema named.
pub(crate) fn parse_verdict(body: &[u8]) -> Result<Verdict, String> {
    read_strict(body)?;
    let value: Value = serde_json::from_slice(body).map_err(|error| error.to_string())?;
    if !value.is_object() {
        // A derived struct would also read a JSON array, field by field in order.
        return Err("the answer is not a JSON object".to_owned());
    }
    let verdict: Verdict = serde_json::from_value(value).map_err(|error| error.to_string())?;
    if verdict.schema != VERDICT_SCHEMA {
        return Err(format!(
            "the schema is {:?}, not {VERDICT_SCHEMA}",
            verdict.schema
        ));
    }
    Ok(verdict)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_keys_are_refused_at_any_depth() {
        for good in [
            r#"{"a":1}"#,
            r#"{"a":{"a":1},"b":[{"a":1},{"a":2}]}"#,
            "[]",
            " null ",
        ] {
            assert!(read_strict(good.as_bytes()).is_ok(), "{good}");
        }
        for bad in [
            r#"{"a":1,"a":2}"#,
            r#"{"x":{"a":1,"a":2}}"#,
            r#"[{"a":1,"b":2,"a":3}]"#,
            r#"{"decision":"deny","decision":"allow"}"#,
            r#"{"a":1} {"a":2}"#,
            r#"{"a":1"#,
            "",
        ] {
            assert!(read_strict(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_verdict_in_array_form_is_refused() {
        let array =
            r#"["airlock.verdict/v1","r","allow",null,[],null,null,null,null,null,[],null,"d"]"#;
        assert!(parse_verdict(array.as_bytes()).is_err());
    }
}
