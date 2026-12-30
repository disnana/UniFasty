use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::{Map, Value};

const MAX_BYTES: usize = 1024 * 1024;
const MAX_DEPTH: usize = 32;

/// 本文の上限、JSON の構文、コンテナの深さ、オブジェクト内のキー重複を検査する。
pub fn parse_json(input: &[u8]) -> Result<Value, String> {
    if input.len() > MAX_BYTES {
        return Err("JSON exceeds 1 MiB".into());
    }
    let raw: &RawValue = serde_json::from_slice(input).map_err(|error| error.to_string())?;
    read_value(raw, 0).map_err(|error| error.to_string())
}

fn read_value(raw: &RawValue, depth: usize) -> serde_json::Result<Value> {
    let input = raw.get();
    let first = input.as_bytes()[0];
    if depth == MAX_DEPTH && matches!(first, b'{' | b'[') {
        return Err(de::Error::custom("JSON nesting exceeds 32 containers"));
    }

    match first {
        b'{' => {
            let mut decoder = serde_json::Deserializer::from_str(input);
            serde::Deserializer::deserialize_map(&mut decoder, ObjectVisitor(depth + 1))
        }
        b'[' => {
            let items: Vec<&RawValue> = serde_json::from_str(input)?;
            items
                .into_iter()
                .map(|item| read_value(item, depth + 1))
                .collect::<serde_json::Result<Vec<_>>>()
                .map(Value::Array)
        }
        // serde_json は -0 を浮動小数点として表すため、字句が整数の -0 は整数の 0 にする。
        b'-' if input == "-0" => Ok(Value::from(0)),
        _ => serde_json::from_str(input),
    }
}

struct ObjectVisitor(usize);

impl<'de> Visitor<'de> for ObjectVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object with unique keys")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = input.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON object key"));
            }
            let raw: &RawValue = input.next_value()?;
            let value = read_value(raw, self.0).map_err(de::Error::custom)?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Contract;
    use serde_json::json;

    #[test]
    fn rejects_duplicate_escape_equivalent_keys_in_nested_objects() {
        assert!(parse_json(br#"[{"a":1,"\u0061":2}]"#).is_err());
        assert!(parse_json(br#"[{"a":1},{"a":2}]"#).is_ok());
    }

    #[test]
    fn wire_limits_count_containers_and_bytes() {
        for depth in [MAX_DEPTH, MAX_DEPTH + 1] {
            let input = format!("{}false{}", "[".repeat(depth), "]".repeat(depth));
            assert_eq!(parse_json(input.as_bytes()).is_ok(), depth == MAX_DEPTH);
        }
        let mut input = br#"{}"#.to_vec();
        input.resize(MAX_BYTES, b' ');
        assert!(parse_json(&input).is_ok());
        input.push(b' ');
        assert!(parse_json(&input).is_err());
    }

    #[test]
    fn rejects_malformed_wire_json() {
        for input in [
            b"{} {}".as_slice(),
            b"{\"a\": NaN}",
            b"[01]",
            b"\"\xFF\"",
            br#"{"a":"\ud800"}"#,
        ] {
            assert!(parse_json(input).is_err());
        }
    }

    #[test]
    fn integer_validation_uses_wire_token_shape() {
        let schema = Contract::compile(&json!({"type":"integer", "minimum": 0})).unwrap();
        for (input, expected) in [("-0", true), ("0.0", false), ("1e0", false), ("1", true)] {
            assert_eq!(
                schema.is_valid(&parse_json(input.as_bytes()).unwrap()),
                expected
            );
        }
    }
}
