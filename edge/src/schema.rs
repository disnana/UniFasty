use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;
use serde_json::{Map, Value};

const DRAFT: &str = "https://json-schema.org/draft/2020-12/schema";

#[derive(Debug)]
pub struct Contract(Rule);

#[derive(Debug)]
enum Rule {
    Object {
        properties: BTreeMap<String, Contract>,
        required: BTreeSet<String>,
    },
    Array {
        items: Box<Contract>,
        length: Bounds<usize>,
    },
    String {
        length: Bounds<usize>,
        pattern: Option<Regex>,
        allowed: Option<BTreeSet<String>>,
    },
    Integer(Bounds<i128>),
    Boolean,
}

#[derive(Debug)]
struct Bounds<T> {
    min: Option<T>,
    max: Option<T>,
}

impl<T: Ord> Bounds<T> {
    fn contains(&self, value: T) -> bool {
        self.min.as_ref().is_none_or(|min| value >= *min)
            && self.max.as_ref().is_none_or(|max| value <= *max)
    }
}

impl Contract {
    /// P0 で共有する制限付き JSON Schema を検証し、照合用に変換する。
    pub fn compile(schema: &Value) -> Result<Self, String> {
        let schema = schema.as_object().ok_or("schema must be an object")?;
        if let Some(draft) = schema.get("$schema")
            && draft.as_str() != Some(DRAFT)
        {
            return Err("unsupported schema draft".into());
        }
        for keyword in ["title", "description"] {
            optional(schema, keyword, Value::as_str)?;
        }

        let type_name = schema.get("type").and_then(Value::as_str);
        let supported: &[&str] = match type_name {
            Some("object") => &["properties", "required", "additionalProperties"],
            Some("array") => &["items", "minItems", "maxItems"],
            Some("string") => &["minLength", "maxLength", "pattern", "enum"],
            Some("integer") => &["minimum", "maximum"],
            Some("boolean") => &[],
            _ => return Err("unsupported schema type".into()),
        };
        for keyword in schema.keys() {
            if !["$schema", "title", "description", "type"].contains(&keyword.as_str())
                && !supported.contains(&keyword.as_str())
            {
                return Err(format!("unsupported schema keyword: {keyword}"));
            }
        }

        let rule = match type_name {
            Some("object") => {
                if schema.get("additionalProperties") != Some(&Value::Bool(false)) {
                    return Err("object schema requires additionalProperties: false".into());
                }
                let properties = schema
                    .get("properties")
                    .and_then(Value::as_object)
                    .ok_or("object schema requires properties")?
                    .iter()
                    .map(|(name, child)| Ok((name.clone(), Self::compile(child)?)))
                    .collect::<Result<BTreeMap<_, _>, String>>()?;
                let required = optional(schema, "required", string_set)?.unwrap_or_default();
                if required.iter().any(|name| !properties.contains_key(name)) {
                    return Err("required property absent from properties".into());
                }
                Rule::Object {
                    properties,
                    required,
                }
            }
            Some("array") => Rule::Array {
                items: Box::new(Self::compile(schema.get("items").ok_or("missing items")?)?),
                length: bounds(schema, "minItems", "maxItems", size)?,
            },
            Some("string") => {
                let pattern = optional(schema, "pattern", Value::as_str)?
                    .map(compile_pattern)
                    .transpose()?;
                let allowed = optional(schema, "enum", string_set)?;
                if allowed.as_ref().is_some_and(BTreeSet::is_empty) {
                    return Err("string enum must have at least one member".into());
                }
                Rule::String {
                    pattern,
                    allowed,
                    length: bounds(schema, "minLength", "maxLength", size)?,
                }
            }
            Some("integer") => Rule::Integer(bounds(schema, "minimum", "maximum", integer)?),
            Some("boolean") => Rule::Boolean,
            _ => unreachable!(),
        };
        Ok(Self(rule))
    }

    /// IPC 入力は先に `parse_json` で検査する。
    pub fn is_valid(&self, value: &Value) -> bool {
        match (&self.0, value) {
            (
                Rule::Object {
                    properties,
                    required,
                },
                Value::Object(object),
            ) => {
                required.iter().all(|key| object.contains_key(key))
                    && object.iter().all(|(key, value)| {
                        properties.get(key).is_some_and(|rule| rule.is_valid(value))
                    })
            }
            (Rule::Array { items, length }, Value::Array(values)) => {
                length.contains(values.len()) && values.iter().all(|value| items.is_valid(value))
            }
            (
                Rule::String {
                    length,
                    pattern,
                    allowed,
                },
                Value::String(value),
            ) => {
                length.contains(value.chars().count())
                    && pattern.as_ref().is_none_or(|rule| rule.is_match(value))
                    && allowed.as_ref().is_none_or(|values| values.contains(value))
            }
            (Rule::Integer(bounds), _) => {
                integer(value).is_some_and(|value| bounds.contains(value))
            }
            (Rule::Boolean, Value::Bool(_)) => true,
            _ => false,
        }
    }
}

fn optional<'a, T>(
    schema: &'a Map<String, Value>,
    keyword: &str,
    decode: impl FnOnce(&'a Value) -> Option<T>,
) -> Result<Option<T>, String> {
    schema
        .get(keyword)
        .map(|value| decode(value).ok_or_else(|| format!("invalid schema keyword: {keyword}")))
        .transpose()
}

fn bounds<T: Ord>(
    schema: &Map<String, Value>,
    min: &str,
    max: &str,
    decode: impl Fn(&Value) -> Option<T>,
) -> Result<Bounds<T>, String> {
    let bounds = Bounds {
        min: optional(schema, min, &decode)?,
        max: optional(schema, max, decode)?,
    };
    if let (Some(min), Some(max)) = (&bounds.min, &bounds.max)
        && min > max
    {
        return Err("schema minimum exceeds maximum".into());
    }
    Ok(bounds)
}

fn integer(value: &Value) -> Option<i128> {
    value
        .as_i64()
        .map(i128::from)
        .or_else(|| value.as_u64().map(i128::from))
}

fn size(value: &Value) -> Option<usize> {
    usize::try_from(value.as_u64()?).ok()
}

fn string_set(value: &Value) -> Option<BTreeSet<String>> {
    let array = value.as_array()?;
    let values: BTreeSet<_> = array
        .iter()
        .map(|value| value.as_str().map(str::to_owned))
        .collect::<Option<_>>()?;
    (values.len() == array.len()).then_some(values)
}

fn compile_pattern(pattern: &str) -> Result<Regex, String> {
    if !pattern.is_ascii() || !pattern.starts_with('^') || !pattern.ends_with('$') {
        return Err("pattern must be ASCII and anchored".into());
    }
    Regex::new(&format!(r"\A(?:{pattern})\z")).map_err(|_| "unsupported pattern".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unknown_schema_keywords_fail_even_when_nested() {
        let schema = json!({"type": "array", "items": {"type": "integer", "maximumTypo": 1}});
        assert!(Contract::compile(&schema).is_err());
    }

    #[test]
    fn string_length_counts_unicode_scalars_and_patterns_are_full_matches() {
        let length = Contract::compile(&json!({"type": "string", "maxLength": 1})).unwrap();
        assert!(length.is_valid(&json!("😀")));
        assert!(!length.is_valid(&json!("e\u{301}")));

        let pattern = Contract::compile(&json!({"type": "string", "pattern": "^[a-z]+$"})).unwrap();
        assert!(pattern.is_valid(&json!("abc")));
        assert!(!pattern.is_valid(&json!("abc\n")));
    }
}
