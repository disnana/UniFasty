use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;
use serde_json::value::RawValue;
use unifasty_edge_contracts::{Contract, parse_json};

const SCHEMAS: [&str; 5] = ["release", "snapshot", "operation", "config", "probe"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case<'a> {
    name: String,
    schema: String,
    valid: bool,
    #[serde(borrow)]
    value: &'a RawValue,
}

fn run() -> Result<bool, String> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../contracts");
    let mut schemas = BTreeMap::new();
    for name in SCHEMAS {
        let path = directory.join(format!("{name}.schema.json"));
        let data = fs::read(&path).map_err(|error| format!("{name}: {error}"))?;
        let schema = parse_json(&data).and_then(|schema| Contract::compile(&schema));
        schemas.insert(name, schema.map_err(|error| format!("{name}: {error}"))?);
    }

    let data = fs::read(directory.join("cases.json")).map_err(|error| error.to_string())?;
    let cases: Vec<Case<'_>> = serde_json::from_slice(&data).map_err(|error| error.to_string())?;
    let mut results = BTreeMap::new();
    let mut mismatches = Vec::new();
    let mut covered = BTreeMap::new();
    for case in cases {
        let schema = schemas
            .get(case.schema.as_str())
            .ok_or_else(|| format!("unknown schema: {}", case.schema))?;
        let actual =
            parse_json(case.value.get().as_bytes()).is_ok_and(|value| schema.is_valid(&value));
        if actual != case.valid {
            mismatches.push(case.name.clone());
        }
        if results.insert(case.name.clone(), actual).is_some() {
            return Err(format!("duplicate fixture name: {}", case.name));
        }
        covered.insert(case.schema, ());
    }
    if covered.len() != schemas.len() {
        return Err("a schema has no fixtures".into());
    }
    for name in &mismatches {
        eprintln!("fixture expectation mismatch: {name}");
    }
    println!(
        "{}",
        serde_json::to_string(&results).map_err(|error| error.to_string())?
    );
    Ok(mismatches.is_empty())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(true) => std::process::ExitCode::SUCCESS,
        Ok(false) => std::process::ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn shared_fixtures_match_their_expectations() {
        assert!(super::run().unwrap());
    }
}
