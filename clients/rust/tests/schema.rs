//! The hand-written types must match the JSON Schemas the Python package ships
//! (`src/agent_airlock/schemas/door/v1`): a property added, removed or renamed on either
//! side fails here.
#![cfg(unix)]

mod common;

use std::collections::BTreeSet;

use agent_airlock_client::{
    CheckContext, CheckRequest, CheckTool, Client, Decision, Verdict, CHECK_SCHEMA,
    MAX_REQUEST_BYTES, VERDICT_SCHEMA,
};
use common::{repo_root, stub};
use serde_json::{json, Map, Value};

fn schema(name: &str) -> Value {
    let path = repo_root()
        .join("src/agent_airlock/schemas/door/v1")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn properties(schema: &Value) -> BTreeSet<String> {
    schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect()
}

fn required(schema: &Value) -> BTreeSet<String> {
    schema["required"]
        .as_array()
        .map(|names| {
            names
                .iter()
                .map(|n| n.as_str().unwrap().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

fn keys(value: &Value) -> BTreeSet<String> {
    value.as_object().unwrap().keys().cloned().collect()
}

fn map(value: Value) -> Map<String, Value> {
    serde_json::from_value(value).unwrap()
}

#[test]
fn the_request_types_match_the_wire_schema() {
    let check = schema("check.schema.json");
    let full = CheckRequest::new(CheckTool::new("t").input_schema(json!({"type": "object"})))
        .request_id("r")
        .host("h")
        .argument("a", 1)
        .context(CheckContext {
            metadata: map(json!({"m": 1})),
            session_id: Some("s".into()),
            tool_call_id: Some("c".into()),
        });
    let sent = serde_json::to_value(&full).unwrap();
    assert_eq!(keys(&sent), properties(&check));
    assert_eq!(
        keys(&sent["tool"]),
        properties(&check["$defs"]["CheckTool"])
    );
    assert_eq!(
        keys(&sent["context"]),
        properties(&check["$defs"]["CheckContext"])
    );
    assert_eq!(check["properties"]["schema"]["const"], CHECK_SCHEMA);

    // What the schema requires is sent even by the smallest request.
    let least = serde_json::to_value(CheckRequest::new(CheckTool::new("t"))).unwrap();
    assert!(required(&check).is_subset(&keys(&least)), "{least}");
    assert!(required(&check["$defs"]["CheckTool"]).is_subset(&keys(&least["tool"])));
}

#[test]
fn the_verdict_type_matches_the_wire_schema() {
    let verdict = schema("verdict.schema.json");
    assert_eq!(verdict["properties"]["schema"]["const"], VERDICT_SCHEMA);
    let decisions: BTreeSet<&str> = verdict["properties"]["decision"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.as_str().unwrap())
        .collect();
    let ours: BTreeSet<&str> = [Decision::Allow, Decision::Deny, Decision::Ask]
        .iter()
        .map(|d| d.as_str())
        .collect();
    assert_eq!(decisions, ours);

    // Every schema property set, sent through the client: every field must come back set,
    // and the type must name exactly the schema's properties.
    let mut full = Map::new();
    for name in properties(&verdict) {
        let value = match name.as_str() {
            "schema" => json!(VERDICT_SCHEMA),
            "decision" => json!("deny"),
            "fix_hints" => json!(["x"]),
            "retryable" => json!(true),
            "updated_arguments" => json!({"a": 1}),
            "shadow_refusals" => json!([{"layer": "2.5"}]),
            _ => json!("set"),
        };
        full.insert(name, value);
    }
    let server = stub(200, &Value::Object(full.clone()).to_string());
    let read: Verdict = Client::new()
        .with_url(&server.url)
        .with_token("t")
        .check(&CheckRequest::new(CheckTool::new("t")));
    assert_ne!(read.rule_id.as_deref(), Some("client_error"), "{read:?}");
    let back = serde_json::to_value(&read).unwrap();
    assert_eq!(keys(&back), properties(&verdict));
    assert_eq!(back, Value::Object(full), "a field was not read");
    assert!(required(&verdict).is_subset(&keys(&back)));
}

/// The request size limit is the server's (`doors/wire.py`, `MAX_INPUT_BYTES`).
#[test]
fn the_request_limit_is_the_servers() {
    let wire =
        std::fs::read_to_string(repo_root().join("src/agent_airlock/doors/wire.py")).unwrap();
    let limit: usize = wire
        .lines()
        .find_map(|line| line.strip_prefix("MAX_INPUT_BYTES = "))
        .expect("MAX_INPUT_BYTES is not in wire.py")
        .replace('_', "")
        .trim()
        .parse()
        .unwrap();
    assert_eq!(limit, MAX_REQUEST_BYTES);
}
