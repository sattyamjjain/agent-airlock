//! The client against a real `airlock serve` started from this checkout.
#![cfg(unix)]

mod common;

use agent_airlock_client::{CheckRequest, CheckTool, Client, Decision, VERDICT_SCHEMA};
use common::{serve, TOKEN};
use serde_json::{json, Map, Value};

fn lookup_policy() -> Value {
    json!({"schema_version": 1, "allowed_tools": ["lookup"], "default_deny": true})
}

fn lookup() -> CheckRequest {
    CheckRequest::new(CheckTool::new("lookup").input_schema(json!({
        "type": "object",
        "properties": {"city": {"type": "string"}},
    })))
}

#[test]
fn over_tcp_with_a_token() {
    let served = serve(&lookup_policy(), true);
    let request = lookup().argument("city", "Pune");

    let from_file = Client::new()
        .with_url(&served.url)
        .with_token_file(served.token_file.as_ref().unwrap())
        .check(&request);
    assert_eq!(from_file.decision, Decision::Allow, "{from_file:?}");
    assert_eq!(from_file.schema, VERDICT_SCHEMA);
    assert!(!from_file.input_digest.is_empty() && from_file.policy_digest.is_some());

    let given = Client::new()
        .with_url(&served.url)
        .with_token(TOKEN)
        .check(&request);
    assert!(given.is_allowed(), "{given:?}");

    let wrong = Client::new()
        .with_url(&served.url)
        .with_token("x".repeat(40))
        .check(&request);
    assert_eq!(wrong.decision, Decision::Deny);
    assert_eq!(wrong.retryable, Some(false));
    assert_eq!(wrong.rule_id.as_deref(), Some("client_error"));
    assert!(
        wrong.reason.as_deref().unwrap().contains("HTTP 401"),
        "{wrong:?}"
    );

    let mut outside = request.clone();
    outside.tool.name = "wipe".to_owned();
    let denied = Client::new()
        .with_url(&served.url)
        .with_token(TOKEN)
        .check(&outside);
    assert_eq!(denied.decision, Decision::Deny);
    assert!(denied
        .reason
        .as_deref()
        .unwrap()
        .starts_with("AIRLOCK_BLOCK"));
    assert_ne!(
        denied.rule_id.as_deref(),
        Some("client_error"),
        "{denied:?}"
    );
    assert!(!denied.fix_hints.is_empty());
}

#[test]
fn over_a_unix_socket() {
    let served = serve(&lookup_policy(), false);
    let client = Client::new().with_url(&served.url);

    let clean = client.check(&lookup().argument("city", "Pune"));
    assert_eq!(clean.decision, Decision::Allow, "{clean:?}");
    assert!(clean.updated_arguments.is_none());

    let original: Map<String, Value> =
        serde_json::from_value(json!({"city": "Pune", "force": true})).unwrap();
    let ghost = client.check(&lookup().arguments(original.clone()));
    assert_eq!(ghost.decision, Decision::Allow, "{ghost:?}");
    let run = ghost.arguments_to_run(&original);
    assert!(
        !run.contains_key("force") && run["city"] == "Pune",
        "{run:?}"
    );

    let everything =
        client.check(&CheckRequest::new(CheckTool::new("lookup")).argument("force", true));
    assert_eq!(
        everything.updated_arguments,
        Some(Map::new()),
        "{everything:?}"
    );

    let named = client.check(&lookup().request_id("req-1"));
    assert_eq!(
        (named.request_id.as_str(), named.decision),
        ("req-1", Decision::Allow)
    );

    let mut outside = lookup();
    outside.tool.name = "wipe".to_owned();
    assert_eq!(client.check(&outside).decision, Decision::Deny);
}

#[test]
fn an_ask_verdict_is_not_allowed() {
    let policy = json!({
        "schema_version": 1,
        "allowed_tools": ["deploy"],
        "escalate_tools": {"deploy": "deploys need a person"},
        "default_deny": true,
    });
    let served = serve(&policy, false);
    let verdict = Client::new()
        .with_url(&served.url)
        .check(&CheckRequest::new(
            CheckTool::new("deploy").input_schema(json!({"type": "object"})),
        ));
    assert_eq!(verdict.decision, Decision::Ask, "{verdict:?}");
    assert!(!verdict.is_allowed());
}
