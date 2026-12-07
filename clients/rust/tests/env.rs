//! Configuration from the environment. One test in its own binary: nothing else in this
//! process reads or writes the environment while it runs.
#![cfg(unix)]

mod common;

use agent_airlock_client::{CheckRequest, CheckTool, Client, Decision, DEFAULT_URL};
use common::{private_dir, serve, write_private};
use serde_json::json;

#[test]
fn the_environment_and_the_default_token_file() {
    let served = serve(
        &json!({"schema_version": 1, "allowed_tools": ["lookup"], "default_deny": true}),
        true,
    );
    let request = CheckRequest::new(CheckTool::new("lookup"));
    let token = std::fs::read_to_string(served.token_file.as_ref().unwrap()).unwrap();
    let state = private_dir();

    std::env::remove_var("AIRLOCK_SERVE_URL");
    std::env::remove_var("AIRLOCK_SERVE_TOKEN_FILE");
    std::env::set_var("AIRLOCK_STATE_DIR", &state);
    assert_eq!(Client::new().url(), DEFAULT_URL);

    // Over TCP with no token configured and no serve.token in the state directory.
    let none = Client::new().with_url(&served.url).check(&request);
    assert_eq!(none.decision, Decision::Deny, "{none:?}");
    assert!(
        none.reason.as_deref().unwrap().contains("token file"),
        "{none:?}"
    );
    assert_eq!(none.retryable, Some(false));

    // airlock serve's default token file is <state dir>/serve.token; the client reads it.
    write_private(&state.join("serve.token"), &token);
    std::env::set_var("AIRLOCK_SERVE_URL", &served.url);
    let defaults = Client::new();
    assert_eq!(defaults.url(), served.url);
    let verdict = defaults.check(&request);
    assert_eq!(verdict.decision, Decision::Allow, "{verdict:?}");

    // $AIRLOCK_SERVE_TOKEN_FILE wins over the default file.
    let elsewhere = state.join("other.token");
    write_private(&elsewhere, &format!("{}\n", "o".repeat(40)));
    std::env::set_var("AIRLOCK_SERVE_TOKEN_FILE", &elsewhere);
    let refused = Client::new().check(&request);
    assert!(
        refused.reason.as_deref().unwrap().contains("HTTP 401"),
        "{refused:?}"
    );

    for name in [
        "AIRLOCK_SERVE_URL",
        "AIRLOCK_SERVE_TOKEN_FILE",
        "AIRLOCK_STATE_DIR",
    ] {
        std::env::remove_var(name);
    }
    std::fs::remove_dir_all(state).unwrap();
}
