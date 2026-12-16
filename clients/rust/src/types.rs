//! The wire types of the decision API, hand-written from the JSON Schemas the Python
//! package ships (`src/agent_airlock/schemas/door/v1/check.schema.json` and
//! `verdict.schema.json`). `tests/schema.rs` reads those files and fails when a property
//! is added, removed or renamed on either side.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The request format this client sends.
pub const CHECK_SCHEMA: &str = "airlock.check/v1";

/// The only verdict format this client accepts.
pub const VERDICT_SCHEMA: &str = "airlock.verdict/v1";

fn verdict_schema() -> String {
    VERDICT_SCHEMA.to_owned()
}

/// A verdict's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    /// The call may run, with [`Verdict::updated_arguments`] when they are set.
    Allow,
    /// The call must not run.
    Deny,
    /// The policy escalated the call and named no approver: the host should ask the
    /// person. A caller that cannot ask anyone must treat it as a deny.
    Ask,
}

impl Decision {
    /// The decision as it is written on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
            Decision::Ask => "ask",
        }
    }
}

/// An `airlock.check/v1` request: may this tool call run?
///
/// There is no identity field. A door takes the caller's identity from its own
/// configuration or from the principal the bearer token names, never from the payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckRequest {
    /// Always [`CHECK_SCHEMA`]; [`CheckRequest::new`] sets it.
    pub schema: String,
    /// Echoed in the verdict; a verdict for another id is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// The agent host (claude-code, codex, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The tool being called.
    pub tool: CheckTool,
    /// The call's arguments.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub arguments: Map<String, Value>,
    /// What the host knows about the call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<CheckContext>,
}

impl CheckRequest {
    /// A request for one call of `tool`, with no arguments yet.
    pub fn new(tool: CheckTool) -> Self {
        CheckRequest {
            schema: CHECK_SCHEMA.to_owned(),
            request_id: None,
            host: None,
            tool,
            arguments: Map::new(),
            context: None,
        }
    }

    /// Sets every argument at once.
    pub fn arguments(mut self, arguments: Map<String, Value>) -> Self {
        self.arguments = arguments;
        self
    }

    /// Sets one argument.
    pub fn argument(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.arguments.insert(name.into(), value.into());
        self
    }

    /// Sets the request id the verdict must echo.
    pub fn request_id(mut self, id: impl Into<String>) -> Self {
        self.request_id = Some(id.into());
        self
    }

    /// Names the agent host.
    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    /// Sets what the host knows about the call.
    pub fn context(mut self, context: CheckContext) -> Self {
        self.context = Some(context);
        self
    }
}

/// The tool being called.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckTool {
    /// The tool's name.
    pub name: String,
    /// The tool's input JSON Schema, an object; `None` means it takes no arguments, so
    /// every argument is a ghost argument. Properties may carry `x-airlock-role` (path,
    /// url, command, free_text, secret_ok, path_segment) or `x-airlock` (role, max_bytes,
    /// allow_hosts).
    /// A value that is not an object is refused before it is sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Value>,
}

impl CheckTool {
    /// A tool with this name and no input schema yet.
    pub fn new(name: impl Into<String>) -> Self {
        CheckTool {
            name: name.into(),
            input_schema: None,
        }
    }

    /// Sets the tool's input JSON Schema.
    pub fn input_schema(mut self, schema: Value) -> Self {
        self.input_schema = Some(schema);
        self
    }
}

/// What the host knows about the call.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckContext {
    /// Host declarations the gates read (transport, model_id, airlock_tier, ...).
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub metadata: Map<String, Value>,
    /// The agent session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// The host's id for this tool call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

/// An `airlock.verdict/v1` answer: the decision on one call.
///
/// `reason` and `fix_hints` are written for the model; `rule_id` and `policy_layer` are
/// for the operator. Unknown fields are ignored, so a later minor version can add one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    /// Always [`VERDICT_SCHEMA`]; a verdict that names another is refused.
    #[serde(default = "verdict_schema")]
    pub schema: String,
    /// The request's id, or one the server made up.
    pub request_id: String,
    /// Allow, deny or ask.
    pub decision: Decision,
    /// Why, written for the model.
    #[serde(default)]
    pub reason: Option<String>,
    /// What the model can do instead.
    #[serde(default)]
    pub fix_hints: Vec<String>,
    /// The kind of refusal.
    #[serde(default)]
    pub block_reason: Option<String>,
    /// The rule that decided, for the operator.
    #[serde(default)]
    pub rule_id: Option<String>,
    /// The layer that decided, for the operator.
    #[serde(default)]
    pub policy_layer: Option<String>,
    /// Whether trying again may help.
    #[serde(default)]
    pub retryable: Option<bool>,
    /// Set when the gates changed an argument (a stripped ghost argument, a masked
    /// secret, a resolved path): the call may run only with these.
    #[serde(default)]
    pub updated_arguments: Option<Map<String, Value>>,
    /// Refusals recorded under shadow enforcement.
    #[serde(default)]
    pub shadow_refusals: Vec<Map<String, Value>>,
    /// The policy that decided.
    #[serde(default)]
    pub policy_digest: Option<String>,
    /// The tool and arguments that were decided.
    pub input_digest: String,
}

impl Verdict {
    /// Whether the call may run. Ask is not allowed: a caller that can ask a person
    /// checks for [`Decision::Ask`] itself.
    pub fn is_allowed(&self) -> bool {
        self.decision == Decision::Allow
    }

    /// The arguments an allowed call must run with: `updated_arguments` when the gates
    /// set them, else `original`.
    pub fn arguments_to_run<'a>(
        &'a self,
        original: &'a Map<String, Value>,
    ) -> &'a Map<String, Value> {
        self.updated_arguments.as_ref().unwrap_or(original)
    }
}

/// The deny verdict for a check that could not be made. `retryable` is true only where
/// trying again may help (no answer, a timeout, a server error): a refused token or a
/// malformed request fails the same way every time.
pub fn refusal(reason: &str, request_id: Option<&str>, retryable: bool) -> Verdict {
    let hint = if retryable {
        "The operator can check that airlock serve is running and reachable"
    } else {
        "The operator can check the client's configuration (URL, token) and the request"
    };
    Verdict {
        schema: VERDICT_SCHEMA.to_owned(),
        request_id: request_id.unwrap_or("client").to_owned(),
        decision: Decision::Deny,
        reason: Some(format!("AIRLOCK_BLOCK: {reason}, so the call is refused")),
        fix_hints: vec![hint.to_owned()],
        block_reason: Some("policy_indeterminate".to_owned()),
        rule_id: Some("client_error".to_owned()),
        policy_layer: None,
        retryable: Some(retryable),
        updated_arguments: None,
        shadow_refusals: Vec::new(),
        policy_digest: None,
        input_digest: String::new(),
    }
}
