package airlock

// The wire types of the decision API, hand-written from the JSON Schemas the Python
// package ships (src/agent_airlock/schemas/door/v1/check.schema.json and
// verdict.schema.json). schema_test.go reads those files and fails when a property is
// added, removed or renamed on either side, so the two cannot drift apart unnoticed.

// CheckSchema is the request format this client sends.
const CheckSchema = "airlock.check/v1"

// VerdictSchema is the only verdict format this client accepts.
const VerdictSchema = "airlock.verdict/v1"

// Decision is a verdict's answer: allow, deny or ask.
type Decision string

// The three decisions a verdict can carry.
const (
	// Allow means the call may run, with Verdict.UpdatedArguments when they are set.
	Allow Decision = "allow"
	// Deny means the call must not run.
	Deny Decision = "deny"
	// Ask means the policy escalated the call and named no approver: the host should
	// ask the person. A caller that cannot ask anyone must treat it as Deny.
	Ask Decision = "ask"
)

// CheckRequest is an airlock.check/v1 request: may this tool call run?
//
// Schema may be left empty: Check fills in CheckSchema. There is no identity field. A
// door takes the caller's identity from its own configuration or from the principal the
// bearer token names, never from the payload.
type CheckRequest struct {
	Schema    string `json:"schema"`
	RequestID string `json:"request_id,omitempty"`
	// Host names the agent host (claude-code, codex, ...).
	Host      string         `json:"host,omitempty"`
	Tool      CheckTool      `json:"tool"`
	Arguments map[string]any `json:"arguments,omitempty"`
	Context   *CheckContext  `json:"context,omitempty"`
}

// CheckTool is the tool being called.
type CheckTool struct {
	// Name is the tool's name.
	Name string `json:"name"`
	// InputSchema is the tool's input JSON Schema; nil means it takes no arguments, so
	// every argument is a ghost argument. Properties may carry x-airlock-role (path, url,
	// command, free_text, secret_ok, path_segment) or x-airlock (role, max_bytes, allow_hosts).
	InputSchema map[string]any `json:"input_schema,omitempty"`
}

// CheckContext is what the host knows about the call.
type CheckContext struct {
	// Metadata holds host declarations the gates read (transport, model_id,
	// airlock_tier, ...).
	Metadata   map[string]any `json:"metadata,omitempty"`
	SessionID  string         `json:"session_id,omitempty"`
	ToolCallID string         `json:"tool_call_id,omitempty"`
}

// Verdict is an airlock.verdict/v1 answer: the decision on one call.
//
// Reason and FixHints are written for the model; RuleID and PolicyLayer are for the
// operator. A field the server sent as null reads as its zero value. UpdatedArguments
// keeps the difference between null (nil: run with the call's own arguments) and an
// empty object (run with no arguments).
type Verdict struct {
	Schema      string   `json:"schema,omitempty"`
	RequestID   string   `json:"request_id"`
	Decision    Decision `json:"decision"`
	Reason      string   `json:"reason,omitempty"`
	FixHints    []string `json:"fix_hints,omitempty"`
	BlockReason string   `json:"block_reason,omitempty"`
	RuleID      string   `json:"rule_id,omitempty"`
	PolicyLayer string   `json:"policy_layer,omitempty"`
	Retryable   bool     `json:"retryable,omitempty"`
	// UpdatedArguments is set when the gates changed an argument (a stripped ghost
	// argument, a masked secret, a resolved path): the call may run only with these.
	UpdatedArguments map[string]any   `json:"updated_arguments,omitempty"`
	ShadowRefusals   []map[string]any `json:"shadow_refusals,omitempty"`
	PolicyDigest     string           `json:"policy_digest,omitempty"`
	InputDigest      string           `json:"input_digest"`
}

// Allowed reports whether the call may run. Ask is not allowed: a caller that can ask a
// person checks for Ask itself.
func (v Verdict) Allowed() bool {
	return v.Decision == Allow
}

// ArgumentsToRun returns the arguments an allowed call must run with: UpdatedArguments
// when the gates set them, else original.
func (v Verdict) ArgumentsToRun(original map[string]any) map[string]any {
	if v.UpdatedArguments != nil {
		return v.UpdatedArguments
	}
	return original
}
