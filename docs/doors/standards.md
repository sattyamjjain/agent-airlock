# AuthZEN and OWASP ACS

`airlock serve` answers two standard request shapes besides its own `airlock.check/v1`, so
policy plumbing that already speaks one of them can call Airlock unchanged. Both reach the
same decision as `/v1/check`. Neither protocol can ask a person on Airlock's behalf, so an
escalation with no approver is refused (and audited as a refusal), and the caller's
identity is the serve token's principal, never a field of the request.

## OpenID AuthZEN Authorization API 1.0

| Route | |
|---|---|
| `POST /access/v1/evaluation` | one Access Evaluation |
| `POST /access/v1/evaluations` | a batch: top-level `subject`, `action`, `resource` and `context` are defaults an entry replaces key by key; `options.evaluations_semantic` is `execute_all` (default), `deny_on_first_deny` or `permit_on_first_permit`, and a short circuit ends the answer at the deciding entry |
| `GET /.well-known/authzen-configuration` | the PDP metadata |

`X-Request-ID` is echoed. A request the shape does not admit is HTTP 400; a deny is 200
with `"decision": false`.

Airlock's profile of a tool call:

```json
{
  "subject": {"type": "identity", "id": "alice@example.com"},
  "action": {"name": "tools/call"},
  "resource": {"type": "tool", "id": "read_file",
               "properties": {"input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}}},
  "context": {"arguments": {"path": "./notes.md"}, "session_id": "run-42"}
}
```

```json
{"decision": true, "context": {"airlock": {"decision": "allow"}}}
```

`context.airlock` carries the verdict: `reason` and `fix_hints` for the model,
`block_reason` and `rule_id` for the operator, and `updated_arguments` when the checks
changed the call (a stripped ghost argument, a masked secret). A boolean cannot carry the
changed call, so such a call is `false` unless the request says
`"context": {"airlock_apply_updated_arguments": true}`: the enforcement point then runs it
with `context.airlock.updated_arguments`. Another action than `tools/call` and another
resource type than `tool` are `false`. The `subject` is recorded in the call's metadata.

The COAZ-MCP binding draft (June 2026) maps a `tools/call` onto subject, action and
resource without the arguments; Airlock's profile carries them in `context.arguments`,
because the argument check is what it adds.

## OWASP Agent Control Standard v0.1.0

`POST /v1/acs` is a guardian over JSON-RPC 2.0.

| Method | |
|---|---|
| `handshake/hello` | ServerHello: `negotiated_version` `0.1.0`, `methods_evaluated` `["steps/toolCallRequest"]`, `on_decision_failure` `deny`, no signature algorithm |
| `steps/toolCallRequest` | each argument `{"value": ...}`; the answer's `decision` is `allow`, `modify` (changed values as `parameter_overrides`) or `deny` (the reason and fix hints as `reasoning`, the block reason as `reason_codes`) |

A call the checks would strip an argument from cannot be said as a parameter override, so
it is `deny` with reason code `unknown_arguments`. Another ACS version is error `-32001`,
an argument not wrapped as `{"value": ...}` is `-32602`, another method `-32601`, and a
batch `-32600`. Per ACS, a client treats a method the guardian did not list in
`methods_evaluated` as allowed: list only the hooks you route here.

ACS-Core request signatures are not verified: run the guardian on a Unix socket or over
loopback behind serve's bearer token.

Both routes read a relative path under the request's `X-Airlock-Cwd` header and refuse
one with none, as `/v1/check` does ([relative paths](serve.md#routes)).

## Where the schema comes from

ACS carries no tool schema, and an AuthZEN resource need not. When the request has none
(`resource.properties.input_schema`, or an `input_schema` beside the ACS tool's `name`),
the tool is pinned to the shape of its first call, in serve's state directory, as the hook
adapters pin an MCP tool; a later call of another shape is refused until
`airlock hook pins approve` takes it.
