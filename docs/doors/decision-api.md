# The decision API: `airlock.check/v1` and `airlock.verdict/v1`

Every door reads a request and answers a verdict in this format. The JSON Schemas ship in
the wheel (`agent_airlock/schemas/door/v1/check.schema.json` and `verdict.schema.json`),
are served by `GET /v1/contract`, and a test fails when they drift from the models.

## The request

```json
{
  "schema": "airlock.check/v1",
  "request_id": "toolu_01",
  "host": "claude-code",
  "tool": {
    "name": "Write",
    "input_schema": {
      "type": "object",
      "properties": {
        "file_path": {"type": "string", "x-airlock-role": "path"},
        "content": {"type": "string", "x-airlock-role": "free_text"}
      },
      "required": ["file_path", "content"]
    }
  },
  "arguments": {"file_path": "/etc/passwd", "content": "..."},
  "context": {"session_id": "s1", "tool_call_id": "toolu_01", "metadata": {}}
}
```

- `tool.input_schema` is the tool's JSON Schema; absent means it takes no arguments, so
  any argument is a ghost argument. An object without `additionalProperties: true` is
  closed.
- `context.metadata` carries what the host declares (`transport`, `model_id`,
  `airlock_tier`, ...), which the gates read as they read `AirlockContext` metadata.
- There is no identity field. A door takes the caller's identity from its own
  configuration (`--agent-id`; `airlock hook` in-process defaults to the host's name) or,
  under `airlock serve`, from the principal its bearer token names. A request cannot claim
  one. A policy's role rules see the roles the engine was built with
  (`DecisionEngine(agent_roles=...)`); the commands set none, so a policy with
  `allowed_roles` refuses every call made through them.

### The tool contract

`ToolContract.from_json_schema` turns the schema into the signature `@Airlock` checks:
`type` (one or a list), `enum`, `const`, string `minLength` / `maxLength` / `pattern`,
number `minimum` / `maximum` / `exclusiveMinimum` / `exclusiveMaximum`, array `items` /
`minItems` / `maxItems`, nested objects, `anyOf` / `oneOf`, and local `$ref` into `$defs`.
A keyword it cannot enforce (`uniqueItems`, `not`, `if`, ...) is refused rather than
dropped, and so is a `$ref` outside the document, which would make a lookup fetch a URL.
A property whose name cannot be a Python parameter (`-A`, `target-org`) keeps its name:
policies name it as the schema does.

Since 1.3.10 a string `pattern` the contract enforces is also read as JSON Schema reads it,
as an ECMA-262 regular expression without the `u` flag, and a value must match both that
reading and pydantic's: `\d`, `\w` and `\b` are ASCII, `\s` is ECMA-262's white space and
line terminators, `.` matches no line terminator (`\n`, `\r`, U+2028, U+2029), and a
character outside the Basic Multilingual Plane counts as two UTF-16 code units. A pattern
using a construct the check cannot read as ECMA-262 does refuses the tool's schema, whether
or not the contract is strict, and the log line `door_contract_refused` names the
construct: a lookahead or lookbehind, a backreference, `\p{..}` (literal text without the
`u` flag), `(?` syntax such as `(?i)` or `(?P<name>...)`, `\A`, `\z` or `\Z`, any other
escaped letter ECMA-262 reads as the letter (`\a`, `\e`, `\U...`), `\x{..}` or `\u{..}`, a
`[` inside a class (`[[:alpha:]]`), an unescaped `{` that is no quantifier to ECMA-262
(`a{1, 2}`, which pydantic reads as a count), or a quantifier with nothing to repeat (`^*`,
`a++`). A counted `.` or `\s` longer than the ECMA-262 reading can build refuses the schema
too: with pydantic-core 2.50.5 a counted `.` builds up to 9,388 to 9,390 (10,080 to 10,082
in 1.3.9) and a counted `\s` up to 13,362 to 13,364 (14,528 to 14,530), while a
`^.{1,n}$`-shaped length cap builds wherever 1.3.9 built it. A pattern sits where the
contract does not enforce it when a non-strict contract
drops the keyword around it (a `pattern` beside a `$ref`, inside `allOf`, in a schema-valued
`additionalProperties`, `patternProperties` or `propertyNames`): it is not read there,
as in 1.3.9, and a strict contract refuses those keywords.

The in-process framework adapters that decide through a `ToolCallGate` (LlamaIndex, Agno,
Haystack, DSPy, Strands Agents, Semantic Kernel, Microsoft Agent Framework) read a pattern
as pydantic does only, as in 1.3.9: a Python tool's schema is the one pydantic generated
from its annotations, and the tool validates its arguments with pydantic's reading. An MCP
server's own schema that such an adapter hands on (Strands' hooks, Agno's MCP toolkit,
Haystack's `MCPTool`, DSPy's `Tool.from_mcp_tool`) is read the same way in 1.3.10;
reading those as ECMA-262 is planned for 1.4.0.

Since 1.3.6 `const` and `enum` compare the JSON values the tool receives (`enum: [1]`
does not admit `true`, `const: 0` does not admit `false`), and a `const` or `enum` on the
arguments object itself applies. A keyword in a schema with no `type` applies to the JSON
kinds it governs (`maximum` to numbers, `maxLength` to strings), and a nested optional
property admits `null` only where its schema does. An object with two keys equal under
casefold (`path` and `Path`) is refused at any depth. A door reading JSON refuses nesting
past 32 levels (64 for `airlock run`); an in-process adapter refuses an argument nested
more than 512 levels deep, on every Python.

### Numbers

A door decides a number only where every reader reads the same value (1.3.6). An integer
below 2^53 passes, and so does a number whose decimal value is that of its double's
shortest spelling (`0.1`, `19.99`, `2.5e-8`, `-0`). From 2^53 on, a number must be a
double's exact value (`9007199254740992`, `1e22`). Any other number is refused as
`number_reading` (`airlock check` exits 1): `1.0000000000000001`, `9007199254740993` and
`1e23` each read as one value in Python's `Decimal` or Java's `BigDecimal` and as another
in JavaScript or a `double`. A number past a double's range (`1e400`) or an integer longer
than 4,300 digits is unreadable input (`airlock check` exits 2). Send a number whose exact
digits matter as a string.

### `x-airlock`: role and limits

`x-airlock` on a top-level property is an object (0.17.0): `role` (as `x-airlock-role`),
`max_bytes` (the argument's UTF-8 JSON encoding may not be longer) and `allow_hosts` (a URL
argument's host must be one of these; `*.example.com` matches subdomains; a URL with a
backslash, `%5c` or user information in its authority is refused, since parsers disagree on
its host). The limits are
checked before any gate runs, so a refused call spends no rate token; the verdict's
`rule_id` is `x-airlock`. An unknown key, a wrong type, two different roles, or a limit on
a nested property (which nothing would check) refuses the schema itself.

```json
{"url": {"type": "string", "x-airlock": {"role": "url", "allow_hosts": ["api.example.com"]}},
 "body": {"type": "string", "x-airlock": {"max_bytes": 4096}}}
```

### Argument roles

`x-airlock-role` on a top-level property says what the argument is, so the value gates
read it right (the same roles as [`@argument_roles`](../guide/argument-roles.md)):

| Role | Effect |
| --- | --- |
| `path` | a top-level string, and (1.3.10) each string item of its arrays, is checked as a filesystem path whatever its shape; a key or property inside it is read by the nested rule, as under a path-named key |
| `url` | a top-level string is checked as a URL whatever its shape |
| `command` | a shell command by design: not screened for shell syntax, not read as a path or URL |
| `free_text` | prose or code: not read as a path, URL, serialized object or shell syntax; still screened for secrets |
| `secret_ok` | may carry a credential: not screened for secrets |
| `path_segment` | one URL path segment (1.3.0): a value with `/`, `\`, `?`, `#`, a control character, `.` or `..`, as written or once decoded, is refused as `path_segment_escape` |

## The verdict

```json
{
  "schema": "airlock.verdict/v1",
  "request_id": "toolu_01",
  "decision": "deny",
  "reason": "AIRLOCK_BLOCK: ...",
  "fix_hints": ["..."],
  "block_reason": "path_violation",
  "rule_id": "...",
  "policy_layer": "filesystem",
  "retryable": false,
  "updated_arguments": null,
  "shadow_refusals": [],
  "policy_digest": "4e1f...",
  "input_digest": "9b07..."
}
```

- `decision` is `allow`, `ask` or `deny`. `ask` means the policy escalated the call (an
  escalated tool, a shell `ask` rule, a data-flow or irreversible-action approval) and
  names no approver of its own, and every later gate passed: the host should ask the
  person. A call a later gate refuses is `deny`, never `ask`. When the policy names an
  approver, the approver decides and the verdict is `allow` or `deny`.
- `reason` and `fix_hints` are written for the model. `rule_id` and `policy_layer` are for
  the operator; the hook adapters never show them to the model.
- `updated_arguments` is set when the gates changed an argument (a masked secret, a path
  resolved under `bind_resolved_paths`): the call may run only with these.
- `policy_digest` names the policy that decided, read when it decided; `input_digest` the
  tool and arguments. Since 1.3.10 the audit record of a refusal the door writes itself
  (arguments it cannot read, a schema it cannot build, a check that failed) carries the
  same `policy_digest`, an optional key the SIEM exports carry.

The policy a call is decided under is read once per call (1.3.10): a policy file is loaded
once per check, its `[airlock]` table and the hook's anchoring from the same load, and a
policy resolver is asked once, in the context the call is decided in. A copy the door makes
of a policy keeps its class and its freeze, and a door that defers escalations to its host
verifies a frozen policy at each call, as `@Airlock` does: a change since `freeze()`
refuses the call (`frozen_policy_digest`).

## Exit codes and status codes

`airlock check` exits 0 on allow, 1 on deny or ask, 2 when it could not read the request,
the policy or the command line. `airlock serve` answers 200 with a verdict, and any other
status means the request was not decided: a client must treat it as deny.
