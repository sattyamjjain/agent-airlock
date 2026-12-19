# TypeScript client

Status: active. This is the client in active development. The Go, Rust, Java and .NET
clients are in maintenance since 19 December 2026: they get fixes and move with the wire
schema, and get no new features.

`@agent-airlock/client` (in `clients/typescript/`) asks a running
[`airlock serve`](../doors/serve.md) whether a tool call may run, from TypeScript, and
guards Vercel AI SDK and OpenAI Agents SDK tools with it. Its types are generated from the Python package's
wire schemas (`scripts/gen_ts_types.py`), and its tests run every shared
[door vector](../doors/hooks.md#door-vectors) through a real `airlock serve`, so the
client reads exactly the verdicts the Python decision gives.

It fails closed: no server, a refused token, a timeout, an answer that is not a verdict or a
verdict for another request all come back as a `deny`, never as an exception and never as
an allow. The answer is read strictly: a key repeated in any object makes it "not JSON"
(`JSON.parse` would keep the last one, so `{"decision":"deny","decision":"allow"}` would
read as an allow); not one JSON object, `request_id`, `decision` or `input_digest` missing,
a decision other than `allow`, `deny` or `ask`, a known field of the wrong type or a
`schema` other than `airlock.verdict/v1` makes it "not a verdict" (an unknown field is
ignored). When the request names a `request_id`, a verdict for any other id is refused.

```ts
import { AirlockClient, guardTools } from "@agent-airlock/client";

const airlock = new AirlockClient({ url: "unix:/run/airlock/serve.sock" });

// One call
const verdict = await airlock.check({
  schema: "airlock.check/v1",
  tool: { name: "read_file", input_schema: { type: "object", properties: { path: { type: "string" } } } },
  arguments: { path: "./notes.md" },
});

// Every Vercel AI SDK tool: a refusal becomes the tool's result and the tool does not run
const tools = guardTools({ weather, readFile }, airlock);
```

| Option | |
|---|---|
| `url` | `http://host:port`, `https://...` or `unix:/path`; default `$AIRLOCK_SERVE_URL`, else `http://127.0.0.1:8765` |
| `token` / `tokenFile` | the bearer token, or a file holding it (`$AIRLOCK_SERVE_TOKEN_FILE`); optional on a Unix socket |
| `timeoutMs` | default 5000; past it the check is a `deny` |

`guardTools` reads each tool's JSON Schema from `inputSchema.jsonSchema` (what the AI SDK's
`jsonSchema()` and `zodSchema()` produce), or from the `schemaOf` option; a tool with neither
is refused when it is wrapped, not run unchecked. An `ask` verdict is refused: the guard has
no person to ask.

## OpenAI Agents SDK

```ts
import { Agent, MCPServerStdio } from "@openai/agents";
import { AirlockClient, airlockToolInputGuardrail, guardFunctionTools } from "@agent-airlock/client";

const airlock = new AirlockClient();

// Function tools: Airlock checks each call before invoke, against the tool's parameters
const agent = new Agent({ name: "ops", tools: guardFunctionTools([readFile, deploy], airlock) });

// Tools from an MCP server: the same check as a tool input guardrail
const server = new MCPServerStdio({
  fullCommand: "npx -y @modelcontextprotocol/server-filesystem ./data",
  toolInputGuardrails: [airlockToolInputGuardrail(airlock)],
});
```

`guardFunctionTools` wraps each function tool's `invoke`: a refusal becomes the tool's output
and the tool does not run, and arguments the checks changed (a stripped ghost argument, a
masked secret) are what the tool receives. Hosted tools run at the model provider, out of
Airlock's sight, and pass through; a tool that runs locally but is not a function tool
(computer, shell, apply_patch) is refused when it is wrapped.

A tool input guardrail can only allow or reject a call, so `airlockToolInputGuardrail`
refuses a call whose arguments Airlock would change. It reads the tool's schema from the
agent's tools, or from its `schemaOf` option. The SDK opens every MCP schema it converts
(`additionalProperties: true` unless `convertSchemasToStrict`), so a schema read from the
agent's tools is closed before the check; the first schema seen for a tool is pinned, and a
later, different one is refused. Tools are matched by namespace and name, a name two tools
share is refused, and a namespaced tool is checked under its qualified name (`fs.read`).

Both forms check exactly what the tool receives: the arguments are parsed once, a number
JSON cannot carry (`1e400`) is refused, and the tool gets the checked value re-serialized,
never the model's raw string. A run cancelled while Airlock answered does not run the tool. Checked against `@openai/agents-core` 0.23.1:
the tests run a real agent, with a scripted model, against a real `airlock serve`, both
with the wrapped tools and with the guardrail on a function tool.

## Install

```console
$ npm install @agent-airlock/client
```

Each release is tagged `ts-client-vX.Y.Z` and published from
`.github/workflows/publish-npm.yml` with npm provenance, after the client's tests pass against
an `airlock serve` from the same commit; `npm audit signatures` verifies it. To build from the
repository instead: `npm ci && npm run build` in `clients/typescript`.
