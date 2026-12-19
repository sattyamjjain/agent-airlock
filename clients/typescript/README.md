# @agent-airlock/client

Status: active. This is the client in active development. The Go, Rust, Java and .NET
clients are in maintenance since 19 December 2026: they get fixes and move with the wire
schema, and get no new features.

Ask [agent-airlock](https://github.com/sattyamjjain/agent-airlock) whether an AI agent's
tool call may run, from TypeScript. The client talks to `airlock serve` (a local decision
service) and gets back Airlock's verdict: allow, deny or ask, the reason and fix hints a
model can read, and the arguments the checks passed on.

It fails closed: no server, a refused token, a timeout or an answer that is not a verdict
all come back as a `deny`. No runtime dependencies; Node 18 or later.

```sh
npm install @agent-airlock/client
```

```ts
import { AirlockClient } from "@agent-airlock/client";

const airlock = new AirlockClient({ url: "unix:/run/airlock/serve.sock" });
const verdict = await airlock.check({
  schema: "airlock.check/v1",
  tool: { name: "read_file", input_schema: { type: "object", properties: { path: { type: "string" } } } },
  arguments: { path: "/etc/passwd" },
});
if (verdict.decision !== "allow") throw new Error(verdict.reason ?? "refused");
```

`url` defaults to `$AIRLOCK_SERVE_URL`, else `http://127.0.0.1:8765`; a token comes from
`token` or the file `tokenFile` (`$AIRLOCK_SERVE_TOKEN_FILE`).

## Vercel AI SDK

```ts
import { AirlockClient, guardTools } from "@agent-airlock/client";

const tools = guardTools({ weather, readFile }, new AirlockClient());
```

Each tool's `execute` asks Airlock first. A refusal becomes the tool's result (the model
reads the reason and fix hints) and the tool does not run; arguments the checks changed are
what `execute` receives. The JSON Schema comes from the tool's `inputSchema.jsonSchema`,
or from `schemaOf` for anything else; a tool with neither is refused when it is wrapped.

## OpenAI Agents SDK

```ts
import { AirlockClient, airlockToolInputGuardrail, guardFunctionTools } from "@agent-airlock/client";

const tools = guardFunctionTools([readFile, deploy], new AirlockClient());
// MCP servers: new MCPServerStdio({ ..., toolInputGuardrails: [airlockToolInputGuardrail(client)] })
```

Each function tool's `invoke` asks Airlock first, with the same refusal and changed-argument
handling. Hosted tools pass through; any other local tool type is refused when it is
wrapped. The guardrail form can only allow or reject, so it refuses a call whose arguments
Airlock would change.

Types are generated from the Python package's wire schemas (`airlock.check/v1`,
`airlock.verdict/v1`). The tests run every shared door vector through a real
`airlock serve`.
