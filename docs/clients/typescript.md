# TypeScript client

`@agent-airlock/client` (in `clients/typescript/`) asks a running
[`airlock serve`](../doors/serve.md) whether a tool call may run, from TypeScript, and
guards Vercel AI SDK tools with it. Its types are generated from the Python package's
wire schemas (`scripts/gen_ts_types.py`), and its tests run every shared
[door vector](../doors/hooks.md#door-vectors) through a real `airlock serve`, so the
client reads exactly the verdicts the Python decision gives.

It fails closed: no server, a refused token, a timeout or an answer that is not a verdict
all come back as a `deny`, never as an exception and never as an allow.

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

## Install

The package is published as `@agent-airlock/client` once the npm organization exists;
until then, build it from the repository (`npm ci && npm run build` in `clients/typescript`).
Releases are tagged `ts-client-vX.Y.Z` and published with npm provenance
(`.github/workflows/publish-npm.yml`).
