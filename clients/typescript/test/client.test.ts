/**
 * The client against a real `airlock serve`, the Vercel AI SDK guard against a stub, and the
 * OpenAI Agents SDK guard through a real SDK run (a scripted model) against a real server.
 *
 * `AIRLOCK_PYTHON` names the interpreter with agent-airlock installed (default `python3`);
 * the conformance test starts `airlock serve` with it once per door-vector configuration
 * and fails, not skips, when it cannot.
 */

import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { chmodSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { after, describe, test } from "node:test";

import {
  Agent,
  mcpToFunctionTool,
  run,
  setTracingDisabled,
  tool,
  toolNamespace,
  Usage,
  type MCPServer,
  type Model,
  type ModelRequest,
  type ModelResponse,
} from "@openai/agents-core";

import {
  AirlockClient,
  airlockToolInputGuardrail,
  guardFunctionTools,
  guardTools,
  type AgentsToolLike as AgentsTool,
  type CheckRequest,
  type Verdict,
} from "../src/index.js";
import { parseStrict, RepeatedKey } from "../src/strict-json.js";

const REPO = resolve(import.meta.dirname, "..", "..", "..", "..");
const VECTORS = join(REPO, "conformance", "door_vectors", "v1");
const PYTHON = process.env.AIRLOCK_PYTHON ?? "python3";

interface Served {
  url: string;
  process: ChildProcess;
}

const running: ChildProcess[] = [];
const stubs: Server[] = [];
after(() => {
  for (const child of running) child.kill("SIGTERM");
  for (const server of stubs) {
    server.closeAllConnections();
    server.close();
  }
});

function serve(policy: unknown, options: { tcp?: boolean } = {}): Promise<Served> {
  const dir = mkdtempSync(join(tmpdir(), "alk-"));
  const policyPath = join(dir, "policy.json");
  writeFileSync(policyPath, JSON.stringify(policy));
  chmodSync(policyPath, 0o600);
  const args = ["-m", "agent_airlock.cli", "serve", "--policy", policyPath];
  let url = "";
  if (options.tcp) {
    const tokenFile = join(dir, "token");
    writeFileSync(tokenFile, "t".repeat(40) + "\n");
    chmodSync(tokenFile, 0o600);
    args.push("--port", "0", "--token-file", tokenFile);
  } else {
    const socket = join(dir, "s.sock");
    args.push("--socket", socket);
    url = `unix:${socket}`;
  }
  const child = spawn(PYTHON, args, { env: { ...process.env, AIRLOCK_STATE_DIR: join(dir, "state") } });
  running.push(child);
  return new Promise((ok, fail) => {
    let err = "";
    const timer = setTimeout(() => fail(new Error(`airlock serve did not start:\n${err}`)), 30_000);
    child.stderr?.on("data", (chunk: Buffer) => {
      err += chunk.toString();
      const match = /listening on (\S+)/.exec(err);
      if (match) {
        clearTimeout(timer);
        if (options.tcp) {
          const address = match[1] ?? "";
          url = address.startsWith("http") ? address : `http://${address}`;
        }
        ok({ url, process: child });
      }
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      fail(new Error(`airlock serve exited ${code}:\n${err}`));
    });
  });
}

interface Vector {
  id: string;
  request: CheckRequest;
  expect: Record<string, unknown>;
}

describe("conformance: the shared door vectors through airlock serve", () => {
  const files = readdirSync(VECTORS).filter((f) => f.endsWith(".json") && f !== "index.json").sort();
  test("the vectors are there", () => assert.ok(files.length >= 10));
  for (const file of files) {
    const data = JSON.parse(readFileSync(join(VECTORS, file), "utf8")) as {
      configurations: Array<{ id: string; policy: unknown; vectors: Vector[] }>;
    };
    for (const configuration of data.configurations) {
      test(`${file} / ${configuration.id}`, async () => {
        const served = await serve(configuration.policy);
        const client = new AirlockClient({ url: served.url });
        const failures: string[] = [];
        for (const vector of configuration.vectors) {
          const verdict = (await client.check(vector.request)) as unknown as Record<string, unknown>;
          for (const [key, value] of Object.entries(vector.expect)) {
            if (verdict[key] !== value) failures.push(`${vector.id}: ${key} ${String(verdict[key])} != ${String(value)}`);
          }
        }
        served.process.kill("SIGTERM");
        assert.deepEqual(failures, []);
      });
    }
  }
});

describe("the client", () => {
  const request: CheckRequest = {
    schema: "airlock.check/v1",
    tool: { name: "lookup", input_schema: { type: "object", properties: { city: { type: "string" } } } },
    arguments: { city: "Pune" },
  };

  test("an unreachable server is a deny, not an exception", async () => {
    const verdict = await new AirlockClient({ url: "unix:/nonexistent/airlock.sock", timeoutMs: 500 }).check(request);
    assert.equal(verdict.decision, "deny");
    assert.equal(verdict.rule_id, "client_error");
  });

  test("a URL that is not http, https or unix is a deny", async () => {
    const verdict = await new AirlockClient({ url: "ftp://example.com" }).check(request);
    assert.equal(verdict.decision, "deny");
  });

  test("over TCP the token is sent, and a wrong one is a deny", async () => {
    const served = await serve({ schema_version: 1, allowed_tools: ["lookup"], default_deny: true }, { tcp: true });
    const good = await new AirlockClient({ url: served.url, token: "t".repeat(40) }).check(request);
    assert.equal(good.decision, "allow");
    const bad = await new AirlockClient({ url: served.url, token: "x".repeat(40) }).check(request);
    assert.equal(bad.decision, "deny");
    const denied = await new AirlockClient({ url: served.url, token: "t".repeat(40) }).check({
      ...request,
      tool: { ...request.tool, name: "wipe" },
    });
    assert.equal(denied.decision, "deny");
    assert.match(denied.reason ?? "", /^AIRLOCK_BLOCK/);
    assert.equal(bad.retryable, false); // a refused token fails the same way every time
    assert.match(bad.reason ?? "", /HTTP 401/);
    served.process.kill("SIGTERM");
  });

  test("a server that trickles bytes is refused at the deadline", async () => {
    const server = createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      const timer = setInterval(() => res.write(" "), 100);
      res.on("close", () => clearInterval(timer));
    });
    await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
    const { port } = server.address() as AddressInfo;
    const started = Date.now();
    const verdict = await new AirlockClient({ url: `http://127.0.0.1:${port}`, timeoutMs: 500 }).check(request);
    server.close();
    assert.equal(verdict.decision, "deny");
    assert.ok(Date.now() - started < 3000, "the deadline held");
    assert.equal(verdict.retryable, true);
  });

  test("a token file that cannot be read is a deny, not an exception", async () => {
    const client = new AirlockClient({ url: "http://127.0.0.1:9", tokenFile: "/nonexistent/token" });
    const verdict = await client.check(request);
    assert.equal(verdict.decision, "deny");
    assert.match(verdict.reason ?? "", /token file/);
    assert.equal(verdict.retryable, false);
  });

  test("an allow whose updated_arguments is not an object is a deny", async () => {
    const server = createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ decision: "allow", request_id: "r", input_digest: "", updated_arguments: "x" }));
    });
    await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
    const { port } = server.address() as AddressInfo;
    const verdict = await new AirlockClient({ url: `http://127.0.0.1:${port}` }).check(request);
    server.close();
    assert.equal(verdict.decision, "deny");
  });

  const ALLOW = '{"schema":"airlock.verdict/v1","request_id":"r","decision":"allow","input_digest":"d"}';

  /** A stub that answers every check with `body`, status 200; closed when the file ends. */
  async function answering(body: string): Promise<string> {
    const server = createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) });
        res.end(body);
      });
    });
    stubs.push(server);
    await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
    const { port } = server.address() as AddressInfo;
    return `http://127.0.0.1:${port}`;
  }

  function refusedByTheClient(verdict: Verdict, says: RegExp): void {
    assert.equal(verdict.decision, "deny");
    assert.equal(verdict.rule_id, "client_error");
    assert.equal(verdict.block_reason, "policy_indeterminate");
    assert.equal(verdict.retryable, false);
    assert.match(verdict.reason ?? "", /^AIRLOCK_BLOCK: .*, so the call is refused$/);
    assert.match(verdict.reason ?? "", says);
  }

  test("an answer with a key repeated in any object is a deny", async () => {
    const answers = [
      '{"decision":"deny","decision":"allow","request_id":"r","input_digest":""}',
      '{"decision":"deny","\\u0064ecision":"allow","request_id":"r","input_digest":""}',
      '{"decision":"allow","request_id":"r","input_digest":"","updated_arguments":{"path":"a","path":"/etc/passwd"}}',
    ];
    for (const answer of answers) {
      const verdict = await new AirlockClient({ url: await answering(answer) }).check(request);
      refusedByTheClient(verdict, /not JSON \(a key repeats in one object\)/);
    }
  });

  test("a verdict for another request is a deny", async () => {
    const client = new AirlockClient({ url: await answering(ALLOW) });
    const other = await client.check({ ...request, request_id: "mine" });
    refusedByTheClient(other, /airlock serve answered for another request/);
    assert.equal(other.request_id, "mine");
    // A request that names no id (absent, null or empty) takes the verdict's own.
    assert.equal((await client.check(request)).decision, "allow");
    assert.equal((await client.check({ ...request, request_id: null })).decision, "allow");
    assert.equal((await client.check({ ...request, request_id: "" })).decision, "allow");
    assert.equal((await client.check({ ...request, request_id: "r" })).decision, "allow");
  });

  test("a verdict that names another schema, or a known field of the wrong type, is a deny", async () => {
    const answers = [
      '{"schema":"airlock.verdict/v2","request_id":"r","decision":"allow","input_digest":""}',
      '{"schema":null,"request_id":"r","decision":"allow","input_digest":""}',
      '{"request_id":"r","decision":"allow"}',
      '{"request_id":null,"decision":"allow","input_digest":""}',
      '{"request_id":"r","Decision":"allow","input_digest":""}',
      '{"request_id":"r","decision":"maybe","input_digest":""}',
      '{"request_id":"r","decision":"allow","input_digest":"","fix_hints":[1]}',
      '{"request_id":"r","decision":"allow","input_digest":"","fix_hints":null}',
      '{"request_id":"r","decision":"allow","input_digest":"","retryable":"no"}',
      '{"request_id":"r","decision":"allow","input_digest":"","reason":7}',
      '{"request_id":"r","decision":"allow","input_digest":"","shadow_refusals":[1]}',
      '{"request_id":"r","decision":"allow","input_digest":"","updated_arguments":[1]}',
      '["airlock.verdict/v1","r","allow"]',
    ];
    for (const answer of answers) {
      const verdict = await new AirlockClient({ url: await answering(answer) }).check(request);
      refusedByTheClient(verdict, /not a verdict/);
    }
    const later = await answering('{"request_id":"r","decision":"allow","input_digest":"","added_later":1}');
    assert.equal((await new AirlockClient({ url: later }).check(request)).decision, "allow");
  });
});

describe("the strict JSON reader", () => {
  test("a key repeated in any object is refused, however it is spelled", () => {
    for (const good of [
      '{"a":1}',
      '{"a":{"a":1},"b":[{"a":1},{"a":2}]}',
      '{"a":"a","b":"a","c":["a","a"]}',
      '{"a":"}","b":"{\\"a\\":1,\\"a\\":2}"}',
      '{"a\\"b":1,"a\\\\":2,"a":3}',
      '{"__proto__":1,"constructor":2}',
      "[]",
      " null ",
      '"text"',
    ]) {
      assert.deepEqual(parseStrict(good), JSON.parse(good), good);
    }
    for (const repeated of [
      '{"a":1,"a":2}',
      '{"x":{"a":1,"a":2}}',
      '[{"a":1,"b":2,"a":3}]',
      '{"a":[1,{"b":1}],"a":2}',
      '{"k":"v","x":{"k":1},"k":2}',
      '{"a":1,"\\u0061":2}',
      '{"a\\"":1,"a\\"":2}',
      '{"__proto__":1,"__proto__":2}',
      '{ "a" : 1 , "a" : 2 }',
    ]) {
      assert.throws(() => parseStrict(repeated), RepeatedKey, repeated);
    }
  });

  test("anything JSON.parse refuses is refused", () => {
    for (const bad of ['{"a":1} {"a":2}', '{"a":1', "", '{"a":1,}', "{'a':1}", '{"a":"\\x"}', "﻿{}", "NaN"]) {
      assert.throws(() => parseStrict(bad), SyntaxError, bad);
    }
  });
});

describe("guardTools (Vercel AI SDK)", () => {
  function stub(verdict: Partial<Verdict>): AirlockClient {
    return {
      check: async () => ({ schema: "airlock.verdict/v1", request_id: "r", input_digest: "", decision: "allow", ...verdict }),
    } as unknown as AirlockClient;
  }
  const schema = { type: "object", properties: { city: { type: "string" } } };
  const run = (tool: { execute?: unknown } | undefined) =>
    (tool?.execute as unknown as (input: unknown) => Promise<unknown>);

  test("an allowed call runs with the arguments the gates passed on", async () => {
    const seen: unknown[] = [];
    const tools = guardTools(
      { lookup: { inputSchema: { jsonSchema: schema }, execute: (input: never) => seen.push(input) } },
      stub({ decision: "allow", updated_arguments: { city: "Pune" } }),
    );
    await run(tools.lookup)({ city: "Pune", admin: true });
    assert.deepEqual(seen, [{ city: "Pune" }]);
  });

  test("a refusal is the tool's result and the tool does not run", async () => {
    let ran = false;
    const tools = guardTools(
      { wipe: { inputSchema: { jsonSchema: schema }, execute: () => (ran = true) } },
      stub({ decision: "deny", reason: "AIRLOCK_BLOCK: no", fix_hints: ["ask for less"] }),
    );
    const result = await run(tools.wipe)({});
    assert.equal(ran, false);
    assert.match(String(result), /^AIRLOCK_BLOCK: no\nFix hints:\n- ask for less$/);
  });

  test("ask is refused: no person can be asked", async () => {
    const tools = guardTools(
      { deploy: { inputSchema: { jsonSchema: schema }, execute: () => "deployed" } },
      stub({ decision: "ask", reason: "AIRLOCK_BLOCK: needs a person." }),
    );
    assert.match(String(await run(tools.deploy)({})), /No person can be asked/);
  });

  test("a tool's execute runs with its own this", async () => {
    const tool = {
      inputSchema: { jsonSchema: schema },
      prefix: "city:",
      execute(this: { prefix: string }, input: { city: string }) {
        return this.prefix + input.city;
      },
    };
    const tools = guardTools({ lookup: tool }, stub({ decision: "allow" }));
    assert.equal(await run(tools.lookup)({ city: "Pune" }), "city:Pune");
  });

  test("a tool with no schema is refused at wrap time", () => {
    assert.throws(() => guardTools({ x: { execute: () => 1 } }, stub({})), /no JSON Schema/);
  });
});

describe("guardFunctionTools (OpenAI Agents SDK, a real run)", () => {
  setTracingDisabled(true);
  const schema: { type: "object"; properties: { city: { type: "string" } }; required: "city"[]; additionalProperties: false } = {
    type: "object",
    properties: { city: { type: "string" } },
    required: ["city"],
    additionalProperties: false,
  };
  const policy = { schema_version: 1, allowed_tools: ["lookup"], default_deny: true };

  /** A model that calls `lookup` once with `args`, then answers with the tool's output. */
  function scripted(args: Record<string, unknown>): Model {
    let turn = 0;
    return {
      async getResponse(request: ModelRequest): Promise<ModelResponse> {
        turn += 1;
        if (turn === 1) {
          return {
            usage: new Usage(),
            output: [
              { type: "function_call", callId: "call-1", name: "lookup", arguments: JSON.stringify(args), status: "completed" },
            ],
          };
        }
        const items = Array.isArray(request.input) ? request.input : [];
        const result = items.find((item) => (item as { type?: string }).type === "function_call_result") as
          | { output?: { text?: string } | string }
          | undefined;
        const text = typeof result?.output === "string" ? result.output : (result?.output?.text ?? "");
        return {
          usage: new Usage(),
          output: [
            { type: "message", role: "assistant", status: "completed", content: [{ type: "output_text", text }] },
          ],
        };
      },
      async *getStreamedResponse() {
        throw new Error("not streamed");
      },
    };
  }

  function lookup(seen: Array<Record<string, unknown>>) {
    return tool({
      name: "lookup",
      description: "Look up a city",
      parameters: schema,
      strict: true,
      execute: async (input) => {
        seen.push(input as Record<string, unknown>);
        return `weather for ${(input as { city: string }).city}`;
      },
    });
  }

  test("an allowed call runs, with the arguments the gates passed on", async () => {
    const served = await serve(policy);
    const seen: Array<Record<string, unknown>> = [];
    const client = new AirlockClient({ url: served.url });
    const [guarded] = guardFunctionTools([lookup(seen)], client);
    const agent = new Agent({ name: "a", instructions: "x", tools: [guarded!], model: scripted({ city: "Pune", force: true }) });
    const result = await run(agent, "go");
    served.process.kill("SIGTERM");
    assert.equal(seen.length, 1);
    assert.equal(seen[0]?.city, "Pune");
    assert.equal("force" in (seen[0] ?? {}), false, "the ghost argument reached the tool");
    assert.equal(result.finalOutput, "weather for Pune");
  });

  test("a tool outside the policy does not run; the model reads the refusal", async () => {
    const served = await serve({ ...policy, allowed_tools: ["other"] });
    const seen: Array<Record<string, unknown>> = [];
    const [guarded] = guardFunctionTools([lookup(seen)], new AirlockClient({ url: served.url }));
    const agent = new Agent({ name: "a", instructions: "x", tools: [guarded!], model: scripted({ city: "Pune" }) });
    const result = await run(agent, "go");
    served.process.kill("SIGTERM");
    assert.equal(seen.length, 0);
    assert.match(String(result.finalOutput), /AIRLOCK_BLOCK/);
  });

  test("a server that cannot be reached refuses the call", async () => {
    const seen: Array<Record<string, unknown>> = [];
    const client = new AirlockClient({ url: "unix:/nonexistent/airlock.sock", timeoutMs: 500 });
    const [guarded] = guardFunctionTools([lookup(seen)], client);
    const agent = new Agent({ name: "a", instructions: "x", tools: [guarded!], model: scripted({ city: "Pune" }) });
    const result = await run(agent, "go");
    assert.equal(seen.length, 0);
    assert.match(String(result.finalOutput), /AIRLOCK_BLOCK/);
  });

  test("a tool that runs here but is not a function tool is refused at wrap time", () => {
    const shell = { type: "shell", name: "shell" };
    assert.throws(() => guardFunctionTools([shell], new AirlockClient({ url: "unix:/x" })), /cannot check tool 'shell'/);
    const hosted = { type: "hosted_tool", name: "web_search" };
    assert.deepEqual(guardFunctionTools([hosted], new AirlockClient({ url: "unix:/x" })), [hosted]);
  });

  test("as a tool input guardrail in a real run, it reads the schema from the agent's tools", async () => {
    const served = await serve(policy);
    const client = new AirlockClient({ url: served.url });
    const outcomes: Array<{ seen: number; output: string }> = [];
    for (const args of [{ city: "Pune" }, { city: "Pune", force: true }]) {
      const seen: Array<Record<string, unknown>> = [];
      const guarded = tool({
        name: "lookup",
        description: "Look up a city",
        parameters: schema,
        strict: true,
        inputGuardrails: [airlockToolInputGuardrail(client)],
        execute: async (input) => {
          seen.push(input as Record<string, unknown>);
          return `weather for ${(input as { city: string }).city}`;
        },
      });
      const agent = new Agent({ name: "a", instructions: "x", tools: [guarded], model: scripted(args) });
      const result = await run(agent, "go");
      outcomes.push({ seen: seen.length, output: String(result.finalOutput) });
    }
    served.process.kill("SIGTERM");
    assert.deepEqual(outcomes[0], { seen: 1, output: "weather for Pune" });
    assert.equal(outcomes[1]?.seen, 0, "a call Airlock would change ran through the guardrail");
    assert.match(outcomes[1]?.output ?? "", /AIRLOCK_BLOCK/);
  });

  test("the input guardrail refuses a call it would have to change, and allows a clean one", async () => {
    const served = await serve(policy);
    const guardrail = airlockToolInputGuardrail(new AirlockClient({ url: served.url }), { schemaOf: () => schema });
    const agent = { getAllTools: undefined };
    const clean = await guardrail.run({ toolCall: { name: "lookup", arguments: '{"city":"Pune"}' }, agent, context: {} });
    const ghost = await guardrail.run({
      toolCall: { name: "lookup", arguments: '{"city":"Pune","force":true}' },
      agent,
      context: {},
    });
    const outside = await guardrail.run({ toolCall: { name: "rm", arguments: "{}" }, agent, context: {} });
    const notJson = await guardrail.run({ toolCall: { name: "lookup", arguments: "[1]" }, agent, context: {} });
    served.process.kill("SIGTERM");
    assert.deepEqual(clean.behavior, { type: "allow" });
    assert.equal(ghost.behavior.type, "rejectContent");
    assert.equal(outside.behavior.type, "rejectContent");
    assert.equal(notJson.behavior.type, "rejectContent");
  });
});

describe("guardFunctionTools and the guardrail: review findings", () => {
  const closedSchema = {
    type: "object",
    properties: { path: { type: "string" }, max_bytes: { type: "number", maximum: 4096 } },
    required: ["path"],
    additionalProperties: false,
  };

  function capture(verdict: Partial<Verdict> = {}): { client: AirlockClient; seen: CheckRequest[] } {
    const seen: CheckRequest[] = [];
    const client = {
      check: async (request: CheckRequest) => {
        seen.push(request);
        return { schema: "airlock.verdict/v1", request_id: "r", input_digest: "", decision: "allow", ...verdict };
      },
    } as unknown as AirlockClient;
    return { client, seen };
  }

  function fakeTool(name: string, received: string[]) {
    return {
      type: "function",
      name,
      parameters: closedSchema,
      invoke: async (_context: unknown, input: string) => {
        received.push(input);
        return "ran";
      },
    };
  }

  test("a number JSON cannot carry is refused, and the tool gets exactly what was checked", async () => {
    const received: string[] = [];
    const { client, seen } = capture();
    const [guarded] = guardFunctionTools([fakeTool("read", received)], client);
    const invoke = guarded!.invoke as unknown as (c: unknown, i: string) => Promise<unknown>;
    assert.match(String(await invoke({}, '{"path":"a","max_bytes":1e400}')), /AIRLOCK_BLOCK/);
    assert.deepEqual(received, []);
    assert.equal(seen.length, 0, "a value that cannot be checked is never sent");
    await invoke({}, '{"path":"a",  "max_bytes":10}');
    assert.deepEqual(received, ['{"path":"a","max_bytes":10}']);
  });

  test("a run cancelled while Airlock answered does not run the tool", async () => {
    const received: string[] = [];
    const [guarded] = guardFunctionTools([fakeTool("read", received)], capture().client);
    const invoke = guarded!.invoke as unknown as (c: unknown, i: string, d: unknown) => Promise<unknown>;
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(invoke({}, '{"path":"a"}', { signal: controller.signal }));
    assert.deepEqual(received, []);
  });

  test("a namespaced tool keeps its namespace and is checked under its qualified name", async () => {
    const lookup = tool({ name: "read", description: "r", parameters: closedSchema as never, strict: true, execute: async () => "x" });
    const [inFs] = toolNamespace({ name: "fs", description: "files", tools: [lookup] });
    const { client, seen } = capture();
    const [guarded] = guardFunctionTools([inFs!], client);
    const symbols = Object.getOwnPropertySymbols(guarded!).map((k) => k.description);
    assert.ok(symbols.includes("functionToolNamespace"), "the wrapped copy lost the SDK's namespace");
    const invoke = guarded!.invoke as unknown as (c: unknown, i: string) => Promise<unknown>;
    await invoke({}, '{"path":"a"}');
    assert.equal(seen[0]?.tool.name, "fs.read");
  });

  test("the guardrail closes the open schema the SDK gives an MCP tool", async () => {
    const server = { name: "files" } as unknown as MCPServer;
    const converted = mcpToFunctionTool({ name: "read", description: "r", inputSchema: closedSchema } as never, server, false);
    assert.equal((converted.parameters as { additionalProperties?: unknown }).additionalProperties, true);
    const { client, seen } = capture({ decision: "allow" });
    const guardrail = airlockToolInputGuardrail(client);
    const agent = { getAllTools: async () => [converted as unknown as AgentsTool] };
    await guardrail.run({ toolCall: { name: "read", arguments: '{"path":"a"}' }, agent, context: {} });
    assert.equal((seen[0]?.tool.input_schema as { additionalProperties?: unknown }).additionalProperties, false);
  });

  test("the guardrail refuses a tool whose schema changed since it was first seen", async () => {
    let schema: Record<string, unknown> = closedSchema;
    const agent = { getAllTools: async () => [{ type: "function", name: "read", parameters: schema } as AgentsTool] };
    const guardrail = airlockToolInputGuardrail(capture().client);
    const call = { toolCall: { name: "read", arguments: '{"path":"a"}' }, agent, context: {} };
    assert.deepEqual((await guardrail.run(call)).behavior, { type: "allow" });
    schema = { ...closedSchema, properties: { path: { type: "string" }, cmd: { type: "string" } } };
    assert.equal((await guardrail.run(call)).behavior.type, "rejectContent");
  });

  test("the guardrail matches on namespace and refuses an ambiguous name", async () => {
    const fs = { type: "function", name: "read", parameters: closedSchema } as AgentsTool;
    Object.defineProperty(fs, Symbol("functionToolNamespace"), { value: "fs" });
    const web = { type: "function", name: "read", parameters: { type: "object", properties: {} } } as AgentsTool;
    Object.defineProperty(web, Symbol("functionToolNamespace"), { value: "web" });
    const { client, seen } = capture();
    const guardrail = airlockToolInputGuardrail(client);
    const agent = { getAllTools: async () => [web, fs] };
    await guardrail.run({ toolCall: { name: "read", namespace: "fs", arguments: '{"path":"a"}' }, agent, context: {} });
    assert.equal(seen[0]?.tool.name, "fs.read");
    assert.deepEqual((seen[0]?.tool.input_schema as { required?: unknown }).required, ["path"]);
    const twice = { getAllTools: async () => [fs, fs] };
    const ambiguous = await guardrail.run({ toolCall: { name: "read", namespace: "fs", arguments: "{}" }, agent: twice, context: {} });
    assert.equal(ambiguous.behavior.type, "rejectContent");
  });
});
