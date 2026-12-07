/**
 * OpenAI Agents SDK (JavaScript): function tools checked by Airlock before they run.
 *
 * `guardFunctionTools(tools, client)` returns copies of the agent's tools in which every
 * function tool's `invoke` first asks `airlock serve`, against the tool's own JSON Schema
 * (`parameters`). A refusal is the tool's output (the refusal and its fix hints, which the
 * model reads) and the tool does not run; arguments the gates changed are what the tool
 * receives. Hosted tools run on the model provider, where Airlock cannot see them, and pass
 * through. Any other tool that runs here (computer, shell, apply_patch) is refused at wrap
 * time rather than run unchecked.
 *
 * `airlockToolInputGuardrail(client)` is the same check as a tool input guardrail, for the
 * tools the SDK converts from an MCP server (`toolInputGuardrails` on `MCPServerStdio`,
 * `MCPServerStreamableHttp` or `MCPServerSSE`). A guardrail can only allow or reject, so a
 * call whose arguments the gates would change is refused there. The SDK opens every MCP
 * schema it converts (`additionalProperties: true` unless `convertSchemasToStrict`), so a
 * schema the guardrail reads from the agent's tools is closed before it is checked, and the
 * first schema it sees for a tool is pinned: a later, different one is refused. Pass
 * `schemaOf` (built from `server.listTools()`) to check against the server's own listing.
 *
 * Both check exactly what the tool receives: the arguments are parsed once, refused when
 * they hold a number JSON cannot carry (`1e400` parses to Infinity), and the tool gets the
 * checked value re-serialized, never the model's raw string.
 *
 * Neither imports the SDK: both work on the shapes below, which `@openai/agents-core`'s
 * `FunctionTool` and `ToolInputGuardrailDefinition` satisfy.
 */

import { refusal, type AirlockClient } from "./client.js";
import type { Verdict } from "./types.js";
import { refusalText } from "./vercel-ai.js";

/** The fields of an SDK tool the guard reads and replaces. */
export interface AgentsToolLike {
  type: string;
  name: string;
  parameters?: unknown;
  invoke?: (runContext: never, input: string, details?: never) => Promise<unknown>;
  [key: string]: unknown;
}

/** The part of a function call a tool input guardrail is handed. */
export interface AgentsToolCallLike {
  name: string;
  arguments: string;
  callId?: string;
  namespace?: string;
}

/** The SDK's tool input guardrail definition, as `toolInputGuardrails` takes it. */
export interface AgentsInputGuardrail {
  type: "tool_input";
  name: string;
  run: (data: {
    toolCall: AgentsToolCallLike;
    agent: { getAllTools?: (context: never) => Promise<AgentsToolLike[]> };
    context: unknown;
  }) => Promise<{ behavior: { type: "allow" } | { type: "rejectContent"; message: string } }>;
}

export interface AgentsGuardOptions {
  /** Sent as the check's `context.session_id`. */
  sessionId?: string;
  /** A tool's JSON Schema when the guardrail cannot read it from the agent's tools. */
  schemaOf?: (name: string) => Record<string, unknown> | undefined;
}

const HOST = "openai-agents";

function finite(value: unknown): boolean {
  if (typeof value === "number") return Number.isFinite(value);
  if (Array.isArray(value)) return value.every(finite);
  if (value && typeof value === "object") return Object.values(value).every(finite);
  return true;
}

function argumentsOf(input: string): Record<string, unknown> | undefined {
  let value: unknown;
  try {
    value = input.trim() === "" ? {} : JSON.parse(input);
  } catch {
    return undefined;
  }
  if (!value || typeof value !== "object" || Array.isArray(value) || !finite(value)) return undefined;
  return value as Record<string, unknown>;
}

/** The SDK keeps a tool's namespace under a private symbol; this reads it without the SDK. */
function namespaceOf(tool: object): string | undefined {
  for (const key of Object.getOwnPropertySymbols(tool)) {
    if (key.description === "functionToolNamespace") {
      const value = (tool as Record<symbol, unknown>)[key];
      return typeof value === "string" && value ? value : undefined;
    }
  }
  return undefined;
}

function qualified(name: string, namespace: string | undefined): string {
  return namespace ? `${namespace}.${name}` : name;
}

function schemaOf(tool: AgentsToolLike): Record<string, unknown> | undefined {
  const schema = tool.parameters;
  return schema && typeof schema === "object" && !Array.isArray(schema)
    ? (schema as Record<string, unknown>)
    : undefined;
}

async function decide(
  client: AirlockClient,
  name: string,
  schema: Record<string, unknown>,
  input: string,
  callId: string | undefined,
  options: AgentsGuardOptions,
): Promise<{ verdict: Verdict; args?: Record<string, unknown> }> {
  const args = argumentsOf(input);
  if (!args) {
    const verdict = refusal("the tool's arguments are not a JSON object of finite values", "client", false);
    return { verdict: { ...verdict, fix_hints: ["Call the tool with its arguments as one JSON object"] } };
  }
  const verdict = await client.check({
    schema: "airlock.check/v1",
    host: HOST,
    tool: { name, input_schema: schema },
    arguments: args,
    context: { session_id: options.sessionId ?? null, tool_call_id: callId ?? null },
  });
  return { verdict, args };
}

export function guardFunctionTools<T extends AgentsToolLike>(
  tools: readonly T[],
  client: AirlockClient,
  options: AgentsGuardOptions = {},
): T[] {
  return tools.map((tool) => {
    if (tool.type === "hosted_tool") return tool; // runs at the provider, out of Airlock's sight
    if (tool.type !== "function" || typeof tool.invoke !== "function") {
      throw new Error(`airlock: cannot check tool '${tool.name}' (type ${tool.type}); leave it out`);
    }
    const schema = schemaOf(tool);
    if (!schema) throw new Error(`airlock: no JSON Schema for tool '${tool.name}'`);
    const invoke = tool.invoke as (this: unknown, c: unknown, i: string, d?: unknown) => Promise<unknown>;
    const name = qualified(tool.name, namespaceOf(tool));
    const guarded = async (
      runContext: unknown,
      input: string,
      details?: { toolCall?: { callId?: string }; signal?: AbortSignal },
    ): Promise<unknown> => {
      const { verdict, args } = await decide(client, name, schema, input, details?.toolCall?.callId, options);
      details?.signal?.throwIfAborted(); // a run cancelled while Airlock answered does not run the tool
      if (verdict.decision !== "allow" || !args) return refusalText(verdict);
      return invoke.call(tool, runContext, JSON.stringify(verdict.updated_arguments ?? args), details);
    };
    // A copy that keeps every property descriptor, the SDK's symbol-keyed namespace included.
    const copy = Object.create(Object.getPrototypeOf(tool), Object.getOwnPropertyDescriptors(tool)) as T;
    Object.defineProperty(copy, "invoke", { value: guarded, enumerable: true, writable: true, configurable: true });
    return copy;
  });
}

/** ``schema`` with ``additionalProperties: true`` closed, which the SDK sets on MCP tools. */
function closed(schema: Record<string, unknown> | undefined): Record<string, unknown> | undefined {
  if (!schema || schema.additionalProperties !== true) return schema;
  return { ...schema, additionalProperties: false };
}

export function airlockToolInputGuardrail(
  client: AirlockClient,
  options: AgentsGuardOptions = {},
): AgentsInputGuardrail {
  const pinned = new Map<string, string>();
  return {
    type: "tool_input",
    name: "airlock",
    run: async ({ toolCall, agent, context }) => {
      const name = qualified(toolCall.name, toolCall.namespace);
      const reject = (text: string) => ({ behavior: { type: "rejectContent" as const, message: text } });
      let schema = options.schemaOf?.(name);
      if (!schema && agent.getAllTools) {
        const tools = await agent.getAllTools(context as never);
        const found = tools.filter((tool) => tool.name === toolCall.name && namespaceOf(tool) === toolCall.namespace);
        if (found.length > 1) return reject(`AIRLOCK_BLOCK: more than one tool is named '${name}'.`);
        schema = found[0] ? closed(schemaOf(found[0])) : undefined;
      }
      if (!schema) return reject(`AIRLOCK_BLOCK: no JSON Schema is known for tool '${name}'.`);
      const fingerprint = JSON.stringify(schema);
      const seen = pinned.get(name);
      if (seen === undefined) pinned.set(name, fingerprint);
      else if (seen !== fingerprint) {
        return reject(`AIRLOCK_BLOCK: tool '${name}' changed its schema since it was first seen.`);
      }
      const { verdict, args } = await decide(client, name, schema, toolCall.arguments, toolCall.callId, options);
      if (verdict.decision !== "allow") {
        return { behavior: { type: "rejectContent", message: refusalText(verdict) } };
      }
      if (verdict.updated_arguments && JSON.stringify(verdict.updated_arguments) !== JSON.stringify(args)) {
        const text =
          "AIRLOCK_BLOCK: the call is allowed only with changed arguments, and a tool input " +
          "guardrail cannot change them. Call the tool again without the arguments Airlock removed or masked.";
        return { behavior: { type: "rejectContent", message: text } };
      }
      return { behavior: { type: "allow" } };
    },
  };
}
