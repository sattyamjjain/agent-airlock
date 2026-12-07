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
 * call whose arguments the gates would change is refused there.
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

function argumentsOf(input: string): Record<string, unknown> | undefined {
  let value: unknown;
  try {
    value = input.trim() === "" ? {} : JSON.parse(input);
  } catch {
    return undefined;
  }
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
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
    const verdict = refusal("the tool's arguments are not a JSON object", "client", false);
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
    const guarded = async (
      runContext: unknown,
      input: string,
      details?: { toolCall?: { callId?: string } },
    ): Promise<unknown> => {
      const { verdict } = await decide(client, tool.name, schema, input, details?.toolCall?.callId, options);
      if (verdict.decision !== "allow") return refusalText(verdict);
      const next = verdict.updated_arguments ? JSON.stringify(verdict.updated_arguments) : input;
      return invoke.call(tool, runContext, next, details);
    };
    return { ...tool, invoke: guarded } as T;
  });
}

export function airlockToolInputGuardrail(
  client: AirlockClient,
  options: AgentsGuardOptions = {},
): AgentsInputGuardrail {
  return {
    type: "tool_input",
    name: "airlock",
    run: async ({ toolCall, agent, context }) => {
      let schema = options.schemaOf?.(toolCall.name);
      if (!schema && agent.getAllTools) {
        const tools = await agent.getAllTools(context as never);
        const found = tools.find((tool) => tool.name === toolCall.name);
        schema = found ? schemaOf(found) : undefined;
      }
      if (!schema) {
        const text = `AIRLOCK_BLOCK: no JSON Schema is known for tool '${toolCall.name}'.`;
        return { behavior: { type: "rejectContent", message: text } };
      }
      const { verdict, args } = await decide(client, toolCall.name, schema, toolCall.arguments, toolCall.callId, options);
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
