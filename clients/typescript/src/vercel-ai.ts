/**
 * Vercel AI SDK: every tool's `execute` checked by Airlock before it runs.
 *
 * `guardTools(tools, client)` returns copies of the tools whose `execute` first asks
 * `airlock serve`. A refusal is returned as the tool's result (the refusal's error and fix
 * hints, which the model reads), and the tool does not run; arguments the gates changed
 * are what `execute` receives. The tool's JSON Schema comes from `inputSchema.jsonSchema`
 * (an AI SDK `jsonSchema()` or `zodSchema()` schema), or from `schemaOf` for anything else;
 * a tool with neither is refused at wrap time rather than run unchecked.
 */

import type { AirlockClient } from "./client.js";
import type { Verdict } from "./types.js";

/** The fields of an AI SDK tool the guard reads and replaces. */
export interface ToolLike {
  execute?: (input: never, options?: never) => unknown;
  inputSchema?: unknown;
  parameters?: unknown;
  [key: string]: unknown;
}

export interface GuardOptions {
  /** The tool's JSON Schema, when its `inputSchema` does not carry one. */
  schemaOf?: (name: string, tool: ToolLike) => Record<string, unknown> | undefined;
  /** Sent as the check's `context.session_id`. */
  sessionId?: string;
}

/** The text a model reads for a verdict that stops the call. */
export function refusalText(verdict: Verdict): string {
  const lines = [verdict.reason ?? "AIRLOCK_BLOCK: the call was refused"];
  if (verdict.decision === "ask") lines[0] += " No person can be asked, so the call is refused.";
  if (verdict.fix_hints?.length) lines.push("Fix hints:", ...verdict.fix_hints.map((h) => `- ${h}`));
  return lines.join("\n");
}

function jsonSchemaOf(tool: ToolLike): Record<string, unknown> | undefined {
  for (const field of [tool.inputSchema, tool.parameters]) {
    if (field && typeof field === "object" && "jsonSchema" in field) {
      const schema = (field as { jsonSchema: unknown }).jsonSchema;
      if (schema && typeof schema === "object") return schema as Record<string, unknown>;
    }
  }
  return undefined;
}

export function guardTools<T extends Record<string, ToolLike>>(
  tools: T,
  client: AirlockClient,
  options: GuardOptions = {},
): T {
  const guarded: Record<string, ToolLike> = {};
  for (const [name, tool] of Object.entries(tools)) {
    const execute = tool.execute;
    if (typeof execute !== "function") {
      guarded[name] = tool; // a tool the client runs itself: nothing to guard here
      continue;
    }
    const schema = options.schemaOf?.(name, tool) ?? jsonSchemaOf(tool);
    if (!schema) throw new Error(`airlock: no JSON Schema for tool '${name}'; pass schemaOf`);
    guarded[name] = {
      ...tool,
      execute: async (input: Record<string, unknown>, callOptions?: { toolCallId?: string }) => {
        const verdict = await client.check({
          schema: "airlock.check/v1",
          host: "vercel-ai",
          tool: { name, input_schema: schema },
          arguments: input,
          context: { session_id: options.sessionId ?? null, tool_call_id: callOptions?.toolCallId ?? null },
        });
        if (verdict.decision !== "allow") return refusalText(verdict);
        const call = execute as (this: unknown, i: unknown, o?: unknown) => unknown;
        return call.call(tool, verdict.updated_arguments ?? input, callOptions);
      },
    };
  }
  return guarded as T;
}
