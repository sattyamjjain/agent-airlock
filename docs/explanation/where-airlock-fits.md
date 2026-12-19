# Where Airlock fits

Agent platforms now ship their own checks on tool calls. Each covers the calls that pass
through its own product and stops at that product's edge. The table below says what each
checks and where it stops, in the vendor's words where they exist, with the day each source
was read. A test fails once any row has gone unreviewed for more than 92 days.

Airlock is for what is left: an agent built in plain Python or in a mixed framework, outside
any vendor harness, and calls that no gateway routes.

## What the platform controls cover

| Control | What it checks | Where it stops | Source | Reviewed |
| --- | --- | --- | --- | --- |
| OpenAI Agents SDK guardrails and approvals | Input guardrails "Block disallowed user requests before the main model runs"; output guardrails "Validate or redact the final output before it leaves the system"; tool guardrails "Check arguments or results around a function tool call"; approvals "Pause before side effects like cancellations, edits, shell commands, or sensitive MCP actions". | "Input guardrails run only for the first agent in the chain", output guardrails only for the agent that produces the final output, and "Tool guardrails run on the function tools they're attached to": a tool with none attached is not checked. The page's own advice: "Put validation next to the tool that creates the side effect." | [OpenAI: guardrails and human review](https://developers.openai.com/api/docs/guides/agents/guardrails-approvals) (no date on the page) | 2026-12-19 |
| Codex auto-review | "A separate AI reviewer checks what a proposed action would do, whether it matches your request", and whether workspace policy allows it, on the approval requests of the Codex CLI and desktop app. "The reviewer sees the exact approval request and a short transcript." | It reviews Codex's own approval requests. "Responses API and Agents SDK applications don't automatically inherit" it (OpenAI's guardrails page). It is a model reviewing a request, so its decision is not a fixed rule. | [Codex: auto-review](https://learn.chatgpt.com/docs/sandboxing/auto-review) (no date on the page) | 2026-12-19 |
| Policy in Amazon Bedrock AgentCore | Cedar policies ("Teams can author policies using natural language that automatically converts to Cedar") for "tool access and input validation rules". They are "attached to an AgentCore Gateway, which intercepts agent-tool traffic", and the engine "evaluates each request against the policies before allowing or denying tool access". | "Policy operates outside your agent code": it decides the traffic an AgentCore Gateway intercepts, so a call that does not pass through one is not decided. | [AWS: Policy in AgentCore generally available](https://aws.amazon.com/about-aws/whats-new/2026/03/policy-amazon-bedrock-agentcore-generally-available) (posted 3 Mar 2026) | 2026-12-19 |
| Claude Code auto mode | Each tool call goes through "a classifier targeted at blocking actions that are irreversible", destructive or aimed outside your environment; "safe actions go ahead, and risky ones are blocked while Claude looks for another route." | Claude Code, and new sessions in most Claude apps on Pro, Max and Team plans; "Auto mode remains opt-in for now on Claude Enterprise, the Claude API". Anthropic says "it relies on classification systems and therefore does not eliminate risk." | [Anthropic: auto mode is the default in Claude Code](https://claude.com/blog/auto-mode-default-in-claude-code) (7 Aug 2026, updated 22 Oct 2026) | 2026-12-19 |

## What none of them reach

An agent that runs its own tools in its own process, under a framework no vendor ships a
review for, gets none of the four. Neither does a call that never crosses a gateway: a
function the agent calls directly, or an MCP server it starts itself over stdio.

## Where Airlock sits

Airlock is a library. `@Airlock` decides a call in the process that makes it, before the
function runs, against the tool's argument contract and the policy you give it, with
deterministic rules ([architecture](architecture.md)). The same decision runs in front of
calls Airlock does not own:

- **Your own tools, under any framework.** Wrap the function, or use the framework's
  adapter ([compatibility](../COMPATIBILITY.md)). For Strands Agents, one hook provider
  decides every tool call, MCP tools included ([Strands Agents](../integrations/strands-agents.md)).
- **An OpenAI Agents SDK app.** OpenAI's page tells such apps to "Add review and enforcement
  to your own harness". Each `@function_tool` can sit over `@Airlock`
  ([OpenAI Agents SDK](../integrations/openai-agents.md)).
- **A coding agent.** Claude Code, Codex and other hosts run `airlock hook` before each tool
  call, beside their own review ([hooks](../doors/hooks.md), with what each host can and
  cannot do).
- **An MCP server you start yourself.** `airlock run` sits between the client and the
  server's stdio ([airlock run](../doors/mcp-run.md)).

## Gateways are partners

A gateway routes, authenticates and logs traffic; it does not read what a call's arguments
say. Where calls already go through one, Airlock runs inside it as a plug-in: Docker MCP
Gateway, LiteLLM, IBM ContextForge and agentgateway ([MCP gateways](../doors/gateways.md)).
Airlock has no plug-in for AgentCore Gateway.

## Both, not either

A model reviewer, a Cedar policy at a gateway and an argument contract check different
things, and more than one can decide the same call. Airlock does not replace a platform's
control where one applies, and it has limits of its own ([limits](../security/limits.md)).
