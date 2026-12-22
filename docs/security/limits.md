# What agent-airlock does not stop

agent-airlock checks each tool call an agent makes, at the call boundary, before the tool
runs. That gives it a fair claim to **limit what an agent can do**: which tools, which
argument values, which paths, hosts and commands, how often, at what cost, and with whose
approval. It has no fair claim to **stop an agent from being misled** in the first place,
and several attack classes sit wholly or partly outside any call-boundary check.

This page states those limits one class at a time, so that a reviewer can see what is
covered, what is only reduced, and which other layer owns the rest. The classes follow the
2026 threat picture (OWASP Agentic and MCP Top 10s, the MCP security best practices,
CoSAI's MCP taxonomy, Microsoft's agent failure-mode taxonomy and the 2026 CVE record).

| Class | What agent-airlock does | What it does not do | Who owns the rest |
| --- | --- | --- | --- |
| Prompt injection, every channel (direct, tool output, documents, memory, images) | Bounds what an injected agent can do through guarded calls: allowlists, argument rules, [source-to-sink rules](../guide/data-flow.md), [tool-output trust](../guide/tool-output-trust.md) labels and refusals. | It does not detect or prevent injection. No authority claims a fix, and adaptive attacks have broken every published detector tested against them. | Model and prompt design; an injection classifier if you run one; a human for high-impact actions. |
| Exfiltration through destinations you allowed | Refuses hosts, schemes, private and metadata addresses outside the endpoint policy, and masks secrets in output. | An allowed host can still carry data out (in 2026 a domain allowlist became the channel itself, one character at a time through download counters). [Per-destination limits](../guide/agent-actions.md#egress-volume) (bytes per call and per window, calls, distinct hosts per run) cap how much, not what: a slow leak under the budget still leaves. | Egress monitoring; data-loss prevention; narrower allowlists. |
| Misuse that stays within policy | Source-to-sink rules refuse the flows a policy names; budgets, rate limits and loop detection cap repetition. | When every call is individually allowed, the sequence can still do harm. A policy only covers flows it names. | Policy design; approvals on sensitive sinks; monitoring. |
| Memory poisoning | Guards memory writes that go through a guarded tool (the Claude auto-memory guard scopes and redacts them). | The [memory-write gate](../guide/agent-actions.md#memory-writes) refuses hidden characters, injected directives and oversized writes, and can require a host-recorded source. It reads text patterns: a poisoned fact stated plainly passes, and it does not see memory written outside tool calls. | The agent framework's memory layer. |
| Approval fatigue | [Approvals](../guide/bound-approvals.md) are forced by rule, bound to the exact arguments, recorded, and refused on timeout. | It cannot make a person read what they approve. | Approval UX in the host; fewer, better-targeted approval rules. |
| Files written now and run later | Denies writes to persistence and agent-config paths (shell profiles, git hooks, `.claude/settings.json`, `.mcp.json`, startup hooks) through path and [shell-command](../guide/shell-commands.md) rules. | Once a file exists, whatever runs it later does so outside the call path. Most 2026 coding-agent sandbox escapes took this route. | OS-level sandboxing; read-only mounts; review of agent-written files. |
| Tool, server and skill supply chain | [Pins tool definitions](../guide/tool-definition-pins.md) and refuses drift, scans tool declarations (`airlock scan-tools`) and Agent Skills (`airlock scan-skills`: hidden instructions, broad pre-approved tools, risky bundled scripts, scripts that decode a long encoded string and run it, shipped `node_modules`, `site-packages` and `dist-packages` folders), gates installs by release age and known-malware feeds. | It sees calls, not registries. The skill checks are patterns over text: a skill that asks for harm in plain, unremarkable words passes them, the encoded-string check reads one file at a time, and nothing re-checks a skill after it is installed. It does not inventory models or packages on disk. | Registry vetting; dependency scanning; an SBOM process. |
| Agent identity and agent-to-agent (A2A) | Checks the OAuth token audience, enforces delegation ceilings, and models A2A envelopes. | It verifies the identity it is handed; it does not issue identities. Agent identity standards are still drafts, and a signed A2A agent card proves origin, not honesty. | The identity provider; the A2A runtime. |
| Payment intent | Commerce caps (amount, payee, at-most-once) through the adapters. | A cap catches a breach or a replay, not whether the purchase is what the user really wanted. The [AP2 mandate guard](../guide/agent-actions.md#ap2-payment-mandates) holds a payment to a mandate the host verified (once for a closed one, within constraints and budget for an open one); it does not verify the mandate itself. | The payment protocol and the user's confirmation step. |
| Rogue agents and cascading failures | Kill switch, run halt, [quarantine](../cli/quarantine.md) of one agent, run or tool across processes, budgets and an audit trail of every guarded call. | Spotting an agent that has drifted is behavioural and heuristic; the OWASP rogue-agent row (ASI10) is partial: quarantine isolates an agent once you have spotted it. | Fleet monitoring; incident response. |
| Visual attacks on computer-use agents | The [computer-use guard](../guide/agent-actions.md#computer-use) refuses unknown actions, typed secrets and shell commands, run-dialog and terminal shortcuts, and clicks outside a region. | Pixels never pass the tool boundary: a click on the wrong button is a valid click. It checks one action at a time, so a command typed a few letters per action passes each check. | The computer-use runtime and model. |
| Transport | Payload size limits and MCP header checks. | TLS, certificate handling and the network path are not its layer. | The transport and the gateway in front of it. |

## Other limits that apply everywhere

- **Only guarded calls are checked.** A tool called without `@Airlock` (or outside the
  adapter, gateway plug-in or hook that applies it) is not.
- **Most checks are opt-in.** Strict validation, ghost-argument stripping, output masking,
  the audit log and the startup-hook warning are on by default. Tool names are checked only
  under a `SecurityPolicy`; since 0.20.0 its empty `allowed_tools` refuses every tool unless
  `default_deny=False`.
- **Objects the host builds are trusted to report their own value.** Arguments a model
  writes arrive as JSON: plain strings, lists and mappings. An object the host's own code
  passes in is read through its own methods, so a `list` or `dict` subclass whose iteration
  leaves items out, or a `bytes` subclass whose `__bytes__` returns other bytes, is read as
  it says. Pass plain types from host code
  (see [what the call-path checks cannot see](../getting-started/configuration.md#what-the-call-path-checks-cannot-see)).
- **It is not a sandbox.** `@Airlock(sandbox=True)` dispatches to E2B; agent-airlock does
  not isolate processes itself.
- **Coverage claims are bounded by the benchmarks.** Each benchmark row in the README states
  its corpus, its denominators and what it does not measure.
- **Some paths are not exercised by any test.** CI holds no E2B key, so the E2B path behind
  `@Airlock(sandbox=True)` never runs in CI, and the Modal backend is tested against a mock.
  Of the coding-agent hosts, only Claude Code and Codex have been checked in a live session;
  the Copilot CLI and Gemini CLI hook bundles are tested against their documented contracts
  only (see [hooks](../doors/hooks.md)).

For how to report a vulnerability in agent-airlock itself, see
[SECURITY.md](../SECURITY.md).
