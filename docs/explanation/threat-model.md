# Threat model

## What is being protected

The systems a tool can reach: files, networks, databases, shells, payment and messaging
APIs, other agents. And what flows through tool calls: credentials, personal data, and the
user's intent (a call that does something the user did not ask for is a harm even when
every argument is well formed).

## Who is trusted with what

| Party | Trusted to | Not trusted to |
| --- | --- | --- |
| The model's output (tool names, arguments) | nothing | name a real tool, pass well-typed arguments, stay inside the paths, hosts and commands the policy allows, keep secrets out of arguments, follow a sane sequence |
| Content the agent reads (web pages, files, emails, tool results, MCP tool descriptions) | nothing | carry instructions, which is how an injected call reaches the model |
| The host application | set the policy, identity, context metadata and transport declarations; run Airlock in its own process | |
| The policy author | decide what is allowed | (Airlock checks the policy is well formed, freezes it on request and reports its digest; it cannot know the policy is wise) |
| The tool's code | do what its author wrote | (Airlock does not inspect a tool's behaviour; the sandbox and the airgap contain it when configured) |
| MCP servers and their tool definitions | nothing until pinned or admitted | change a definition after it was approved, collide with another server's tool name, smuggle instructions in descriptions |
| Another local user or process (doors) | nothing | read decisions or ask for them: `airlock serve` needs a token, checks `Host` and `Origin`, and on a socket checks the peer's user |

## The attacker

An attacker who controls what the agent reads (a prompt injection) and so steers which
tools it calls with which arguments. Airlock assumes the injection succeeds sometimes and
bounds what the injected call can do: the call is checked against the policy whatever the
model was told. A compromised host process, a malicious policy author, or an attacker
with the same local user as the host are out of scope: each can turn Airlock off.

## Where each layer applies

| Threat | Layer |
| --- | --- |
| Invented or mistyped arguments | ghost-argument handling (step 1), strict validation (step 7) |
| A tool the agent should not call, or should not call now or this often | the policy (step 2): allow and deny lists, roles, time windows, rate limits, escalation to a person |
| Path traversal, writes to startup files or agent configuration | filesystem policy (step 3), `SafePath` |
| SSRF, cloud metadata, private networks, DNS rebinding | endpoint policy (step 5), `SSRFEgressGuard`, the network airgap |
| Shell injection through arguments, dangerous commands | step 2.75 (shell syntax, option-shaped values, package specs), step 2.77 (shell command rules) |
| Unsafe deserialization, eval sinks, dangerous reflection | step 2.7, call guards (step 2.78) |
| Secrets and personal data in arguments or results | step 2.76, output sanitization (step 8) |
| Exfiltration through a chain of individually allowed calls | source-to-sink data flow (2.4), sequence guard (2.5) |
| Runaway agents, loops, cost amplification | run guard and loops (0.7, 2.3), amplification budget (2.8), tier budgets (step 6) |
| A replayed or duplicated side effect | at-most-once dispatch (6.5) |
| A tampered or drifted MCP tool definition | tool-definition pins, admission checks (`mcp_spec/`) |
| An approval reused for different arguments | approvals bound to the argument digest (`2:approval_binding`) |
| A coding agent's built-in tools (Bash, Write, Edit) | [doors](../doors/index.md): the same pipeline as a pre-tool-use hook |

Each guard that answers a named advisory says so in its module; the
[CVE catalog](../cves/index.md) lists them.

## Out of scope

Prompt injection itself, covert exfiltration through hosts the policy allows, misuse that
stays within the policy, memory poisoning, approval fatigue, files written now and run
later outside the call path, and the security of the model provider. [Limits](../security/limits.md)
says what each means in practice and what to pair with Airlock for it.
