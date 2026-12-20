# Airlock beside Agent Governance Toolkit

Microsoft's [Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit)
is MIT licensed, was
[announced on 2 April 2026](https://opensource.microsoft.com/blog/2026/04/02/introducing-the-agent-governance-toolkit/),
and makes the same kind of claim Airlock makes: a deterministic decision, in the agent's
process, before the tool runs. Its README says so directly: "The policy engine and agents
share the same process boundary." If you are choosing between the two, or running both,
this page says what each one does. It draws on two sources: one run of both on the same
host and corpus ([results](../benchmarks/vs-agent-governance-toolkit.md)), and each
project's own documentation, read on 19 December 2026.

Airlock is a type-checker and contract layer for AI agent tool calls. The toolkit is a
governance platform. Most of the differences below follow from that.

## What the toolkit does better

It covers more languages. Its README lists SDKs for Python, TypeScript, .NET, Rust and Go,
and says "All five language SDKs implement core governance (policy, identity, trust,
audit)." Airlock is a Python library. Code in other languages reaches it through
[`airlock serve`](../doors/serve.md) and its clients, which puts a local HTTP request on
every call.

Its identity model goes further. The README lists SPIFFE, DID and mTLS identity, an agent
mesh for discovery and trust, and trust scoring for plugins. Airlock reads the agent id and
roles the host sets in `AirlockContext`, and can verify an Ed25519-signed identity. On the
four identity scenarios this run tested (a required identity, and a signed identity
verified and then tampered with), both projects gave the expected answer. Nothing in the
run exercised the protocols the toolkit lists beyond that.

Its policies are a language of their own. YAML policy documents extend one another across
organisation, platform and team files
([tutorial 35](https://github.com/microsoft/agent-governance-toolkit/blob/v5.0.0/docs/tutorials/35-policy-composition.md)),
choose how conflicting rules resolve, and sit beside Rego and Cedar. Airlock's
[policy files](../guide/policy-file.md) spell one `SecurityPolicy` in TOML or JSON, and it
hands Cedar, Rego and CEL to [external evaluators](../guide/external-policies.md).

It governs more than the call. The README describes execution rings, SLOs and chaos
testing, a kill switch, an OWASP verification CLI (`agt verify`), plugin governance and a
fleet dashboard. Airlock has a [kill switch](../cli/kill-switch.md) and a
[sandbox](../guide/sandbox.md). Most of the rest is out of its scope.

It is far better known, and Microsoft maintains it. On 19 December 2026 the toolkit's
repository had 6,674 GitHub stars and Airlock's had 25.

On the toolkit's own ground the run found a tie. Each project handled all 11 runnable
scenarios on identity, delegation, Cedar and human approval as expected.

## Where Airlock went further in this run

With each project's strictest documented setting, the two differ on arguments. Airlock
refused 12 of 12 malformed calls from the `vs_gateway` corpus and 106 of 106
malicious calls from the block-rate corpus. The toolkit refused 2 of 12 and 100 of 106.
Neither refused a benign call in any configuration (0 of 3 and 0 of 104).

| What the call carried | Airlock, strict | Toolkit, strict |
|---|---|---|
| A string where the tool takes an int | refused | admitted |
| A value below the contract's bound | refused (a type) | refused (a policy rule) |
| An argument the tool does not declare | refused | admitted, then the tool raised `TypeError` |
| A path out of the allowed roots, a metadata URL, a `file:` URL | refused | admitted |
| Code, shell or template injection, an interpolated secret | refused | admitted |
| A tool outside the task's allowlist | refused | refused |

The toolkit's rules read the action name the caller passes and the argument values a rule
names. Its MCP gateway screens argument text against five built-in patterns (a US social
security number, a card number, `;` before `rm`, `del`, `format` or `mkfs`, `$(...)` and
backticks), and no payload in this corpus matched one.
Airlock checks each argument against the tool's signature, and by what it is: a path, a
URL, shell text, a secret.

The two also decide in different places. In the delegation and Cedar scenarios the toolkit
returns a decision that the host code acts on (`has_capability`,
`PolicyEvaluator.evaluate`), as its tutorials show. Airlock makes the same checks inside
the decorated tool, so the call itself comes back refused and the host needs no check of
its own.

The quick starts sit further apart. Airlock's `@Airlock()` refused 1 of the 12 malformed
calls (the string amount) and stripped the undeclared argument. The toolkit's README
policy refused none. It blocks actions named exactly `drop`, `delete` or `truncate` and
sends `send_email` for approval, and no call here used those names (`delete_path` is a
different name).

## What the run does not show

- The calls come from Airlock's own benchmarks. They are mostly argument-level attacks,
  which is Airlock's focus. The 11 scenarios written for the toolkit's side are few.
- Rego ran on neither side. Both need Open Policy Agent, and the run installed none. The
  toolkit also has an opt-in `mode="builtin"` evaluator for simple Rego, which its own code
  calls a mock evaluator; that was not run either.
- Per-call overhead was not measured. The host's load average was 19.8, and the harness
  times nothing at 3 or above. The toolkit publishes "Policy enforcement adds < 0.1 ms per
  action" on its [benchmarks page](https://microsoft.github.io/agent-governance-toolkit/BENCHMARKS/).
  That figure is theirs, and nothing here compares it.
- One host (macOS, arm64), Python only, toolkit core 5.0.0. The README's install line
  (`agent-governance-toolkit[full]`) resolves the older 4.1.0 core, and the repository's `main` needs a dependency that is not
  on PyPI. The README recommends its `agt-policies` APIs for new policy-engine code; that
  package needs `agent-control-specification`, which PyPI ships only as a Linux x86-64
  wheel and a source build, so it was not run.
- Much of the toolkit never ran here: its npm MCP proxy, its execution rings, trust scoring
  and the other SDKs.

## Using both

The toolkit documents a place for a custom evaluator.
[Tutorial 08](https://github.com/microsoft/agent-governance-toolkit/blob/v5.0.0/docs/tutorials/08-opa-rego-cedar-policies.md)
describes `PolicyEvaluator.add_backend()`: an object with a `name` and an
`evaluate(context)` that returns a `BackendDecision`.
Since 1.4.0 Airlock ships one:
[`AirlockPolicyBackend`](../integrations/agt.md), in the `[agt]` extra, runs Airlock's
argument contract and policy as a backend of the toolkit's own evaluator, and CI runs it
through that evaluator and the toolkit's LangGraph kernel.
[`examples/agt_policy_backend.py`](https://github.com/sattyamjjain/agent-airlock/blob/main/examples/agt_policy_backend.py)
makes 6 of 6 decisions as expected with it. The evaluator asks a backend only when no YAML
rule matches, so a YAML rule that allows a tool by name decides the call before the
contract sees it; the integration page lists that and the other limits.

## Re-running it

`benchmarks/vs_agt/RESULTS.md` holds the pre-registered corpus, the four configurations
with their documentation links, the scoring rule, the hash-pinned toolkit environment and
the commands. The run block, `outcomes.json` and this page move together. A test fails if
Airlock's own outcomes change, so the next change to a gate either re-runs the comparison
or shows up in review.
