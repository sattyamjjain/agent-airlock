---
date: 2026-12-20
decided_by: Sattyam Jain
recorded_by: Claude session
area: framework-adapters
status: accepted
source: session 2026-12-20 ("do 3")
---
Airlock ships its argument contract as a policy backend for Microsoft's Agent Governance
Toolkit, beside standalone use, in the 1.4.0 minor. This answers the open question raised
on 2026-12-19 after the `benchmarks/vs_agt` run (toolkit core 5.0.0).

What shipped: `agent_airlock.integrations.agt.AirlockPolicyBackend`, registered with
`agent_os.policies.PolicyEvaluator.add_backend()` (the toolkit's tutorial 08 at v5.0.0).
It decides each call through `_engine_hooks.ToolCallGate`, the `DecisionEngine` the hook
adapters use, and returns the toolkit's `BackendDecision`. The `[agt]` extra pins
`agent-governance-toolkit-core>=5.0.0,<6.0` and stays out of `[all]`, like the other
framework extras. CI's `integrations` job runs it through the toolkit's own evaluator, its
async evaluator and a kernel's `pre_execute`. `examples/agt_policy_backend.py` is now a
thin user of the module.

Choices made while building it, each pinned by a test:

- Deny by default. A context the backend cannot read, a tool with no contract, an
  evaluation whose `action_type` is not `tool_call`, an escalation with no approver and
  any exception are denies. The deny is `allowed=False` alone: `BackendDecision.error`
  stays empty: before the toolkit's fix for its issue #2992 (named in a comment in
  `evaluator.py`), the evaluator skipped a backend that set it and fell through to its
  default action. The fail-open review of 1.4.0 raised it.
- Contracts are JSON Schemas only. The first build also took a typed function through
  `anthropic._input_schema`; both reviews of 1.4.0 found that its validators, format types
  (`SafePath`, `SafeURL`, `HttpUrl`), argument roles and `@requires` were dropped, and a
  class became an all-`Any` schema, so calls the function refuses were admitted.
- `tool_args` and `arguments` together must be the same value of the same types: Python's
  `==` read `1`, `1.0` and `True` as equal (found by both reviews).
- A call the gates would change (a stripped ghost argument, a masked secret) is denied:
  the evaluator drops a backend's `raw_result`, so changed arguments cannot reach the tool.
- The context's `agent_id` is not read as the caller, following
  [identity never comes from the request](2026-12-06-door-identity-never-from-the-request.md).
  Whether a host-built toolkit context should count is an open question.
- `govern()` is not covered: it runs `agentmesh`'s `PolicyEngine`, which takes no backend.
  Its `advisory=` check runs only after an allow and lets the call run when the check fails,
  so the backend is not offered there.

What the toolkit's 5.0.0 source shows, which its tutorial does not say: the evaluator asks
backends only when no YAML rule matches, returns the first backend's decision whatever it
is (tutorial 08 says backends are consulted in turn), and no longer applies the YAML
default action once a backend is registered. A kernel's `pre_execute` reads arguments only
from its input's `tool_args` key and hands the evaluator `{}` otherwise. None of the
toolkit's own framework kernels hands the evaluator a tool call's arguments: CrewAI's asks
at kickoff with no tool name (refused, so the crew never starts), the OpenAI Agents
kernel's run hook passes `{}`, and LangGraph's asks per node. `AsyncPolicyEvaluator` runs
the backend in an executor thread that does not carry the ambient `AirlockContext`.
`docs/integrations/agt.md` states each one; the real-SDK test pins all but LangGraph's.
