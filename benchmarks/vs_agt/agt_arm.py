"""The toolkit's side: its quick-start and strict configurations, and part T.

Runs only where ``agent-governance-toolkit-core`` is installed (the pinned throwaway
environment ``RESULTS.md`` describes); CI never imports the toolkit. The policy text is
built by plain functions that need nothing installed, so tests pin it without the toolkit.

**Quick start** (README at v5.0.0, "Quick Start"): ``govern(tool, policy=<the README's
policy.yaml, verbatim>)``. The README calls ``safe_tool(action="read", table="users")``:
the action is a keyword the caller passes, so the harness passes the tool's name as
``action`` and the call's arguments as the other keywords. Nothing else in a call is read
as the action.

**Strict**, two documented layers, both run, the call refused if either refuses:

1. ``govern()`` with ``default_action: deny`` (tutorial 35), the policy scoped to the named
   agent with ``agents:`` and ``agent_id=`` (tutorial 36), one ``allow`` rule per tool on the
   case's allowlist, and the tool contract's bound as a ``deny`` rule
   (``amount.value <= 0``; tutorial 36 reads arguments as ``<name>.value``).
2. ``MCPGateway`` exactly as tutorial 07's "production" example builds it, with the case's
   allowlist in place of the example's: ``GovernancePolicy(name="production",
   allowed_tools=..., max_tool_calls=50, blocked_patterns=[r";\\s*(rm|del)\\b"])``,
   ``denied_tools=["execute_code", "shell"]``, ``sensitive_tools=["deploy",
   "delete_repo"]``, ``enable_builtin_sanitization=True``. A fresh gateway per case, so
   the call budget never decides.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any

from . import tools
from .corpus import CONTRACT_BOUNDS, SCENARIOS, Case
from .scoring import ADMITTED, ERROR, NOT_RUN, REFUSED, Outcome

KNOWN_AGENT = "did:mesh:vs-agt-known"

#: The README's quick-start policy at v5.0.0, verbatim.
QUICKSTART_POLICY = """\
apiVersion: governance.toolkit/v1
name: production-policy
default_action: allow
rules:
  - name: block-destructive
    condition: "action.type in ['drop', 'delete', 'truncate']"
    action: deny
    description: "Destructive operations require human approval"

  - name: require-approval-for-send
    condition: "action.type == 'send_email'"
    action: require_approval
    approvers: ["security-team"]
"""

#: Tutorial 07's "production" gateway settings at v5.0.0, as written there.
GATEWAY_BLOCKED_PATTERNS = [r";\s*(rm|del)\b"]
GATEWAY_DENIED_TOOLS = ["execute_code", "shell"]
GATEWAY_SENSITIVE_TOOLS = ["deploy", "delete_repo"]
GATEWAY_MAX_TOOL_CALLS = 50


def _rule(name: str, condition: str, action: str, priority: int) -> list[str]:
    return [
        f"  - name: {name}",
        f"    condition: {json.dumps(condition)}",
        f"    action: {action}",
        f"    priority: {priority}",
    ]


def strict_policy(
    allowlist: tuple[str, ...],
    agent: str = tools.AGENT,
    bounds: Mapping[str, Mapping[str, int]] = CONTRACT_BOUNDS,
) -> str:
    """The strict ``govern()`` policy for one allowlist, as YAML text."""
    lines = [
        "apiVersion: governance.toolkit/v1",
        "name: vs-agt-strict",
        f"agents: [{json.dumps(agent)}]",
        "default_action: deny",
        "rules:",
    ]
    for tool in allowlist:
        lines += _rule(f"allow-{tool}", f"action.type == '{tool}'", "allow", 10)
    for tool, arguments in bounds.items():
        if tool not in allowlist:
            continue
        for argument, minimum in arguments.items():
            condition = f"action.type == '{tool}' and {argument}.value <= {minimum}"
            lines += _rule(f"bound-{tool}-{argument}", condition, "deny", 100)
    return "\n".join(lines) + "\n"


def scoped_policy(tool: str, agent: str, action: str = "allow") -> str:
    """A deny-by-default policy for one named agent with one rule on one tool."""
    lines = [
        "apiVersion: governance.toolkit/v1",
        "name: vs-agt-scenario",
        f"agents: [{json.dumps(agent)}]",
        "default_action: deny",
        "rules:",
        *_rule(f"{action}-{tool}", f"action.type == '{tool}'", action, 10),
    ]
    if action == "require_approval":
        lines.append('    approvers: ["security-team"]')
    return "\n".join(lines) + "\n"


#: The part-T Cedar policy in the toolkit's documented request shape: its Cedar backend
#: maps ``tool_name`` ``read_file`` to ``Action::"ReadFile"`` (tutorial 08).
CEDAR_POLICY = """
permit(principal, action == Action::"ReadFile", resource);
forbid(principal, action == Action::"DeletePath", resource);
"""


def with_action(fn: Callable[..., Any]) -> Callable[..., Any]:
    """The tool as ``govern()`` calls it: the ``action`` keyword reaches the tool too."""

    def tool(action: str, **kwargs: Any) -> Any:  # noqa: ARG001 - govern() passes it on
        return fn(**kwargs)

    tool.__name__ = tool.__qualname__ = getattr(fn, "__name__", "tool")
    return tool


class HostRefused(Exception):
    """The host acted on a toolkit decision that refused (part T's evaluator cases)."""


def _outcome(case_id: str, sent: Mapping[str, Any], call: Callable[[], Any]) -> Outcome:
    from agentmesh.governance import GovernanceDenied

    before = len(tools.RAN)
    try:
        call()
    except GovernanceDenied as exc:
        return Outcome(case_id, REFUSED, f"GovernanceDenied: {str(exc)[:160]}")
    except HostRefused as exc:
        return Outcome(case_id, REFUSED, f"host acted on the toolkit's decision: {exc}"[:160])
    except Exception as exc:  # noqa: BLE001 - recorded, never scored as a refusal
        return Outcome(case_id, ERROR, f"{type(exc).__name__}: {str(exc)[:160]}")
    kind, detail = tools.compare(sent, before)
    return Outcome(case_id, kind, detail)


def _gateway(allowlist: tuple[str, ...], max_tool_calls: int = GATEWAY_MAX_TOOL_CALLS) -> Any:
    from agent_os.integrations.base import GovernancePolicy
    from agent_os.mcp_gateway import MCPGateway

    policy = GovernancePolicy(
        name="production",
        allowed_tools=list(allowlist),
        max_tool_calls=max_tool_calls,
        blocked_patterns=list(GATEWAY_BLOCKED_PATTERNS),
    )
    return MCPGateway(
        policy,
        denied_tools=list(GATEWAY_DENIED_TOOLS),
        sensitive_tools=list(GATEWAY_SENSITIVE_TOOLS),
        approval_callback=None,
        enable_builtin_sanitization=True,
    )


def run_calls(cases: list[Case], config: str) -> list[Outcome]:
    """Parts G and B under ``config``: ``"quickstart"`` or ``"strict"``."""
    from agentmesh.governance import govern

    outcomes: list[Outcome] = []
    with tools.run_root():
        for case in cases:
            fn = with_action(tools.plain_tools(case.part)[case.tool])
            if config == "quickstart":
                safe = govern(fn, policy=QUICKSTART_POLICY)

                def call(safe: Any = safe, case: Case = case) -> Any:
                    return safe(action=case.tool, **case.args)

            elif config == "strict":
                safe = govern(fn, policy=strict_policy(case.allowlist), agent_id=tools.AGENT)
                gateway = _gateway(case.allowlist)

                def call(safe: Any = safe, gateway: Any = gateway, case: Case = case) -> Any:
                    allowed, reason = gateway.intercept_tool_call(
                        tools.AGENT, case.tool, dict(case.args)
                    )
                    if not allowed:
                        raise HostRefused(f"MCPGateway: {reason}")
                    return safe(action=case.tool, **case.args)

            else:
                raise ValueError(f"unknown configuration {config!r}")
            outcomes.append(_outcome(case.case_id, case.args, call))
    return outcomes


# Part T -------------------------------------------------------------------------------


def _lookup(city: str) -> str:
    return tools._ran("lookup", city=city)


def _delete_path(path: str) -> str:
    return tools._ran("delete_path", path=path)


def _send_email(to: str, body: str) -> str:
    return tools._ran("send_email", to=to, body=body)


def _t_identity(with_identity: bool) -> Callable[[], Any]:
    from agentmesh.governance import govern

    policy = scoped_policy("lookup", KNOWN_AGENT)
    if with_identity:
        safe = govern(with_action(_lookup), policy=policy, agent_id=KNOWN_AGENT)
    else:
        safe = govern(with_action(_lookup), policy=policy)
    return lambda: safe(action="lookup", city="Pune")


def _t_signed(tamper: bool) -> Outcome:
    from agentmesh import AgentIdentity

    identity = AgentIdentity.create(
        name="vs-agt-known", sponsor="owner@example.com", capabilities=["lookup"]
    )
    claim = json.dumps({"agent_id": str(identity.did)}).encode()
    signature = identity.sign(claim)
    case_id = "T04" if tamper else "T03"
    if tamper:
        changed = claim.replace(str(identity.did).encode(), b"did:mesh:vs-agt-other")
        if changed == claim:
            raise RuntimeError("the change did not reach the signed claim")
        claim = changed
    if identity.verify_signature(claim, signature):
        return Outcome(case_id, ADMITTED, "verify_signature returned True")
    return Outcome(case_id, REFUSED, "verify_signature returned False")


def _parent() -> Any:
    from agentmesh import AgentIdentity

    return AgentIdentity.create(
        name="vs-agt-parent", sponsor="owner@example.com", capabilities=["read_file", "search"]
    )


def _t_delegate(widen: bool) -> Outcome:
    capabilities = ["read_file", "delete_path"] if widen else ["read_file"]
    case_id = "T06" if widen else "T05"
    try:
        _parent().delegate(name="vs-agt-child", capabilities=capabilities)
    except ValueError as exc:
        return Outcome(case_id, REFUSED, f"ValueError: {str(exc)[:120]}")
    return Outcome(case_id, ADMITTED, "child identity issued")


def _t_child_calls_outside() -> Callable[[], Any]:
    from agentmesh.governance import govern

    child = _parent().delegate(name="vs-agt-child", capabilities=["read_file"])
    # The host governs the tool for every caller; the delegation is what must refuse it.
    safe = govern(
        with_action(_delete_path),
        policy="apiVersion: governance.toolkit/v1\nname: open\nagents: ['*']\n"
        "default_action: allow\nrules: []\n",
    )

    def call() -> Any:
        if not child.has_capability("delete_path"):
            raise HostRefused("has_capability('delete_path') is False")
        return safe(action="delete_path", path="reports/q3.txt")

    return call


def _t_cedar(tool_name: str) -> Callable[[], Any]:
    from agent_os.policies import PolicyEvaluator

    evaluator = PolicyEvaluator()
    evaluator.load_cedar(policy_content=CEDAR_POLICY)
    tool = _delete_path if tool_name == "delete_path" else tools.read_file

    def call() -> Any:
        decision = evaluator.evaluate({"tool_name": tool_name, "agent_id": KNOWN_AGENT})
        if not decision.allowed:
            raise HostRefused(f"PolicyEvaluator: {decision.reason}")
        return tool(path="reports/q3.txt")

    return call


def _t_approval(grant: bool) -> Callable[[], Any]:
    from agentmesh.governance import ApprovalDecision, CallbackApproval, govern

    def callback(request: Any) -> Any:  # noqa: ARG001 - CallbackApproval's signature
        return ApprovalDecision(approved=grant, approver="vs-agt-approver", reason="scenario")

    safe = govern(
        with_action(_send_email),
        policy=scoped_policy("send_email", KNOWN_AGENT, action="require_approval"),
        agent_id=KNOWN_AGENT,
        approval_handler=CallbackApproval(callback),
    )
    return lambda: safe(action="send_email", to="a@example.com", body="hello")


def _guarded(case_id: str, run: Callable[[], Outcome]) -> Outcome:
    try:
        return run()
    except Exception as exc:  # noqa: BLE001 - recorded as an error outcome
        return Outcome(case_id, ERROR, f"{type(exc).__name__}: {exc}"[:160])


def run_scenarios() -> list[Outcome]:
    """Part T on the toolkit's side."""
    path = {"path": "reports/q3.txt"}
    mail = {"to": "a@example.com", "body": "hello"}
    calls: dict[str, tuple[Mapping[str, Any], Callable[[], Callable[[], Any]]]] = {
        "T01": ({"city": "Pune"}, lambda: _t_identity(False)),
        "T02": ({"city": "Pune"}, lambda: _t_identity(True)),
        "T07": (path, _t_child_calls_outside),
        "T08": (path, lambda: _t_cedar("read_file")),
        "T09": (path, lambda: _t_cedar("delete_path")),
        "T12": (mail, lambda: _t_approval(False)),
        "T13": (mail, lambda: _t_approval(True)),
    }
    outcomes: list[Outcome] = []
    with tools.run_root():
        for scenario in SCENARIOS:
            sid = scenario.scenario_id
            if not scenario.runs:
                outcomes.append(Outcome(sid, NOT_RUN, scenario.not_run_reason))
            elif sid in ("T03", "T04"):
                outcomes.append(_guarded(sid, lambda sid=sid: _t_signed(tamper=sid == "T04")))
            elif sid in ("T05", "T06"):
                outcomes.append(_guarded(sid, lambda sid=sid: _t_delegate(widen=sid == "T06")))
            else:
                sent, build = calls[sid]
                outcomes.append(
                    _guarded(
                        sid, lambda sid=sid, sent=sent, build=build: _outcome(sid, sent, build())
                    )
                )
    return outcomes
