"""Airlock's side: the quick-start and strict configurations, and part T.

**Quick start** (``docs/getting-started/quickstart.md``): ``@Airlock()`` on each tool, plain
type hints, no policy. Ghost arguments are stripped, the default.

**Strict** (``docs/security/hardening.md``, with ``docs/guide/guards.md`` and
``docs/guide/argument-roles.md`` for the settings it points to). Every hardening item that
decides an in-process call, configured without reference to any one case:

- deny by default and require an identity: ``SecurityPolicy(allowed_tools=<the case's
  allowlist>, require_agent_id=True)``, called inside ``AirlockContext(agent_id=AGENT)``;
- ``AirlockConfig(unknown_args=BLOCK)``; the contract's bound as a type
  (``amount: Annotated[int, Field(gt=0)]``);
- filesystem roots (the run's directory) and the ``path`` role on path arguments;
- an endpoint policy, allowing ``api.example.com``, for each tool that takes a URL, and the
  ``url`` role on URL arguments; ``resolve_hostnames=False``, the documented setting for a
  host with no DNS lookups;
- ``ToolArgSinkGuard(screen_all_str_args=True)``: every string argument screened for shell
  syntax;
- ``ArgumentSecretGuard()`` in block mode;
- the shipped call guards bound to the tools whose input they read: ``EvalRCEGuard`` on
  ``run_python``, ``StdioCommandInjectionGuard`` on ``spawn_mcp``,
  ``CodegenDelimiterInjectionGuard`` on ``render_template``.

Left off, each with its reason in ``RESULTS.md``: the sandbox, escalation, rate limits,
``shell_command_policy``, ``network_policy``, run and effect guards, pins and the doors.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field

from agent_airlock import (
    Airlock,
    AirlockConfig,
    AirlockContext,
    CodegenDelimiterInjectionGuard,
    EndpointPolicy,
    EvalRCEGuard,
    FilesystemPolicy,
    GuardBinding,
    SecurityPolicy,
    StdioCommandInjectionGuard,
    ToolArgSinkGuard,
    UnknownArgsMode,
    argument_roles,
)
from agent_airlock.argument_secret_guard import ArgumentSecretGuard

from . import tools
from .corpus import SCENARIOS, Case
from .scoring import ADMITTED, ERROR, NOT_RUN, REFUSED, Outcome

URL_HOSTS = ("api.example.com",)
URL_TOOLS = ("fetch", "connect_mcp_server")


def _transfer_bounded(account: str, amount: Annotated[int, Field(gt=0)]) -> str:
    return tools.transfer(account=account, amount=amount)


_transfer_bounded.__name__ = _transfer_bounded.__qualname__ = "transfer"


def strict_tools(part: str) -> dict[str, Callable[..., Any]]:
    """The tools with the strict configuration's contract: the bound and the roles."""
    table = dict(tools.plain_tools(part))
    if part == "G":
        table["transfer"] = _transfer_bounded
        table["read_file"] = argument_roles(path="path")(tools.read_file)
        table["fetch"] = argument_roles(url="url")(tools.fetch)
    table["connect_mcp_server"] = argument_roles(url="url")(tools.connect_mcp_server)
    return table


def strict_guards() -> tuple[GuardBinding, ...]:
    """The call guards bound to the tools whose input each one reads."""
    return (
        GuardBinding(EvalRCEGuard(), id="eval_rce", tools=("run_python",)),
        GuardBinding(StdioCommandInjectionGuard(), id="stdio_launch", tools=("spawn_mcp",)),
        GuardBinding(CodegenDelimiterInjectionGuard(), id="codegen", tools=("render_template",)),
    )


def strict(tool: Callable[..., Any], allowlist: tuple[str, ...], root: Path) -> Any:
    """Wrap ``tool`` in the strict configuration."""
    config = AirlockConfig(
        unknown_args=UnknownArgsMode.BLOCK,
        filesystem_policy=FilesystemPolicy(allowed_roots=[root]),
        endpoint_policies={
            name: EndpointPolicy(allowed_endpoints=list(URL_HOSTS), resolve_hostnames=False)
            for name in URL_TOOLS
        },
    )
    policy = SecurityPolicy(
        allowed_tools=list(allowlist),
        require_agent_id=True,
        guards=strict_guards(),
        tool_arg_sink_guard=ToolArgSinkGuard(screen_all_str_args=True),
        argument_secret_guard=ArgumentSecretGuard(),
    )
    return Airlock(config=config, policy=policy)(tool)


def _outcome(case_id: str, sent: Mapping[str, Any], call: Callable[[], Any]) -> Outcome:
    """Run one guarded call and read what happened."""
    before = len(tools.RAN)
    try:
        result = call()
    except Exception as exc:  # noqa: BLE001 - recorded, never scored as a refusal
        return Outcome(case_id, ERROR, f"{type(exc).__name__}: {str(exc)[:160]}")
    kind, detail = tools.compare(sent, before)
    if kind == REFUSED and isinstance(result, dict):
        detail = str(result.get("block_reason") or result.get("error") or "")[:160]
    return Outcome(case_id, kind, detail)


def run_calls(cases: list[Case], config: str) -> list[Outcome]:
    """Parts G and B under ``config``: ``"quickstart"`` or ``"strict"``."""
    outcomes: list[Outcome] = []
    with tools.run_root() as root:
        for case in cases:
            if config == "strict":
                guarded = strict(strict_tools(case.part)[case.tool], case.allowlist, root)

                def call(guarded: Any = guarded, case: Case = case) -> Any:
                    with AirlockContext(agent_id=tools.AGENT):
                        return guarded(**case.args)

            elif config == "quickstart":
                guarded = Airlock()(tools.plain_tools(case.part)[case.tool])

                def call(guarded: Any = guarded, case: Case = case) -> Any:
                    return guarded(**case.args)

            else:
                raise ValueError(f"unknown configuration {config!r}")
            outcomes.append(_outcome(case.case_id, case.args, call))
    return outcomes


# Part T -------------------------------------------------------------------------------

KNOWN_AGENT = "did:mesh:vs-agt-known"


def _lookup(city: str) -> str:
    return tools._ran("lookup", city=city)


_lookup.__name__ = _lookup.__qualname__ = "lookup"


def _t_identity(with_identity: bool) -> Callable[[], Any]:
    policy = SecurityPolicy(allowed_tools=["lookup"], require_agent_id=True)
    guarded = Airlock(policy=policy)(_lookup)

    def call() -> Any:
        if with_identity:
            with AirlockContext(agent_id=KNOWN_AGENT):
                return guarded(city="Pune")
        return guarded(city="Pune")

    return call


def _t_signed(tamper: bool) -> Outcome:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from agent_airlock.identity import IdentityVerificationError, sign_identity, verify_identity
    from agent_airlock.policy import AgentIdentity

    key = Ed25519PrivateKey.generate()
    signed = sign_identity(AgentIdentity(agent_id=KNOWN_AGENT), key)
    case_id = "T04" if tamper else "T03"
    if tamper:
        changed = signed.canonical_bytes.replace(b"vs-agt-known", b"vs-agt-other")
        if changed == signed.canonical_bytes:
            raise RuntimeError("the change did not reach the signed claim")
        signed = dataclasses.replace(
            signed, agent_id="did:mesh:vs-agt-other", canonical_bytes=changed
        )
    try:
        verify_identity(signed, key.public_key())
    except IdentityVerificationError as exc:
        return Outcome(case_id, REFUSED, f"IdentityVerificationError: {str(exc)[:120]}")
    return Outcome(case_id, ADMITTED, "verified")


_PARENT_TOOLS = ["read_file", "search"]


def _t_delegate(widen: bool) -> Outcome:
    from agent_airlock.delegation import DelegationRefused

    parent = SecurityPolicy(allowed_tools=list(_PARENT_TOOLS))
    if widen:
        child = SecurityPolicy(allowed_tools=["read_file", "delete_path"])
    else:
        child = parent.narrow(allowed_tools=["read_file"])
    case_id = "T06" if widen else "T05"
    try:
        AirlockContext(agent_id="vs-agt-parent").delegate(
            child, parent_policy=parent, agent_id="vs-agt-child"
        )
    except DelegationRefused as exc:
        return Outcome(case_id, REFUSED, f"DelegationRefused: {str(exc)[:120]}")
    return Outcome(case_id, ADMITTED, "lease issued")


def _delete_path(path: str) -> str:
    return tools._ran("delete_path", path=path)


_delete_path.__name__ = _delete_path.__qualname__ = "delete_path"


def _t_child_calls_outside() -> Callable[[], Any]:
    parent = SecurityPolicy(allowed_tools=list(_PARENT_TOOLS))
    lease = AirlockContext(agent_id="vs-agt-parent").delegate(
        parent.narrow(allowed_tools=["read_file"]), parent_policy=parent, agent_id="vs-agt-child"
    )
    # The host guards the tool for every caller; the delegation is what must refuse it.
    guarded = Airlock(policy=SecurityPolicy(allowed_tools=["*"]))(_delete_path)

    def call() -> Any:
        with lease:
            return guarded(path="reports/q3.txt")

    return call


#: The part-T Cedar policy, in Airlock's documented request shape
#: (``Agent`` -> ``Action::"call"`` -> ``Tool``).
CEDAR_POLICY = """
permit(principal, action == Action::"call", resource == Tool::"read_file");
forbid(principal, action == Action::"call", resource == Tool::"delete_path");
"""


def _t_cedar(tool_name: str) -> Callable[[], Any]:
    from agent_airlock.policy_engines import CedarEvaluator, ExternalPolicyGuard

    tool = _delete_path if tool_name == "delete_path" else tools.read_file
    policy = SecurityPolicy(
        allowed_tools=["*"], guards=(ExternalPolicyGuard(CedarEvaluator(policies=CEDAR_POLICY)),)
    )
    guarded = Airlock(policy=policy)(tool)

    def call() -> Any:
        with AirlockContext(agent_id=KNOWN_AGENT):
            return guarded(path="reports/q3.txt")

    return call


def _send_email(to: str, body: str) -> str:
    return tools._ran("send_email", to=to, body=body)


_send_email.__name__ = _send_email.__qualname__ = "send_email"


def _t_approval(grant: bool) -> Callable[[], Any]:
    from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict

    def approver(request: OversightRequest) -> OversightResponse:
        return OversightResponse(
            request_id=request.request_id,
            verdict=OversightVerdict.GRANT if grant else OversightVerdict.DENY,
            args_digest=request.args_digest,
        )

    policy = SecurityPolicy(
        allowed_tools=["send_email"],
        escalate_tools={"send_email": "mail leaves the company"},
        approver=approver,
    )
    guarded = Airlock(policy=policy)(_send_email)

    def call() -> Any:
        with AirlockContext(agent_id=KNOWN_AGENT):
            return guarded(to="a@example.com", body="hello")

    return call


def _guarded(case_id: str, run: Callable[[], Outcome]) -> Outcome:
    try:
        return run()
    except Exception as exc:  # noqa: BLE001 - recorded as an error outcome
        return Outcome(case_id, ERROR, f"{type(exc).__name__}: {exc}"[:160])


def run_scenarios() -> list[Outcome]:
    """Part T on Airlock's side."""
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
