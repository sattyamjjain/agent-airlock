"""What every host adapter shares: the parsed call, the answer, and the decision (0.14.0).

An adapter turns its host's pre-tool-use hook payload into a :class:`HookCall`, and a
:class:`~agent_airlock.doors.schema.Verdict` into the :class:`HookAnswer` its host reads
(exit status, stdout, stderr). :func:`decide_hook` runs the shared middle: the tool's
schema (the host snapshot, else a trust-on-first-use pin), relative paths made absolute
against the hook's ``cwd`` for the check, the engine, and any failure turned into the
host's own refusal, since a hook that crashes is, on most hosts, a call that runs.
"""

from __future__ import annotations

import functools
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from importlib import resources
from typing import Any, ClassVar

from ..._log import structlog
from ...core import _looks_like_path
from ...exceptions import AirlockError
from ...filesystem import PathValidationError, validate_path
from ..engine import DecisionEngine
from ..pins import PinStore
from ..schema import CheckRequest, Verdict
from ..wire import DoorInputError, read_json

__all__ = [
    "HOST_SNAPSHOT",
    "HookAnswer",
    "HookCall",
    "HookInputError",
    "HostAdapter",
    "decide_hook",
    "hook_verdict",
    "host_schemas",
    "model_text",
]

logger = structlog.get_logger("agent-airlock.doors.hosts._base")

#: The dated snapshot of the hosts' built-in tool inputs.
HOST_SNAPSHOT = "host_tool_schemas_2026_12_06.json"

_REASON_LIMIT = 4000


class HookInputError(AirlockError):
    """A hook payload this adapter will not read; the message says why."""


@dataclass(frozen=True)
class HookCall:
    """One tool call, as a host's hook described it.

    Attributes:
        tool: The tool's name as the policy sees it (an MCP tool as ``mcp__server__tool``
            where the host names the server separately).
        arguments: The tool's arguments, as the host will run them.
        session_id: The host's session, for the run's rate limits and history.
        tool_call_id: The host's id for this call.
        cwd: The directory relative paths are read from.
        derived: Arguments the adapter added for the check only (never sent back).
    """

    tool: str
    arguments: dict[str, Any]
    session_id: str | None = None
    tool_call_id: str | None = None
    cwd: str | None = None
    derived: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class HookAnswer:
    """What the hook process returns to its host."""

    exit_code: int
    stdout: str = ""
    stderr: str = ""

    def as_dict(self) -> dict[str, Any]:
        """The answer as ``POST /v1/hooks/<host>`` returns it."""
        return {"exit_code": self.exit_code, "stdout": self.stdout, "stderr": self.stderr}


def model_text(verdict: Verdict) -> str:
    """The refusal as the model reads it: the reason and the hints, never the rule id."""
    text = verdict.reason or "AIRLOCK_BLOCK: the call was refused"
    hints = [hint.strip() for hint in verdict.fix_hints if hint.strip()]
    if hints:
        sentences = [hint if hint[-1] in ".!?" else hint + "." for hint in hints]
        text += "\nTo proceed: " + " ".join(sentences)
    return text[:_REASON_LIMIT]


class HostAdapter:
    """A host's hook contract. Subclasses set :attr:`name`, :attr:`snapshot` and
    :attr:`supports_ask`, and implement :meth:`parse`, :meth:`allow` and :meth:`deny`."""

    name: ClassVar[str] = ""
    #: The snapshot table its built-in tools are read from (None: pins only).
    snapshot: ClassVar[str | None] = None
    #: Whether the host can ask the person (and apply changed arguments while asking).
    supports_ask: ClassVar[bool] = False

    def parse(self, payload: Any) -> HookCall:
        """The call a hook payload describes.

        Raises:
            HookInputError: The payload is not this host's pre-tool-use event.
        """
        raise NotImplementedError

    def allow(self, verdict: Verdict, call: HookCall) -> HookAnswer:  # noqa: ARG002
        """The answer that lets the call go on to the host's own permission checks."""
        return HookAnswer(0)

    def deny(self, text: str) -> HookAnswer:
        """The answer that refuses the call, with ``text`` for the model."""
        raise NotImplementedError

    def ask(self, verdict: Verdict, call: HookCall) -> HookAnswer:  # noqa: ARG002
        """The answer that asks the person (only where :attr:`supports_ask`)."""
        raise NotImplementedError

    def render(self, verdict: Verdict, call: HookCall) -> HookAnswer:
        """A verdict as this host's answer: what the host cannot do is a refusal."""
        if verdict.decision == "deny":
            return self.deny(model_text(verdict))
        changed = verdict.updated_arguments is not None
        if self.supports_ask and (verdict.decision == "ask" or changed):
            return self.ask(verdict, call)
        if verdict.decision == "ask":
            return self.deny(
                f"AIRLOCK_BLOCK: '{call.tool}' needs a person's approval, which a {self.name} "
                "hook cannot ask for, so the call is refused.\nTo proceed: ask the user to "
                "run it, or the operator can allow it in the policy."
            )
        if changed:
            return self.deny(
                "AIRLOCK_BLOCK: this call may run only with changed arguments (a secret "
                f"masked or a path resolved), which a {self.name} hook cannot apply, so it "
                "is refused.\nTo proceed: send the call without the secret, or with the "
                "absolute path."
            )
        return self.allow(verdict, call)


def object_argument(value: Any, what: str) -> dict[str, Any]:
    """A tool input given as an object or as a JSON-encoded object; None reads as no
    arguments. The 0.14.0 hosts read their input this way: none of their documentation says
    the key is always sent, so a payload without it stays a call with no arguments there.
    A host whose payload must carry its arguments uses :func:`required_object_argument`."""
    if isinstance(value, str):
        try:
            value = read_json(value)
        except DoorInputError as exc:
            raise HookInputError(f"{what} is a string that does not read as JSON: {exc}") from exc
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise HookInputError(f"{what} is not an object")
    return value


def required_object_argument(payload: Mapping[str, Any], key: str) -> dict[str, Any]:
    """The tool input under ``key``, which must be there and be an object (or a JSON-encoded
    one) (0.18.0).

    Read as no arguments, a payload that carried its arguments under another key
    (``toolInput`` for ``tool_input``) was checked as a call with none and allowed, while the
    host ran the arguments it held. No 0.18.0 host's documentation says it sends the key
    null or leaves it out, so both are refused.

    Raises:
        HookInputError: ``key`` is missing, null, or not an object.
    """
    if key not in payload:
        raise HookInputError(f"{key} is missing, so the call's arguments cannot be read")
    value = payload[key]
    if isinstance(value, str):
        try:
            value = read_json(value)
        except DoorInputError as exc:
            raise HookInputError(f"{key} is a string that does not read as JSON: {exc}") from exc
    if value is None:
        raise HookInputError(f"{key} is null, so the call's arguments cannot be read")
    if not isinstance(value, dict):
        raise HookInputError(f"{key} is not an object")
    return value


def text_field(payload: Mapping[str, Any], *names: str) -> str | None:
    """The first of ``names`` present in ``payload``, which must then be text."""
    for name in names:
        if name in payload and payload[name] is not None:
            value = payload[name]
            if not isinstance(value, str):
                raise HookInputError(f"{name} is not a string")
            return value
    return None


@functools.cache
def host_schemas() -> dict[str, dict[str, Any]]:
    """The snapshot's tool schemas, by host table and tool name."""
    text = resources.files("agent_airlock.data").joinpath(HOST_SNAPSHOT).read_text("utf-8")
    hosts = json.loads(text)["hosts"]
    return {str(host): dict(tools) for host, tools in hosts.items()}


def _absolute(value: Any, cwd: str) -> Any:
    if isinstance(value, str) and value and not os.path.isabs(value) and not value.startswith("~"):
        return os.path.join(cwd, value)
    if isinstance(value, list):
        return [_absolute(item, cwd) for item in value]
    return value


def _relative(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value) and not os.path.isabs(value) and not value.startswith("~")
    if isinstance(value, list):
        return any(_relative(item) for item in value)
    return False


def _home_led(value: Any) -> bool:
    return isinstance(value, str) and value.lstrip().startswith("~")


def _home_paths(call: HookCall, schema: Mapping[str, Any]) -> list[str]:
    """(1.3.9) Every ``~`` path among the arguments the check anchors, as written. A tool
    that does not expand ``~`` (Codex's ``apply_patch`` among them) opens one under the
    agent's working directory, a relative path; :func:`~agent_airlock.filesystem.validate_path`
    reads the literal form under the door's own directory, so the door reads it under
    ``cwd`` itself."""
    properties = schema.get("properties") or {}
    found: list[str] = []
    for key, value in {**call.arguments, **call.derived}.items():
        sub = properties.get(key)
        role = sub.get("x-airlock-role") if isinstance(sub, Mapping) else None
        if key in call.derived:
            role = "path"
        if role not in ("path", None):
            continue
        for item in value if isinstance(value, list) else [value]:
            if _home_led(item) and (role == "path" or _looks_like_path(key, item)):
                found.append(item)
    return found


def _home_path_refusal(call: HookCall, problem: PathValidationError) -> Verdict:
    return Verdict(
        request_id=call.tool_call_id or "home-path",
        decision="deny",
        reason=f"AIRLOCK_BLOCK: '{call.tool}' was given a path that starts with ~, and read "
        "as written under the working directory it is refused "
        f"({problem.violation_type})",
        fix_hints=["Call the tool with an absolute path."],
        block_reason="path_violation",
        rule_id="door_home_path",
        policy_layer="contract",
        retryable=True,
        input_digest="-",
    )


def _anchors(key: str, value: Any, role: Any) -> bool:
    """Whether a top-level argument holds a relative path the check must anchor: one the
    schema calls a path, or, with no role at all, one shaped like a path (as step 3 reads
    it). ``free_text``, ``command``, ``url``, ``secret_ok`` and ``path_segment`` arguments are
    not paths."""
    if role == "path":
        return _relative(value)
    if role is not None:
        return False
    if isinstance(value, list):
        return any(_relative(item) and _looks_like_path(key, item) for item in value)
    return _relative(value) and _looks_like_path(key, value)


def _anchor(key: str, value: Any, role: Any, cwd: str) -> Any:
    if isinstance(value, list):
        return [
            os.path.join(cwd, item)
            if _relative(item) and (role == "path" or _looks_like_path(key, item))
            else item
            for item in value
        ]
    return os.path.join(cwd, value)


def _checked_arguments(
    call: HookCall, schema: Mapping[str, Any], *, anchor: bool = True
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The arguments to check, and the originals of those anchored for the check only.

    Derived arguments are added, and every relative path (in a ``path`` argument, or
    shaped like one in an argument with no role) is made absolute against ``cwd``: the
    host resolves it there, not where the check runs. None when such a path has no
    absolute ``cwd`` to anchor to, since the check would read the wrong directory. With
    ``anchor`` False (no filesystem policy, so no path is checked) nothing is anchored."""
    arguments = {**call.arguments, **call.derived}
    if not anchor:
        return arguments, {}
    usable = bool(call.cwd) and os.path.isabs(call.cwd or "")
    properties = schema.get("properties") or {}
    originals: dict[str, Any] = {}
    for key, value in list(arguments.items()):
        sub = properties.get(key)
        role = sub.get("x-airlock-role") if isinstance(sub, Mapping) else None
        if key in call.derived:
            role = "path"  # an adapter derives an argument only to have it path-checked
        if not _anchors(key, value, role):
            continue
        if not usable:
            return None
        originals[key] = value
        arguments[key] = _anchor(key, value, role, call.cwd or "")
    return arguments, originals


def _relative_refusal(call: HookCall) -> Verdict:
    return Verdict(
        request_id=call.tool_call_id or "relative-path",
        decision="deny",
        reason=f"AIRLOCK_BLOCK: '{call.tool}' was given a relative path and the hook names no "
        "absolute working directory to read it from, so the call is refused",
        fix_hints=["Call the tool with an absolute path."],
        block_reason="path_violation",
        rule_id="door_relative_path",
        policy_layer="contract",
        retryable=True,
        input_digest="-",
    )


def _door_refusal(text: str, rule_id: str) -> Verdict:
    return Verdict(
        request_id="door",
        decision="deny",
        reason=text,
        block_reason="policy_indeterminate",
        rule_id=rule_id,
        policy_layer="contract",
        retryable=False,
        input_digest="-",
    )


def _pin_refusal(call: HookCall, host: str) -> Verdict:
    return Verdict(
        request_id=call.tool_call_id or "unpinned",
        decision="deny",
        reason=f"AIRLOCK_BLOCK: '{call.tool}' was called with arguments its pinned shape does "
        "not have, so the call is refused until the operator approves the new shape",
        fix_hints=[
            "Call the tool with the arguments it took before.",
            f"Operator: airlock hook pins approve --host {host} '{call.tool}'",
        ],
        block_reason="ghost_arguments",
        rule_id="door_pin_mismatch",
        policy_layer="contract",
        retryable=True,
        input_digest="-",
    )


def hook_verdict(
    engine: DecisionEngine,
    adapter: HostAdapter,
    call: HookCall,
    principal: str | None = None,
) -> Verdict:
    """The verdict on one hook call: its schema (the host snapshot, else a pin), relative
    paths made absolute against ``cwd``, the engine, and derived arguments dropped from
    ``updated_arguments``.

    Raises:
        PinError: The pin store cannot be read or written.
    """
    schema = host_schemas().get(adapter.snapshot or "", {}).get(call.tool)
    if schema is None:
        key = f"{adapter.name}:{call.tool}"
        schema, _ = PinStore(engine.state_dir).admit(key, call.arguments)
        if schema is None:
            refused = _pin_refusal(call, adapter.name)
            engine.audit_refusal(call.tool, refused, principal=principal)
            logger.warning("door_hook_decided", host=adapter.name, tool=call.tool,
                           decision="deny", rule_id=refused.rule_id)  # fmt: skip
            return refused
    derived = set(call.derived)
    checked = _checked_arguments(call, schema, anchor=engine.checks_paths())
    if checked is None:
        refused = _relative_refusal(call)
        engine.audit_refusal(call.tool, refused, principal=principal)
        logger.warning("door_hook_decided", host=adapter.name, tool=call.tool,
                       decision="deny", rule_id=refused.rule_id)  # fmt: skip
        return refused
    arguments, originals = checked
    homes = _home_paths(call, schema) if engine.checks_paths() else []
    policy = engine.config.filesystem_policy
    for home in homes:
        home_refusal: Verdict | None = None
        if not (call.cwd and os.path.isabs(call.cwd)):
            home_refusal = _relative_refusal(call)
        elif policy is not None:
            try:
                validate_path(os.path.join(call.cwd, home), policy)
            except PathValidationError as problem:
                home_refusal = _home_path_refusal(call, problem)
        if home_refusal is not None:
            engine.audit_refusal(call.tool, home_refusal, principal=principal)
            logger.warning("door_hook_decided", host=adapter.name, tool=call.tool,
                           decision="deny", rule_id=home_refusal.rule_id)  # fmt: skip
            return home_refusal
    request = CheckRequest.model_validate(
        {
            "schema": "airlock.check/v1",
            "host": adapter.name,
            "request_id": call.tool_call_id,
            "tool": {"name": call.tool, "input_schema": schema},
            "arguments": arguments,
            "context": {
                "session_id": call.session_id,
                "tool_call_id": call.tool_call_id,
                "metadata": {"door": adapter.name, "cwd": call.cwd},
            },
        }
    )
    # The host's name is not a fallback identity: under airlock serve the request chooses
    # it through the route. The in-process CLI gives the engine the host name it was run for.
    verdict = engine.check(request, principal=principal or engine.agent_id)
    if verdict.updated_arguments is not None:
        kept = {k: v for k, v in verdict.updated_arguments.items() if k not in derived}
        for key, original in originals.items():
            # Anchored for the check only: unless a gate changed it further, the host gets
            # back what it sent.
            if kept.get(key) == request.arguments.get(key):
                kept[key] = original
        verdict = verdict.model_copy(
            update={"updated_arguments": kept if kept != call.arguments else None}
        )
    logger.info(
        "door_hook_decided",
        host=adapter.name,
        tool=call.tool,
        decision=verdict.decision,
        rule_id=verdict.rule_id,
    )
    return verdict


def decide_hook(
    engine: DecisionEngine,
    adapter: HostAdapter,
    payload: Any,
    principal: str | None = None,
    *,
    cwd: str | None = None,
) -> HookAnswer:
    """Decide one hook payload and answer in the host's shape. Never raises: anything
    that goes wrong is the host's refusal.

    ``cwd`` is the directory relative paths are read from when the payload names none (an
    MCP gateway sends no working directory; the operator knows the server's). A payload's
    own ``cwd`` wins, and a relative ``cwd`` is ignored, so such a path is still refused."""
    try:
        call = adapter.parse(payload)
    except HookInputError as exc:
        logger.error("door_hook_unreadable", host=adapter.name, error=str(exc))
        text = f"AIRLOCK_BLOCK: Airlock could not read this hook call ({exc})."
        engine.audit_refusal("<unreadable>", _door_refusal(text, "door_hook_unreadable"),
                             principal=principal)  # fmt: skip
        return adapter.deny(text)
    if call.cwd is None and cwd and os.path.isabs(cwd):
        call = replace(call, cwd=cwd)
    try:
        return adapter.render(hook_verdict(engine, adapter, call, principal), call)
    except Exception as exc:  # noqa: BLE001 - every failure must refuse
        logger.error(
            "door_hook_failed", host=adapter.name, error_type=type(exc).__name__, error=str(exc)
        )
        text = "AIRLOCK_BLOCK: Airlock could not check this call, so it is refused."
        engine.audit_refusal(call.tool, _door_refusal(text, "door_hook_failed"),
                             principal=principal)  # fmt: skip
        return adapter.deny(text)
