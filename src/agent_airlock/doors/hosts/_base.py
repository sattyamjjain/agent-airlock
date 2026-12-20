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
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from importlib import resources
from typing import Any, ClassVar

from ..._arg_walk import ArgumentValue
from ..._log import structlog
from ...core import _endpoint_url, _file_uri_path, _filesystem_path, _looks_like_path
from ...exceptions import AirlockError
from ...filesystem import PathValidationError, validate_path
from ..contract import _own_parameter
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


# (1.3.9) The walker stops here: the value gates refuse input nested deeper than 32.
_MAX_ANCHOR_DEPTH = 33


class _Unanchorable(Exception):
    """A path the check cannot read where the host opens it."""

    def __init__(self, rule_id: str) -> None:
        super().__init__(rule_id)
        self.rule_id = rule_id


def _path_reading(
    text: str, *, argument: str, key: str, depth: int, is_key: bool, role: Any, legacy: bool
) -> str | None:
    """The path step 3 reads in one string of the call's arguments, or None for none.

    A ``path`` role makes a top-level string a path as written (no ``file:`` URI is read
    there, as step 3 reads it); ``free_text`` and ``command`` make nothing one, and every
    other role is read as step 3 reads it (until round two of 1.3.9's reviews only None
    and ``path`` were, so a ``url`` role's relative ``file:`` URI was read from the door's
    own directory). Elsewhere a ``file:`` URI is read as the path it names, and a string is
    a path when step 3 reads one there (``core._filesystem_path``) or, at a ``legacy``
    place (a top-level string or an item of a top-level list), when the door's own wider
    test says so, as it did before 1.3.9."""
    if role in ("free_text", "command"):
        return None
    if depth == 0 and role == "path" and not is_key:
        return text
    uri = _file_uri_path(text)
    if uri is not None:
        return uri
    if legacy and (role == "path" or _looks_like_path(key, text)):
        return text
    item = ArgumentValue(
        key=key, path=key, value=text, depth=depth, is_key=is_key, argument=argument
    )
    return text if _filesystem_path(item, role) is not None else None


_SCHEME_LED = re.compile(r"\s*[A-Za-z][A-Za-z0-9+.\-]*:")


def _read_otherwise(text: str, *, key: str, argument: str, depth: int) -> bool:
    """(1.3.9) Whether a gate besides step 3 reads ``text`` by its own shape: as a URL
    (any ``scheme:``, or what step 5 reads as one, a URL-named key's value included) or
    as an option (``ToolArgSinkGuard``'s ``option_args``). Made absolute, such a value
    would no longer be what those gates read, so it reaches the engine as written."""
    if text.lstrip().startswith("-") or _SCHEME_LED.match(text) is not None:
        return True
    item = ArgumentValue(
        key=key, path=key, value=text, depth=depth, is_key=False, argument=argument
    )
    return _endpoint_url(item) is not None


@dataclass
class _Anchoring:
    """(1.3.9) Every path among a call's arguments, read where the host opens it.

    A relative path is read against ``cwd`` at any depth (until 1.3.9 only a top-level
    string or an item of a top-level list was, so a nested one was read against the door's
    own directory). Only a value no gate but step 3 reads is handed to the engine made
    absolute. A mapping key, an argument's own name, a value under a role other than
    ``path`` and one another gate reads by its own shape (:func:`_read_otherwise`) reach
    the engine as written, so every other gate reads what the host sends, and the door
    reads the path itself (``own_reads``); so does a path led or ended by whitespace, as a
    host that trims it opens it. A ``~`` path, led by whitespace or not, is left for step 3
    to expand and kept in ``homes`` for the door to read under ``cwd`` too. A relative
    ``file:`` URI is refused: the check cannot say which of its readings the tool opens.
    """

    cwd: str
    usable: bool
    homes: list[str] = field(default_factory=list)
    own_reads: list[str] = field(default_factory=list)

    def text(
        self, text: str, *, argument: str, key: str, depth: int, is_key: bool, role: Any,
        legacy: bool,
    ) -> str:  # fmt: skip
        reading = _path_reading(
            text, argument=argument, key=key, depth=depth, is_key=is_key, role=role,
            legacy=legacy,
        )  # fmt: skip
        self._literal_too(reading, text, role)
        anchored = self._anchored(reading, text)
        if anchored is None:
            return text
        if (
            is_key
            or role not in (None, "path")
            or _read_otherwise(text, key=key, argument=argument, depth=depth)
        ):
            self.own_reads.append(anchored)
            return text
        return anchored

    def name(self, key: str, role: Any) -> None:
        """Read a top-level argument name step 3 reads as a path (step 3 reads it from the
        directory the door runs in) where the host opens it."""
        reading = _path_reading(
            key, argument=key, key=key, depth=0, is_key=True, role=role, legacy=False
        )
        self._literal_too(reading, key, role)
        anchored = self._anchored(reading, key)
        if anchored is not None:
            self.own_reads.append(anchored)

    def _literal_too(self, reading: str | None, text: str, role: Any) -> None:
        """A ``file:`` URI read as the path it names is also read as written, as a relative
        path under ``cwd`` (1.3.9): a tool that opens its argument as a path opens
        ``file:/x`` there, and 1.3.8 read it so. A ``url`` role declares a URL, so only the
        URI is read there. With no usable ``cwd`` the reading is refused, as any relative
        path is (``door_relative_path``)."""
        if not reading or reading == text or role == "url" or _file_uri_path(text) is None:
            return
        literal = self._anchored(text, text)
        if literal is not None:
            self.own_reads.append(literal)

    def _anchored(self, reading: str | None, text: str) -> str | None:
        """``reading`` made absolute against ``cwd`` when it is a relative path, else None.

        A ``~`` reading goes to ``homes``, and one led or ended by whitespace is also kept
        in ``own_reads`` as a host that trims it opens it (a relative one only against a
        usable ``cwd``: with none, the reading as written is refused too)."""
        if not reading:
            return None
        if reading.lstrip().startswith("~"):
            self.homes.append(reading)
            return None
        trimmed = reading.strip()
        if trimmed and trimmed != reading:
            if os.path.isabs(trimmed):
                self.own_reads.append(trimmed)
            elif self.usable:
                self.own_reads.append(os.path.join(self.cwd, trimmed))
        if os.path.isabs(reading):
            return None
        if reading != text:
            raise _Unanchorable("door_relative_uri")
        if not self.usable:
            raise _Unanchorable("door_relative_path")
        return os.path.join(self.cwd, text)

    def value(
        self, value: Any, *, argument: str, key: str, depth: int, role: Any, legacy: bool
    ) -> Any:
        if isinstance(value, str):
            return self.text(
                value, argument=argument, key=key, depth=depth, is_key=False, role=role,
                legacy=legacy,
            )  # fmt: skip
        if depth >= _MAX_ANCHOR_DEPTH:
            return value
        if isinstance(value, list):
            return [
                self.value(
                    item, argument=argument, key=key, depth=depth + 1, role=role, legacy=depth == 0
                )  # fmt: skip
                for item in value
            ]
        if isinstance(value, dict):
            anchored: dict[Any, Any] = {}
            for name, item in value.items():
                if isinstance(name, str):
                    # read where the host opens it, never renamed: other gates read keys too
                    self.text(
                        name, argument=argument, key=key, depth=depth + 1, is_key=True,
                        role=role, legacy=False,
                    )  # fmt: skip
                anchored[name] = self.value(
                    item, argument=argument, key=name if isinstance(name, str) else key,
                    depth=depth + 1, role=role, legacy=False,
                )  # fmt: skip
            return anchored
        return value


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


def _checked_arguments(
    call: HookCall, schema: Mapping[str, Any], *, anchor: bool = True
) -> tuple[dict[str, Any], dict[str, Any], _Anchoring] | str:
    """The arguments to check, the originals of those changed for the check only, and the
    anchoring that read them (its ``~`` paths and the further paths the door checks
    itself); or the rule a refusal names.

    Derived arguments are added, and every relative path (in a ``path`` argument, or
    shaped like one in an argument with no role, at any depth) is made absolute against
    ``cwd``: the host resolves it there, not where the check runs. A relative path with no
    absolute ``cwd`` to anchor to is refused (``door_relative_path``), since the check
    would read the wrong directory, and so is a relative ``file:`` URI
    (``door_relative_uri``). With ``anchor`` False (no filesystem policy, so no path is
    checked) nothing is anchored.

    An argument's own name that step 3 reads as a path (one that cannot be a parameter of
    its own, so it reaches the tool through ``**extra``) cannot be renamed for the check:
    the door reads it under ``cwd`` itself, through ``own_reads``."""
    arguments = {**call.arguments, **call.derived}
    usable = bool(call.cwd) and os.path.isabs(call.cwd or "")
    anchoring = _Anchoring(cwd=call.cwd or "", usable=usable)
    if not anchor:
        return arguments, {}, anchoring
    properties = schema.get("properties") or {}
    originals: dict[str, Any] = {}
    for key, value in list(arguments.items()):
        sub = properties.get(key)
        role = sub.get("x-airlock-role") if isinstance(sub, Mapping) else None
        if key in call.derived:
            role = "path"  # an adapter derives an argument only to have it path-checked
        try:
            if key not in call.derived and not _own_parameter(key):
                anchoring.name(key, role)
            anchored = anchoring.value(value, argument=key, key=key, depth=0, role=role,
                                       legacy=True)  # fmt: skip
        except _Unanchorable as exc:
            return exc.rule_id
        if anchored != value:
            originals[key] = value
            arguments[key] = anchored
    return arguments, originals, anchoring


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


def _uri_refusal(call: HookCall) -> Verdict:
    return Verdict(
        request_id=call.tool_call_id or "relative-uri",
        decision="deny",
        reason=f"AIRLOCK_BLOCK: '{call.tool}' was given a relative file: URI, which a tool may "
        "open in more than one place, so the call is refused",
        fix_hints=["Call the tool with an absolute path."],
        block_reason="path_violation",
        rule_id="door_relative_uri",
        policy_layer="contract",
        retryable=True,
        input_digest="-",
    )


def _door_read_refusal(call: HookCall, problem: PathValidationError) -> Verdict:
    return Verdict(
        request_id=call.tool_call_id or "door-read",
        decision="deny",
        reason=f"AIRLOCK_BLOCK: '{call.tool}' was given a path that, read where the tool "
        f"opens it, is refused ({problem.violation_type})",
        fix_hints=["Call the tool with a plain absolute path."],
        block_reason="path_violation",
        rule_id="door_path_reading",
        policy_layer="contract",
        retryable=True,
        input_digest="-",
    )


_ANCHOR_REFUSALS = {
    "door_relative_path": _relative_refusal,
    "door_relative_uri": _uri_refusal,
}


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
    clash = sorted(set(call.derived) & set(call.arguments))
    if clash:
        # (1.3.9) An argument the adapter derives for the check (Codex's ``files``, read
        # from a patch) must never stand in for one the call carries under that name: the
        # host runs the call's own, so the check would read the wrong value.
        refused = _door_refusal(
            f"AIRLOCK_BLOCK: '{call.tool}' carries an argument named {clash[0]!r}, which the "
            "door derives for the check from the call; it cannot check both, so the call is refused",
            "door_derived_argument",
        )
        engine.audit_refusal(call.tool, refused, principal=principal)
        logger.warning("door_hook_decided", host=adapter.name, tool=call.tool,
                       decision="deny", rule_id=refused.rule_id)  # fmt: skip
        return refused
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
    if isinstance(checked, str):
        refused = _ANCHOR_REFUSALS[checked](call)
        engine.audit_refusal(call.tool, refused, principal=principal)
        logger.warning("door_hook_decided", host=adapter.name, tool=call.tool,
                       decision="deny", rule_id=refused.rule_id)  # fmt: skip
        return refused
    arguments, originals, anchoring = checked
    policy = engine.config.filesystem_policy
    if policy is not None:
        # (1.3.9) the paths the door reads itself, where the host opens them: those the
        # engine gets as written (keys, names, URLs, options, other roles) and trimmed ones
        for form in dict.fromkeys(anchoring.own_reads):
            try:
                validate_path(form, policy)
            except PathValidationError as problem:
                refused = _door_read_refusal(call, problem)
                engine.audit_refusal(call.tool, refused, principal=principal)
                logger.warning("door_hook_decided", host=adapter.name, tool=call.tool,
                               decision="deny", rule_id=refused.rule_id)  # fmt: skip
                return refused
    for home in anchoring.homes:
        home_refusal: Verdict | None = None
        if not (call.cwd and os.path.isabs(call.cwd)):
            home_refusal = _relative_refusal(call)
        elif policy is not None:
            # (1.3.9) as written and, for one led by whitespace, as a host that trims it
            for form in dict.fromkeys((home, home.lstrip())):
                try:
                    validate_path(os.path.join(call.cwd, form), policy)
                except PathValidationError as problem:
                    home_refusal = _home_path_refusal(call, problem)
                    break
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
