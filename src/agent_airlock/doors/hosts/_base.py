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

from ..._arg_walk import ArgumentValue
from ..._log import structlog
from ...core import _file_uri_path, _filesystem_path, _looks_like_path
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


def _relative(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value) and not os.path.isabs(value) and not value.startswith("~")
    if isinstance(value, list):
        return any(_relative(item) for item in value)
    return False


def _anchors(key: str, value: Any, role: Any) -> bool:
    """Whether a top-level argument holds a relative path the engine gets made absolute: one
    the schema calls a path, or, with no role at all, one shaped like a path (as step 3 reads
    it). ``free_text``, ``command``, ``url``, ``secret_ok`` and ``path_segment`` arguments are
    not paths. (1.3.9) Unchanged since 1.3.8, so every gate reads what it read then."""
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


# (1.3.9) What a host that trims a path drops from its ends: every character Python counts
# as whitespace (none lies past U+3000) and U+FEFF, which JavaScript's trim() drops too.
_TRIM = "".join(char for char in map(chr, range(0x3001)) if char.isspace()) + "\ufeff"


def _trimmed(text: str) -> str:
    return text.strip(_TRIM)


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
    other role is read as step 3 reads it (1.3.9; until then only None and ``path`` were).
    Elsewhere a ``file:`` URI is read as the path it names, and a string is a path when
    step 3 reads one there (``core._filesystem_path``) or, at a ``legacy`` place (a
    top-level string or an item of a top-level list), when the door's own wider test says
    so, as it did before 1.3.9."""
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


@dataclass
class _Anchoring:
    """(1.3.9) Every path among a call's arguments, read where the host opens it.

    The engine gets the arguments 1.3.8 gave it (:func:`_anchors`: a top-level relative
    path made absolute against ``cwd``, everything else as the host sent it), so every gate
    reads what it read then. The door reads each further path itself (``own_reads``): a
    relative one at any depth, a mapping key and an argument's own name, under every role
    step 3 reads, against ``cwd`` (step 3 reads those from the directory the door runs in);
    one led or ended by whitespace or U+FEFF also as a host that trims it opens it
    (:func:`_trimmed`); a ``file:`` URI as the path it names and as written; and a ``~``
    path, which is also kept in ``homes`` to be read under ``cwd``. A relative ``file:``
    URI is refused: the check cannot say which of its readings the tool opens. The door's
    refusals (``refusals``, ``own_reads``, ``homes``) apply only to a call the engine
    admits (:func:`hook_verdict`).
    """

    cwd: str
    usable: bool
    homes: list[str] = field(default_factory=list)
    own_reads: list[str] = field(default_factory=list)
    refusals: list[str] = field(default_factory=list)

    def text(
        self, text: str, *, argument: str, key: str, depth: int, is_key: bool, role: Any,
        legacy: bool, sent: str,
    ) -> None:  # fmt: skip
        """Read one string, ``sent`` being what the engine gets in its place.

        Raises:
            _Unanchorable: A string the door cannot read as a path (``file://[x``, which
                no URL parser reads).
        """
        trimmed = _trimmed(text)
        if trimmed != text:
            # the string as a host that trims it reads it, read as one of its own: core's
            # shape tests trim only Python whitespace, so to them a U+FEFF-led ``file:``
            # URI or ``~`` path is no path
            self.text(
                trimmed, argument=argument, key=key, depth=depth, is_key=is_key, role=role,
                legacy=legacy, sent=sent,
            )  # fmt: skip
        try:
            reading = _path_reading(
                text, argument=argument, key=key, depth=depth, is_key=is_key, role=role,
                legacy=legacy,
            )  # fmt: skip
        except ValueError:
            raise _Unanchorable("door_path_unreadable") from None
        if not reading:
            return
        self._literal_too(reading, text, role, sent)
        if _trimmed(reading).startswith("~"):
            self.homes.append(reading)
            home = _trimmed(reading)
            if home != reading or sent != text or reading != text:
                # step 3 expands only the ``~`` path it gets, and reads it untrimmed
                self.own_reads.append(home)
            return
        form = self._absolute(reading, text)
        if form == sent or (sent == text and os.path.isabs(reading)):
            return  # step 3 reads this very path
        self.own_reads.append(form)

    def name(self, key: str, role: Any) -> None:
        """Read a top-level argument name step 3 reads as a path (step 3 reads it from the
        directory the door runs in) where the host opens it."""
        self.text(
            key, argument=key, key=key, depth=0, is_key=True, role=role, legacy=False, sent=key
        )

    def _literal_too(self, reading: str, text: str, role: Any, sent: str) -> None:
        """A ``file:`` URI read as the path it names is also read as written, as a relative
        path under ``cwd`` (1.3.9): a tool that opens its argument as a path opens
        ``file:/x`` there, and 1.3.8 read it so. A ``url`` role declares a URL, so only the
        URI is read there. With no usable ``cwd`` the reading is refused, as any relative
        path is (``door_relative_path``)."""
        if reading == text or role == "url" or _file_uri_path(text) is None:
            return
        literal = self._absolute(text, text)
        if literal != sent:
            self.own_reads.append(literal)

    def _absolute(self, reading: str, text: str) -> str:
        """``reading`` made absolute against ``cwd``. One led or ended by whitespace is
        also kept in ``own_reads`` trimmed (a relative one only against a usable ``cwd``:
        with none, the reading as written is refused too).

        Raises:
            _Unanchorable: A relative ``file:`` URI, or a relative path with no usable
                ``cwd``.
        """
        trimmed = _trimmed(reading)
        if trimmed and trimmed != reading:
            if os.path.isabs(trimmed):
                self.own_reads.append(trimmed)
            elif self.usable:
                self.own_reads.append(os.path.join(self.cwd, trimmed))
        if os.path.isabs(reading):
            return reading
        if reading != text:
            raise _Unanchorable("door_relative_uri")
        if not self.usable:
            raise _Unanchorable("door_relative_path")
        return os.path.join(self.cwd, text)

    def value(
        self, value: Any, *, argument: str, key: str, depth: int, role: Any, legacy: bool,
        sent: Any,
    ) -> None:  # fmt: skip
        """Read every string in ``value``; ``sent`` is what the engine gets in its place
        (:func:`_anchor` changes only top-level strings and the items of a top-level list,
        one for one)."""
        if isinstance(value, str):
            self.text(
                value, argument=argument, key=key, depth=depth, is_key=False, role=role,
                legacy=legacy, sent=sent if isinstance(sent, str) else value,
            )  # fmt: skip
            return
        if depth >= _MAX_ANCHOR_DEPTH:
            return
        if isinstance(value, list):
            sents = sent if isinstance(sent, list) and len(sent) == len(value) else value
            for item, item_sent in zip(value, sents, strict=True):
                self.value(
                    item, argument=argument, key=key, depth=depth + 1, role=role,
                    legacy=depth == 0, sent=item_sent,
                )  # fmt: skip
            return
        if isinstance(value, dict):
            for name, item in value.items():
                if isinstance(name, str):
                    self.text(
                        name, argument=argument, key=key, depth=depth + 1, is_key=True,
                        role=role, legacy=False, sent=name,
                    )  # fmt: skip
                self.value(
                    item, argument=argument, key=name if isinstance(name, str) else key,
                    depth=depth + 1, role=role, legacy=False, sent=item,
                )  # fmt: skip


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

    Derived arguments are added, and a top-level relative path (in a ``path`` argument, or
    shaped like one in an argument with no role) is made absolute against ``cwd``: the
    host resolves it there, not where the check runs. That is all the engine gets changed,
    as in 1.3.8 (:func:`_anchors`). Every other path among the arguments, at any depth, the
    door reads itself under ``cwd`` (:class:`_Anchoring`, 1.3.9). A top-level relative path
    with no absolute ``cwd`` to anchor to is refused here (``door_relative_path``), as in
    1.3.8, since the check would read the wrong directory; what the door's own readings
    refuse (a relative ``file:`` URI, ``door_relative_uri``, among them) is kept in the
    anchoring for :func:`hook_verdict`. With ``anchor`` False (no filesystem policy, so no
    path is checked) nothing is anchored."""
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
        sent = value
        if _anchors(key, value, role):
            if not usable:
                return "door_relative_path"
            sent = _anchor(key, value, role, call.cwd or "")
        try:
            if key not in call.derived and not _own_parameter(key):
                anchoring.name(key, role)
            anchoring.value(value, argument=key, key=key, depth=0, role=role, legacy=True,
                            sent=sent)  # fmt: skip
        except _Unanchorable as exc:
            anchoring.refusals.append(exc.rule_id)  # refused if the engine admits the call
        if sent is not value:
            originals[key] = value
            arguments[key] = sent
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


def _unreadable_refusal(call: HookCall) -> Verdict:
    return Verdict(
        request_id=call.tool_call_id or "unreadable-path",
        decision="deny",
        reason=f"AIRLOCK_BLOCK: '{call.tool}' was given a file: URI that cannot be read as "
        "a path, so the call is refused",
        fix_hints=["Call the tool with a plain absolute path."],
        block_reason="path_violation",
        rule_id="door_path_unreadable",
        policy_layer="contract",
        retryable=True,
        input_digest="-",
    )


_ANCHOR_REFUSALS = {
    "door_relative_path": _relative_refusal,
    "door_relative_uri": _uri_refusal,
    "door_path_unreadable": _unreadable_refusal,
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


def _door_reading_refusal(
    engine: DecisionEngine, call: HookCall, anchoring: _Anchoring, clash: list[str]
) -> Verdict | None:
    """(1.3.9) What the door's own readings refuse in a call the engine admitted, or None.

    An argument the adapter derives for the check (Codex's ``files``, read from a patch)
    must never stand in for one the call carries under that name: the host runs the
    call's own. Then the readings :class:`_Anchoring` could not make, the paths it reads
    itself where the host opens them, and the ``~`` paths as written under ``cwd``."""
    if clash:
        return _door_refusal(
            f"AIRLOCK_BLOCK: '{call.tool}' carries an argument named {clash[0]!r}, which the "
            "door derives for the check from the call; it cannot check both, so the call is refused",
            "door_derived_argument",
        )
    if anchoring.refusals:
        return _ANCHOR_REFUSALS[anchoring.refusals[0]](call)
    policy = engine.config.filesystem_policy
    if policy is not None:
        for form in dict.fromkeys(anchoring.own_reads):
            try:
                validate_path(form, policy)
            except PathValidationError as problem:
                return _door_read_refusal(call, problem)
    for home in anchoring.homes:
        if not (call.cwd and os.path.isabs(call.cwd)):
            return _relative_refusal(call)
        if policy is not None:
            # as written and as a host that trims it opens it
            for form in dict.fromkeys((home, _trimmed(home))):
                try:
                    validate_path(os.path.join(call.cwd, form), policy)
                except PathValidationError as problem:
                    return _home_path_refusal(call, problem)
    return None


def hook_verdict(
    engine: DecisionEngine,
    adapter: HostAdapter,
    call: HookCall,
    principal: str | None = None,
) -> Verdict:
    """The verdict on one hook call: its schema (the host snapshot, else a pin), relative
    paths made absolute against ``cwd``, the engine, the door's own path readings, and
    derived arguments dropped from ``updated_arguments``.

    The engine decides every call 1.3.8's engine decided, with the arguments it had then,
    so a refusal it made reaches the engine's alerts, budgets, sequence history and
    decision log as it did. The door's own readings (1.3.9) refuse only a call the engine
    admits.

    Raises:
        PinError: The pin store cannot be read or written.
    """
    clash = sorted(set(call.derived) & set(call.arguments))
    schema = host_schemas().get(adapter.snapshot or "", {}).get(call.tool)
    if schema is None:
        key = f"{adapter.name}:{call.tool}"
        schema, _ = PinStore(engine.state_dir).admit(key, call.arguments)
        if schema is None:
            refused = _pin_refusal(call, adapter.name)
            _refused(engine, adapter.name, call, refused, principal)
            logger.warning("door_hook_decided", host=adapter.name, tool=call.tool,
                           decision="deny", rule_id=refused.rule_id)  # fmt: skip
            return refused
    derived = set(call.derived)
    checked = _checked_arguments(call, schema, anchor=engine.checks_paths())
    if isinstance(checked, str):
        refused = _ANCHOR_REFUSALS[checked](call)
        _refused(engine, adapter.name, call, refused, principal)
        logger.warning("door_hook_decided", host=adapter.name, tool=call.tool,
                       decision="deny", rule_id=refused.rule_id)  # fmt: skip
        return refused
    arguments, originals, anchoring = checked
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
                "metadata": _hook_metadata(adapter.name, call),
            },
        }
    )
    # The host's name is not a fallback identity: under airlock serve the request chooses
    # it through the route. The in-process CLI gives the engine the host name it was run for.
    verdict = engine.check(request, principal=principal or engine.agent_id)
    if verdict.decision != "deny":
        door = _door_reading_refusal(engine, call, anchoring, clash)
        if door is not None:
            if verdict.decision == "allow":
                engine.withdraw_admission(
                    call.tool_call_id,
                    principal=principal or engine.agent_id,
                    session_id=call.session_id,
                )
            _refused(engine, adapter.name, call, door, principal)
            logger.warning("door_hook_decided", host=adapter.name, tool=call.tool,
                           decision="deny", rule_id=door.rule_id)  # fmt: skip
            return door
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


#: The door's own refusals whose record says ``policy_indeterminate`` (as 1.3.9 wrote it)
#: but which decide the call: the run is halted with the block reason they stand for, so
#: the default ``halt_on`` (answers nobody could read) does not halt on them, while
#: ``irreversible_tools`` still does. A call carrying an argument the door derives cannot be
#: checked as sent, as one whose arguments its schema refuses.
_HALTS_AS = {"door_derived_argument": "validation_error"}


def _hook_metadata(door: str, call: HookCall) -> dict[str, Any]:
    """The metadata a hook door's call is decided with, and its own refusals halted under."""
    return {"door": door, "cwd": call.cwd}


def _refused(
    engine: DecisionEngine, door: str, call: HookCall, refused: Verdict, principal: str | None
) -> None:
    """Audit a refusal the door made itself and halt the call's run when the policy's
    ``RunGuard`` says so, as the engine does for its own (``halt_on_refusal``), asking the
    resolver with the metadata ``check()`` reads."""
    engine.audit_refusal(call.tool, refused, principal=principal)
    halts_as = _HALTS_AS.get(refused.rule_id or "", refused.block_reason)
    engine.halt_on_refusal(
        call.tool,
        halts_as,
        principal=principal,
        session_id=call.session_id,
        metadata=_hook_metadata(door, call),
    )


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
        _refused(engine, adapter.name, call, _door_refusal(text, "door_hook_failed"), principal)
        return adapter.deny(text)
