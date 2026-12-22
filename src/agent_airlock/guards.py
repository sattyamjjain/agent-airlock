"""Call guards: one protocol for every check that reads a tool call's arguments (0.13.0).

Until 0.13.0 a guard reached ``@Airlock`` only through a ``SecurityPolicy`` field of its
own (``tool_arg_sink_guard``, ``deserialization_guard``, ...), so most guards in
``mcp_spec`` ran only where a host called them by hand. A :class:`CallGuard` is anything
with ``check_call(call) -> GuardResult``. A :class:`GuardBinding` attaches one to a policy
(``SecurityPolicy(guards=(...))``), and step 2.78 of the call path runs every binding whose
``tools`` patterns match the call, in order: the first refusal wins.

Guards written before the protocol are adapted by :func:`as_call_guard`, through an
explicit registry: the ``evaluate(args)`` family through :class:`DecisionAdapter`,
``UnsafeDeserializationGuard`` through :class:`DeserializationAdapter` and
``SSRFEgressGuard`` through :class:`SSRFCheckAdapter`. A guard that checks something other
than a call's arguments (a tool's output, a tool listing, a server spawn, a transport, a
config file) raises ``TypeError`` naming where it plugs in instead, so it is never attached
somewhere it would check nothing.

A refusal has two texts. ``message`` is what the model reads, so it names no deny list,
pattern or matched token a model could probe around; ``detail`` goes to the log, the
``on_blocked`` callback and nothing else.
"""

from __future__ import annotations

import fnmatch
import functools
import hashlib
import inspect
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, is_dataclass
from dataclasses import fields as dc_fields
from enum import Enum
from pathlib import PurePath
from typing import Any, Literal, Protocol, runtime_checkable

from .pinned_dns import pin_problem

__all__ = [
    "CallGuard",
    "CheckAdapter",
    "DecisionAdapter",
    "DeserializationAdapter",
    "GuardBinding",
    "GuardCall",
    "GuardMode",
    "GuardResult",
    "SSRFCheckAdapter",
    "URLValidatorAdapter",
    "as_call_guard",
    "register_guard_adapter",
    "settings_digest",
]

#: How a binding acts on a refusal: ``"enforce"`` refuses the call, ``"shadow"`` records
#: what it would have refused and lets the call run.
GuardMode = Literal["enforce", "shadow"]

#: A binding id: it names the guard in refusals, logs and ``rule_id`` (``<id>:<rule>``).
_BINDING_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")

#: A rule is cut to this many characters where it joins a ``rule_id``.
_RULE_CHARS = 64

_DEFAULT_FIX_HINT = (
    "Retry with a different value for the refused argument, or ask the operator whether "
    "this tool may accept it."
)


@dataclass(frozen=True)
class GuardCall:
    """What a guard reads: one tool call, after ghost arguments are handled.

    Attributes:
        tool: The tool's name, as policy patterns match it.
        arguments: Every argument of the call by parameter name, positional ones included
            (``_arg_walk.bind_arguments``). Read-only at the top level; do not mutate
            nested values either, since the tool receives the same objects.
        agent_id: The caller's agent id, when the call has one.
        session_id: The call's session id, when it has one.
        metadata: Tags the host set on the call: the call's own context metadata over the
            context set around the call (what ``_call_metadata`` reads). Never anything
            the model wrote.
        roles: What the tool declares each argument is (``roles.py``, 0.14.0).
    """

    tool: str
    arguments: Mapping[str, Any]
    agent_id: str | None = None
    session_id: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    roles: Mapping[str, str] = field(default_factory=dict)

    def screened_arguments(self) -> dict[str, Any]:
        """The arguments a content guard reads: all but those the tool declares
        ``free_text`` (a file's text, a message), which are stored, not run or parsed."""
        return {
            name: value
            for name, value in self.arguments.items()
            if self.roles.get(getattr(name, "key", name)) != "free_text"
        }


@dataclass(frozen=True)
class GuardResult:
    """A guard's verdict on one call.

    Attributes:
        allowed: True lets the call go on to the next gate.
        rule: Which of the guard's rules refused (operator-facing; joins ``rule_id`` as
            ``<binding id>:<rule>`` and is never shown to the model).
        message: What the model reads after ``AIRLOCK_BLOCK``. Say what to change, not
            which pattern matched.
        detail: Operator-only explanation, written to the log and ``on_blocked``.
        fix_hints: Retry guidance for the model; a default one is used when empty.
        retryable: Whether a changed call can pass; None when the guard does not say.
        note: Operator-facing facts for the refusal's audit record (``guard_note``), as
            ``(key, value)`` pairs of str; a mapping is accepted. Never shown to the model.
            Since 0.19.0 an allowing result's note reaches the record too (every allowing
            guard's, merged by key), unless a later guard refuses the call.
            Keep argument values out: the record keeps them as given. The quarantine
            guard records which entry refused the call, its reason and who set it.
        pins: On an allow (1.4.0), ``(host, addresses)`` pairs the guard checked; a
            mapping is accepted. While the tool runs, its lookups of each host return only
            those addresses (``pinned_dns.pinned_hosts``), so a name that resolves again
            cannot be rebound. When several guards pin one host, only addresses every one
            of them checked are kept, and a host left with none fails its lookup. Ignored on
            a refusal.
    """

    allowed: bool
    rule: str = ""
    message: str = ""
    detail: str = ""
    fix_hints: tuple[str, ...] = ()
    retryable: bool | None = None
    note: tuple[tuple[str, str], ...] = ()
    pins: tuple[tuple[str, tuple[str, ...]], ...] = ()

    def __post_init__(self) -> None:
        """Refuse a result step 2.78 could misread.

        Raises:
            TypeError: ``allowed`` or ``retryable`` is not a bool (None allowed for
                ``retryable``), a text field is not a str, ``fix_hints`` is not a list
                or tuple of str, ``note`` is not str pairs or a mapping of str to str, or
                ``pins`` is not pairs (or a mapping) of a bare host name or IP address to
                a list or tuple of IP addresses.
        """
        if not isinstance(self.allowed, bool):
            raise TypeError(
                f"GuardResult.allowed must be a bool, not {type(self.allowed).__name__}"
            )
        for name in ("rule", "message", "detail"):
            if not isinstance(getattr(self, name), str):
                raise TypeError(f"GuardResult.{name} must be a str")
        hints = self.fix_hints
        if not isinstance(hints, list | tuple) or not all(isinstance(h, str) for h in hints):
            raise TypeError("GuardResult.fix_hints must be a list or tuple of str")
        object.__setattr__(self, "fix_hints", tuple(hints))
        if self.retryable is not None and not isinstance(self.retryable, bool):
            raise TypeError("GuardResult.retryable must be a bool or None")
        object.__setattr__(self, "note", _note_pairs(self.note))
        object.__setattr__(self, "pins", _pin_pairs(self.pins))
        if not self.allowed and not self.rule:
            object.__setattr__(self, "rule", "deny")

    @classmethod
    def allow(cls) -> GuardResult:
        """The result that lets the call through."""
        return _ALLOW

    @classmethod
    def deny(
        cls,
        rule: str,
        message: str,
        *,
        detail: str = "",
        fix_hints: tuple[str, ...] | list[str] = (),
        retryable: bool | None = None,
        note: Mapping[str, str] | tuple[tuple[str, str], ...] = (),
    ) -> GuardResult:
        """A refusal. ``message`` is model-facing; ``detail`` and ``note`` are
        operator-only."""
        return cls(
            allowed=False,
            rule=rule,
            message=message,
            detail=detail,
            fix_hints=tuple(fix_hints),
            retryable=retryable,
            note=_note_pairs(note),
        )

    @property
    def hints(self) -> list[str]:
        """``fix_hints``, or the default hint when the guard gave none."""
        return list(self.fix_hints) or [_DEFAULT_FIX_HINT]

    @property
    def rule_text(self) -> str:
        """``rule`` cut to the length a ``rule_id`` carries."""
        return self.rule[:_RULE_CHARS]


def _note_pairs(note: object) -> tuple[tuple[str, str], ...]:
    """``note`` as ``(key, value)`` pairs of str, from pairs or a mapping.

    Raises:
        TypeError: Anything else, or a key or value that is not a str.
    """
    raw = list(note.items()) if isinstance(note, Mapping) else note
    if not isinstance(raw, list | tuple):
        raise TypeError("GuardResult.note must be (key, value) pairs or a mapping of str")
    pairs: list[tuple[str, str]] = []
    for item in raw:
        if not (
            isinstance(item, list | tuple)
            and len(item) == 2
            and isinstance(item[0], str)
            and isinstance(item[1], str)
        ):
            raise TypeError("GuardResult.note keys and values must be str")
        pairs.append((item[0], item[1]))
    return tuple(pairs)


def _pin_pairs(pins: object) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """``pins`` as ``(host, addresses)`` pairs, from pairs or a mapping (1.4.0).

    Raises:
        TypeError: Anything else: a host that is not a bare host name or IP address
            (``pinned_dns.pin_problem``), or addresses that are not a list or tuple of IP
            addresses.
    """

    raw = list(pins.items()) if isinstance(pins, Mapping) else pins
    if not isinstance(raw, list | tuple):
        raise TypeError("GuardResult.pins must be (host, addresses) pairs or a mapping")
    pairs: list[tuple[str, tuple[str, ...]]] = []
    for item in raw:
        if not (isinstance(item, list | tuple) and len(item) == 2):
            raise TypeError("GuardResult.pins entries must be (host, addresses) pairs")
        host, addresses = item
        problem = pin_problem(host, addresses)
        if problem is not None:
            raise TypeError(f"GuardResult.pins: {problem}")
        pairs.append((host, tuple(addresses)))
    return tuple(pairs)


_ALLOW = GuardResult(allowed=True)


@runtime_checkable
class CallGuard(Protocol):
    """Anything ``@Airlock`` can run at step 2.78: ``check_call(call) -> GuardResult``.

    ``check_call`` is synchronous. A guard that raises, or returns anything but a
    :class:`GuardResult`, refuses the call as ``policy_indeterminate`` when its binding
    enforces: a guard that cannot decide never allows.
    """

    def check_call(self, call: GuardCall) -> GuardResult:
        """Decide one call."""
        ...


def _safe_url_error() -> type[BaseException]:
    """``SafeURLValidationError``, imported when an adapter is built (``safe_types`` is
    core, but this module imports no guard module at load)."""
    from .safe_types import SafeURLValidationError

    return SafeURLValidationError


def _qualified(cls: type) -> str:
    return f"{cls.__module__}.{cls.__qualname__}"


def _verdict_text(verdict: Any) -> str:
    if isinstance(verdict, Enum):
        return str(verdict.value)
    return str(verdict) if verdict else "deny"


def _decision_result(
    guard_name: str,
    decision: Any,
    *,
    what: str,
    message: str | None = None,
    share_detail: bool = False,
    retryable: bool | None = None,
) -> GuardResult:
    """A :class:`GuardResult` from a ``*Decision`` (``allowed``, ``verdict``, ``detail``).

    Raises:
        TypeError: ``decision.allowed`` is not a bool: a decision step 2.78 cannot read.
    """
    allowed = getattr(decision, "allowed", None)
    if allowed is True:
        # A decision that admits the call with notes (an unknown status the guard was told
        # to allow, 0.19.0) carries them to the audit record as ``guard_note``.
        notes = getattr(decision, "notes", ()) or ()
        if isinstance(notes, list | tuple) and notes:
            return GuardResult(allowed=True, note=(("note", "; ".join(str(n) for n in notes)),))
        return _ALLOW
    if allowed is not False:
        raise TypeError(
            f"{guard_name} returned {type(decision).__name__} with no boolean 'allowed'"
        )
    rule = _verdict_text(getattr(decision, "verdict", None))
    raw = getattr(decision, "detail", "") or getattr(decision, "explain", "") or ""
    detail = "; ".join(str(item) for item in raw) if isinstance(raw, list | tuple) else str(raw)
    hints = getattr(decision, "fix_hints", ()) or ()
    fix_hints = tuple(str(h) for h in hints) if isinstance(hints, list | tuple) else ()
    text = message or f"{guard_name} refused {what} in this call's arguments ({rule})."
    if share_detail and detail:
        text = f"{guard_name}: {detail}"
    return GuardResult.deny(rule, text, detail=detail, fix_hints=fix_hints, retryable=retryable)


@dataclass(frozen=True)
class DecisionAdapter:
    """Runs a guard of the ``evaluate(args) -> *Decision`` family as a :class:`CallGuard`.

    The guard's ``detail`` names what matched, so it stays operator-only unless
    ``share_detail`` says the guard wrote it for the model (``ToolArgSinkGuard`` does: it
    names the argument and the token to drop, never the whole value).

    Attributes:
        guard: The adapted guard.
        share_detail: Show the guard's ``detail`` to the model.
        retryable: Whether a refusal can pass on a changed call, when the guard's verdicts
            are all of one kind.
    """

    guard: Any
    share_detail: bool = False
    retryable: bool | None = None

    @property
    def warn_only(self) -> bool:
        """A guard configured ``mode="warn"`` refuses nothing, so its binding only records."""
        return getattr(self.guard, "mode", None) == "warn"

    def check_call(self, call: GuardCall) -> GuardResult:
        """Run ``guard.evaluate`` over the call's arguments."""
        decision = self.guard.evaluate(call.screened_arguments())
        return _decision_result(
            type(self.guard).__name__,
            decision,
            what="a value",
            share_detail=self.share_detail,
            retryable=self.retryable,
        )


@dataclass(frozen=True)
class DeserializationAdapter:
    """Runs ``UnsafeDeserializationGuard`` as a :class:`CallGuard`.

    The transport it checks is read from the call's metadata under the guard's
    ``transport_metadata_key``, as step 2.7 reads it: never from an argument.
    """

    guard: Any

    def check_call(self, call: GuardCall) -> GuardResult:
        """Run ``guard.evaluate`` with the host's transport declaration."""
        decision = self.guard.evaluate(
            call.screened_arguments(),
            transport=call.metadata.get(self.guard.transport_metadata_key),
        )
        field_name = getattr(decision, "matched_field", None)
        verdict = _verdict_text(getattr(decision, "verdict", None))
        if verdict == "deny_uninspectable":
            message = (
                f"argument {field_name!r} could not be inspected (nested too deeply, "
                "self-containing, or an unreadable shape)"
            )
        else:
            message = (
                f"argument {field_name!r} carries a serialized-object payload this tool "
                "does not accept"
            )
        return _decision_result(
            "UnsafeDeserializationGuard",
            decision,
            what="a value",
            message=f"UnsafeDeserializationGuard: {message}",
        )


@dataclass(frozen=True)
class SSRFCheckAdapter:
    """Runs ``SSRFEgressGuard.check`` over the call's arguments as a :class:`CallGuard`.

    The guard's ``explain`` names the host and address it refused, so it stays
    operator-only; the model reads the verdict and the guard's fix hints.
    """

    guard: Any

    def check_call(self, call: GuardCall) -> GuardResult:
        """Check every URL-shaped value the arguments carry. An allow carries the addresses
        each checked host resolved to (1.4.0), which ``@Airlock`` pins the tool's lookups
        to while it runs."""
        decision = self.guard.check(call.screened_arguments())
        result = _decision_result("SSRFEgressGuard", decision, what="a URL")
        pins = getattr(decision, "pins", ()) if decision.allowed is True else ()
        if result.allowed and pins:
            return GuardResult(allowed=True, note=result.note, pins=pins)
        return result


#: A string that starts with a scheme and ``//``: what :class:`URLValidatorAdapter` checks
#: by default (the shape ``SSRFEgressGuard`` reads as a URL).
_URL_SHAPED = re.compile(r"\s*[a-z][a-z0-9+.-]*:(?:[a-z][a-z0-9+.-]*:)*//", re.IGNORECASE)


def _url_shaped(text: str) -> bool:
    """Whether :class:`URLValidatorAdapter` reads ``text`` as a URL by default: a scheme and
    ``//`` as written or after a WHATWG parser's trimming, or (1.3.8) a web scheme with no
    ``//`` before a host a WHATWG client reads (``http:169.254.169.254/``; not
    ``https:payroll note ...``, whose "host" holds whitespace), or a ``file:`` URL with two
    of ``/`` and ``\\`` before its host (``file:\\\\10.0.0.5\\c$``), as
    ``SSRFEgressGuard`` reads them."""
    from ._url_host import file_url_with_host, web_url_host, whatwg_trimmed

    if _URL_SHAPED.match(text) or _URL_SHAPED.match(whatwg_trimmed(text)):
        return True
    return web_url_host(text) is not None or file_url_with_host(text)


def _url_candidates(arguments: Mapping[str, Any], every_string: bool) -> list[str]:
    """The values a URL validator checks, from every argument at any depth.

    Walked as the core value gates walk (``_arg_walk``: containers, mapping keys, the tool's
    own models and dataclasses, URL objects). By default a URL-shaped string or a URL
    object; with ``every_string``, every string, bytes value and URL object, and anything
    else that is not a number, a bool or None is refused as unreadable.

    Raises:
        ValueError: A value ``every_string`` cannot read as text.
        ArgumentNestingError: Input nested too deeply, or containing itself.
    """
    from ._arg_walk import iter_argument_values, url_text

    found: list[str] = []
    for leaf in iter_argument_values(arguments):
        value = leaf.value
        url = url_text(value)
        if url is not None:
            found.append(url)
        elif isinstance(value, str):
            if every_string or _url_shaped(value):
                found.append(value)
        elif isinstance(value, bytes | bytearray) and every_string:
            found.append(bytes(value).decode("utf-8"))
        elif isinstance(value, bytes | bytearray):
            # (1.3.8) a URL in bytes (a memoryview is read as its bytes, a key too) is
            # checked by default as well; an undecodable byte stays a lone surrogate, which
            # the validator refuses
            text = bytes(value).decode("utf-8", "surrogateescape")
            if _url_shaped(text):
                found.append(text)
        elif every_string and not isinstance(value, int | float | bool | type(None)):
            raise ValueError(f"argument {leaf.path!r} is not text a URL validator can read")
    return found


#: A refusal of input a gate could not read (too deep, self-containing, an unreadable
#: shape), by its verdict, violation type or rule: nothing judged the call, so shadow mode
#: does not record it in place of the refusal (0.13.0 review). Since 1.3.8 a URL authority
#: parsers read differently is one too: no reading of it was judged. So are a URL a guard
#: could not parse or whose host it could not read (``parse_error`` and ``unreadable_host``
#: from ``SafeURLValidator``, ``unreadable_host`` from the shell's URL reading,
#: ``egress_unreadable`` from ``EgressVolumeGuard``) and a policy engine that could not
#: evaluate the call (``policy_unevaluable``): until 1.3.8 the last two raised, and a raise
#: is ``policy_indeterminate``, which shadow mode never records. Each name means only that
#: the input could not be read: a URL that was read and refused (a scheme, an address, a
#: character a URL must encode in its path) is not here.
#: Since 1.3.8 a guard that refuses several values reports one of these first
#: (:class:`URLValidatorAdapter`), so a refusal shadow mode waives never stands in front of
#: one.
UNDECIDABLE_REASONS = frozenset(
    {
        "deny_uninspectable",
        "uninspectable_argument",
        "deny_malformed_authority",
        "malformed_authority",
        "parse_error",
        "unreadable_host",
        "egress_unreadable",
        "policy_unevaluable",
        # (1.3.10) a relative path whose host named no directory to read it under
        "relative_path",
    }
)


@dataclass(frozen=True)
class URLValidatorAdapter:
    """Runs a URL validator (``SafeURLValidator``: ``validator(url)`` raises) as a guard.

    By default every URL-shaped string (a scheme and ``//``, or since 1.3.8 a web scheme
    before a host a WHATWG client reads) and URL object in the arguments is checked, at any
    depth, bytes included (1.3.8). With ``every_string`` every string, bytes value
    and URL object is, whatever its shape, for a tool whose text arguments are all URLs
    (``mobile_open_url``), so an ``intent:`` or ``javascript:`` URI with no ``//`` is read
    too, and a value it cannot read as text is refused (``deny_uninspectable``).

    Attributes:
        guard: The validator; called with each string, it raises ``refuses`` to refuse.
        every_string: Check every top-level string argument, not only URL-shaped ones.
        refuses: The exception types that mean "refused"; anything else it raises is a
            guard failure (``policy_indeterminate``).
    """

    guard: Any
    every_string: bool = False
    refuses: tuple[type[BaseException], ...] = (ValueError,)

    def check_call(self, call: GuardCall) -> GuardResult:
        """Validate each URL the arguments carry; the first refusal wins, unless a later URL
        cannot be read (1.3.8: :data:`UNDECIDABLE_REASONS`), which is the reason then."""
        try:
            candidates = _url_candidates(call.screened_arguments(), self.every_string)
        except (ValueError, UnicodeDecodeError) as exc:
            return GuardResult.deny(
                "deny_uninspectable",
                f"{type(self.guard).__name__} could not read an argument as a URL.",
                detail=str(exc),
            )
        name = type(self.guard).__name__
        first: GuardResult | None = None
        for url in candidates:
            try:
                self.guard(url)
            except self.refuses as exc:
                reason = str(getattr(exc, "reason", None) or type(exc).__name__)
                refusal = GuardResult.deny(
                    reason,
                    f"{name} refused a URL in this call's arguments ({reason}).",
                    detail=str(exc),
                    retryable=True,
                )
                if reason in UNDECIDABLE_REASONS:
                    return refusal
                first = first or refusal
        return first or _ALLOW


@dataclass(frozen=True)
class CheckAdapter:
    """Runs a function-style check (a preset's ``check``) as a :class:`CallGuard`.

    The check raises one of ``refuses`` to refuse and returns to admit; anything else it
    raises is a guard failure, refused as ``policy_indeterminate`` by an enforcing binding.

    Attributes:
        check: The callable.
        refuses: The exception types that mean "refused".
        name: Names the check in the model-facing message.
        passes: What the check is called with: ``"tool"`` (the tool's name) or
            ``"tool_and_arguments"`` (the name and a dict of the arguments by name).
    """

    check: Callable[..., Any]
    refuses: tuple[type[BaseException], ...]
    name: str
    passes: Literal["tool", "tool_and_arguments"] = "tool_and_arguments"

    def check_call(self, call: GuardCall) -> GuardResult:
        """Call the check; its refusal becomes a deny."""
        try:
            if self.passes == "tool":
                self.check(call.tool)
            else:
                self.check(call.tool, dict(call.arguments))
        except self.refuses as exc:
            return GuardResult.deny(
                type(exc).__name__,
                f"{self.name} refused this call.",
                detail=str(exc),
            )
        return _ALLOW


#: Adapters by guard class, ``module.QualName`` (so this module imports none of them).
_ADAPTERS: dict[str, Callable[[Any], CallGuard]] = {
    "agent_airlock.tool_arg_sink_guard.ToolArgSinkGuard": lambda g: DecisionAdapter(
        g, share_detail=True, retryable=True
    ),
    "agent_airlock.safe_types.UnsafeDeserializationGuard": DeserializationAdapter,
    "agent_airlock.ssrf_egress_guard.SSRFEgressGuard": SSRFCheckAdapter,
    "agent_airlock.safe_types.SafeURLValidator": lambda g: URLValidatorAdapter(
        g, refuses=(_safe_url_error(),)
    ),
    **{
        f"agent_airlock.mcp_spec.{module}.{name}": DecisionAdapter
        for module, name in (
            ("code_sandbox_bridge_guard", "CodeSandboxBridgeGuard"),
            ("codegen_delimiter_guard", "CodegenDelimiterInjectionGuard"),
            ("eval_rce_guard", "EvalRCEGuard"),
            ("filter_eval_rce_guard", "FilterEvalRCEGuard"),
            ("oidc_publish_window_guard", "OIDCPublishWindowGuard"),
            ("readonly_sql_guard", "ReadOnlySQLGuard"),
            ("stdio_command_injection_guard", "StdioCommandInjectionGuard"),
        )
    },
}

#: Guards that check something other than a tool call's arguments: what they check, and
#: where they plug in instead. :func:`as_call_guard` raises TypeError naming it.
_OTHER_SURFACES: dict[str, tuple[str, str]] = {
    "agent_airlock.tool_output_trust_guard.ToolOutputTrustGuard": (
        "a tool's output",
        "set AirlockConfig(output_trust_guard=...)",
    ),
    "agent_airlock.mcp_spec.tool_definition_pin_guard.ToolDefinitionPinGuard": (
        "a server's tool listing",
        "pass it to create_secure_mcp_server(pin_guard=...) or call check_listing()",
    ),
    "agent_airlock.sequence_guard.SequenceGuard": (
        "the order of a run's calls",
        "set SecurityPolicy(sequence_guard=...) (step 2.5)",
    ),
    "agent_airlock.action_contradiction_gate.ActionContradictionGate": (
        "a session's contradiction signals",
        "set SecurityPolicy(action_contradiction_gate=...) (step 2.6)",
    ),
    "agent_airlock.argument_secret_guard.ArgumentSecretGuard": (
        "secrets in arguments, and can mask them in place",
        "set SecurityPolicy(argument_secret_guard=...) (step 2.76)",
    ),
    "agent_airlock.shell_command_policy.ShellCommandPolicy": (
        "shell commands, and can escalate to an approver",
        "set SecurityPolicy(shell_command_policy=...) (step 2.77)",
    ),
    "agent_airlock.data_flow.DataFlowPolicy": (
        "taint across a run's calls",
        "set SecurityPolicy(data_flow_policy=...) (step 2.4)",
    ),
    "agent_airlock.run_guard.RunGuard": (
        "a run's loops and halts",
        "set SecurityPolicy(run_guard=...) (steps 0.7 and 2.3)",
    ),
    "agent_airlock.effect_guard.EffectGuard": (
        "repeated dispatch of one tool_call_id",
        "set SecurityPolicy(effect_guard=...) (step 6.5)",
    ),
    "agent_airlock.capabilities.CapabilityPolicy": (
        "a tool's declared capabilities",
        "set SecurityPolicy(capability_policy=...) or AirlockConfig(capability_policy=...)",
    ),
    "agent_airlock.filesystem.FilesystemPolicy": (
        "filesystem paths",
        "set AirlockConfig(filesystem_policy=...) (step 3)",
    ),
    "agent_airlock.network.EndpointPolicy": (
        "a tool's endpoints",
        "set AirlockConfig(endpoint_policies={tool_name: ...}) (step 5)",
    ),
    "agent_airlock.network.NetworkPolicy": (
        "the network a running tool reaches",
        "set AirlockConfig(network_policy=...) (the execute-time airgap)",
    ),
    "agent_airlock.trace_redaction.TraceRedactionPolicy": (
        "exported traces",
        "set SecurityPolicy(trace_redaction=...) and pass the policy to OTelAuditExporter",
    ),
    "agent_airlock.mcp_proxy_guard.MCPProxyGuard": (
        "proxied MCP requests and server spawns",
        "call validate_request() and validate_stdio_spawn() where the proxy forwards",
    ),
    "agent_airlock.mcp_spec.mcp_origin_host_guard.McpOriginHostGuard": (
        "HTTP Origin and Host headers",
        "call check_headers() in the MCP server's request handler",
    ),
}


def register_guard_adapter(guard_type: type, adapter: Callable[[Any], CallGuard]) -> None:
    """Teach :func:`as_call_guard` to adapt ``guard_type`` (and its subclasses).

    Args:
        guard_type: The guard class.
        adapter: Builds a :class:`CallGuard` from an instance of it.

    Raises:
        TypeError: ``guard_type`` is not a class or ``adapter`` is not callable.
    """
    if not isinstance(guard_type, type) or not callable(adapter):
        raise TypeError("register_guard_adapter(guard_type, adapter): a class and a callable")
    _ADAPTERS[_qualified(guard_type)] = adapter


def as_call_guard(guard: object) -> CallGuard:
    """``guard`` as a :class:`CallGuard`: itself when it has ``check_call``, else adapted.

    Raises:
        TypeError: ``guard`` is a class, checks another surface (the message names where
            it plugs in), or has neither ``check_call`` nor a registered adapter.
    """
    if isinstance(guard, type):
        raise TypeError(f"pass an instance of {guard.__name__}, not the class")
    if isinstance(guard, GuardBinding):
        raise TypeError("a GuardBinding is already bound; pass the binding to guards=")
    if callable(getattr(guard, "check_call", None)):
        return guard  # type: ignore[return-value]  # CallGuard is structural
    mro = type(guard).__mro__
    for cls in mro:
        adapter = _ADAPTERS.get(_qualified(cls))
        if adapter is not None:
            adapted = adapter(guard)
            if not callable(getattr(adapted, "check_call", None)):
                raise TypeError(
                    f"the adapter registered for {type(guard).__name__} built no call guard"
                )
            return adapted
    for cls in mro:
        surface = _OTHER_SURFACES.get(_qualified(cls))
        if surface is not None:
            what, where = surface
            raise TypeError(
                f"{type(guard).__name__} checks {what}, not a tool call's arguments, so it "
                f"is not a call guard: {where}"
            )
    raise TypeError(
        f"{type(guard).__name__} is not a call guard: give it a check_call(call) method "
        "that returns a GuardResult, or register an adapter with register_guard_adapter()"
    )


@dataclass(frozen=True)
class GuardBinding:
    """A call guard attached to a policy, for the tools its patterns match.

    Attributes:
        guard: A :class:`CallGuard`, or a guard :func:`as_call_guard` adapts (stored
            adapted).
        id: Names the binding in refusals, logs and ``rule_id``; defaults to the guard's
            class name. Letters, digits, ``_``, ``.``, ``-``; at most 64 characters.
        tools: ``fnmatch`` patterns of the tools it checks, as ``allowed_tools`` matches.
        mode: ``"enforce"`` refuses; ``"shadow"`` records what it would refuse (the
            audit record's ``shadow_refusals``, ``on_blocked`` with ``info["shadow"]``) and
            lets the call run, and so does a guard configured ``mode="warn"``.
    """

    guard: Any
    id: str = ""
    tools: tuple[str, ...] = ("*",)
    mode: GuardMode = "enforce"

    def __post_init__(self) -> None:
        """Adapt the guard and check the binding.

        Raises:
            TypeError: The guard is not a call guard (see :func:`as_call_guard`), or
                ``tools`` is not a non-empty list or tuple of str (a bare str would
                match by its characters).
            ValueError: ``id`` or ``mode`` is not one this module accepts.
        """
        original = self.guard
        object.__setattr__(self, "guard", as_call_guard(original))
        ident = self.id or type(original).__name__
        if not isinstance(ident, str) or not _BINDING_ID.fullmatch(ident):
            raise ValueError(
                f"GuardBinding.id {ident!r}: use letters, digits, '_', '.' or '-' "
                "(at most 64 characters)"
            )
        object.__setattr__(self, "id", ident)
        tools = self.tools
        if (
            not isinstance(tools, list | tuple)
            or not tools
            or not all(isinstance(t, str) and t for t in tools)
        ):
            raise TypeError("GuardBinding.tools must be a non-empty list or tuple of str")
        object.__setattr__(self, "tools", tuple(tools))
        # A guard with its own tool filter (MemoryWriteGate, AP2MandateGuard) bound to a
        # tool name that filter misses would check nothing there: say so (0.17.0).
        own = getattr(original, "applies_to", None)
        if callable(own):
            missed = [t for t in tools if not any(c in t for c in "*?[") and not own(t)]
            if missed:
                raise ValueError(
                    f"GuardBinding {ident!r}: the guard's own tool filter never matches "
                    f"{missed}, so it would check nothing there; set the guard's tools too"
                )
        if self.mode not in ("enforce", "shadow"):
            raise ValueError(f"GuardBinding.mode must be 'enforce' or 'shadow', not {self.mode!r}")

    @property
    def shadowed(self) -> bool:
        """Whether a refusal from this binding is recorded instead of enforced."""
        return self.mode == "shadow" or bool(getattr(self.guard, "warn_only", False))

    def applies_to(self, tool: str) -> bool:
        """Whether this binding checks calls to ``tool``."""
        return any(fnmatch.fnmatch(tool, pattern) for pattern in self.tools)

    def check(self, call: GuardCall) -> GuardResult:
        """Run the guard and check what it returned.

        Raises:
            TypeError: The guard returned something other than a :class:`GuardResult`
                (a coroutine is closed first, so it never runs unawaited).
            Exception: Whatever the guard raised.
        """
        result = self.guard.check_call(call)
        if isinstance(result, GuardResult):
            return result
        if inspect.iscoroutine(result):
            result.close()
            raise TypeError(f"guard {self.id!r} is async; check_call must return a GuardResult")
        raise TypeError(f"guard {self.id!r} returned {type(result).__name__}, not a GuardResult")


def normalize_bindings(value: object) -> tuple[GuardBinding, ...]:
    """``SecurityPolicy.guards`` as a tuple of bindings: a bare guard is bound with defaults.

    An already-normalised tuple is returned as the same object, so ``freeze()`` and
    ``narrow()`` keep the parent's own tuple and delegation sees it unchanged.

    Raises:
        TypeError: ``value`` is not a list or tuple, or an item is not a guard.
        ValueError: Two bindings share an id.
    """
    if isinstance(value, tuple) and all(isinstance(item, GuardBinding) for item in value):
        bindings: tuple[GuardBinding, ...] = value
    elif isinstance(value, list | tuple):
        bindings = tuple(
            item if isinstance(item, GuardBinding) else GuardBinding(guard=item) for item in value
        )
    else:
        raise TypeError(
            f"SecurityPolicy.guards must be a list or tuple of guards, not {type(value).__name__}"
        )
    ids = [binding.id for binding in bindings]
    repeated = sorted({ident for ident in ids if ids.count(ident) > 1})
    if repeated:
        raise ValueError(
            f"SecurityPolicy.guards repeats binding id(s) {repeated}: give each GuardBinding "
            "its own id="
        )
    return bindings


def canonical_configuration(value: Any, _depth: int = 0) -> Any:
    """A deterministic, JSON-ready description of a guard's configuration.

    What ``SecurityPolicy``'s frozen digest records for a guard, so it is worked out on
    every call to a frozen policy. A guard with a ``canonical()`` method describes itself;
    a dataclass by its public fields; any other object by its public attributes, or, when
    it keeps its settings private (most shipped guards), by one SHA-256 of them worked out
    the first time and kept on it (:func:`settings_digest`), so a large blast list costs
    one string per call and later state changes never read as drift. An object with no
    attributes at all is ``{"type": ..., "opaque": True}``: the digest cannot see its
    settings, so give it a ``canonical()`` method. A function, method or
    ``functools.partial`` is reduced to ``"callable"`` and an attribute whose name says
    ``secret`` to whether it is set: identity is not stable across processes, and a digest
    is no place for a secret, the treatment ``has_approver`` gets. Bytes are recorded as
    hex.
    """
    if _depth > 12:
        return type(value).__qualname__
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, bytes | bytearray | memoryview):
        return {"bytes": bytes(value).hex()}
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, PurePath):
        return str(value)
    if isinstance(value, re.Pattern):
        return {"pattern": value.pattern, "flags": int(value.flags)}
    if isinstance(value, Mapping):
        return {
            str(key): canonical_configuration(item, _depth + 1)
            for key, item in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(value, set | frozenset):
        items = [canonical_configuration(item, _depth + 1) for item in value]
        return sorted(items, key=lambda item: json.dumps(item, sort_keys=True, default=str))
    if isinstance(value, list | tuple):
        return [canonical_configuration(item, _depth + 1) for item in value]
    if inspect.isroutine(value) or isinstance(value, functools.partial):
        return "callable"
    if isinstance(value, type):
        return {"class": f"{value.__module__}.{value.__qualname__}"}
    describe = getattr(value, "canonical", None)
    if callable(describe):
        return {
            "type": type(value).__qualname__,
            "settings": canonical_configuration(describe(), _depth + 1),
        }
    return _attributes(value, _depth)


def _attributes(value: Any, depth: int) -> dict[str, Any]:
    """An object as its public attributes (a dataclass's public fields)."""
    if is_dataclass(value):
        names = [spec.name for spec in dc_fields(value)]
    else:
        names = sorted(vars(value)) if hasattr(value, "__dict__") else []
    public = [name for name in names if not name.startswith("_")]
    described: dict[str, Any] = {"type": type(value).__qualname__}
    if not public and not is_dataclass(value):
        # Settings kept in private attributes (most shipped guards): one SHA-256 of them,
        # worked out the first time and kept, so later state changes are never drift.
        private = (
            {name: item for name, item in vars(value).items() if name != _MEMO} if names else {}
        )
        if private:
            described.update(settings_digest(value, private))
        else:
            described["opaque"] = True
        return described
    for name in public:
        item = getattr(value, name, None)
        described[name] = (
            bool(item) if "secret" in name.lower() else canonical_configuration(item, depth + 1)
        )
    return described


#: Where :func:`settings_digest` keeps an object's digest.
_MEMO = "_airlock_settings_digest"


def settings_digest(owner: Any, settings: Mapping[str, Any]) -> dict[str, str]:
    """``settings`` as one SHA-256, worked out once per ``owner`` and kept on it.

    For a guard whose settings are fixed when it is built and kept in private attributes:
    its ``canonical()`` returns this, so the frozen digest (recomputed on every call) costs
    one short string however large the settings are (a malware blast list runs to
    thousands of entries).
    """
    cached = owner.__dict__.get(_MEMO)
    if cached is None:
        encoded = json.dumps(
            canonical_configuration(dict(settings)),
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
        cached = {"settings_sha256": hashlib.sha256(encoded).hexdigest()}
        owner.__dict__[_MEMO] = cached
    return dict(cached)
