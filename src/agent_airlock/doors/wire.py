"""Reading a door's JSON input, and the state a one-shot door cannot keep (0.14.0).

Every door reads a request a host wrote: ``airlock check`` and ``airlock hook`` from
stdin, ``airlock serve`` from a request body. :func:`read_json` refuses what a strict
parser should (more than 1 MiB, a key that repeats, ``NaN`` or an infinity, nesting past
32 levels) rather than guessing which of two values the host meant.

A number past a double's range (``1e400``) is refused. In a call's arguments a number is
decided only where every reader reads the same value (:func:`number_problem`): not
spelled more precisely than its double (``1.0000000000000001``), and past 2^53 a double's
exact value (``2**60`` and ``1e22``, not ``2**53 + 1`` or ``1e23``). Nor is an object
whose keys differ only in case (:func:`argument_problem`): a reader that matches keys
without regard to case (Go's ``encoding/json`` into a struct) reads them as one. For the
same reader, a door refuses a key that is a member MCP defines spelled in another case
(:func:`misspelled_member`, ``"Name"`` for ``"name"``), alone or beside the member.
"""

from __future__ import annotations

import dataclasses
import decimal
import json
import logging
import math
import os
import re
import sys
from collections.abc import Callable, Collection, Mapping
from decimal import Decimal
from numbers import Number
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

from pydantic import BaseModel

from .._log import TerminalFormatter, escaped_for_terminal, indented_lines
from .._nesting import MAX_ENCODE_DEPTH, encode_problem, nesting_exceeds
from ..exceptions import AirlockError
from ..policy import SecurityPolicy

__all__ = [
    "MAX_INPUT_BYTES",
    "MAX_INPUT_DEPTH",
    "MCP_APPS_CSP_MEMBERS",
    "MCP_APPS_META_MEMBERS",
    "MCP_APPS_UI_MEMBERS",
    "MCP_MESSAGE_MEMBERS",
    "MCP_PARAMS_MEMBERS",
    "MCP_RESOURCE_CONTENTS_MEMBERS",
    "MCP_RESULT_MEMBERS",
    "MCP_TOOL_MEMBERS",
    "ArgumentProblem",
    "DoorInputError",
    "NumberReading",
    "argument_problem",
    "misspelled_member",
    "number_problem",
    "logs_to_file",
    "logs_to_stderr",
    "read_json",
    "stateful_features",
    "strict_loads",
]

MAX_INPUT_BYTES = 1_048_576
MAX_INPUT_DEPTH = 32


class DoorInputError(AirlockError):
    """A door's input is not JSON it will read; the message says why."""


def _no_repeats(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _ in pairs:
        if key in seen:
            raise DoorInputError(f"the key {key!r} repeats in one object")
        seen.add(key)
    return dict(pairs)


def _no_constant(name: str) -> Any:
    raise DoorInputError(f"{name} is not a JSON number a door reads")


def _finite_float(text: str) -> float:
    """A number with a fraction or an exponent, refused past a double's range."""
    value = float(text)
    if not math.isfinite(value):
        raise DoorInputError("a number is too large to read as a finite number")
    return value


#: Python's own default limit on the digits ``int()`` reads, kept here so the reading stays
#: linear when an embedding application lifts Python's (``sys.set_int_max_str_digits(0)``).
_MAX_INT_DIGITS = 4300


def _whole_int(text: str) -> int:
    if len(text) - text.startswith("-") > _MAX_INT_DIGITS:
        raise DoorInputError("an integer has more digits than a door reads")
    try:
        return int(text)
    except ValueError as exc:  # past Python's integer digit limit
        raise DoorInputError("an integer has more digits than a door reads") from exc


#: Past this, a double cannot hold every integer, so readers that keep integers exact
#: (Python, Rust) and readers that read every number as a double (JavaScript, Go into
#: ``any``) can read the same digits as different values.
_EXACT_DOUBLE_INTEGERS = 2**53

_PAST_2_53 = "a number past 2^53 that a double does not hold exactly"
_TOO_PRECISE = "a number spelled with more digits than the double it reads as"


class _Spelled(float):
    """A request's number with a fraction or an exponent, read as a double, that remembers
    whether every reader reads its spelling as that double (:func:`number_problem`)."""

    __slots__ = ("problem",)
    problem: str | None


def _spelled_float(text: str) -> float:
    value = _Spelled(_finite_float(text))
    value.problem = _spelling_problem(text, value)
    return value


_JSON_NUMBER = re.compile(r"-?([0-9]+)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?")


def _past_decimal_exponents(text: str) -> bool:
    """Whether the C ``decimal`` module (libmpdec) refuses to read ``text`` because of its
    exponent, decided here so every build reads alike: a Python built without libmpdec
    falls back to ``_pydecimal``, which reads any exponent (CPython 3.15 no longer bundles
    libmpdec). libmpdec refuses an adjusted exponent past ``MAX_EMAX`` or an exponent below
    ``MIN_ETINY``."""
    found = _JSON_NUMBER.fullmatch(text)
    if found is None or found.group(3) is None:
        return False
    whole, fraction, written = found.group(1), found.group(2) or "", found.group(3)
    magnitude = written.lstrip("+-").lstrip("0") or "0"
    if len(magnitude) > 20:  # past both limits, whatever the digits
        return True
    exponent = (-1 if written.startswith("-") else 1) * int(magnitude) - len(fraction)
    digits = len((whole + fraction).lstrip("0")) or 1
    return exponent + digits - 1 > decimal.MAX_EMAX or exponent < decimal.MIN_ETINY


#: More significant digits than any double's exact decimal value has (at most 767).
_MAX_SIGNIFICANT_DIGITS = 800


def _significand(text: str) -> tuple[str, int] | None:
    """``text`` as its significant digits and exponent (``"125", -2`` for ``1.250``), so
    ``Decimal`` reads a short spelling of the same value: ``_pydecimal`` converts a long
    one with ``int()``, which raises past Python's 4,300-digit limit where libmpdec reads
    it. None for a spelling that is not a JSON number."""
    found = _JSON_NUMBER.fullmatch(text)
    if found is None:
        return None
    whole, fraction, written = found.group(1), found.group(2) or "", found.group(3) or "0"
    magnitude = written.lstrip("+-").lstrip("0") or "0"
    if len(magnitude) > 20:
        return None  # refused by _past_decimal_exponents before this is asked
    exponent = (-1 if written.startswith("-") else 1) * int(magnitude) - len(fraction)
    digits = (whole + fraction).lstrip("0")
    significant = digits.rstrip("0")
    return significant or "0", exponent + len(digits) - len(significant)


def _spelling_problem(text: str, value: float) -> str | None:
    """Below 2^53 the spelling must be the shortest one of its double (``0.1``), so it falls
    on the same side of a bound as the double does; from 2^53 on it must be the double's
    exact value, and so must ``repr`` of it, which is what a door writes when it sends
    changed arguments on (``1e22``, not ``1e23``). Decided alike with or without
    libmpdec."""
    if _past_decimal_exponents(text):
        return _TOO_PRECISE
    below = abs(value) < _EXACT_DOUBLE_INTEGERS
    found = _significand(text)
    if found is None:
        return _TOO_PRECISE
    digits, exponent = found
    if len(digits) > _MAX_SIGNIFICANT_DIGITS:  # no double's value has this many digits
        return _TOO_PRECISE if below else _PAST_2_53
    try:
        spelled = Decimal(f"{'-' if text.startswith('-') else ''}{digits}e{exponent}")
        if below:
            return None if spelled == Decimal(repr(value)) else _TOO_PRECISE
        exact = Decimal(value)
        if spelled == exact and Decimal(repr(value)) == exact:
            return None
    except ArithmeticError:  # an exponent past what Decimal reads
        return _TOO_PRECISE
    return _PAST_2_53


_NOT_FINITE = "a number that is not finite"
_NOT_A_JSON_NUMBER = "a number of a kind JSON does not carry"
_SELF_CONTAINING = "a value that contains itself"
_UNWALKABLE = "a value that cannot be read"
_TOO_DEEP = f"a value nested more than {MAX_ENCODE_DEPTH} levels deep"
_KEY_NOT_TEXT = "an object key that is not a string"
_CASE_VARIANT_KEYS = "an object with two keys that differ only in case"

#: What :func:`argument_problem` found: ``("number", why)`` for a number readers read as
#: different values, ``("keys", why)`` for keys a reader may read as one, ``("value",
#: why)`` for a value that is not JSON at all (one that contains itself, a key that is not a
#: string, one that cannot be walked).
ArgumentProblem = tuple[Literal["number", "keys", "value"], str]


def number_problem(value: Any) -> str | None:
    """Why readers of ``value`` (a call's arguments) may read one of its numbers as
    different values, or None. A number a door parsed is judged by its spelling
    (:func:`_spelling_problem`); any other float by the ``repr`` of its double, the
    spelling ``json`` sends it on with. An integer past 2^53 must be one a double holds; a
    number of another kind (``Decimal``, ``Fraction``, ``complex``) is refused, since
    writers spell it differently, and so is a value that contains itself or cannot be
    walked, and so is one nested more than ``_nesting.MAX_ENCODE_DEPTH`` levels deep. Sets
    and other collections, models and dataclasses are walked like arrays and objects. Never
    raises."""
    found = _first_problem(value, keys=False)
    return None if found is None else found[1]


def argument_problem(value: Any) -> ArgumentProblem | None:
    """:func:`number_problem`, and also an object (at any depth) with a key that is not a
    string or two keys equal under ``str.casefold()``, or None. Never raises; linear in
    the size of ``value``."""
    return _first_problem(value, keys=True)


def _first_problem(value: Any, *, keys: bool) -> ArgumentProblem | None:
    try:
        found = _walk(value, keys=keys)
        if found is None and encode_problem(value, max_values=sys.maxsize) is not None:
            # Too deep to write the same way on every Python: from 3.14 ``json`` writes
            # what 3.13 refused with RecursionError (``_nesting``).
            return ("value", _TOO_DEEP)
        return found
    except Exception:  # noqa: BLE001 - a value whose parts cannot be read is not decided
        return ("value", _UNWALKABLE)


def _walk(value: Any, *, keys: bool) -> ArgumentProblem | None:
    """Every part of ``value`` once, depth first and without recursion. A container met
    again while it is still open contains itself; one met again after it was judged (the
    same list passed twice) is not judged twice."""
    stack: list[tuple[Any, bool]] = [(value, False)]
    open_containers: set[int] = set()
    judged: set[int] = set()
    while stack:
        item, leaving = stack.pop()
        if leaving:
            open_containers.discard(id(item))
            judged.add(id(item))
            continue
        if isinstance(item, str | bytes | bool) or item is None:
            continue
        if isinstance(item, float):
            problem = _float_problem(item)
        elif isinstance(item, int):
            problem = _PAST_2_53 if not _int_read_alike(item) else None
        elif isinstance(item, Number):
            problem = _NOT_A_JSON_NUMBER
        elif isinstance(item, range):
            # Its integers lie between its ends: within 2^53 every reader reads them alike;
            # past it one may not be, and a range is never listed out to find which.
            ends = (abs(item.start), abs(item.stop))
            problem = None if max(ends) <= _EXACT_DOUBLE_INTEGERS else _PAST_2_53
        else:
            children = _children(item)
            if children is None:
                continue
            ident = id(item)
            if ident in open_containers:
                return ("value", _SELF_CONTAINING)
            if ident in judged:
                continue
            if keys and isinstance(item, Mapping):
                found = _key_problem(item)
                if found is not None:
                    return found
            open_containers.add(ident)
            stack.append((item, True))
            stack.extend((child, False) for child in children)
            continue
        if problem is not None:
            return ("number", problem)
    return None


def _children(item: Any) -> list[Any] | None:
    """The values a container holds, or None for a value that holds none. Any collection
    is read (a set, a deque, a mapping's view); an iterator or generator is not one, so
    reading never uses up an argument."""
    if isinstance(item, Mapping):
        return list(item.values())
    if isinstance(item, list | tuple | set | frozenset):
        return list(item)
    if isinstance(item, Collection) and not isinstance(item, bytearray | memoryview):
        return list(item)
    if isinstance(item, BaseModel):
        return [field_value for _, field_value in BaseModel.__iter__(item)]
    if dataclasses.is_dataclass(item) and not isinstance(item, type):
        return [getattr(item, spec.name) for spec in dataclasses.fields(item)]
    return None


def _key_problem(item: Mapping[Any, Any]) -> ArgumentProblem | None:
    folded: set[str] = set()
    for key in item:
        if not isinstance(key, str):
            return ("value", _KEY_NOT_TEXT)
        spelled = key.casefold()
        if spelled in folded:
            return ("keys", _CASE_VARIANT_KEYS)
        folded.add(spelled)
    return None


def _members(*names: str) -> Mapping[str, str]:
    """``names`` keyed by their ``str.casefold()`` spelling, for :func:`misspelled_member`."""
    return MappingProxyType({name.casefold(): name for name in names})


# The members MCP defines, by the object that holds them: the union over every revision of
# the schema and over both directions (client to server and server to client: requests,
# notifications and results). Read from schema/<revision>/schema.json, checked against
# schema.ts beside it, for 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25, 2026-07-28 and
# the draft, at https://github.com/modelcontextprotocol/specification/tree/main/schema
# (commit fb2bcf7e, 2026-12-22); e.g. 2025-11-25:
# https://raw.githubusercontent.com/modelcontextprotocol/specification/main/schema/2025-11-25/schema.ts
# A door reads every message alike, whatever its method or protocol version, so each list
# is the union. A new revision's members join the union; none ever leaves it.

#: ``JSONRPCRequest``, ``JSONRPCNotification``, ``JSONRPCResultResponse`` and
#: ``JSONRPCErrorResponse`` (``JSONRPCResponse`` and ``JSONRPCError`` before 2025-11-25).
MCP_MESSAGE_MEMBERS = _members("jsonrpc", "id", "method", "params", "result", "error")
#: Every request's and notification's ``params`` (``*RequestParams``,
#: ``*NotificationParams``, ``PaginatedRequestParams``, ``TaskAugmentedRequestParams``, and
#: the inline ``params`` of the revisions before 2025-11-25).
MCP_PARAMS_MEMBERS = _members(
    "_meta", "argument", "arguments", "capabilities", "clientInfo", "context", "createdAt",
    "cursor", "data", "elicitationId", "includeContext", "inputResponses", "lastUpdatedAt",
    "level", "logger", "maxTokens", "message", "messages", "metadata", "mode",
    "modelPreferences", "name", "notifications", "pollInterval", "progress", "progressToken",
    "protocolVersion", "reason", "ref", "requestId", "requestState", "requestedSchema",
    "status", "statusMessage", "stopSequences", "systemPrompt", "task", "taskId",
    "temperature", "toolChoice", "tools", "total", "ttl", "uri", "url",
)  # fmt: skip
#: Every result (``Result``, ``*Result``, ``ClientResult``, ``ServerResult``; the task
#: results of 2025-11-25 carry ``Task``'s members).
MCP_RESULT_MEMBERS = _members(
    "_meta", "action", "cacheScope", "capabilities", "completion", "content", "contents",
    "createdAt", "description", "inputRequests", "instructions", "isError", "lastUpdatedAt",
    "messages", "model", "nextCursor", "pollInterval", "prompts", "protocolVersion",
    "requestState", "resourceTemplates", "resources", "resultType", "role", "roots",
    "serverInfo", "status", "statusMessage", "stopReason", "structuredContent",
    "supportedVersions", "task", "taskId", "tasks", "tools", "ttl", "ttlMs",
)  # fmt: skip
#: ``Tool``, as a ``tools/list`` result lists it.
MCP_TOOL_MEMBERS = _members(
    "_meta", "annotations", "description", "execution", "icons", "inputSchema", "name",
    "outputSchema", "title",
)  # fmt: skip
#: ``TextResourceContents`` and ``BlobResourceContents``, the items of a
#: ``resources/read`` result's ``contents``.
MCP_RESOURCE_CONTENTS_MEMBERS = _members("_meta", "blob", "mimeType", "text", "uri")

# MCP Apps (extension io.modelcontextprotocol/ui, revision 2026-01-26), the members a host
# decides a UI on: specification/2026-01-26/apps.mdx and src/spec.types.ts at
# https://github.com/modelcontextprotocol/ext-apps (read 2026-12-24). The rest of ``_meta``
# stays open, and so does ``permissions``, which a door decides nothing on.

#: The key MCP Apps puts in a tool's or a resource's ``_meta``.
MCP_APPS_META_MEMBERS = _members("ui")
#: ``McpUiToolMeta`` and ``McpUiResourceMeta`` (``UIResourceMeta``) together.
MCP_APPS_UI_MEMBERS = _members(
    "availableDisplayModes", "csp", "domain", "entrypoints", "permissions",
    "preferredDisplayMode", "prefersBorder", "resourceUri", "visibility",
)  # fmt: skip
#: ``McpUiResourceCsp``.
MCP_APPS_CSP_MEMBERS = _members(
    "baseUriDomains", "connectDomains", "frameDomains", "resourceDomains"
)


def misspelled_member(item: Any, members: Mapping[str, str]) -> tuple[str, str] | None:
    """The first key of ``item`` that is one of ``members`` (a ``MCP_*_MEMBERS`` map) spelled
    in another case, equal to it under ``str.casefold()`` but not as written, with the
    member it reads as; None when there is none or ``item`` is not an object.

    Go's ``encoding/json`` reads such a key into the member's struct field (``"Name"`` as
    ``"name"``, and ``"param\\u017f"`` as ``"params"``: it folds U+017F to ``s`` and U+212A
    to ``k``), the last one written winning, so a door that read the member by its exact
    key and a server or client behind it would read different values. A lone such key
    counts as well as one beside the member: without the member, the door reads nothing
    where that reader reads the key. Only ``item``'s own keys are read: what a member holds
    is the caller's to read."""
    if not isinstance(item, Mapping):
        return None
    for key in item:
        if isinstance(key, str):
            member = members.get(key.casefold())
            if member is not None and member != key:
                return key, member
    return None


def _float_problem(item: float) -> str | None:
    """A float as its own double reads it (``float.__repr__``, what ``json.dumps`` writes),
    whatever a subclass says its ``repr`` or value is."""
    if isinstance(item, _Spelled) and hasattr(item, "problem"):
        return item.problem  # a copy made outside the reader has none: judged below
    double = float.__float__(item)
    if not math.isfinite(double):
        return _NOT_FINITE
    if math.fabs(double) >= _EXACT_DOUBLE_INTEGERS and Decimal(float.__repr__(double)) != (
        Decimal(double)
    ):
        return _PAST_2_53
    return None


def _int_read_alike(item: int) -> bool:
    """Whether every reader reads integer ``item`` as one value: within 2^53, or one a
    double holds exactly."""
    whole = int.__int__(item)
    if -_EXACT_DOUBLE_INTEGERS <= whole <= _EXACT_DOUBLE_INTEGERS:
        return True
    try:
        return float(whole) == whole
    except OverflowError:
        return False


#: How a door parses numbers. ``exact`` (a request it decides): a fraction or exponent past
#: a double's range is refused and every other one remembers its spelling, which
#: :func:`number_problem` judges in the call's arguments only, so a schema's bounds are
#: read as doubles. ``forwarded`` (a message ``airlock run`` re-serialises before the server
#: reads it): the same, without the spelling, since the server reads ``repr``. ``as_sent``
#: (a server's own output, a config file): numbers as ``json`` reads them. Every reading
#: refuses an integer past :data:`_MAX_INT_DIGITS` digits.
NumberReading = Literal["exact", "forwarded", "as_sent"]

_FLOATS: dict[str, Callable[[str], float]] = {
    "exact": _spelled_float,
    "forwarded": _finite_float,
    "as_sent": float,
}


def strict_loads(text: str, *, numbers: NumberReading = "exact") -> Any:
    """``json.loads`` with a door's rules: a repeated key, ``NaN`` or an infinity spelled as
    a word, and the numbers ``numbers`` refuses raise :class:`DoorInputError`. Nesting is
    the caller's to bound."""
    return json.loads(
        text,
        object_pairs_hook=_no_repeats,
        parse_constant=_no_constant,
        parse_float=_FLOATS[numbers],
        parse_int=_whole_int,
    )


def read_json(raw: bytes | str, *, numbers: NumberReading = "exact") -> Any:
    """Parse ``raw`` strictly; ``numbers`` says how (:data:`NumberReading`).

    Raises:
        DoorInputError: Too large, not UTF-8, not JSON, a repeated key, ``NaN`` or an
            infinity, a number ``numbers`` refuses, or nested past :data:`MAX_INPUT_DEPTH`.
    """
    try:
        data = raw.encode("utf-8") if isinstance(raw, str) else raw
    except UnicodeEncodeError as exc:  # a lone surrogate a \ud800 escape left in a string
        raise DoorInputError("the input is not UTF-8") from exc
    if len(data) > MAX_INPUT_BYTES:
        raise DoorInputError(f"the input is over {MAX_INPUT_BYTES} bytes")
    try:
        value = strict_loads(data.decode("utf-8"), numbers=numbers)
    except UnicodeDecodeError as exc:
        raise DoorInputError("the input is not UTF-8") from exc
    except json.JSONDecodeError as exc:
        raise DoorInputError(f"the input is not JSON: {exc}") from exc
    except RecursionError as exc:
        raise DoorInputError("the input is nested too deeply to read") from exc
    if nesting_exceeds(value, MAX_INPUT_DEPTH):
        raise DoorInputError(f"the input is nested more than {MAX_INPUT_DEPTH} levels deep")
    return value


def stateful_features(policy: SecurityPolicy) -> list[str]:
    """The settings of ``policy`` that count across calls, which a door that runs once per
    call (``airlock check``, an in-process hook) would reset every time and so never apply.
    A long-lived door keeps them per principal and session (``runs.py``).

    ``data_flow_policy`` and ``capability_policy`` are not among them: no door applies
    either, ``airlock serve`` included, so every door refuses the first
    (``engine.NOT_APPLIED_IN_A_DOOR``) and warns about the second
    (``engine.WARNED_IN_A_DOOR``)."""
    found = []
    if policy.rate_limits:
        found.append("rate_limits")
    for name in (
        "sequence_guard",
        "action_contradiction_gate",
        "run_guard",
        "amplification_budget",
        "effect_guard",
    ):
        if getattr(policy, name) is not None:
            found.append(name)
    if policy.reauth_on_untrusted_reinvocation:
        found.append("reauth_on_untrusted_reinvocation")
    return found


_TRACEBACK_KEYS = frozenset({"exception", "stack"})

#: Keys ConsoleRenderer writes with ``str()``, every other value with ``repr()``.
_STR_KEYS = frozenset({"event", "logger", "logger_name"})


class _Shown:
    """A value as ConsoleRenderer would write it, already escaped: the renderer calls
    ``repr()`` (or ``str()``) on it, and gets that text back."""

    __slots__ = ("_text",)

    def __init__(self, text: str) -> None:
        self._text = text

    def __repr__(self) -> str:
        return self._text

    __str__ = __repr__


def _text_of(value: object, *, as_str: bool) -> str:
    """``str()`` or ``repr()`` of ``value``, or ``<TypeName>`` when that raises: a log line
    must never raise out of the call that writes it."""
    try:
        return str(value) if as_str else repr(value)
    except Exception:  # noqa: BLE001 - an object that cannot show itself is named by its type
        return f"<{type(value).__name__}>"


def _escaped_fields(_logger: Any, _method: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    """A structlog processor run before ``ConsoleRenderer``: every key, and every value as
    the renderer would write it, through ``_log.escaped_for_terminal``, so text read from a
    registry or a command (ESC, a bidirectional override, U+2028) never reaches the terminal
    or log file as it was. A string value is escaped as it is; the event and the logger names
    are written by ``str()``, and any other value by ``repr()``, here, so an object whose
    ``__repr__`` returns raw text is escaped too. A traceback (``exception``, ``stack``) keeps
    its line breaks, with each line escaped and indented (``_log.indented_lines``), so a line
    break in an exception's message starts no line at the left margin."""
    escaped: dict[str, Any] = {}
    for key, value in event_dict.items():
        name = escaped_for_terminal(key if isinstance(key, str) else _text_of(key, as_str=True))
        if key in _TRACEBACK_KEYS and value is not None:
            escaped[name] = indented_lines(
                value if isinstance(value, str) else _text_of(value, as_str=True)
            )
        elif isinstance(value, str):
            escaped[name] = escaped_for_terminal(value)
        elif key in _STR_KEYS:
            escaped[name] = escaped_for_terminal(_text_of(value, as_str=True))
        else:
            escaped[name] = _Shown(escaped_for_terminal(_text_of(value, as_str=False)))
    return escaped


def _console_processors() -> list[Any]:
    from .._log import structlog

    # The traceback is made text before the escaping, and the renderer then writes that
    # text. plain_traceback is named where it exists (structlog 21.2 and later), so structlog
    # does not warn that format_exc_info is there; an older structlog, which another package
    # may have installed, has neither the name nor the warning.
    plain = getattr(structlog.dev, "plain_traceback", None)
    renderer = (
        structlog.dev.ConsoleRenderer(colors=False, exception_formatter=plain)
        if plain is not None
        else structlog.dev.ConsoleRenderer(colors=False)
    )
    return [
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.format_exc_info,
        _escaped_fields,
        renderer,
    ]


class _StderrNow(logging.Handler):
    """A handler writing to whatever ``sys.stderr`` is when a record comes, as
    ``logging.lastResort`` does, so a stream replaced later is followed."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            stream = sys.stderr
            stream.write(self.format(record) + "\n")
            stream.flush()
        except Exception:  # noqa: BLE001 - logging must not raise; Handler reports it
            self.handleError(record)


def logs_to_stderr(level: int = logging.WARNING) -> None:
    """Send every log line to stderr at ``level`` and above: a door's stdout carries only
    its verdict, which the host parses. (Without structlog the stdlib shim logs through
    stdlib logging, to the handler set here.)"""
    from .._log import structlog

    structlog.configure(
        processors=_console_processors(),
        logger_factory=structlog.PrintLoggerFactory(file=sys.stderr),
        wrapper_class=structlog.make_filtering_bound_logger(level),
        cache_logger_on_first_use=False,
    )
    # A record logged through stdlib logging (the stdlib fallback's, or a traceback one
    # carries) is written escaped as well, where logging.lastResort wrote it raw.
    stdlib = logging.getLogger("agent-airlock")
    handler = _StderrNow()
    handler.setFormatter(TerminalFormatter())
    stdlib.handlers = [*(h for h in stdlib.handlers if not isinstance(h, _StderrNow)), handler]
    stdlib.setLevel(level)


def logs_to_file(path: Path, level: int = logging.INFO) -> None:
    """Send every log line, and Python warnings, to ``path``: an in-process hook's stdout
    and stderr are what its host reads (on most hosts stderr is the reason the model sees)."""
    from .._log import structlog

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Owner-only from creation: the log names argument values (a refused path, a tool).
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    handle = os.fdopen(os.open(path, flags, 0o600), "a", encoding="utf-8")
    structlog.configure(
        processors=_console_processors(),
        logger_factory=structlog.PrintLoggerFactory(file=handle),
        wrapper_class=structlog.make_filtering_bound_logger(level),
        cache_logger_on_first_use=False,
    )
    file_handler = logging.StreamHandler(handle)
    file_handler.setFormatter(TerminalFormatter())
    for name in ("agent-airlock", "py.warnings"):
        stdlib = logging.getLogger(name)
        stdlib.handlers = [file_handler]
        stdlib.propagate = False
        stdlib.setLevel(level)
    logging.captureWarnings(True)
