"""Audit logging for Agent-Airlock.

Provides thread-safe JSON Lines audit logging for all tool calls.
This was previously a config-only feature - now fully implemented.

THREAD SAFETY:
    This module is thread-safe. The AuditLogger uses:
    - Class-level _lock for managing the global instances dict
    - Instance-level _file_lock for protecting file writes

    Lock Acquisition Order (to prevent deadlocks):
    1. AuditLogger._lock (class lock) - acquired for close_all()
    2. self._file_lock (instance lock) - acquired for individual writes

    File writes are atomic within a single log() call. Multiple threads
    can safely write to the same audit logger concurrently.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import threading
import time
import traceback
from collections.abc import Iterable, Iterator, Mapping
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ._log import structlog
from ._owner_only import keep_mode_and_group, owner_only, owner_only_append
from .sanitizer import (
    _config_known_secret_values,
    _config_known_secrets,
    _known_secret_forms,
    _KnownSecretForms,
    sanitize_output,
)

if TYPE_CHECKING:
    from .amplification import AmplificationDecision

logger = structlog.get_logger("agent-airlock.audit")

# Parameter names to redact from audit logs
AUDIT_REDACT_PARAMS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "key",
        "api_key",
        "apikey",
        "auth",
        "authorization",
        "credential",
        "credentials",
        "private_key",
        "privatekey",
        "access_token",
        "refresh_token",
        "session_token",
        "bearer",
        "ssn",
        "social_security",
        "credit_card",
        "card_number",
        "cvv",
        "pin",
        # V0.8.77: a server-minted capability handle (MCP 2026-07-28 / SEP-2567) is a bearer
        # token — possession is authority — so it belongs here with the other bearer values.
        # Matching is substring-based, so a parameter named `file_handle` is redacted too;
        # that is the safe direction to err in for an audit preview.
        "handle",
    }
)


@dataclass
class AuditRecord:
    """A single audit log entry."""

    timestamp: str
    tool_name: str
    blocked: bool
    block_reason: str | None = None
    agent_id: str | None = None
    session_id: str | None = None
    duration_ms: float | None = None
    sanitized_count: int = 0
    truncated: bool = False
    args_preview: dict[str, str] = field(default_factory=dict)
    result_type: str = "unknown"
    result_preview: str = ""
    error: str | None = None
    # V0.10.29: the operator's StandingGrant that admitted this escalated call without
    # asking the approver. None otherwise, so every other record is unchanged.
    standing_grant: str | None = None
    # V0.10.29: when step 1 stripped ghost arguments, their names, and every argument as
    # the caller sent it, masked like args_preview (which shows what the tool got). None
    # otherwise, so every other record is unchanged.
    stripped_args: list[str] | None = None
    requested_args_preview: dict[str, str] | None = None
    # V0.10.29: where the output came from, when something untrusted touched it (an
    # @source tool's own output, or any output produced in a run an untrusted source
    # tainted). None otherwise, so every other record is unchanged.
    provenance: dict[str, object] | None = None
    # V0.10.29: "replayed" when the effect guard answered a replayed tool_call_id with the
    # value its committed attempt returned, without running the tool. None otherwise.
    effect: str | None = None
    # V0.8.74 resource amplification (issue #142, arXiv:2608.12273).
    #
    # These make the Convergent-Detour-Hijacking shape *detectable* rather than merely
    # visible: before v0.8.74 the six recruited calls of a detour each reached the log as
    # their own record, but nothing in the record said they were extra.
    #
    # The unit is CALLS, and the names say so. `duration_ms` above is per-call tool
    # execution time and excludes model latency, so it cannot reconstruct the paper's
    # wall-time figure; `run_input_tokens` is populated only from the `input_tokens` tag
    # the harness sets on the call's context, and is NEVER estimated. All optional, and
    # `to_dict()` drops
    # None, so a record from a run with no amplification budget is byte-identical to a
    # v0.8.73 record.
    run_call_count: int | None = None
    run_input_tokens: int | None = None
    run_baseline_calls: int | None = None
    run_amplification_ratio: float | None = None
    amplification_verdict: str | None = None
    # V0.10.24: True when the caller was answered with a honeypot's fake success instead of
    # the refusal. Until then a honeypot reply wrote no record at all. None otherwise, so
    # every other record is unchanged.
    honeypot: bool | None = None
    # V0.10.29: on a refusal, the rule that refused (a deny or escalation pattern, a
    # violation type, else the block reason) and the call-path layer it sits in. The
    # model's refusal no longer quotes a rule, so this is where an operator finds it.
    rule_id: str | None = None
    policy_layer: str | None = None
    # V0.12.0 attribution (AIUC-1 D003.3, D003.4, E015.2). All None unless the call has
    # them, so a record without them is byte-identical to a 0.11 one:
    # - approvals: one entry per approval fact on the call, in order. An approver's answer
    #   is {"via": "approver", "verdict", "approver", "request_id", "args_digest", "rule"},
    #   where args_digest is the digest of the arguments the approver was shown; a ledger
    #   claim is {"via": "ledger", "claim_id", "rule"}; a standing grant is
    #   {"via": "standing_grant", "grant_id", "rule"} (standing_grant above stays as well).
    # - tool_origin: where the tool came from, as the host declared it on context metadata
    #   (``tool_origin``), else as the decorator was told ("mcp:<server name>").
    # - tool_definition_digest: the definition the tool was pinned at, as the host declared
    #   it (``tool_definition_digest``), else "v<pin version>:<digest>" from the pin guard
    #   of the server that registered it.
    # - delegation_chain: the agent ids of the delegation chain the call came through, root
    #   to leaf; only on a call in a delegated run.
    approvals: list[dict[str, Any]] | None = None
    tool_origin: str | None = None
    tool_definition_digest: str | None = None
    delegation_chain: list[str] | None = None
    # 0.13.0: what the call's gates would have refused but only recorded, in order, each
    # {"layer", "block_reason", "rule_id", "policy_layer"}: a policy in shadow mode, a
    # guard binding in shadow mode or a guard configured mode="warn". None when there was
    # none, so other records keep their bytes.
    shadow_refusals: list[dict[str, Any]] | None = None
    # 0.15.0: the call's OpenTelemetry span, under AirlockConfig(telemetry="otel"), so a
    # record and its trace can be joined. Recorded only for a traced call.
    trace_id: str | None = None
    span_id: str | None = None
    # 0.18.3: on a guard refusal, the facts the guard gave the operator beside its rule
    # (``GuardResult.note``; a quarantine's kind, value, reason, who set it and when); on a
    # record ``airlock quarantine add`` or ``release`` writes, that action and the same
    # facts. Never shown to the model. None otherwise, so other records keep their bytes;
    # after the fields before it, so their keys keep their order.
    guard_note: dict[str, str] | None = None
    # The digest of the policy a door refused the call under, when the door wrote the
    # record itself and its verdict names one (``DecisionEngine.audit_refusal``). None
    # otherwise, so other records keep their bytes; last, so the keys before it keep their
    # order.
    policy_digest: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary, excluding None values."""
        result = asdict(self)
        return {k: v for k, v in result.items() if v is not None}

    def to_json(self) -> str:
        """Convert to JSON string."""
        return json.dumps(self.to_dict(), default=str, ensure_ascii=False)


# How much of an argument the sanitizer scans before its preview is cut to length. Masking
# first means a secret straddling the cut is still recognised whole.
_PREVIEW_SCAN_CHARS = 4000


@dataclass(frozen=True)
class _CallSecrets:
    """The known secrets of the guarded call in progress (0.20.0).

    ``config`` is the ``AirlockConfig`` the call runs under, compared by identity. ``output``
    is what that config masks in a result (None when ``mask_secrets`` is off), so the result
    path need not prepare the forms, and warn about a short value, a second time.
    ``previews`` is what an audit preview or a log line masks: the config's values whatever
    ``mask_secrets`` says, as the default detectors run there whatever it says, plus those
    of any guarded call this one runs inside. Its repr names no value.
    """

    config: Any
    output: _KnownSecretForms | None
    previews: _KnownSecretForms | None


_CALL_SECRETS: ContextVar[_CallSecrets | None] = ContextVar(
    "agent_airlock_call_known_secrets", default=None
)


@contextlib.contextmanager
def known_secrets_scope(config: Any) -> Iterator[None]:
    """Mask ``config``'s known secrets in audit previews and log lines for one guarded call.

    ``AirlockConfig.known_secrets`` (and ``known_secret_env``) were masked only in results
    until 0.20.0: a known secret passed as an argument reached ``args_preview`` and any log
    line that quoted the argument as given. ``@Airlock`` opens this around each call, so
    :func:`masked_for_log` and every preview written during it mask the values by exact
    value, URL-encoded or base64-encoded, as the output sanitizer does. Never logs a value.
    """
    outer = _CALL_SECRETS.get()
    values = _config_known_secret_values(config)
    own = _known_secret_forms(values) if values else None
    previews = own
    if outer is not None and outer.previews:
        previews = _KnownSecretForms((*outer.previews, *(own or ())))
    output = own if getattr(config, "mask_secrets", True) else None
    token = _CALL_SECRETS.set(_CallSecrets(config, output, previews))
    try:
        yield
    finally:
        _CALL_SECRETS.reset(token)


def current_call_secrets() -> _CallSecrets | None:
    """The known secrets of the guarded call in progress, to carry into code that runs
    after the call returned: a deferred result's steps (:func:`reentered_known_secrets`)."""
    return _CALL_SECRETS.get()


@contextlib.contextmanager
def reentered_known_secrets(cell: _CallSecrets | None) -> Iterator[None]:
    """Mask ``cell``'s known secrets again while code the call left behind runs (0.20.0).

    A generator, coroutine or lazy iterator a tool returns runs after ``@Airlock`` returned
    and :func:`known_secrets_scope` closed; a refusal it raises is audited then. Each step
    re-enters the call's secrets, beside those of any guarded call the consumer is inside.
    ``cell`` None (a call with no scope) changes nothing.
    """
    if cell is None:
        yield
        return
    current = _CALL_SECRETS.get()
    if current is not None and current is not cell and current.previews:
        previews = _KnownSecretForms((*current.previews, *(cell.previews or ())))
        cell = _CallSecrets(cell.config, cell.output, previews)
    token = _CALL_SECRETS.set(cell)
    try:
        yield
    finally:
        _CALL_SECRETS.reset(token)


def call_known_secrets(config: Any) -> _KnownSecretForms | None:
    """The known secret forms ``config`` masks in a result: the ones the call's
    :func:`known_secrets_scope` prepared, when it was opened for this config, else prepared
    now. So a value too short to mask warns once per call."""
    cell = _CALL_SECRETS.get()
    if cell is not None and cell.config is config:
        return cell.output
    return _config_known_secrets(config)


def _masked(text: str, *, whole: bool = False) -> str:
    """``text`` with the secrets and PII the output sanitizer detects masked, and the
    known secrets of the call in progress (0.20.0). A preview reads the first
    ``_PREVIEW_SCAN_CHARS`` characters; ``whole`` reads all of it."""
    cell = _CALL_SECRETS.get()
    known = cell.previews if cell is not None else None
    scanned = text if whole else text[:_PREVIEW_SCAN_CHARS]
    return sanitize_output(scanned, max_chars=None, known_secrets=known).content


#: How much of a masked argument value a log line keeps.
LOG_VALUE_CHARS = 200


#: How much of a formatted traceback a log line keeps: the end, where the frames nearest
#: the error are.
LOG_TRACEBACK_CHARS = 6000


def masked_exception(error: BaseException) -> dict[str, str]:
    """Log-line fields for an exception, masked as an audit preview is (0.20.0).

    ``error_type``, ``error`` (its message) and ``traceback`` (formatted without frame
    locals). A tool's exception can quote its arguments, and ``logger.exception`` hands the
    traceback to the host's renderer, which may print every frame's locals: the wrapper's
    ``kwargs`` included. Use these fields on ``logger.error`` instead.
    """
    try:
        text = "".join(traceback.format_exception(error))
    except Exception:  # noqa: BLE001 - a traceback that cannot be formatted is named only
        text = f"<{type(error).__name__}: traceback could not be formatted>"
    return {
        "error_type": type(error).__name__,
        "error": masked_for_log(str(error), limit=1000),
        "traceback": _masked(text[-LOG_TRACEBACK_CHARS:], whole=True),
    }


def masked_name(name: str) -> str:
    """An argument's name for an audit record or a log line, masked as its value is
    (0.20.0): a known secret, or anything the default detectors find, can arrive as a
    ghost argument's name or a ``**kwargs`` key, and until 0.20.0 names were written as
    given."""
    return _masked(name)


def masked_names(names: Iterable[str]) -> list[str]:
    """:func:`masked_name` of each name, in order."""
    return [_masked(name) for name in names]


def masked_known_names(names: Iterable[str]) -> list[str]:
    """The call's known secrets masked in each name, and nothing else: the cheap form for a
    line written on every call (``airlock_intercept``). Names unchanged when the call has
    no known secrets."""
    cell = _CALL_SECRETS.get()
    pattern = cell.previews.pattern if cell is not None and cell.previews else None
    if pattern is None:
        return list(names)
    return [pattern.sub("[REDACTED]", name) for name in names]


def masked_for_log(value: Any, limit: int = LOG_VALUE_CHARS) -> str:
    """``value`` as text for a log line: masked like an audit preview, then cut to
    ``limit`` characters. A log line is read by more people than the call, so an argument
    value goes in only this way (V0.10.29: a key in a URL or path was logged as given)."""
    text = value if isinstance(value, str) else _safe_repr(value)
    masked = _masked(text)
    cut = masked if len(masked) <= limit else masked[:limit] + "..."
    # 1.3.7: a lone surrogate escaped, since a log line holding one raises
    # UnicodeEncodeError on a strict UTF-8 stream, out of the call that logged it
    if _LONE_SURROGATE.search(cut):
        return cut.encode("utf-8", "backslashreplace").decode("utf-8")
    return cut


#: A lone surrogate, which UTF-8 cannot encode (a Python string holds a character beyond
#: the BMP as one code point, never a pair).
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


def _unique_key(taken: Mapping[str, Any], key: str) -> str:
    """``key``, or ``key #2`` and so on when two names mask to the same text, so neither
    preview overwrites the other."""
    if key not in taken:
        return key
    number = 2
    while f"{key} #{number}" in taken:
        number += 1
    return f"{key} #{number}"


def _safe_repr(value: Any) -> str:
    """``repr(value)``, or the value's type name when its ``repr`` raises.

    The audit record is written after the tool ran: until 0.10.28 an argument whose
    ``repr`` raised escaped the call there, and the call left no record.
    """
    return _read_repr(value)[0]


#: The types whose ``repr`` writes every part of the value (1.4.0), exact types only: a
#: subclass may override ``__repr__``.
_PLAIN_SCALARS = (str, int, float, bool, type(None), bytes)
_PLAIN_CONTAINERS = (list, tuple, set, frozenset, dict)


#: Printable characters that draw as nothing (1.4.0): the grapheme joiner, the Hangul
#: fillers, the Khmer inherent vowels, the Mongolian and other variation selectors (Unicode's
#: printable default-ignorable code points) and the blank braille pattern. ``repr`` writes
#: them as they are, so ``'to'`` and ``'to\u3164'`` read the same.
_BLANK_CHARACTERS = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u2800\u3164\uffa0")
_BLANK_RANGES = ((0x180B, 0x180F), (0xFE00, 0xFE0F), (0xE0100, 0xE01EF))


def _draws_nothing(text: str) -> bool:
    """Whether ``text`` holds a character a reader cannot see (:data:`_BLANK_CHARACTERS`)."""
    return any(
        ch in _BLANK_CHARACTERS or any(low <= ord(ch) <= high for low, high in _BLANK_RANGES)
        for ch in text
        if not ch.isascii()
    )


def _plain_data(value: Any, depth: int = 0, holding: frozenset[int] = frozenset()) -> bool:
    """Whether ``repr(value)`` shows all of it: scalars of ``_PLAIN_SCALARS`` and lists,
    tuples, sets and dicts of them, at most 32 levels deep, none inside itself (written
    ``[...]``), and no string holding a character that draws as nothing. Anything else, a
    model, a dataclass, a subclass or an object whose ``repr`` leaves a field out, is not
    plain. Only reached for a ``repr`` of 200 characters or fewer, so the walk is short."""
    kind = type(value)
    if kind is str:
        return not _draws_nothing(value)
    if kind in _PLAIN_SCALARS:
        return True
    if kind not in _PLAIN_CONTAINERS or depth >= 32 or id(value) in holding:
        return False
    inside = holding | {id(value)}
    children = [part for pair in value.items() for part in pair] if kind is dict else value
    return all(_plain_data(child, depth + 1, inside) for child in children)


def _shown_as_passed(name: str, key: Any) -> bool:
    """Whether the preview's ``name`` is the name the argument was passed under, readable:
    not masked, not numbered apart from another, not a label beside a name it shadows (a
    ``**kwargs`` key repeating a positional-only parameter, ``_arg_walk.ArgumentName``),
    and holding nothing a terminal would not draw (1.4.0)."""
    passed = getattr(key, "key", key)
    return name == str(key) == str(passed) and name.isprintable() and not _draws_nothing(name)


def _read_repr(value: Any) -> tuple[str, bool]:
    """:func:`_safe_repr`'s text, and whether it is ``repr(value)`` (not the type name)."""
    try:
        return repr(value), True
    except Exception:  # noqa: BLE001 - an argument with no repr is named by its type
        return f"<{type(value).__name__}>", False


class AuditLogger:
    """Thread-safe JSON Lines audit logger.

    Writes audit records to a file in JSON Lines format (one JSON object per line).
    This format is easy to parse, stream, and analyze with tools like jq.

    Example output:
        {"timestamp": "2026-01-31T12:00:00Z", "tool_name": "read_file", "blocked": false, ...}
        {"timestamp": "2026-01-31T12:00:01Z", "tool_name": "delete_user", "blocked": true, ...}
    """

    _lock = threading.Lock()
    _instances: dict[Path, AuditLogger] = {}

    def __new__(cls, path: Path | str | None, enabled: bool = True) -> AuditLogger:
        """Singleton per file path to ensure thread-safe writes."""
        if path is None or not enabled:
            # Return a no-op instance
            instance = super().__new__(cls)
            instance._init_noop()
            return instance

        path = Path(path).resolve()
        with cls._lock:
            if path not in cls._instances:
                instance = super().__new__(cls)
                instance._init_real(path)
                cls._instances[path] = instance
            return cls._instances[path]

    def _init_noop(self) -> None:
        """Initialize as a no-op logger."""
        self.path: Path | None = None
        self.enabled = False
        self._file_lock = threading.Lock()

    def _init_real(self, path: Path) -> None:
        """Initialize with actual file path.

        A log that cannot be created (an unwritable working directory, a read-only
        filesystem) is reported once and this logger records nothing. Until 0.10.20 the
        OSError escaped, and because the logger is built when ``@Airlock`` decorates a
        function, the default config crashed at import in any unwritable working directory.
        """
        self.path = path
        self.enabled = True
        self._file_lock = threading.Lock()

        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._write_header()
        except OSError as e:
            logger.error(
                "audit_log_unavailable",
                path=str(self.path),
                error=str(e),
                hint=(
                    "set audit_log_path or AIRLOCK_AUDIT_LOG_PATH to a writable file, "
                    "or enable_audit_log=False"
                ),
            )
            self.enabled = False

    def _write_header(self, like: os.stat_result | None = None) -> None:
        """Write a header comment to a new audit file: only one this call creates, so a log
        another process created, or appended to after a rotation's rename, keeps its
        records (an exists-then-"w" check truncated them). The create appends
        (``O_APPEND``), so a record another process appends between the create and the
        header lands before the header rather than under it. ``like``: the rotated log,
        whose mode and group the new one takes."""
        if self.path is None:
            return
        header = (
            f"# Agent-Airlock Audit Log\n"
            f"# Created: {datetime.now(UTC).isoformat()}\n"
            f"# Format: JSON Lines (one record per line)\n"
            f"# \n"
        )
        # Owner-only when this creates it, or the rotated log's mode; see _owner_only.
        try:
            with open(self.path, "x", encoding="utf-8", opener=owner_only_append) as f:
                if like is not None:
                    keep_mode_and_group(f.fileno(), like, self.path)
                f.write(header)
        except FileExistsError:
            return

    def log(
        self,
        tool_name: str,
        *,
        blocked: bool,
        block_reason: str | None = None,
        agent_id: str | None = None,
        session_id: str | None = None,
        duration_ms: float | None = None,
        sanitized_count: int = 0,
        truncated: bool = False,
        args: dict[str, Any] | None = None,
        result: Any = None,
        error: str | None = None,
        standing_grant: str | None = None,
        stripped_args: list[str] | None = None,
        requested_args: dict[str, Any] | None = None,
        provenance: dict[str, object] | None = None,
        effect: str | None = None,
        amplification: AmplificationDecision | None = None,
        honeypot: bool = False,
        rule_id: str | None = None,
        policy_layer: str | None = None,
        approvals: list[dict[str, Any]] | None = None,
        tool_origin: str | None = None,
        tool_definition_digest: str | None = None,
        delegation_chain: list[str] | None = None,
        shadow_refusals: list[dict[str, Any]] | None = None,
        guard_note: dict[str, str] | None = None,
        policy_digest: str | None = None,
    ) -> None:
        """Write an audit record to the log file.

        Args:
            tool_name: Name of the tool that was called.
            blocked: Whether the call was blocked by Airlock.
            block_reason: Reason for blocking (if blocked).
            agent_id: ID of the agent making the call.
            session_id: Session or conversation ID.
            duration_ms: Execution time in milliseconds.
            sanitized_count: Number of sensitive values masked.
            truncated: Whether output was truncated.
            args: Tool arguments (will be redacted).
            result: Tool result (will be previewed).
            error: Error message if call failed.
            standing_grant: The id of the standing grant that admitted the call, when one
                did (V0.10.29).
            stripped_args: The ghost arguments step 1 stripped, when it stripped any
                (V0.10.29).
            requested_args: The arguments as the caller sent them, before stripping;
                recorded masked, and only alongside ``stripped_args`` (V0.10.29).
            provenance: The output's provenance tag (V0.10.29,
                :func:`agent_airlock.data_flow.output_provenance`).
            effect: ``"replayed"`` when the effect guard returned a committed attempt's
                value without running the tool (V0.10.29).
            amplification: V0.8.74 per-run amplification decision (issue #142).
                When None the five ``run_*`` fields stay unset and ``to_dict()``
                omits them, so the record is byte-identical to a v0.8.73 one.
            honeypot: True when the caller got a honeypot's fake success in place of
                this refusal (V0.10.24). Recorded only when True.
            rule_id: The rule that refused, for a refusal (V0.10.29).
            policy_layer: The call-path layer that refused, for a refusal (V0.10.29).
            approvals: The approval facts on the call, one entry each (V0.12.0; the
                shapes are on :class:`AuditRecord`). Recorded only when non-empty.
            tool_origin: Where the tool came from (V0.12.0).
            tool_definition_digest: The definition the tool was pinned at (V0.12.0).
            delegation_chain: The agent ids of the call's delegation chain, root to leaf
                (V0.12.0). Recorded only when non-empty.
            shadow_refusals: Refusals the call's gates recorded instead of enforcing
                (0.13.0). Recorded only when non-empty.
            guard_note: The operator facts of the guard that refused the call, or of an
                ``airlock quarantine`` action (0.18.3). Recorded only when non-empty.
            policy_digest: The digest of the policy a door refused the call under, on a
                record the door writes itself. Recorded only when set.
        """
        from .telemetry import note_record

        # Before the enabled check: a traced call's span reports its outcome whether or
        # not an audit log is kept (0.15.0).
        ids = note_record(
            self,
            blocked=blocked,
            block_reason=block_reason,
            rule_id=rule_id,
            policy_layer=policy_layer,
            honeypot=honeypot,
            shadow_refusals=shadow_refusals,
        )
        if not self.enabled or self.path is None:
            return

        record = AuditRecord(
            timestamp=datetime.now(UTC).isoformat(),
            tool_name=tool_name,
            blocked=blocked,
            block_reason=block_reason,
            agent_id=agent_id,
            session_id=session_id,
            duration_ms=round(duration_ms, 2) if duration_ms else None,
            sanitized_count=sanitized_count,
            truncated=truncated,
            args_preview=self._redact_args(args or {}),
            result_type=type(result).__name__ if result is not None else "None",
            result_preview=self._preview_result(result, blocked),
            # 0.20.0: masked like a preview. A refusal can quote an argument (a refused
            # path), and until 0.20.0 it was written as given.
            error=_masked(error, whole=True) if error else error,
            standing_grant=standing_grant,
            stripped_args=masked_names(stripped_args) if stripped_args else None,
            requested_args_preview=(
                self._redact_args(requested_args)
                if stripped_args and requested_args is not None
                else None
            ),
            provenance=provenance,
            effect=effect,
            run_call_count=amplification.run_call_count if amplification else None,
            run_input_tokens=amplification.run_input_tokens if amplification else None,
            run_baseline_calls=amplification.baseline_calls if amplification else None,
            run_amplification_ratio=(amplification.amplification_ratio if amplification else None),
            amplification_verdict=amplification.verdict.value if amplification else None,
            honeypot=True if honeypot else None,
            rule_id=rule_id,
            policy_layer=policy_layer,
            approvals=[dict(entry) for entry in approvals] if approvals else None,
            tool_origin=tool_origin,
            tool_definition_digest=tool_definition_digest,
            delegation_chain=list(delegation_chain) if delegation_chain else None,
            shadow_refusals=[dict(entry) for entry in shadow_refusals] if shadow_refusals else None,
            guard_note=dict(guard_note) if guard_note else None,
            trace_id=ids["trace_id"] if ids else None,
            span_id=ids["span_id"] if ids else None,
            policy_digest=policy_digest,
        )

        self._write_record(record)

    def set_retention(
        self,
        *,
        max_bytes: int | None,
        backups: int = 5,
        retention_days: float | None = None,
    ) -> None:
        """Rotate this log at ``max_bytes`` into ``<log>.1`` .. ``<log>.<backups>`` and delete
        rotated files older than ``retention_days`` (0.17.0, AIUC-1 E015.3).

        One process should own a log file it rotates; across processes, rotate with an
        external tool (logrotate) instead.

        Raises:
            ValueError: ``max_bytes`` or ``backups`` below 1, or ``retention_days`` not positive.
        """
        if max_bytes is not None and max_bytes < 1:
            raise ValueError("audit max_bytes must be at least 1")
        if backups < 1:
            raise ValueError("audit backup count must be at least 1")
        if retention_days is not None and retention_days <= 0:
            raise ValueError("audit retention_days must be positive")
        rotation = (max_bytes, backups, retention_days)
        previous = getattr(self, "_rotation", None)
        if previous is not None and previous != rotation:
            # One logger serves every decorator writing this path; the last setting wins.
            logger.warning(
                "audit_retention_conflict",
                path=str(self.path),
                previous=previous,
                now=rotation,
            )
        self._rotation = rotation

    def _rotate_if_due(self) -> None:
        """Called under ``_file_lock`` before a write. A rotation or retention step that
        fails is logged (once until one succeeds) and never stops the write after it."""
        rotation = getattr(self, "_rotation", None)
        if rotation is None or self.path is None:
            return
        max_bytes, backups, retention_days = rotation
        try:
            if (
                max_bytes is not None
                and self.path.exists()
                and self.path.stat().st_size >= max_bytes
            ):
                for index in range(backups, 0, -1):
                    older = self.path.with_name(f"{self.path.name}.{index}")
                    if index == backups:
                        older.unlink(missing_ok=True)
                    elif older.exists():
                        older.rename(self.path.with_name(f"{self.path.name}.{index + 1}"))
                held = self.path.stat()
                self.path.rename(self.path.with_name(f"{self.path.name}.1"))
                self._write_header(like=held)
            self._failing_steps().discard("audit_rotation_failed")
        except OSError as exc:
            self._note_rotation_failure("audit_rotation_failed", exc)
        if retention_days is not None:
            self._expire(backups, retention_days)

    def _expire(self, backups: int, retention_days: float) -> None:
        """Delete this log's rotated files (``<log>.1`` .. ``<log>.<backups>``, never another
        name: a per-worker live log named ``<log>.<pid>`` is not one) past the retention."""
        assert self.path is not None  # nosec B101 - narrowing; _rotate_if_due checked it
        cutoff = time.time() - retention_days * 86_400
        failed = False
        for index in range(1, backups + 1):
            rotated = self.path.with_name(f"{self.path.name}.{index}")
            try:
                if rotated.is_file() and rotated.stat().st_mtime < cutoff:
                    rotated.unlink(missing_ok=True)
            except OSError as exc:
                failed = True
                self._note_rotation_failure("audit_retention_failed", exc)
        if not failed:
            self._failing_steps().discard("audit_retention_failed")

    def _failing_steps(self) -> set[str]:
        """The rotation steps that failed last time and have not succeeded since."""
        steps: set[str] | None = getattr(self, "_failing", None)
        if steps is None:
            steps = set()
            self._failing = steps
        return steps

    def _note_rotation_failure(self, event: str, exc: OSError) -> None:
        """Log a failed rotation or retention step once, until that step succeeds."""
        steps = self._failing_steps()
        if event not in steps:
            logger.error(event, path=str(self.path), error=str(exc))
        steps.add(event)

    def _write_record(self, record: AuditRecord) -> None:
        """Thread-safe write of a record to the log file."""
        if self.path is None:
            return
        try:
            with self._file_lock:
                self._rotate_if_due()
                # 1.3.7: backslashreplace, so a lone surrogate in a refused value (a path
                # the file system decoded with surrogateescape) is escaped, not raised as
                # UnicodeEncodeError out of the call that was refused
                # owner_only: a log this write creates is 0600; an existing one keeps its mode
                with open(
                    self.path,
                    "a",
                    encoding="utf-8",
                    errors="backslashreplace",
                    opener=owner_only,
                ) as f:
                    f.write(record.to_json() + "\n")
        except OSError as e:
            # Log failure but don't crash the tool call
            logger.error(
                "audit_log_write_failed",
                path=str(self.path),
                error=str(e),
            )

    @staticmethod
    def _redact_args(args: dict[str, Any]) -> dict[str, str]:
        """Redact sensitive argument values for audit.

        A value whose parameter name suggests a secret is replaced outright. Every other
        preview goes through the output sanitizer before it is cut to length, so a key or
        personal data passed in any argument is masked before it is written. Until
        0.10.20 only the parameter name was checked, and ``send_email(to=...)`` wrote the
        address as given into a log that lands in the working directory by default.
        """
        return AuditLogger._preview_args(args)[0]

    @staticmethod
    def _preview_args(args: dict[str, Any]) -> tuple[dict[str, str], tuple[str, ...]]:
        """:meth:`_redact_args`'s previews, and the names of those not shown whole (1.4.0).

        A preview shows a value whole only when it is the value's own text, unchanged: not
        replaced because of the parameter's name, not cut to length, not masked (a mask
        can cover more than a secret, a whole PEM block with a command inside it), and the
        ``repr`` of plain data (:func:`_plain_data`), since another object's ``repr`` can
        leave fields out. A name :func:`_shown_as_passed` refuses (masked, numbered apart
        from another that masks the same, a label beside a name it shadows, or one a
        terminal would not draw as written) is listed too: the person cannot tell which
        argument it stands for. An approval request passes these names on
        (``OversightRequest.args_preview_partial``), so the person deciding knows which
        arguments the preview does not show them. The previews are the ones
        :meth:`_redact_args` has always written.
        """
        result: dict[str, str] = {}
        partial: list[str] = []
        for key, value in args.items():
            # Check if parameter name suggests sensitive data
            key_lower = key.lower()
            if any(sensitive in key_lower for sensitive in AUDIT_REDACT_PARAMS):
                preview, whole = "[REDACTED]", False
            elif isinstance(value, str) and len(value) > 100:
                # Truncate long string arguments (so never shown whole)
                preview, whole = _masked(value)[:100] + "...", False
            else:
                # Convert to string representation
                text, read = _read_repr(value)
                shown = _masked(text)
                preview = shown[:200]
                whole = read and len(text) <= 200 and shown == text and _plain_data(value)
            name = _unique_key(result, masked_name(str(key)))
            result[name] = preview
            if not whole or not _shown_as_passed(name, key):
                partial.append(name)
        return result, tuple(partial)

    @staticmethod
    def _preview_result(result: Any, blocked: bool) -> str:
        """Create a preview of the result for audit logging.

        The preview goes through the output sanitizer before it is cut to length, as an
        argument's does, whatever ``sanitize_output`` is set to. Until 0.10.28 it was
        written as the result's text: with ``sanitize_output=False``, or for an object the
        output sanitizer returns as it is (a model, a dataclass), the log held the raw
        key or personal data.

        Args:
            result: The function result.
            blocked: Whether the call was blocked.

        Returns:
            A truncated, masked string preview of the result.
        """
        if blocked:
            if isinstance(result, dict) and "reason" in result:
                return _masked(f"BLOCKED: {result.get('reason', 'unknown')}")
            return "BLOCKED"

        if result is None:
            return "None"

        # For dict results (like AirlockResponse)
        if isinstance(result, dict):
            if result.get("blocked"):
                return _masked(f"BLOCKED: {result.get('reason', 'unknown')}")
            if "result" in result:
                result = result["result"]

        # Create string preview
        try:
            s = str(result)
        except Exception as e:
            logger.debug(
                "preview_result_failed",
                result_type=type(result).__name__,
                error=str(e),
            )
            return f"<{type(result).__name__}>"
        max_len = 500
        preview = _masked(s)
        if len(s) > max_len:
            return preview[:max_len] + f"... ({len(s):,} chars total)"
        return preview

    def flush(self) -> None:
        """Ensure all pending writes are flushed to disk."""
        # Since we open/close on each write, this is a no-op
        # but kept for API consistency
        pass

    @classmethod
    def close_all(cls) -> None:
        """Close all audit logger instances (for testing/cleanup)."""
        with cls._lock:
            cls._instances.clear()


# Global audit logger instance (lazy initialization)
_global_audit_logger: AuditLogger | None = None


def get_audit_logger(path: Path | str | None = None, enabled: bool = True) -> AuditLogger:
    """Get or create the global audit logger.

    Args:
        path: Path to audit log file. If None, uses default from config.
        enabled: Whether audit logging is enabled.

    Returns:
        AuditLogger instance.
    """
    global _global_audit_logger

    if path is None and _global_audit_logger is not None:
        return _global_audit_logger

    logger_instance = AuditLogger(path, enabled)

    if path is not None:
        _global_audit_logger = logger_instance

    return logger_instance
