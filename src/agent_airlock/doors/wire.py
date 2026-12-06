"""Reading a door's JSON input, and the state a one-shot door cannot keep (0.14.0).

Every door reads a request a host wrote: ``airlock check`` and ``airlock hook`` from
stdin, ``airlock serve`` from a request body. :func:`read_json` refuses what a strict
parser should (more than 1 MiB, a key that repeats, ``NaN`` or an infinity, nesting past
32 levels) rather than guessing which of two values the host meant.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

from .._nesting import nesting_exceeds
from ..exceptions import AirlockError
from ..policy import SecurityPolicy

__all__ = [
    "MAX_INPUT_BYTES",
    "MAX_INPUT_DEPTH",
    "DoorInputError",
    "logs_to_file",
    "logs_to_stderr",
    "read_json",
    "stateful_features",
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


def read_json(raw: bytes | str) -> Any:
    """Parse ``raw`` strictly.

    Raises:
        DoorInputError: Too large, not UTF-8, not JSON, a repeated key, a non-finite
            number, or nested past :data:`MAX_INPUT_DEPTH`.
    """
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    if len(data) > MAX_INPUT_BYTES:
        raise DoorInputError(f"the input is over {MAX_INPUT_BYTES} bytes")
    try:
        value = json.loads(
            data.decode("utf-8"), object_pairs_hook=_no_repeats, parse_constant=_no_constant
        )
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
    call (``airlock check``, an in-process hook) would reset every time and so never apply."""
    found = []
    if policy.rate_limits:
        found.append("rate_limits")
    for name in (
        "sequence_guard",
        "action_contradiction_gate",
        "run_guard",
        "amplification_budget",
        "effect_guard",
        "data_flow_policy",
    ):
        if getattr(policy, name) is not None:
            found.append(name)
    if policy.reauth_on_untrusted_reinvocation:
        found.append("reauth_on_untrusted_reinvocation")
    return found


def logs_to_stderr(level: int = logging.WARNING) -> None:
    """Send every log line to stderr at ``level`` and above: a door's stdout carries only
    its verdict, which the host parses. (Without structlog the stdlib shim already writes
    to stderr.)"""
    from .._log import structlog

    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.dev.ConsoleRenderer(colors=False),
        ],
        logger_factory=structlog.PrintLoggerFactory(file=sys.stderr),
        wrapper_class=structlog.make_filtering_bound_logger(level),
        cache_logger_on_first_use=False,
    )
    logging.getLogger("agent-airlock").setLevel(level)


def logs_to_file(path: Path, level: int = logging.INFO) -> None:
    """Send every log line, and Python warnings, to ``path``: an in-process hook's stdout
    and stderr are what its host reads (on most hosts stderr is the reason the model sees)."""
    from .._log import structlog

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Owner-only from creation: the log names argument values (a refused path, a tool).
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    handle = os.fdopen(os.open(path, flags, 0o600), "a", encoding="utf-8")
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.dev.ConsoleRenderer(colors=False),
        ],
        logger_factory=structlog.PrintLoggerFactory(file=handle),
        wrapper_class=structlog.make_filtering_bound_logger(level),
        cache_logger_on_first_use=False,
    )
    file_handler = logging.StreamHandler(handle)
    for name in ("agent-airlock", "py.warnings"):
        stdlib = logging.getLogger(name)
        stdlib.handlers = [file_handler]
        stdlib.propagate = False
        stdlib.setLevel(level)
    logging.captureWarnings(True)
