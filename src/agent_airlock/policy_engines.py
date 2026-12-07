"""Cedar, Rego (OPA) and CEL policies over facts Airlock has checked (0.17.0).

An organisation that already writes authorization in Cedar, Rego or CEL can decide tool calls
with it. What makes this more than a pass-through is what the policy is handed: not the
model's raw argument strings, which a policy would have to parse (and could parse
differently from the tool), but **checked facts**, normalised by Airlock first:

- ``paths``: every path argument (``x-airlock-role: path``, or named like one) expanded and
  resolved (``~``, ``..`` and symlinks), so ``/srv/data/../../etc/passwd`` arrives as
  ``/etc/passwd``;
- ``hosts``: the lower-cased host of every http(s) URL argument, so a policy compares hosts,
  not URL strings;
- ``tool``, ``agent_id``, ``session_id``, ``roles`` (argument name to role), and
  ``arguments`` (JSON-safe; anything else as its ``str``).

:class:`ExternalPolicyGuard` runs one evaluator at step 2.78 and refuses unless it allows.
An evaluator that raises, returns something other than an allow, or cannot reach its
engine refuses the call: a policy that cannot decide never allows.

- :class:`CelEvaluator` (``[cel]`` extra, ``cel-python``): an expression over the facts'
  names, true to allow.
- :class:`CedarEvaluator` (``[cedar]`` extra, ``cedarpy``): principal ``Agent::"<agent_id>"``,
  action ``Action::"call"``, resource ``Tool::"<tool>"``, the facts as ``context``.
- :class:`OpaEvaluator` (no extra): POSTs ``{"input": facts}`` to an OPA server's
  ``/v1/data/<path>``; a result of ``true`` or ``{"allow": true}`` allows.
"""

from __future__ import annotations

import json
import os
import re
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from .guards import GuardCall, GuardResult

__all__ = [
    "CedarEvaluator",
    "CelEvaluator",
    "ExternalPolicyGuard",
    "OpaEvaluator",
    "PolicyEvaluator",
    "checked_facts",
]

_PATH_NAME = re.compile(r"(path|file|dir|folder|filename)", re.I)
_URL_NAME = re.compile(r"(url|uri|endpoint|href|link|webhook)", re.I)


def _plain(value: Any, depth: int = 0) -> Any:
    if depth > 32:
        return str(value)
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, Mapping):
        return {str(k): _plain(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [_plain(v, depth + 1) for v in value]
    return str(value)


def checked_facts(call: GuardCall) -> dict[str, Any]:
    """What a policy decides on: the call's tool, caller and arguments, with paths resolved
    and URL hosts parsed (see the module docstring)."""
    arguments = {str(getattr(k, "key", k)): v for k, v in call.arguments.items()}
    roles = {str(k): str(v) for k, v in call.roles.items()}
    paths: list[str] = []
    hosts: list[str] = []
    for name, value in arguments.items():
        if not isinstance(value, str) or not value:
            continue
        role = roles.get(name)
        if role == "path" or (role is None and _PATH_NAME.search(name)):
            paths.append(os.path.realpath(os.path.expanduser(value)))
        if role == "url" or (role is None and _URL_NAME.search(name)):
            parts = urlsplit(value.strip())
            if parts.scheme.lower() in ("http", "https") and parts.hostname:
                hosts.append(parts.hostname.rstrip(".").lower())
    return {
        "tool": call.tool,
        "agent_id": call.agent_id,
        "session_id": call.session_id,
        "roles": roles,
        "arguments": _plain(arguments),
        "paths": paths,
        "hosts": hosts,
    }


class PolicyEvaluator(Protocol):
    """Decides on checked facts: ``(allowed, reason)``; raising refuses the call."""

    def decide(self, facts: Mapping[str, Any]) -> tuple[bool, str]: ...


@dataclass
class CelEvaluator:
    """A CEL expression over the facts' names (``tool``, ``paths``, ...); true allows."""

    expression: str
    _program: Any = field(init=False, repr=False)

    def __post_init__(self) -> None:
        try:
            import celpy
        except ImportError as exc:  # pragma: no cover - exercised without the extra
            raise ImportError("CelEvaluator needs the [cel] extra (cel-python)") from exc
        environment = celpy.Environment()
        self._program = environment.program(environment.compile(self.expression))

    def decide(self, facts: Mapping[str, Any]) -> tuple[bool, str]:
        from celpy.adapter import json_to_cel

        result = self._program.evaluate(json_to_cel(dict(facts)))
        if result is True or (type(result).__name__ == "BoolType" and bool(result)):
            return True, ""
        return False, "the CEL policy did not allow the call"


@dataclass
class CedarEvaluator:
    """Cedar policies; the call is ``Agent`` -> ``Action::"call"`` -> ``Tool`` with the
    facts as context. ``policies`` is policy text; ``policies_file`` reads it from a file."""

    policies: str = ""
    policies_file: str | None = None
    entities: Sequence[Mapping[str, Any]] = ()
    _text: str = field(init=False, repr=False, default="")

    def __post_init__(self) -> None:
        try:
            import cedarpy  # noqa: F401
        except ImportError as exc:  # pragma: no cover - exercised without the extra
            raise ImportError("CedarEvaluator needs the [cedar] extra (cedarpy)") from exc
        if bool(self.policies) == bool(self.policies_file):
            raise ValueError("CedarEvaluator takes policies or policies_file, exactly one")
        self._text = self.policies or Path(self.policies_file or "").read_text(encoding="utf-8")

    def decide(self, facts: Mapping[str, Any]) -> tuple[bool, str]:
        import cedarpy

        context = {k: v for k, v in _cedar_safe(dict(facts)).items() if v is not None}
        request = {
            "principal": f'Agent::"{_cedar_id(facts.get("agent_id") or "anonymous")}"',
            "action": 'Action::"call"',
            "resource": f'Tool::"{_cedar_id(facts["tool"])}"',
            "context": context,
        }
        result = cedarpy.is_authorized(request, self._text, [dict(e) for e in self.entities])
        errors = getattr(result.diagnostics, "errors", None)
        if errors:
            raise ValueError(f"the Cedar policy could not be evaluated: {errors}")
        if result.allowed:
            return True, ""
        return False, "the Cedar policy did not permit the call"


def _cedar_id(text: str) -> str:
    return str(text).replace("\\", "\\\\").replace('"', '\\"')


def _cedar_safe(value: Any) -> Any:
    """Cedar has no floats: a float becomes its string."""
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, Mapping):
        return {k: _cedar_safe(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_cedar_safe(v) for v in value]
    return value


@dataclass(frozen=True)
class OpaEvaluator:
    """An OPA server's decision: POST ``{"input": facts}`` to ``<url>/v1/data/<path>``."""

    url: str
    path: str
    timeout: float = 2.0
    token: str | None = None

    def __post_init__(self) -> None:
        if not self.url.startswith(("http://", "https://")) or not self.path.strip("/"):
            raise ValueError("OpaEvaluator needs an http(s) url and a data path")

    def decide(self, facts: Mapping[str, Any]) -> tuple[bool, str]:
        target = f"{self.url.rstrip('/')}/v1/data/{self.path.strip('/')}"
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        body = json.dumps({"input": dict(facts)}).encode("utf-8")
        request = urllib.request.Request(target, data=body, headers=headers, method="POST")  # noqa: S310
        with urllib.request.urlopen(request, timeout=self.timeout) as response:  # nosec B310 - http(s) checked
            document = json.loads(response.read())
        result = document.get("result") if isinstance(document, Mapping) else None
        if result is True:
            return True, ""
        if isinstance(result, Mapping) and result.get("allow") is True:
            return True, ""
        reason = result.get("reason") if isinstance(result, Mapping) else None
        return False, str(reason) if reason else "the OPA policy did not allow the call"


@dataclass
class ExternalPolicyGuard:
    """Runs a Cedar, Rego (OPA) or CEL policy on the call's checked facts (step 2.78)."""

    evaluator: PolicyEvaluator
    name: str = "external_policy"

    def check_call(self, call: GuardCall) -> GuardResult:
        try:
            allowed, reason = self.evaluator.decide(checked_facts(call))
        except Exception as exc:  # noqa: BLE001 - a policy that cannot decide never allows
            return GuardResult.deny(
                "policy_unevaluable",
                "The organisation's policy could not decide this call, so it is refused.",
                detail=f"{self.name}: {type(exc).__name__}: {str(exc)[:200]}",
                retryable=False,
            )
        if allowed is True:
            return GuardResult.allow()
        return GuardResult.deny(
            "policy_denied",
            "The organisation's policy does not allow this call.",
            detail=f"{self.name}: {reason}",
            retryable=False,
        )
