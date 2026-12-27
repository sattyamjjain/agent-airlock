"""Haystack: every tool call an ``Agent`` makes checked before it runs (0.18.0).

Haystack 3.x runs tools inside its ``Agent`` (``ToolInvoker`` was removed in 3.0) and gives
hooks two points around them: ``before_tool`` runs once the model has asked for tool calls
and before any of them runs, and ``after_tool`` runs once their results are in the
conversation. :class:`AirlockToolHooks` builds one hook for each, so it wraps no tool and
sees every call the agent makes, whatever the tool's type: the hook reads only the call and
the tool's ``parameters`` schema, which every Haystack ``Tool`` carries (``@tool`` functions
and ``ComponentTool`` are exercised by the real-SDK tests).

* ``before_tool``: each pending call (the last message's ``tool_calls``) is decided by
  :class:`~agent_airlock.doors.engine.DecisionEngine` against the tool's own JSON Schema
  (``Tool.parameters``); a tool the hook cannot find, or whose schema it cannot read, is
  refused. A refused call is taken out of the pending message and answered with an error
  tool result carrying the refusal's error and fix hints, in the layout Haystack's own
  ``ConfirmationHook`` uses for a rejection (the call in an assistant message of its own,
  then ``ChatMessage.from_tool(..., error=True)``), so the tool does not run. Arguments the
  gates changed (a masked secret, a resolved path) replace the call's ``arguments``. An
  escalation with no approver is refused: give the policy an ``approver`` to ask a person.
* ``after_tool``: the results of the step's tool calls (the tool messages after the last
  assistant message) are masked as ``@Airlock`` masks a tool's result, under the config's
  ``sanitize_output``: a string result, and each part of a list result (a ``TextContent``'s
  text; an image or file part's other fields, its base64 payload left as it is). A result
  withheld as unmaskable is replaced by the refusal text.

Register the hooks with :meth:`AirlockToolHooks.hooks`, which puts the ``before_tool`` hook
last and the ``after_tool`` hook first among any you already have: Haystack runs each
point's hooks in list order, so those positions are the closest to the tool, and no other
hook can change a call after Airlock admitted it or read a result before Airlock masked it.

What the hooks do not see: Haystack sends a tool's result to the agent's streaming callback
and writes its ``outputs_to_state`` into ``State`` while the tools run, before any
``after_tool`` hook, so neither copy is masked. A tool your code calls with ``Tool.invoke``
outside an ``Agent`` runs no hook.

Sources, read 2026-12-08 against haystack-ai 3.5.0:
https://docs.haystack.deepset.ai/docs/hooks (hook points),
https://docs.haystack.deepset.ai/docs/human-in-the-loop (``ConfirmationHook``),
https://docs.haystack.deepset.ai/docs/migration (``ToolInvoker`` removed in 3.0).

Haystack is imported when the hooks are built, so this module imports without it.
"""

from __future__ import annotations

import dataclasses
import warnings
from collections.abc import Mapping
from typing import Any

from .._log import structlog
from ..config import AirlockConfig
from ..doors.engine import PolicySource
from ..exceptions import AirlockError
from ._engine_hooks import ToolCallGate, message, tool_objects

logger = structlog.get_logger("agent-airlock.integrations.haystack")

__all__ = [
    "SUPPORTED_HAYSTACK_VERSIONS",
    "AirlockToolHooks",
    "HaystackMissingError",
]

SUPPORTED_HAYSTACK_VERSIONS: tuple[str, ...] = ("3.5.0", "3.6.0")
"""haystack-ai versions this adapter has been verified against, by real agent runs
(``tests/integrations/real_sdk/test_haystack.py``). Another version warns once."""

_INSTALL_HINT = (
    'haystack-ai is not installed. Install the extra: pip install "agent-airlock[haystack]"'
)

_VERSION_WARNED = False


class HaystackMissingError(AirlockError):
    """``AirlockToolHooks`` was built without haystack-ai installed."""


def _chat_message() -> Any:
    """Haystack's ``ChatMessage``.

    Raises:
        HaystackMissingError: haystack-ai is not installed.
    """
    try:
        from haystack.dataclasses import ChatMessage
    except ImportError as exc:
        raise HaystackMissingError(_INSTALL_HINT) from exc
    return ChatMessage


def _check_version() -> None:
    global _VERSION_WARNED
    if _VERSION_WARNED:
        return
    from importlib.metadata import PackageNotFoundError, version

    try:
        installed = version("haystack-ai")
    except PackageNotFoundError:
        installed = "unknown"
    if installed not in SUPPORTED_HAYSTACK_VERSIONS:
        _VERSION_WARNED = True
        warnings.warn(
            f"haystack-ai {installed} is outside SUPPORTED_HAYSTACK_VERSIONS "
            f"{SUPPORTED_HAYSTACK_VERSIONS}; the hooks use Haystack's public Agent hooks, "
            "but this version has not been verified",
            UserWarning,
            stacklevel=3,
        )


def _replace(_current: Any, new: Any) -> Any:
    """A ``State`` handler that replaces the value rather than merging it."""
    return new


def _input_schema(tool: Any) -> Mapping[str, Any] | None:
    """A tool's ``parameters`` JSON Schema; None when there is no such tool or it is not a
    mapping, which refuses the call."""
    schema = getattr(tool, "parameters", None) if tool is not None else None
    return schema if isinstance(schema, Mapping) else None


class _NotSerialized:
    """Haystack serialises an ``Agent``'s hooks with it; these hold a live policy, so they
    refuse rather than come back from a file without it."""

    def to_dict(self) -> dict[str, Any]:
        raise AirlockError(
            "Airlock's Haystack hooks hold a live policy and are not serialized: "
            "build the Agent's hooks in code"
        )

    @classmethod
    def from_dict(cls, _data: dict[str, Any]) -> Any:
        raise AirlockError("Airlock's Haystack hooks are not deserialized: build them in code")


class _BeforeToolHook(_NotSerialized):
    """Decides the pending tool calls; Haystack runs only the ones it leaves in place."""

    allowed_hook_points = ("before_tool",)

    def __init__(self, gate: ToolCallGate, chat_message: Any) -> None:
        self._gate = gate
        self._chat_message = chat_message

    def run(self, state: Any) -> None:
        """Decide every call in the last message, rewriting ``messages`` when one is refused
        or its arguments change."""
        history = list(state.data.get("messages") or [])
        if not history or not history[-1].tool_calls:
            return
        pending = history[-1]
        tools = {getattr(tool, "name", None): tool for tool in state.data.get("tools") or []}
        admitted: list[Any] = []
        refused: list[Any] = []
        changed = False
        for call in pending.tool_calls:
            verdict = self._gate.check(
                str(call.tool_name),
                _input_schema(tools.get(call.tool_name)),
                call.arguments,
                tool_call_id=call.id if isinstance(call.id, str) else None,
                tags_from=tool_objects(tools.get(call.tool_name), "function"),
            )
            if verdict.decision != "allow":
                # No deferral is configured, so "ask" cannot come back; refused all the same.
                logger.info("haystack_call_refused", tool=call.tool_name, decision=verdict.decision)
                refused.append(self._assistant(pending, [call]))
                refused.append(self._chat_message.from_tool(message(verdict), call, error=True))
                continue
            if verdict.updated_arguments is not None:
                call = dataclasses.replace(call, arguments=dict(verdict.updated_arguments))
                changed = True
            admitted.append(call)
        if not refused and not changed:
            return
        rewritten = refused + ([self._assistant(pending, admitted)] if admitted else [])
        state.set("messages", history[:-1] + rewritten, handler_override=_replace)

    def _assistant(self, pending: Any, calls: list[Any]) -> Any:
        """``pending`` with only ``calls``, as Haystack's ``ConfirmationHook`` rebuilds it."""
        return self._chat_message.from_assistant(
            text=pending.text,
            meta=pending.meta,
            name=pending.name,
            tool_calls=calls,
            reasoning=pending.reasoning,
        )


class _AfterToolHook(_NotSerialized):
    """Masks the results of the step's tool calls."""

    allowed_hook_points = ("after_tool",)

    def __init__(self, gate: ToolCallGate, chat_message: Any) -> None:
        self._gate = gate
        self._chat_message = chat_message

    def run(self, state: Any) -> None:
        """Mask each tool message after the last assistant message, keeping its shape."""
        if not self._gate.config.sanitize_output:
            return
        history = list(state.data.get("messages") or [])
        start = len(history)
        while start > 0 and history[start - 1].role == "tool":
            start -= 1
        changed = False
        for index in range(start, len(history)):
            masked = self._masked_message(history[index])
            if masked is not history[index]:
                history[index] = masked
                changed = True
        if changed:
            state.set("messages", history, handler_override=_replace)

    def _masked_message(self, tool_message: Any) -> Any:
        """One tool message masked; the message itself when nothing in it changed.

        The agent writes one result per tool message. A message holding none carries
        nothing to mask; one holding several cannot be rebuilt result by result, so its
        results are withheld (0.18.0 review: until then it passed on unmasked).
        """
        results = tool_message.tool_call_results
        if not results:
            return tool_message
        if len(results) != 1:
            logger.warning("haystack_results_withheld", results=len(results))
            return self._chat_message.from_tool(
                "AIRLOCK_BLOCK: the tool results were withheld: Airlock reads one result per "
                "tool message and could not mask this one.",
                results[0].origin,
                error=True,
            )
        result = results[0]
        tool = str(result.origin.tool_name)
        original: Any = result.result
        if isinstance(original, list | tuple):
            original = list(original)
            masked, refusal = self._masked_parts(original, tool)
        else:
            # A string, or a shape the agent does not write: masked as @Airlock masks it.
            masked, refusal = self._gate.sanitized(original, tool)
        if refusal is not None:
            return self._chat_message.from_tool(refusal, result.origin, error=True)
        if masked == original:
            return tool_message
        return self._chat_message.from_tool(
            masked, result.origin, error=result.error, meta=tool_message.meta
        )

    def _masked_parts(self, parts: list[Any], tool: str) -> tuple[Any, str | None]:
        """Each part masked: a text part's ``text``; any other dataclass part (an image, a
        file) field by field, its base64 payload left as it is, since masking inside it would
        corrupt the bytes."""
        masked_parts: list[Any] = []
        for part in parts:
            if not dataclasses.is_dataclass(part) or isinstance(part, type):
                masked, refusal = self._gate.sanitized(part, tool)
            else:
                masked, refusal = self._masked_fields(part, tool)
            if refusal is not None:
                return None, refusal
            masked_parts.append(masked)
        return masked_parts, None

    def _masked_fields(self, part: Any, tool: str) -> tuple[Any, str | None]:
        changes: dict[str, Any] = {}
        for field in dataclasses.fields(part):
            if field.name.startswith("base64") or not field.init:
                continue
            value = getattr(part, field.name)
            masked, refusal = self._gate.sanitized(value, tool)
            if refusal is not None:
                return None, refusal
            if masked is not value and masked != value:
                changes[field.name] = masked
        return (dataclasses.replace(part, **changes) if changes else part), None


class AirlockToolHooks:
    """A ``before_tool`` and an ``after_tool`` hook for a Haystack ``Agent`` (module
    docstring).

    Args:
        policy: A ``SecurityPolicy``, or a resolver such as ``PolicyFile``.
        config: The ``AirlockConfig`` the gates and the output masking run under; its
            audit log goes where it says, as under ``@Airlock``.
        agent_id: The caller's identity; left out, the ``AirlockContext`` around the run
            names it.
        agent_roles: The caller's roles, for a policy's role rules.
        strict_contracts: Refuse a tool whose schema uses a keyword Airlock cannot
            enforce (the default), rather than drop the keyword.

    Attributes:
        before_tool: The hook to register under ``"before_tool"``.
        after_tool: The hook to register under ``"after_tool"``.

    Raises:
        HaystackMissingError: haystack-ai is not installed.
    """

    def __init__(
        self,
        policy: PolicySource,
        *,
        config: AirlockConfig | None = None,
        agent_id: str | None = None,
        agent_roles: tuple[str, ...] = (),
        strict_contracts: bool = True,
    ) -> None:
        chat_message = _chat_message()
        _check_version()
        gate = ToolCallGate(
            policy,
            host="haystack",
            config=config,
            agent_id=agent_id,
            agent_roles=agent_roles,
            strict_contracts=strict_contracts,
        )
        self.before_tool = _BeforeToolHook(gate, chat_message)
        self.after_tool = _AfterToolHook(gate, chat_message)

    def hooks(self, existing: Mapping[str, list[Any]] | None = None) -> dict[str, list[Any]]:
        """The ``hooks=`` mapping for ``Agent``: ``existing`` with Airlock's hooks added, the
        ``before_tool`` one last and the ``after_tool`` one first, the positions closest to
        the tool.

        Args:
            existing: Hooks you already register, by hook point; not changed.
        """
        merged = {point: list(hooks) for point, hooks in (existing or {}).items()}
        merged["before_tool"] = [*merged.get("before_tool", []), self.before_tool]
        merged["after_tool"] = [self.after_tool, *merged.get("after_tool", [])]
        return merged
