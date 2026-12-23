"""Airlock as a LiteLLM proxy guardrail on MCP tool calls (0.16.0).

LiteLLM's MCP gateway runs a ``pre_mcp_call`` guardrail before it forwards a ``tools/call``.
A custom guardrail class gets the whole call: ``mcp_tool_name``, ``mcp_arguments`` (the
arguments as sent) and ``mcp_input_schema`` (the schema the server listed), which is what
the decision needs. LiteLLM's Generic Guardrail API is not used: it sends only the
arguments' string values, without their keys, numbers or booleans. Configure it in the
proxy's ``config.yaml``::

    guardrails:
      - guardrail_name: airlock
        litellm_params:
          guardrail: agent_airlock.integrations.litellm_guardrail.AirlockGuardrail
          mode: pre_mcp_call
          default_on: true
          airlock_policy_file: /etc/airlock/policy.toml

The call is decided in the proxy's process by
:class:`~agent_airlock.doors.engine.DecisionEngine` under the policy file (reloaded when it
changes). A refusal raises LiteLLM's ``GuardrailRaisedException``, which the MCP client
reads as an ``isError`` result; arguments the checks changed (a stripped ghost argument, a
masked secret) are what the server receives (``modified_arguments``). LiteLLM applies
``modified_arguments`` only when it is not empty, so a call the checks would strip every
argument from is refused. An escalation is refused: no person can be asked. Anything that
goes wrong inside the check refuses the call.

The identity is ``airlock_agent_id`` (default ``litellm``); the LiteLLM key's user and team
ids, which LiteLLM authenticated, go into the call's metadata. Each virtual key is a
tenant of its own (``check(tenant=)``, ``litellm-key:<hash>``): its runs, their bounds,
the per-run limits and the effect records are its own, so no key's traffic refuses or
replays another's, while the policy still sees ``airlock_agent_id``. Since 1.3.11 the
tenant is read from the hook's ``UserAPIKeyAuth`` when the call's data names no key hash:
the key, else the user (a JWT caller, a user LiteLLM's MCP gateway admits), else the team,
each kept as a tagged digest (``litellm-key:``, ``litellm-user:``, ``litellm-team:``), so
no part of a key is kept or logged. A call whose request
names a session (the ``x-litellm-session-id`` header, else MCP's ``mcp-session-id``, read
from the request's headers LiteLLM passes on) belongs to that session's run under its
tenant: the run carries from call to call and a refusal halts it as other doors halt theirs.
A call naming no session, or naming no tenant (whatever session its headers name, since
1.3.11), is decided in a run of its own, so per-run limits count per tenant; its refusals
are recorded, and halt nothing. Without LiteLLM installed the module imports, and the
class refuses to be built (``pip install 'litellm[proxy]'``).

Checked against LiteLLM 1.112.2 (``litellm/proxy/utils.py`` ``_convert_mcp_to_llm_format``,
``convert_mcp_hook_response_to_kwargs``; ``guardrail_registry.initialize_custom_guardrail``).
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Mapping
from typing import Any

from .._base_dir import reading_under
from .._log import structlog
from ..exceptions import AirlockError

logger = structlog.get_logger("agent-airlock.integrations.litellm_guardrail")

__all__ = ["AirlockGuardrail", "GuardrailConfigError"]

_CALL_MCP_TOOL = "call_mcp_tool"
_ALL_STRIPPED = "litellm_all_arguments_stripped"

try:  # LiteLLM loads this class by name, so it must subclass LiteLLM's own base.
    from litellm.integrations.custom_guardrail import CustomGuardrail as _Base
except ImportError:  # the module still imports bare; building the class says what to install

    class _Base:  # type: ignore[no-redef]
        def __init__(self, **_: Any) -> None:
            raise ImportError(
                "AirlockGuardrail runs inside the LiteLLM proxy: pip install 'litellm[proxy]'"
            )


class GuardrailConfigError(AirlockError):
    """The guardrail's configuration would let calls through unchecked. Not a ``ValueError``
    or ``TypeError``: LiteLLM catches those from a guardrail's constructor and starts the
    proxy without the guardrail."""


def _refuse(guardrail_name: str | None, text: str, *, judged: bool = True) -> Exception:
    """LiteLLM's refusal. ``judged`` is False when Airlock could not check the call, so
    LiteLLM counts an error, not a content block."""
    from litellm.exceptions import GuardrailRaisedException

    error: Exception = GuardrailRaisedException(
        guardrail_name=guardrail_name,
        message=text,
        should_wrap_with_default_message=False,
        blocked_content=judged,
    )
    return error


#: The request headers that name a session, the first one present wins: LiteLLM's own,
#: then the MCP session LiteLLM keeps for the key that opened it.
_SESSION_HEADERS = ("x-litellm-session-id", "mcp-session-id")
#: A session id longer than this is named by its SHA-256, so the run's name stays within
#: ``airlock.check/v1``'s 256 characters with the key's prefix.
_MAX_SESSION = 160


def _client_session(data: Mapping[str, Any]) -> str | None:
    """The session the request names in its headers (``metadata.headers``), else None."""
    metadata = data.get("metadata")
    headers = metadata.get("headers") if isinstance(metadata, Mapping) else None
    if not isinstance(headers, Mapping):
        return None
    named = {name.lower(): value for name, value in headers.items() if isinstance(name, str)}
    for name in _SESSION_HEADERS:
        value = named.get(name)
        if isinstance(value, str) and value.strip():
            if len(value) <= _MAX_SESSION:
                return value
            return "sha256:" + hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()
    return None


def _call_metadata(data: Mapping[str, Any]) -> dict[str, Any]:
    """The metadata a call is checked with, and the guardrail's own refusals halted under:
    the key's user and team ids LiteLLM authenticated, and the MCP server."""
    metadata = {
        "litellm_user_id": data.get("user_api_key_user_id"),
        "litellm_team_id": data.get("user_api_key_team_id"),
        "mcp_server": data.get("mcp_server_name"),
    }
    return {name: value for name, value in metadata.items() if value}


#: (1.3.11) What the hook's ``UserAPIKeyAuth`` names a caller by, in the order read, and the
#: kind of tenant each names: the virtual key (``api_key``, else ``token``, which LiteLLM sets
#: from it), else the user (a JWT caller, a user the MCP gateway admits), else the team. Only
#: what LiteLLM authenticated is read: never the call's data, never ``end_user_id``, which
#: the request body names.
_HOOK_IDENTITIES = (("api_key", "key"), ("token", "key"), ("user_id", "user"), ("team_id", "team"))


def _digest(kind: str, value: str) -> str:
    """128 bits of the SHA-256 of ``value`` under a tag for its ``kind`` (1.3.11): a tenant
    holds no text of the key or name it stands for, and one text under two kinds, or a key
    beside its own hash, names two tenants."""
    tag = f"agent-airlock/litellm-{kind}\0".encode()
    return hashlib.sha256(tag + value.encode("utf-8", "surrogatepass")).hexdigest()[:32]


def _tenant(data: Mapping[str, Any], user_api_key_dict: Any = None) -> str | None:
    """The tenant a call is kept under, or None for a call that names no one: the key's hash
    LiteLLM put in the call's data (``user_api_key_hash``), as 1.3.10 read it
    (``litellm-key:<32 characters>``), else (1.3.11) the first identity the hook's
    ``user_api_key_dict`` carries (:data:`_HOOK_IDENTITIES`), as
    ``litellm-<kind>:<digest>`` (:func:`_digest`). LiteLLM's MCP ``tools/call`` path leaves
    ``user_api_key_hash`` empty and passes the caller on the hook."""
    key_hash = data.get("user_api_key_hash")
    if isinstance(key_hash, str) and key_hash:
        return f"litellm-key:{key_hash[:32]}"
    for attribute, kind in _HOOK_IDENTITIES:
        value = getattr(user_api_key_dict, attribute, None)
        if isinstance(value, str) and value:
            return f"litellm-{kind}:{_digest(kind, value)}"
    return None


def _key_session(
    data: Mapping[str, Any], user_api_key_dict: Any = None
) -> tuple[str | None, str | None]:
    """The tenant a call is kept under (:func:`_tenant`) and the session its request names,
    either None: each tenant's runs, bounds, guard keys and effect records are its own, and a
    call naming no session is decided in a run of its own. A call that names no tenant names
    no session whatever its headers say (1.3.11): with no tenant to keep it under, its
    session would name a run every such caller naming it shares."""
    tenant = _tenant(data, user_api_key_dict)
    if tenant is None:
        return None, None
    return tenant, _client_session(data)


def _hooks(event_hook: Any) -> set[str]:
    hooks = event_hook if isinstance(event_hook, list | tuple | set) else [event_hook]
    return {str(getattr(hook, "value", hook)) for hook in hooks if hook is not None}


class AirlockGuardrail(_Base):  # type: ignore[misc]
    """A LiteLLM ``CustomGuardrail`` that decides each MCP ``tools/call`` with Airlock.

    Args:
        airlock_policy_file: The policy file (TOML or JSON); required.
        airlock_agent_id: The identity the policy sees (default ``litellm``).
        airlock_on_reload_error: ``"keep"`` (the last good policy) or ``"deny"`` (refuse
            every call) when an edited policy file does not load.
        **kwargs: LiteLLM's own guardrail parameters, passed on.

    Raises:
        ImportError: LiteLLM is not installed.
        GuardrailConfigError: No policy file, an unknown ``airlock_*`` parameter, a mode
            other than ``pre_mcp_call``, or ``run_in_parallel`` / ``scan_raw_request``,
            under which LiteLLM drops the guardrail's changed arguments.
        PolicyFileError: The policy file does not load.
        DoorPolicyError: The policy sets what every door refuses (``data_flow_policy``).
            One that sets ``capability_policy``, which no door applies either, starts with
            a warning on Airlock's logger.
    """

    def __init__(
        self,
        *,
        airlock_policy_file: str | None = None,
        airlock_agent_id: str = "litellm",
        airlock_on_reload_error: str = "keep",
        **kwargs: Any,
    ) -> None:
        unknown = sorted(key for key in kwargs if key.startswith("airlock_"))
        if unknown:
            raise GuardrailConfigError(f"AirlockGuardrail has no parameter {', '.join(unknown)}")
        super().__init__(**kwargs)
        if not airlock_policy_file:
            raise GuardrailConfigError(
                "AirlockGuardrail needs airlock_policy_file in litellm_params"
            )
        if "pre_mcp_call" not in _hooks(getattr(self, "event_hook", None)):
            raise GuardrailConfigError(
                "AirlockGuardrail decides MCP tool calls: set mode: pre_mcp_call"
            )
        for setting in ("run_in_parallel", "scan_raw_request"):
            if getattr(self, setting, False):
                raise GuardrailConfigError(
                    f"AirlockGuardrail cannot run with {setting}: LiteLLM drops its changed "
                    "arguments there"
                )
        if airlock_on_reload_error not in ("keep", "deny"):
            raise GuardrailConfigError("airlock_on_reload_error must be keep or deny")
        if getattr(self, "default_on", False) is not True:
            logger.warning(
                "litellm_guardrail_not_default_on",
                guardrail=self.guardrail_name,
                note="Airlock runs only on requests that name it; set default_on: true",
            )
        from ..doors.engine import DecisionEngine
        from ..policy_file import PolicyFile

        self.airlock_engine = DecisionEngine(
            PolicyFile(airlock_policy_file, on_reload_error=airlock_on_reload_error),  # type: ignore[arg-type]
            agent_id=airlock_agent_id,
            defer_to_host=False,
        )

    async def async_pre_call_hook(
        self,
        user_api_key_dict: Any,
        cache: Any,
        data: dict[str, Any],
        call_type: str,
    ) -> dict[str, Any] | None:
        """Decide an MCP ``tools/call``; every other call passes untouched. What is checked
        is what the server would receive: an earlier guardrail's ``modified_arguments``,
        else the call's own arguments.

        Raises:
            GuardrailRaisedException: The call is refused.
        """
        if call_type != _CALL_MCP_TOOL:
            return data
        name = data.get("mcp_tool_name")
        try:
            verdict = await asyncio.to_thread(self._verdict, data, user_api_key_dict)
        except Exception as exc:  # noqa: BLE001 - a check that cannot finish refuses
            logger.error(
                "litellm_guardrail_failed", tool=name, error_type=type(exc).__name__, error=str(exc)
            )
            text = f"AIRLOCK_BLOCK: Airlock could not check this call ({exc})"
            self._audit(name, text, "litellm_check_failed", data, user_api_key_dict)
            raise _refuse(self.guardrail_name, text, judged=False) from exc
        if verdict.decision != "allow":
            from ..self_heal import refusal_text

            reason = verdict.reason or "AIRLOCK_BLOCK: the call was refused"
            try:
                text = refusal_text({"error": reason, "fix_hints": verdict.fix_hints})
            except Exception:  # noqa: BLE001 - the refusal stands with its reason alone
                text = reason
            raise _refuse(self.guardrail_name, text)
        updated = verdict.updated_arguments
        if updated is None:
            return data
        if not updated:  # LiteLLM ignores an empty modified_arguments and would send the original
            text = (
                f"AIRLOCK_BLOCK: every argument of '{name}' would be stripped, so the call is "
                "refused"
            )
            self._audit(name, text, _ALL_STRIPPED, data, user_api_key_dict)
            raise _refuse(self.guardrail_name, text)
        return {**data, "modified_arguments": dict(updated)}

    def _audit(
        self,
        tool: Any,
        text: str,
        rule_id: str,
        data: Mapping[str, Any],
        user_api_key_dict: Any = None,
    ) -> None:
        """Audit a refusal the guardrail made itself, and halt the session's run under its
        key when the policy's ``RunGuard`` says so, as the engine does for its own."""
        from ..doors.schema import Verdict

        name = tool if isinstance(tool, str) and tool else "<tool>"
        refused = Verdict(
            request_id="litellm",
            decision="deny",
            reason=text,
            block_reason="policy_indeterminate",
            rule_id=rule_id,
            policy_layer="contract",
            retryable=False,
            input_digest="-",
        )
        self.airlock_engine.audit_refusal(name, refused)
        tenant, session = _key_session(data, user_api_key_dict)
        if session is None:
            return  # a call naming no session is decided in a run of its own: nothing to halt
        # A call every argument of which the checks would strip is decided, not undecided:
        # halted as arguments the schema refuses, so only irreversible_tools halts on it.
        halts_as = "validation_error" if rule_id == _ALL_STRIPPED else refused.block_reason
        self.airlock_engine.halt_on_refusal(
            name, halts_as, session_id=session, tenant=tenant, metadata=_call_metadata(data)
        )

    def _verdict(self, data: Mapping[str, Any], user_api_key_dict: Any = None) -> Any:
        """The engine's verdict on one ``tools/call``, kept under the caller
        ``user_api_key_dict`` (the hook's, 1.3.11) names when the data names no key hash
        (:func:`_tenant`)."""
        name = data.get("mcp_tool_name")
        modified = data.get("modified_arguments")
        arguments = modified if modified else data.get("mcp_arguments")
        schema = data.get("mcp_input_schema")
        if not isinstance(name, str) or not name or len(name) > 256:
            raise ValueError("the call names no tool, or one over 256 characters")
        if not isinstance(arguments, Mapping):
            raise ValueError("the arguments are not an object")
        if not isinstance(schema, Mapping):
            raise ValueError("LiteLLM passed no input schema for the tool")
        context: dict[str, Any] = {"metadata": _call_metadata(data)}
        tenant, session = _key_session(data, user_api_key_dict)
        if session is not None:
            context["session_id"] = session
        # (1.3.10) the proxy names no directory its MCP servers open relative paths in, so
        # a relative path is refused, never read from the directory the proxy runs in
        with reading_under(""):
            return self.airlock_engine.check(
                {
                    "schema": "airlock.check/v1",
                    "host": "litellm",
                    "tool": {"name": name, "input_schema": dict(schema)},
                    "arguments": dict(arguments),
                    "context": context,
                },
                session_names_identity=session is None,
                tenant=tenant,
                # (1.3.11) a call that names no one has no tenant to keep state under
                keep_run=tenant is not None,
            )
