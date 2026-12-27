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

The identity is ``airlock_agent_id`` (default ``litellm``); the user and team LiteLLM
authenticated go into the call's metadata. Each caller is a tenant of its own
(``check(tenant=)``): its runs, their bounds, the per-run limits and the effect records are
its own, so no caller's traffic refuses or replays another's, while the policy still sees
``airlock_agent_id``. Since 1.3.11 the tenant, and the user and team in the metadata, are
read from the hook's ``UserAPIKeyAuth`` only, never from the call's data, which on LiteLLM's
virtual ``mcp_tool_call`` REST route is the client's own request body. The tenant follows the
authenticated user, so a credential that rotates (an OAuth2 access token, a CLI session)
keeps its runs: the user, else a key LiteLLM issued (a virtual key), else the team, else a
JWT's issuer and subject, else a bearer LiteLLM verified (:func:`_tenant`), each kept as a
tagged digest, so no part of a key is kept or logged. A caller hook that is not LiteLLM's
``UserAPIKeyAuth`` is refused. A call whose request names a session (the
``x-litellm-session-id`` header, else MCP's ``mcp-session-id``, read from the request's
headers LiteLLM passes on) belongs to that session's run under its tenant: the run carries
from call to call and a refusal halts it as other doors halt theirs. A call naming no
session, or naming no tenant (whatever session its headers name, since 1.3.11), is decided
in a run of its own, so per-run limits count per tenant; its refusals are recorded, and halt
nothing. A call naming no tenant is judged as the first call of a new run that is never
stored (``check(keep_run=False)``): nothing a run counts (budgets, loops, a learned sequence
baseline) accumulates across such calls, while rate limits still count every one. Without
LiteLLM installed the module imports, and the class refuses to be built
(``pip install 'litellm[proxy]'``).

Checked against LiteLLM 1.112.2 (``litellm/proxy/utils.py`` ``_convert_mcp_to_llm_format``,
``convert_mcp_hook_response_to_kwargs``; ``guardrail_registry.initialize_custom_guardrail``);
the caller's reading against LiteLLM 1.114.2 (``proxy/auth/host/identity.py`` ``project``,
``proxy/auth/auth_checks.py``, ``proxy/auth/oauth2_check.py``, ``proxy/auth/jwt.py``).
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import sys
from collections.abc import Mapping
from typing import Any

from .._base_dir import reading_under
from .._held_arguments import ARGUMENTS_CHANGED, HeldArguments, set_apart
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


def _call_metadata(data: Mapping[str, Any], caller: Any = None) -> dict[str, Any]:
    """The metadata a call is checked with, and the guardrail's own refusals halted under:
    the user and team LiteLLM authenticated, read from the hook's caller (1.3.11, never the
    call's data), and the MCP server."""
    metadata = {
        "litellm_user_id": _text(caller, "user_id"),
        "litellm_team_id": _text(caller, "team_id"),
        "mcp_server": data.get("mcp_server_name"),
    }
    return {name: value for name, value in metadata.items() if value}


def _litellm_caller(user_api_key_dict: Any) -> Any:
    """The hook's caller, which LiteLLM passes as its ``UserAPIKeyAuth`` (1.3.11).

    Raises:
        ValueError: It is not a ``UserAPIKeyAuth``, or LiteLLM's class cannot be imported:
            refused, never read as a caller naming no one.
    """
    try:
        auth_class = importlib.import_module("litellm.proxy._types").UserAPIKeyAuth
    except (ImportError, AttributeError) as exc:
        raise ValueError("LiteLLM's UserAPIKeyAuth cannot be imported") from exc
    if not isinstance(user_api_key_dict, auth_class):
        raise ValueError("the caller LiteLLM passed is not a UserAPIKeyAuth")
    return user_api_key_dict


def _text(caller: Any, field: str) -> str | None:
    """A text field of the caller, None when unset or empty.

    Raises:
        ValueError: The field holds something other than text.
    """
    value = getattr(caller, field, None)
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ValueError(f"the caller's {field} is not text")
    return value


def _flag(caller: Any, field: str) -> bool:
    """A flag of the caller, False when unset.

    Raises:
        ValueError: The field holds something other than a bool.
    """
    value = getattr(caller, field, False)
    if not isinstance(value, bool):
        raise ValueError(f"the caller's {field} is not a flag")
    return value


def _digest(kind: str, value: str) -> str:
    """128 bits of the SHA-256 of ``value`` under a tag for its ``kind`` (1.3.11): a tenant
    holds no text of the key or name it stands for, and one text under two kinds, or a key
    beside its own hash, names two tenants."""
    tag = f"agent-airlock/litellm-{kind}\0".encode()
    return hashlib.sha256(tag + value.encode("utf-8", "surrogatepass")).hexdigest()[:32]


def _jwt_subject(caller: Any) -> str | None:
    """A JWT caller's issuer and subject from the claims LiteLLM verified (``jwt_claims``),
    which a re-issued JWT keeps; None unless both are text.

    Raises:
        ValueError: ``jwt_claims`` is set and is not an object.
    """
    claims = getattr(caller, "jwt_claims", None)
    if claims is None:
        return None
    if not isinstance(claims, Mapping):
        raise ValueError("the caller's jwt_claims is not an object")
    issuer, subject = claims.get("iss"), claims.get("sub")
    if not (isinstance(issuer, str) and issuer and isinstance(subject, str) and subject):
        return None
    return json.dumps([issuer, subject])


def _bearer_verified(caller: Any) -> bool:
    """Whether LiteLLM checked the bearer the caller presented (1.3.11), as LiteLLM itself
    tells (``MCPServerManager``'s ``admission_ran``): its custom auth admitted the caller, or
    the proxy runs with authentication on (``is_no_auth_dev_mode`` false: a master key, JWT
    or OAuth2 set). In no-auth mode LiteLLM admits any bearer, so the caller picks it. False
    whenever that cannot be read."""
    if _flag(caller, "authenticated_by_custom_auth"):
        return True
    proxy_server = sys.modules.get("litellm.proxy.proxy_server")
    if proxy_server is None:
        return False
    try:
        from litellm.proxy.auth.user_api_key_auth import is_no_auth_dev_mode
    except ImportError:
        return False
    settings = getattr(proxy_server, "general_settings", None)
    master_key = getattr(proxy_server, "master_key", None)
    if not isinstance(settings, Mapping) or not (master_key is None or isinstance(master_key, str)):
        return False
    try:
        return is_no_auth_dev_mode(master_key, settings) is False
    except Exception:  # noqa: BLE001 - unread is unverified
        return False


def _unsigned(caller: Any) -> bool:
    """Whether the caller is LiteLLM's ``MCPUnsignedCaller``, an MCP request admitted
    without a LiteLLM sign-in (LiteLLM 1.114.2; an older LiteLLM has no such class), or a
    subclass of it: the class is looked up beside each class the caller's type derives from,
    ``UserAPIKeyAuth`` among them, so a subclass defined elsewhere is read too."""
    for cls in type(caller).__mro__:
        unsigned = getattr(sys.modules.get(cls.__module__), "MCPUnsignedCaller", None)
        if isinstance(unsigned, type) and isinstance(caller, unsigned):
            return True
    return False


def _tenant(caller: Any) -> str | None:
    """The tenant a call is kept under, read from the hook's caller only (1.3.11), or None
    for a caller naming no one. The first of:

    - ``litellm-user``: ``user_id``, the user LiteLLM authenticated (a key's owner, a JWT's
      or an OAuth2 user, a CLI or UI session's, a user the MCP gateway admits, the proxy
      admin for the master key), so a rotating credential keeps its user's runs;
    - ``litellm-key``: a key LiteLLM issued, which does not rotate: ``via_virtual_key`` set
      (LiteLLM's virtual-key and master-key paths set it after building the object, and its
      validator drops it from any input) and ``is_session_token`` not set, as LiteLLM tells a
      virtual key (``auth_checks.py``); its ``api_key`` (the key's hash), else ``token``;
    - ``litellm-team``: ``team_id``;
    - ``litellm-jwt``: a JWT's issuer and subject (:func:`_jwt_subject`);
    - ``litellm-bearer``: the ``api_key``, else ``token``, of a caller LiteLLM verified but
      did not issue (an OAuth2 token LiteLLM introspected, a custom auth's), not a session
      token (:func:`_bearer_verified`).

    Each is a tagged digest (:func:`_digest`). Never the call's data, never ``end_user_id``,
    which the request body names, and never anything of an ``MCPUnsignedCaller``.

    Raises:
        ValueError: A field read holds something other than its type.
    """
    if caller is None:
        return None
    # every field is read, so one of another type refuses whichever names the tenant
    user, team = _text(caller, "user_id"), _text(caller, "team_id")
    api_key, token = _text(caller, "api_key"), _text(caller, "token")
    issued, session_token = _flag(caller, "via_virtual_key"), _flag(caller, "is_session_token")
    _flag(caller, "authenticated_by_custom_auth")
    subject = _jwt_subject(caller)
    bearer = api_key or token
    if _unsigned(caller):
        return None
    if user is not None:
        return f"litellm-user:{_digest('user', user)}"
    if bearer is not None and issued and not session_token:
        return f"litellm-key:{_digest('key', bearer)}"
    if team is not None:
        return f"litellm-team:{_digest('team', team)}"
    if subject is not None:
        return f"litellm-jwt:{_digest('jwt', subject)}"
    if bearer is not None and not session_token and _bearer_verified(caller):
        return f"litellm-bearer:{_digest('bearer', bearer)}"
    return None


def _key_session(data: Mapping[str, Any], caller: Any = None) -> tuple[str | None, str | None]:
    """The tenant a call is kept under (:func:`_tenant`) and the session its request names,
    either None: each tenant's runs, bounds, guard keys and effect records are its own, and a
    call naming no session is decided in a run of its own. A call that names no tenant names
    no session whatever its headers say (1.3.11): with no tenant to keep it under, its
    session would name a run every such caller naming it shares.

    Raises:
        ValueError: The caller cannot be read (:func:`_tenant`).
    """
    tenant = _tenant(caller)
    if tenant is None:
        return None, None
    return tenant, _client_session(data)


def _hooks(event_hook: Any) -> set[str]:
    hooks = event_hook if isinstance(event_hook, list | tuple | set) else [event_hook]
    return {str(getattr(hook, "value", hook)) for hook in hooks if hook is not None}


#: Where a request holds the arguments a server would receive.
_ARGUMENTS = ("modified_arguments", "mcp_arguments")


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
        caller: Any = None
        try:
            caller = _litellm_caller(user_api_key_dict)
            sent = {key: data.get(key) for key in _ARGUMENTS}
            held = HeldArguments(sent, walked=True)
            verdict = await asyncio.to_thread(self._verdict, {**data, **set_apart(sent)}, caller)
        except Exception as exc:  # noqa: BLE001 - a check that cannot finish refuses
            logger.error(
                "litellm_guardrail_failed", tool=name, error_type=type(exc).__name__, error=str(exc)
            )
            text = f"AIRLOCK_BLOCK: Airlock could not check this call ({exc})"
            self._audit(name, text, "litellm_check_failed", data, caller)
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
            if held.changed({key: data.get(key) for key in _ARGUMENTS}):  # (1.3.14)
                text = f"AIRLOCK_BLOCK: the arguments of '{name}' changed while they were checked"
                self._audit(name, text, ARGUMENTS_CHANGED, data, caller)
                raise _refuse(self.guardrail_name, text)
            return data
        if not updated:  # LiteLLM ignores an empty modified_arguments and would send the original
            text = (
                f"AIRLOCK_BLOCK: every argument of '{name}' would be stripped, so the call is "
                "refused"
            )
            self._audit(name, text, _ALL_STRIPPED, data, caller)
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
        if rule_id == ARGUMENTS_CHANGED:
            return  # another guardrail's change says nothing of the run (1.3.14)
        try:
            tenant, session = _key_session(data, user_api_key_dict)
            metadata = _call_metadata(data, user_api_key_dict)
        except ValueError:
            return  # a caller Airlock cannot read names no run to halt
        if session is None:
            return  # a call naming no session is decided in a run of its own: nothing to halt
        # A call every argument of which the checks would strip is decided, not undecided:
        # halted as arguments the schema refuses, so only irreversible_tools halts on it.
        halts_as = "validation_error" if rule_id == _ALL_STRIPPED else refused.block_reason
        self.airlock_engine.halt_on_refusal(
            name, halts_as, session_id=session, tenant=tenant, metadata=metadata
        )

    def _verdict(self, data: Mapping[str, Any], user_api_key_dict: Any = None) -> Any:
        """The engine's verdict on one ``tools/call``, kept under the caller
        ``user_api_key_dict`` (the hook's, 1.3.11) names (:func:`_tenant`); no caller names
        no one."""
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
        context: dict[str, Any] = {"metadata": _call_metadata(data, user_api_key_dict)}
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
