"""Airlock as an IBM ContextForge external plugin on ``tool_pre_invoke`` (0.16.0).

ContextForge (``IBM/mcp-context-forge``) runs its plugins through the ``cpex`` framework.
An external plugin is an MCP server that the gateway starts and calls: ``get_plugin_config``
once, then ``invoke_hook`` before each tool call it forwards. ``airlock contextforge-plugin``
is that server over stdio, the transport where nothing but the gateway can reach it.
In ContextForge's ``plugins/config.yaml``::

    plugins:
      - name: "AirlockPolicy"
        kind: "external"
        hooks: ["tool_pre_invoke"]
        mode: "sequential"   # the only mode that can both block and change a call
        on_error: "fail"     # an error refuses the call
        mcp:
          proto: STDIO        # uppercase, as cpex's enum spells it
          cmd: ["airlock", "contextforge-plugin", "--policy", "/etc/airlock/policy.toml"]

and ``PLUGINS_ENABLED=true``; set ``PLUGINS_FAIL_ON_PLUGIN_ERROR=true`` too, or a plugin
that fails to start is skipped and the gateway runs without it.

``invoke_hook`` gets ``payload`` ``{name, args, headers}`` and, in
``context.global_context.metadata.tool``, ContextForge's tool record with its
``input_schema`` and ``original_name``. The call is decided by
:class:`~agent_airlock.doors.engine.DecisionEngine` against that schema (a tool with none is
pinned to the shape of its first call made as a user that the checks admit, 1.3.11). An
allow is ``continue_processing: true``; changed arguments are a ``modified_payload``
(``args`` replaced whole); a refusal is ``continue_processing: false`` with a ``violation`` whose ``reason`` is the refusal and whose
``description`` carries the fix hints, which ContextForge returns to the client as an
``isError`` result. The policy sees the gateway's tool name (``payload.name``, which
ContextForge may prefix); write rules for those names. An escalation is refused (no person can be asked), and so is anything
Airlock cannot read or check. The identity is ``--agent-id`` (default ``contextforge``);
ContextForge's authenticated user goes into the call's metadata and names the session, so
per-run limits count per user. The user is read as cpex reads it (1.3.11): a string
``user``, else a ``user`` dict's ``email``, ``user_id``, ``username`` or ``sub``, else
``user_context``'s ``email`` or ``user_id``; a context or ``global_context`` that is not an
object, a user or user context that is there and names no user Airlock can read, and a
``tenant_id`` that is not text are refused. The session is ``contextforge-user:<user>`` when
that fits in 256 characters and the call names no tenant, else a tagged digest of the user
and the tenant (1.3.11), so two users, or one user in two tenants, never share a run. The
external plugin's context carries no session or
conversation id of the client's, and a user is shared by every run made as that user: each
call is decided in a run of its own, and a refusal is recorded and halts nothing. A call that
names no user (1.3.11) is judged by the session-scoped guards (amplification, sequence,
contradiction) as the first call of a new run that is never stored, so no such caller's
calls count against another's, and nothing they count (budgets, loops, a learned sequence
baseline) accumulates across such calls; rate limits still count every one
(``DecisionEngine.check(keep_run=False)``).

Checked against cpex 0.1.4 (``cpex/framework/external/mcp/client.py``,
``framework/models.py``) and ContextForge 1.1.2 at ``1c082902``; the user's reading against
cpex 0.1.5 (``framework/utils.py`` ``_resolve_user_identifier``).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from .._base_dir import reading_under
from .._log import structlog
from .engine import DecisionEngine
from .pins import PinStore
from .schema import Verdict

logger = structlog.get_logger("agent-airlock.doors.contextforge")

__all__ = ["TOOL_PRE_INVOKE", "contextforge_server", "invoke_hook", "plugin_config"]

TOOL_PRE_INVOKE = "tool_pre_invoke"
_MAX_NAME = 256
_SESSION_PREFIX = "contextforge-user:"
#: (1.3.11) The session of a user whose plain name does not fit, or who names a tenant: a
#: prefix no plain name has, then 128 bits of a SHA-256 of the user and the tenant.
_DIGEST_PREFIX = "contextforge-user-digest:"


def plugin_config(name: str) -> dict[str, Any]:
    """The ``PluginConfig`` ``get_plugin_config`` answers. ``kind`` names this module: cpex
    refuses a remote config whose kind is ``external``."""
    return {
        "name": name,
        "kind": "agent_airlock.doors.contextforge",
        "description": "Agent Airlock: each tool call's arguments checked before it runs",
        "version": "1",
        "hooks": [TOOL_PRE_INVOKE],
        "mode": "sequential",
        "on_error": "fail",
        "priority": 10,
    }


def _allow() -> dict[str, Any]:
    return {"continue_processing": True}


def _violation(reason: str, hints: list[str], code: str, rule_id: str | None) -> dict[str, Any]:
    return {
        "continue_processing": False,
        "violation": {
            "reason": reason,
            "description": " ".join(hints) or "Airlock refused the call",
            "code": code,
            "details": {"rule_id": rule_id} if rule_id else {},
        },
    }


def _tool_record(context: Any) -> Mapping[str, Any]:
    global_context = context.get("global_context") if isinstance(context, Mapping) else None
    metadata = global_context.get("metadata") if isinstance(global_context, Mapping) else None
    tool = metadata.get("tool") if isinstance(metadata, Mapping) else None
    return tool if isinstance(tool, Mapping) else {}


def _global_context(context: Any) -> Mapping[str, Any]:
    """The call's ``global_context``, the object cpex keeps the caller in (1.3.11).

    Raises:
        _UnreadableUser: The context, or its ``global_context``, is missing or not an
            object: refused, never read as a call naming no user.
    """
    if not isinstance(context, Mapping):
        raise _UnreadableUser("the call's context is not an object")
    global_context = context.get("global_context")
    if not isinstance(global_context, Mapping):
        raise _UnreadableUser("the call's global_context is not an object")
    return global_context


#: (1.3.11) The keys a ``user`` dict names its user by, in the order cpex reads them
#: (``cpex.framework.utils._resolve_user_identifier``), then ``user_context``'s.
_USER_KEYS = ("email", "user_id", "username", "sub")
_USER_CONTEXT_KEYS = ("email", "user_id")


class _UnreadableUser(Exception):
    """The context names a user Airlock cannot read, or carries none Airlock can read it
    from (1.3.11): refused, never read as no user, so the caller's calls are never decided
    as a userless caller's."""


def _user(context: Any) -> str | None:
    """The user the call is made as, read as cpex reads it (1.3.11): ``global_context.user``
    when it is a string; else a ``user`` dict's ``email``, ``user_id``, ``username`` or
    ``sub``; else ``user_context``'s ``email`` or ``user_id``, the first non-empty string.
    None when the context names no user at all.

    Raises:
        _UnreadableUser: The context or its ``global_context`` is not an object
            (:func:`_global_context`), or a ``user`` or ``user_context`` is there and names
            no user Airlock can read (another type, or no non-empty string under any of
            those keys).
    """
    global_context = _global_context(context)
    user = global_context.get("user")
    user_context = global_context.get("user_context")
    candidates: list[Any] = []
    if isinstance(user, str):
        candidates.append(user)
    elif isinstance(user, Mapping):
        candidates.extend(user.get(key) for key in _USER_KEYS)
    elif user is not None:
        raise _UnreadableUser("the call's user is neither a name nor an object")
    if isinstance(user_context, Mapping):
        candidates.extend(user_context.get(key) for key in _USER_CONTEXT_KEYS)
    elif user_context is not None:
        raise _UnreadableUser("the call's user_context is not an object")
    named = next((value for value in candidates if isinstance(value, str) and value), None)
    if named is None and (isinstance(user, Mapping) or user_context is not None):
        raise _UnreadableUser("the call names a user by no field Airlock reads")
    return named


def _tenant(context: Any) -> str | None:
    """The cpex tenant the call is made in (``global_context.tenant_id``), None when unset
    or empty (1.3.11).

    Raises:
        _UnreadableUser: ``tenant_id`` is there and is not text.
    """
    tenant = _global_context(context).get("tenant_id")
    if tenant is None or tenant == "":
        return None
    if not isinstance(tenant, str):
        raise _UnreadableUser("the call's tenant_id is not text")
    return tenant


def _session(user: str, tenant: str | None) -> str:
    """The run a user's calls are kept in (1.3.11): ``contextforge-user:<user>``, as
    1.3.10 named it, when that fits in 256 characters and the call names no tenant; else
    :data:`_DIGEST_PREFIX` and 128 bits of a tagged SHA-256 of the whole user and the
    tenant. Until now the name was cut at 256 characters, so two users sharing their first
    238 named one run, and a tenant was not read, so one user in two tenants did too."""
    plain = _SESSION_PREFIX + user
    if tenant is None and len(plain) <= _MAX_NAME:
        return plain
    text = json.dumps([user, tenant], ensure_ascii=False).encode("utf-8", "surrogatepass")
    digest = hashlib.sha256(b"agent-airlock/contextforge-user\0" + text).hexdigest()
    return _DIGEST_PREFIX + digest[:32]


def _decide(engine: DecisionEngine, payload: Any, context: Any) -> tuple[str, Verdict | str]:
    """The tool's name and its verdict, or a reason the call cannot be read. The caller is
    read first (1.3.11), so a call refused for its context writes nothing; a tool with no
    schema is checked against its pin, read without writing, and pinned only by a call made
    as a user that the checks admit."""
    if not isinstance(payload, Mapping):
        return "<tool>", "the payload is not an object"
    name = payload.get("name")
    if not isinstance(name, str) or not name or len(name) > _MAX_NAME:
        return "<tool>", "the payload names no usable tool"
    arguments = payload.get("args")
    arguments = {} if arguments is None else arguments
    if not isinstance(arguments, Mapping):
        return name, "the tool's arguments are not an object"
    try:
        user = _user(context)
        tenant = _tenant(context)
    except _UnreadableUser as exc:
        return name, str(exc)
    record = _tool_record(context)
    schema = record.get("input_schema")
    store: PinStore | None = None
    if schema is None:
        logger.warning(
            "contextforge_schema_unknown",
            tool=name,
            note="ContextForge sent no input_schema; checked against the first call's shape",
        )
        store = PinStore(engine.state_dir)
        # a call made as a user notes a shape its tool's pin does not cover for review, as
        # 1.3.10 did; a call made as no user writes nothing
        schema, state = store.peek(f"contextforge:{name}", arguments, note=bool(user))
        if schema is None:
            return name, f"'{name}' was called with arguments its pinned shape does not cover"
        if state != "unpinned" or not user:
            store = None  # a pin is there already, or a call made as no user pins nothing
    if not isinstance(schema, Mapping):
        return name, "the tool's input_schema is not an object"
    metadata = {"contextforge_user": user, "original_name": record.get("original_name")}
    request_context: dict[str, Any] = {"metadata": {k: v for k, v in metadata.items() if v}}
    if user:
        request_context["session_id"] = _session(user, tenant)
    # (1.3.10) the gateway names no directory its tools open relative paths in, so a
    # relative path is refused, never read from the directory the gateway runs in
    with reading_under(""):
        verdict = engine.check(
            {
                "schema": "airlock.check/v1",
                "host": "contextforge",
                "tool": {"name": name, "input_schema": dict(schema)},
                "arguments": dict(arguments),
                "context": request_context,
            },
            session_names_identity=True,
            # (1.3.11) with no user, nothing tells one caller from another: state of its own
            keep_run=user is not None,
        )
    if store is not None and verdict.decision == "allow":
        if not store.pin(f"contextforge:{name}", arguments):
            return name, f"'{name}' was called with arguments its pinned shape does not cover"
    return name, verdict


def invoke_hook(
    engine: DecisionEngine, hook_type: Any, plugin_name: Any, payload: Any, context: Any
) -> dict[str, Any]:
    """The answer to one ``invoke_hook``. Never raises: a call Airlock cannot read or check
    is a violation, and a hook it does not handle is an error the gateway fails on."""
    name = plugin_name if isinstance(plugin_name, str) else "AirlockPolicy"
    if hook_type != TOOL_PRE_INVOKE:
        return {"plugin_name": name, "error": {"message": f"airlock handles {TOOL_PRE_INVOKE} only",
                                                "plugin_name": name}}  # fmt: skip
    try:
        tool, outcome = _decide(engine, payload, context)
    except Exception as exc:  # noqa: BLE001 - a check that cannot finish refuses
        logger.error("contextforge_check_failed", error_type=type(exc).__name__, error=str(exc))
        tool, outcome = "<tool>", "Airlock could not check this call"
    if isinstance(outcome, str):
        reason = f"AIRLOCK_BLOCK: {outcome}, so the call is refused"
        _audit(engine, tool, reason)
        return {"plugin_name": name, "result": _violation(reason, [], "policy_indeterminate", None)}
    verdict = outcome
    if verdict.decision != "allow":
        reason = verdict.reason or "AIRLOCK_BLOCK: the call was refused"
        code = verdict.block_reason or "denied"
        return {
            "plugin_name": name,
            "result": _violation(reason, list(verdict.fix_hints), code, verdict.rule_id),
        }
    if verdict.updated_arguments is None:
        return {"plugin_name": name, "result": _allow()}
    # cpex replaces the whole payload: keep its other fields (headers) as they came.
    modified = {**payload, "args": dict(verdict.updated_arguments)}
    return {"plugin_name": name, "result": {**_allow(), "modified_payload": modified}}


def _audit(engine: DecisionEngine, tool: str, text: str) -> None:
    """A refusal the engine did not decide. Never raises."""
    from ..audit import AuditLogger

    config = engine.config
    try:
        AuditLogger(
            config.audit_log_path if config.enable_audit_log else None, config.enable_audit_log
        ).log(
            tool,
            blocked=True,
            block_reason="policy_indeterminate",
            agent_id=engine.agent_id,
            error=text,
            rule_id="contextforge_unreadable",
            policy_layer="contract",
        )
    except Exception as exc:  # noqa: BLE001 - the refusal stands without its record
        logger.error("contextforge_unaudited", tool=tool, error_type=type(exc).__name__)


def contextforge_server(engine: DecisionEngine, plugin_name: str = "AirlockPolicy") -> Any:
    """A FastMCP server speaking cpex's external-plugin protocol; run it over stdio.

    Raises:
        ImportError: FastMCP is not installed (``pip install "agent-airlock[mcp]"``).
    """
    try:
        from fastmcp import FastMCP
    except ImportError as exc:
        raise ImportError('FastMCP is required: pip install "agent-airlock[mcp]"') from exc

    server = FastMCP("airlock-contextforge")

    async def get_plugin_config(name: str) -> str:
        """The plugin's configuration, or {} for another name."""
        return json.dumps(plugin_config(plugin_name) if name == plugin_name else {})

    async def get_plugin_configs() -> str:
        """Every plugin this server runs."""
        return json.dumps([plugin_config(plugin_name)])

    async def invoke_hook_tool(
        hook_type: Any = None, plugin_name: Any = None, payload: Any = None, context: Any = None
    ) -> str:
        """Decide one hook call."""
        import asyncio

        answer = await asyncio.to_thread(
            invoke_hook, engine, hook_type, plugin_name, payload, context
        )
        return json.dumps(answer)

    for function, tool_name in (
        (get_plugin_config, "get_plugin_config"),
        (get_plugin_configs, "get_plugin_configs"),
        (invoke_hook_tool, "invoke_hook"),
    ):
        try:
            server.tool(function, name=tool_name, output_schema=None)
        except TypeError:  # FastMCP before 2.10 has no output_schema
            server.tool(name=tool_name)(function)
    return server
