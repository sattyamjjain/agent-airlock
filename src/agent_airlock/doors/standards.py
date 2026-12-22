"""Standard request shapes for ``airlock serve``: OpenID AuthZEN 1.0 and OWASP ACS (0.16.0).

Both map onto the ``airlock.check/v1`` decision and back. Neither protocol can ask a person
on Airlock's behalf, so both run the engine's sibling that refuses an escalation with no
approver (``DecisionEngine.without_deferral``), and its refusal is audited as one. The
caller's identity is the serve token's principal (or ``--agent-id``), never a field of the
request: an AuthZEN ``subject`` and an ACS ``metadata.agent_id`` are recorded in the call's
metadata only.

**AuthZEN Authorization API 1.0** (Final, January 2026), the Access Evaluation API
``POST /access/v1/evaluation``, the batch ``POST /access/v1/evaluations`` (top-level
defaults; ``options.evaluations_semantic`` ``execute_all``, ``deny_on_first_deny``,
``permit_on_first_permit``, a short-circuit truncating the answer after the deciding entry)
and the metadata at ``/.well-known/authzen-configuration``. Airlock's profile of a tool call:

* ``action.name`` is ``tools/call`` (any other action is ``decision: false``);
* ``resource`` is ``{"type": "tool", "id": <tool name>, "properties": {"input_schema": ...}}``;
* ``context.arguments`` holds the call's arguments, with ``session_id`` and
  ``tool_call_id`` beside them.

``decision`` is ``true`` only for an allow whose arguments the checks left as they were;
``context.airlock`` carries the verdict (reason, fix hints, block reason, rule, and the
arguments the checks passed on). A PEP that applies those arguments says so with
``context.airlock_apply_updated_arguments: true``, and then a changed call is ``true`` too;
otherwise it is ``false``, since a boolean cannot carry the changed call.

**OWASP Agent Control Standard v0.1.0**, a guardian over JSON-RPC 2.0 at ``POST /v1/acs``:
``handshake/hello`` (ServerHello: ``methods_evaluated`` is ``steps/toolCallRequest`` only,
``on_decision_failure`` ``deny``, no signature algorithm) and ``steps/toolCallRequest``
(each argument ``{"value": ...}``). An allow is ``allow``; changed values are ``modify``
with ``parameter_overrides``; a call the checks would strip an argument from cannot be
said as a parameter override, so it is ``deny`` (reason code ``unknown_arguments``); a
refusal is ``deny`` with the reason and fix hints as ``reasoning``. ACS-Core request
signatures are not verified: run the guardian on a Unix socket or behind serve's token.

ACS carries no tool schema, and AuthZEN's resource need not: the schema is the request's
``input_schema`` when it has one, else the shape the tool was first called with, pinned in
the state directory as the hook adapters pin an MCP tool (a later call of another shape is
refused until ``airlock hook pins approve`` takes it).

The request's ``session_id``, ``tool_call_id`` and ``input_schema`` are the PEP's word, as
on ``/v1/check``: the PEP holds the serve token, and the model writes none of them. A check
that fails inside Airlock (an unreadable pin store, a tool name over 256 characters) is a
refusal, ``decision: false`` or an ACS ``deny``, and is audited like every other refusal.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, TypeGuard

from .._log import structlog
from ..audit import AuditLogger
from .engine import DecisionEngine
from .pins import PinStore
from .schema import Verdict

logger = structlog.get_logger("agent-airlock.doors.standards")

__all__ = [
    "ACS_VERSION",
    "acs_guardian",
    "authzen_evaluation",
    "authzen_evaluations",
    "authzen_metadata",
]

ACS_VERSION = "0.1.0"
_SEMANTICS = ("execute_all", "deny_on_first_deny", "permit_on_first_permit")

# JSON-RPC and ACS error codes (ACS reserves -32000 to -32007; -32001 is UNSUPPORTED_VERSION).
_INVALID_REQUEST = -32600
_METHOD_NOT_FOUND = -32601
_INVALID_PARAMS = -32602
_UNSUPPORTED_VERSION = -32001
#: The longest tool name a check request takes (``doors.schema.ToolSpec``).
_MAX_NAME = 256


class _BadRequest(ValueError):
    """A request the standard's shape does not admit (HTTP 400 / JSON-RPC -32602)."""


def _schema_for(
    engine: DecisionEngine, key: str, given: Any, arguments: Mapping[str, Any]
) -> dict[str, Any] | None:
    """The request's own input schema, else the tool's first-use pin (None: a shape the pin
    does not cover, refused)."""
    if given is not None:
        if not isinstance(given, Mapping):
            raise _BadRequest("input_schema must be an object")
        return dict(given)
    schema, state = PinStore(engine.state_dir).admit(key, arguments)
    if schema is None:
        logger.warning("door_standard_pin_pending", tool=key, state=state)
    return schema


def _session(session_id: Any) -> str | None:
    """The session a call names, as the engine is handed it (:func:`_engine_check`)."""
    return session_id[:256] if isinstance(session_id, str) and session_id else None


def _checked_name(name: Any, what: str) -> str:
    if not isinstance(name, str) or not name:
        raise _BadRequest(f"{what} needs a name")
    if len(name) > _MAX_NAME:
        raise _BadRequest(f"{what} is over {_MAX_NAME} characters")
    return name


def _refusal(
    engine: DecisionEngine,
    tool: str,
    text: str,
    rule_id: str,
    principal: str | None,
    *,
    block_reason: str = "policy_indeterminate",
    hints: list[str] | None = None,
    session_id: Any = None,
    halts_as: str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> Verdict:
    """A refusal the engine did not decide, audited as the engine's are, that halts the
    call's run (the principal's and ``session_id``'s) when the policy's ``RunGuard`` says
    so, as the engine does for its own (``halt_on_refusal``), asking the resolver with the
    ``metadata`` the call is checked with. ``halts_as`` is the block reason a refusal that
    decides the call halts with, where its record says ``policy_indeterminate``. Never
    raises."""
    config = engine.config
    try:
        AuditLogger(
            config.audit_log_path if config.enable_audit_log else None, config.enable_audit_log
        ).log(
            tool,
            blocked=True,
            block_reason=block_reason,
            agent_id=principal or engine.agent_id,
            error=text,
            rule_id=rule_id,
            policy_layer="contract",
        )
    except Exception as exc:  # noqa: BLE001 - the refusal stands without its record
        logger.error("door_standard_unaudited", tool=tool, error_type=type(exc).__name__)
    engine.halt_on_refusal(
        tool,
        halts_as or block_reason,
        principal=principal,
        session_id=_session(session_id),
        metadata=metadata,
    )
    return Verdict(
        request_id="standard",
        decision="deny",
        reason=text,
        fix_hints=hints or [],
        block_reason=block_reason,
        rule_id=rule_id,
        policy_layer="contract",
        retryable=False,
        input_digest="",
    )


def _decide(
    engine: DecisionEngine,
    *,
    host: str,
    pin_prefix: str,
    tool: str,
    given_schema: Any,
    arguments: Mapping[str, Any],
    principal: str | None,
    session_id: Any = None,
    tool_call_id: Any = None,
    metadata: Mapping[str, Any] | None = None,
) -> Verdict:
    """The verdict on one call. A failure inside Airlock is a refusal.

    Raises:
        _BadRequest: The request's own schema is not an object.
    """
    try:
        schema = _schema_for(engine, f"{pin_prefix}:{tool}", given_schema, arguments)
        if schema is None:
            return _refusal(
                engine,
                tool,
                f"AIRLOCK_BLOCK: '{tool}' was called with arguments its pinned shape does "
                "not cover, so the call is refused",
                "pin_pending",
                principal,
                block_reason="validation_error",
                hints=["The operator can review it with: airlock hook pins list"],
                session_id=session_id,
                metadata=metadata,
            )
        return _engine_check(
            engine, host, tool, schema, arguments, principal, session_id, tool_call_id, metadata
        )
    except _BadRequest:
        raise
    except Exception as exc:  # noqa: BLE001 - a check that cannot finish refuses
        logger.error(
            "door_standard_failed", tool=tool, error_type=type(exc).__name__, error=str(exc)
        )
        return _refusal(
            engine,
            tool,
            "AIRLOCK_BLOCK: Airlock could not check this call, so it is refused",
            "standard_check_failed",
            principal,
            session_id=session_id,
            metadata=metadata,
        )


def _engine_check(
    engine: DecisionEngine,
    host: str,
    tool: str,
    schema: dict[str, Any],
    arguments: Mapping[str, Any],
    principal: str | None,
    session_id: Any,
    tool_call_id: Any,
    metadata: Mapping[str, Any] | None,
) -> Verdict:
    context: dict[str, Any] = {"metadata": dict(metadata or {})}
    session = _session(session_id)
    if session is not None:
        context["session_id"] = session
    if isinstance(tool_call_id, str) and tool_call_id:
        context["tool_call_id"] = tool_call_id[:256]
    return engine.check(
        {
            "schema": "airlock.check/v1",
            "host": host,
            "tool": {"name": tool, "input_schema": schema},
            "arguments": dict(arguments),
            "context": context,
        },
        principal=principal,
    )


def _withdraw(
    engine: DecisionEngine, principal: str | None, session_id: Any, tool_call_id: Any
) -> None:
    """Give back the effect guard's record of a call ``check()`` allowed that the route then
    refused (arguments the checks changed and the caller does not run as changed), since
    it never ran: a retry under its id is a first attempt, as the hook doors give one back
    (``DecisionEngine.withdraw_admission``). The id and session as the engine was handed
    them (:func:`_engine_check`)."""
    if isinstance(tool_call_id, str) and tool_call_id:
        engine.withdraw_admission(
            tool_call_id[:256], principal=principal, session_id=_session(session_id)
        )


def _verdict_context(verdict: Verdict) -> dict[str, Any]:
    keep = ("decision", "reason", "fix_hints", "block_reason", "rule_id", "updated_arguments")
    data = verdict.model_dump(mode="json")
    return {key: data[key] for key in keep if data.get(key) not in (None, [])}


# -- AuthZEN ------------------------------------------------------------------------------


def _definite(context: Mapping[str, Any]) -> dict[str, Any]:
    """The halt terms of an AuthZEN request refused for what it asks (an action or a
    resource Airlock does not decide): its session, halted as a call the policy does not
    allow, so only ``irreversible_tools`` halts on it, not the default ``halt_on``."""
    return {"session_id": context.get("session_id"), "halts_as": "policy_violation"}


def _typed_entity(value: Any) -> TypeGuard[Mapping[str, Any]]:
    """An AuthZEN subject or resource: an object with a string ``type`` and ``id``."""
    return (
        isinstance(value, Mapping)
        and isinstance(value.get("type"), str)
        and isinstance(value.get("id"), str)
    )


def _authzen_one(
    engine: DecisionEngine, request: Mapping[str, Any], principal: str | None
) -> dict[str, Any]:
    """One Access Evaluation: ``{"decision": bool, "context": {...}}``. Never raises for a
    request it cannot read: that is ``decision: false`` with the error in ``context``."""
    try:
        subject = request.get("subject")
        action = request.get("action")
        resource = request.get("resource")
        context = request.get("context", {})
        if not _typed_entity(subject):
            raise _BadRequest("subject needs a type and an id")
        if not isinstance(action, Mapping) or not isinstance(action.get("name"), str):
            raise _BadRequest("action needs a name")
        if not _typed_entity(resource):
            raise _BadRequest("resource needs a type and an id")
        if not isinstance(context, Mapping):
            raise _BadRequest("context must be an object")
        tool = _checked_name(resource["id"], "resource.id")
        subject_metadata = {"authzen_subject": {"type": subject.get("type"), "id": subject["id"]}}
        definite = {**_definite(context), "metadata": subject_metadata}
        if action["name"] != "tools/call":
            text = "AIRLOCK_BLOCK: Airlock decides the tools/call action only"
            _refusal(engine, tool, text, "authzen_action", principal, **definite)
            return {"decision": False, "context": {"reason": text}}
        if resource["type"] != "tool":
            text = "AIRLOCK_BLOCK: the resource type must be tool"
            _refusal(engine, tool, text, "authzen_resource_type", principal, **definite)
            return {"decision": False, "context": {"reason": text}}
        arguments = context.get("arguments", {})
        if not isinstance(arguments, Mapping):
            raise _BadRequest("context.arguments must be an object")
        properties = resource.get("properties", {})
        if not isinstance(properties, Mapping):
            raise _BadRequest("resource.properties must be an object")
        verdict = _decide(
            engine,
            host="authzen",
            pin_prefix="authzen",
            tool=tool,
            given_schema=properties.get("input_schema"),
            arguments=arguments,
            principal=principal,
            session_id=context.get("session_id"),
            tool_call_id=context.get("tool_call_id"),
            metadata=subject_metadata,
        )
    except _BadRequest as exc:
        logger.warning("door_standard_bad_request", standard="authzen", error=str(exc))
        return {"decision": False, "context": {"error": {"status": 400, "message": str(exc)}}}
    applies = context.get("airlock_apply_updated_arguments") is True
    decision = verdict.decision == "allow" and (verdict.updated_arguments is None or applies)
    answer = _verdict_context(verdict)
    if verdict.decision == "allow" and not decision:
        _withdraw(engine, principal, context.get("session_id"), context.get("tool_call_id"))
        answer["reason"] = (
            "AIRLOCK_BLOCK: the checks changed the call's arguments; send "
            "context.airlock_apply_updated_arguments: true to run it with "
            "context.airlock.updated_arguments"
        )
    return {"decision": decision, "context": {"airlock": answer}}


def authzen_evaluation(
    engine: DecisionEngine, document: Any, principal: str | None
) -> tuple[int, dict[str, Any]]:
    """``POST /access/v1/evaluation``."""
    if not isinstance(document, Mapping):
        return 400, {"error": "an Access Evaluation request is a JSON object"}
    answer = _authzen_one(engine, document, principal)
    error = answer.get("context", {}).get("error")
    if isinstance(error, Mapping) and error.get("status") == 400:
        return 400, {"error": error.get("message")}
    return 200, answer


def authzen_evaluations(
    engine: DecisionEngine, document: Any, principal: str | None
) -> tuple[int, dict[str, Any]]:
    """``POST /access/v1/evaluations``: top-level defaults, per-entry overrides (each key
    replaced whole), the three evaluation semantics."""
    if not isinstance(document, Mapping):
        return 400, {"error": "an Access Evaluations request is a JSON object"}
    entries = document.get("evaluations")
    if entries is None or entries == []:
        return authzen_evaluation(engine, document, principal)
    if not isinstance(entries, list):
        return 400, {"error": "evaluations must be an array"}
    options = document.get("options", {})
    semantic = (
        options.get("evaluations_semantic", "execute_all") if isinstance(options, Mapping) else None
    )
    if semantic not in _SEMANTICS:
        return 400, {"error": f"options.evaluations_semantic must be one of {list(_SEMANTICS)}"}
    defaults = {
        key: document[key]
        for key in ("subject", "action", "resource", "context")
        if key in document
    }
    results: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            results.append(
                {
                    "decision": False,
                    "context": {"error": {"status": 400, "message": "an evaluation is an object"}},
                }
            )
        else:
            results.append(_authzen_one(engine, {**defaults, **entry}, principal))
        last = results[-1]["decision"]
        if (semantic == "deny_on_first_deny" and not last) or (
            semantic == "permit_on_first_permit" and last
        ):
            break
    return 200, {"evaluations": results}


def authzen_metadata(base_url: str) -> dict[str, Any]:
    """``GET /.well-known/authzen-configuration``."""
    base = base_url.rstrip("/")
    return {
        "policy_decision_point": base,
        "access_evaluation_endpoint": f"{base}/access/v1/evaluation",
        "access_evaluations_endpoint": f"{base}/access/v1/evaluations",
    }


# -- OWASP ACS ----------------------------------------------------------------------------


def _rpc_error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _acs_result(
    request_id: Any, acs_request_id: Any, decision: str, **fields: Any
) -> dict[str, Any]:
    result = {
        "type": "final",
        "acs_version": ACS_VERSION,
        "request_id": acs_request_id,
        "decision": decision,
        **{key: value for key, value in fields.items() if value not in (None, [], {})},
    }
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _server_hello(decision_seconds: float) -> dict[str, Any]:
    return {
        "negotiated_version": ACS_VERSION,
        "methods_evaluated": ["steps/toolCallRequest"],
        "selected_transport": "http",
        "timeout_config": {"default_ms": int(decision_seconds * 1000)},
        "signature_algorithms_supported": [],
        "on_decision_failure": "deny",
        "approver_types_supported": [],
        "policy_requires_provenance": False,
        "profiles_accepted": [],
    }


def acs_guardian(
    engine: DecisionEngine,
    document: Any,
    principal: str | None,
    *,
    decision_seconds: float = 5.0,
) -> tuple[int, dict[str, Any]]:
    """``POST /v1/acs``: one JSON-RPC 2.0 request; the answer is always HTTP 200."""
    if isinstance(document, list):
        return 200, _rpc_error(None, _INVALID_REQUEST, "batched requests are not supported")
    if not isinstance(document, Mapping) or document.get("jsonrpc") != "2.0":
        return 200, _rpc_error(None, _INVALID_REQUEST, "not a JSON-RPC 2.0 request")
    request_id = document.get("id")
    method = document.get("method")
    params = document.get("params")
    if not isinstance(params, Mapping):
        return 200, _rpc_error(request_id, _INVALID_PARAMS, "params must be an object")
    version = params.get("acs_version")
    acs_request_id = params.get("request_id")
    if method == "handshake/hello":
        hello = params.get("payload") if isinstance(params.get("payload"), Mapping) else params
        supported = hello.get("acs_versions_supported") if isinstance(hello, Mapping) else None
        if not isinstance(supported, list) or ACS_VERSION not in supported:
            return 200, _rpc_error(
                request_id, _UNSUPPORTED_VERSION, f"this guardian speaks ACS {ACS_VERSION}"
            )
        return 200, _acs_result(
            request_id, acs_request_id, "allow",
            payload=_server_hello(decision_seconds),
        )  # fmt: skip
    if method != "steps/toolCallRequest":
        return 200, _rpc_error(request_id, _METHOD_NOT_FOUND, f"{method!r} is not evaluated here")
    if version != ACS_VERSION:
        return 200, _rpc_error(
            request_id, _UNSUPPORTED_VERSION, f"this guardian speaks ACS {ACS_VERSION}"
        )
    payload = params.get("payload")
    metadata = params.get("metadata")
    if not isinstance(payload, Mapping) or not isinstance(metadata, Mapping):
        return 200, _rpc_error(request_id, _INVALID_PARAMS, "params needs metadata and payload")
    tool = payload.get("tool")
    wrapped = payload.get("arguments")
    if not isinstance(tool, Mapping) or not isinstance(tool.get("name"), str):
        return 200, _rpc_error(request_id, _INVALID_PARAMS, "payload.tool needs a name")
    if not isinstance(wrapped, Mapping) or not all(
        isinstance(value, Mapping) and "value" in value for value in wrapped.values()
    ):
        return 200, _rpc_error(request_id, _INVALID_PARAMS, 'each argument is {"value": ...}')
    arguments = {name: value["value"] for name, value in wrapped.items()}
    try:
        name = _checked_name(tool["name"], "payload.tool.name")
        verdict = _decide(
            engine,
            host="owasp-acs",
            pin_prefix="acs",
            tool=name,
            given_schema=tool.get("input_schema"),
            arguments=arguments,
            principal=principal,
            session_id=metadata.get("session_id"),
            tool_call_id=acs_request_id,
            metadata={"acs_agent_id": metadata.get("agent_id")},
        )
    except _BadRequest as exc:
        return 200, _rpc_error(request_id, _INVALID_PARAMS, str(exc))
    answer = _acs_answer(request_id, acs_request_id, name, arguments, verdict)
    if verdict.decision == "allow" and answer["result"]["decision"] == "deny":
        _withdraw(engine, principal, metadata.get("session_id"), acs_request_id)
    return 200, answer


def _acs_answer(
    request_id: Any,
    acs_request_id: Any,
    name: str,
    arguments: Mapping[str, Any],
    verdict: Verdict,
) -> dict[str, Any]:
    reasoning_hints = "\n".join(f"- {hint}" for hint in verdict.fix_hints)
    if verdict.decision != "allow":
        reasoning = verdict.reason or "AIRLOCK_BLOCK: the call was refused"
        if reasoning_hints:
            reasoning += f"\nFix hints:\n{reasoning_hints}"
        return _acs_result(
            request_id, acs_request_id, "deny",
            reasoning=reasoning,
            reason_codes=[verdict.block_reason or "denied"],
            policy_references=[{"policy_id": "agent-airlock", "rule_id": verdict.rule_id}] if verdict.rule_id else None,
        )  # fmt: skip
    updated = verdict.updated_arguments
    if updated is None:
        return _acs_result(request_id, acs_request_id, "allow")
    if set(updated) != set(arguments):
        dropped = sorted(set(arguments) - set(updated))
        return _acs_result(
            request_id, acs_request_id, "deny",
            reasoning=f"AIRLOCK_BLOCK: '{name}' was called with arguments its schema does not name: {', '.join(dropped)}",
            reason_codes=["unknown_arguments"],
        )  # fmt: skip
    overrides = {key: value for key, value in updated.items() if arguments.get(key) != value}
    return _acs_result(
        request_id, acs_request_id, "modify",
        reasoning="Airlock changed argument values before the call (a masked secret or a resolved path)",
        modifications={"parameter_overrides": overrides},
    )  # fmt: skip
