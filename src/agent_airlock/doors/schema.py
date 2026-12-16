"""The door's wire format: ``airlock.check/v1`` in, ``airlock.verdict/v1`` out (0.14.0).

Every door speaks it: ``airlock check`` reads one request on stdin, ``airlock serve``
answers ``POST /v1/check``, and each ``airlock hook`` adapter turns a coding agent's hook
payload into one. The JSON Schemas ship in the package
(``agent_airlock/schemas/door/v1/``), generated from these models and byte-diffed by a
test, so a client in any language can be generated from them.
"""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "CHECK_SCHEMA",
    "VERDICT_SCHEMA",
    "CheckContext",
    "CheckRequest",
    "CheckTool",
    "Verdict",
    "schema_texts",
]

CHECK_SCHEMA: Literal["airlock.check/v1"] = "airlock.check/v1"
VERDICT_SCHEMA: Literal["airlock.verdict/v1"] = "airlock.verdict/v1"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, populate_by_name=True)


class CheckTool(_Strict):
    """The tool being called."""

    name: str = Field(min_length=1, max_length=256, description="The tool's name.")
    input_schema: dict[str, Any] | None = Field(
        default=None,
        description=(
            "The tool's input JSON Schema; absent means it takes no arguments. Properties may "
            "carry x-airlock-role (path, url, command, free_text, secret_ok, path_segment)."
        ),
    )


class CheckContext(_Strict):
    """What the host knows about the call. The caller's identity is not here: a door takes
    it from its own configuration or the serve token's principal, never from the payload."""

    session_id: str | None = Field(default=None, max_length=256)
    tool_call_id: str | None = Field(default=None, max_length=256)
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Host declarations the gates read (transport, model_id, airlock_tier, ...).",
    )


class CheckRequest(_Strict):
    """``airlock.check/v1``: may this tool call run?"""

    schema_: Literal["airlock.check/v1"] = Field(alias="schema")
    request_id: str | None = Field(default=None, max_length=128)
    host: str | None = Field(default=None, max_length=64, description="claude-code, codex, ...")
    tool: CheckTool
    arguments: dict[str, Any] = Field(default_factory=dict)
    context: CheckContext = Field(default_factory=CheckContext)


class Verdict(_Strict):
    """``airlock.verdict/v1``: the decision on one call.

    ``reason`` and ``fix_hints`` are written for the model; ``rule_id`` and
    ``policy_layer`` are for the operator, and a hook adapter never shows them to the model.
    """

    schema_: Literal["airlock.verdict/v1"] = Field(default=VERDICT_SCHEMA, alias="schema")
    request_id: str
    decision: Literal["allow", "deny", "ask"]
    reason: str | None = None
    fix_hints: list[str] = Field(default_factory=list)
    block_reason: str | None = None
    rule_id: str | None = None
    policy_layer: str | None = None
    retryable: bool | None = None
    updated_arguments: dict[str, Any] | None = Field(
        default=None,
        description="The arguments the gates passed on, when they differ from the call's "
        "(a masked secret, a path resolved to where the check looked).",
    )
    shadow_refusals: list[dict[str, Any]] = Field(default_factory=list)
    policy_digest: str | None = None
    input_digest: str

    def to_json(self) -> str:
        """The verdict as one line of JSON, keys sorted."""
        return json.dumps(self.model_dump(mode="json", by_alias=True), sort_keys=True)


def schema_texts() -> dict[str, str]:
    """The shipped JSON Schemas, by file name, as ``schemas/door/v1/`` holds them."""
    return {
        "check.schema.json": json.dumps(
            CheckRequest.model_json_schema(by_alias=True), indent=2, sort_keys=True
        )
        + "\n",
        "verdict.schema.json": json.dumps(
            Verdict.model_json_schema(by_alias=True), indent=2, sort_keys=True
        )
        + "\n",
    }
