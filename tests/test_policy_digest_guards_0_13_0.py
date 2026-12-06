"""Every guard field a SecurityPolicy carries is in its frozen digest (0.13.0).

Until 0.13.0 ``_canonical_bytes`` left out ``stdio_mode`` and six guard fields, so a
guard could be cleared, or its settings changed, after ``freeze()`` and
``verify_frozen()`` still passed.
"""

from __future__ import annotations

import re
from typing import Any

import pytest

from agent_airlock.action_contradiction_gate import ActionContradictionGate
from agent_airlock.argument_secret_guard import ArgumentSecretGuard
from agent_airlock.policy import PolicyMutationError, SecurityPolicy
from agent_airlock.safe_types import UnsafeDeserializationGuard
from agent_airlock.sequence_guard import ENTRY_SENTINEL, SequenceGuard
from agent_airlock.tool_arg_sink_guard import ToolArgSinkGuard
from agent_airlock.trace_redaction import TraceRedactionPolicy


def _sequence_guard() -> SequenceGuard:
    return SequenceGuard(mode="declared", action="block", dag={ENTRY_SENTINEL: {"a"}, "a": set()})


GUARDS: dict[str, Any] = {
    "sequence_guard": _sequence_guard(),
    "action_contradiction_gate": ActionContradictionGate(
        marker_regex=re.compile("contradict"), privileged_sinks=("pay",)
    ),
    "deserialization_guard": UnsafeDeserializationGuard(),
    "tool_arg_sink_guard": ToolArgSinkGuard(shell_args=frozenset({"repo"})),
    "argument_secret_guard": ArgumentSecretGuard(),
    "trace_redaction": TraceRedactionPolicy(enabled=True, tenant_id="t", watermark_secret="s"),
}


@pytest.mark.parametrize("field_name", sorted(GUARDS))
def test_clearing_the_guard_after_freeze_is_caught(field_name: str) -> None:
    frozen = SecurityPolicy(**{field_name: GUARDS[field_name]}).freeze()
    frozen.verify_frozen()
    setattr(frozen, field_name, None)
    with pytest.raises(PolicyMutationError):
        frozen.verify_frozen()


def test_changing_a_guards_settings_moves_the_digest() -> None:
    narrow = SecurityPolicy(tool_arg_sink_guard=ToolArgSinkGuard(shell_args=frozenset({"repo"})))
    wide = SecurityPolicy(
        tool_arg_sink_guard=ToolArgSinkGuard(shell_args=frozenset({"repo", "branch"}))
    )
    assert narrow._compute_policy_digest() != wide._compute_policy_digest()


def test_stdio_mode_is_in_the_digest_only_when_changed() -> None:
    assert SecurityPolicy()._compute_policy_digest() == (
        SecurityPolicy(stdio_mode="allowlist")._compute_policy_digest()
    )
    frozen = SecurityPolicy(stdio_mode="manifest_only").freeze()
    frozen.stdio_mode = "allowlist"
    with pytest.raises(PolicyMutationError):
        frozen.verify_frozen()


def test_a_policy_without_these_fields_keeps_its_digest() -> None:
    """Pinned from 0.12.1: the fields join the payload only when set."""
    policy = SecurityPolicy(allowed_tools=["read_*"], default_deny=True)
    assert "sequence_guard" not in policy._canonical_bytes().decode()
    assert "stdio_mode" not in policy._canonical_bytes().decode()


def test_secrets_are_reduced_to_presence() -> None:
    policy = SecurityPolicy(trace_redaction=GUARDS["trace_redaction"])
    payload = policy._canonical_bytes().decode()
    assert '"watermark_secret":true' in payload
    assert '"s"' not in payload.replace('"type"', "")


def test_the_digest_is_stable_across_instances() -> None:
    first = SecurityPolicy(sequence_guard=_sequence_guard())._compute_policy_digest()
    second = SecurityPolicy(sequence_guard=_sequence_guard())._compute_policy_digest()
    assert first == second
