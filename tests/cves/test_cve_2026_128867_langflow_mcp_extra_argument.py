"""CVE-2026-128867 — IBM Langflow MCP tool call runs custom code through an extra argument.

Vulnerability (from NVD):
    In IBM Langflow OSS 1.0.0 through 1.13.0, the Model Context Protocol tool-call
    interface lets authenticated clients run saved flows as tools, with custom component
    code restricted to administrators when that restriction is enabled. The interface
    built the stored flow, which executed custom component code, before the
    administrator-only check was applied, so an authenticated caller without
    administrator rights could send a tool call with an additional, unexpected argument
    and run arbitrary code in the server process (configured secrets, stored data,
    internal services). The record names no fixed release; at triage time no upstream
    fix was cited.

NVD:      https://nvd.nist.gov/vuln/detail/CVE-2026-128867
CVSS:     8.8 (HIGH), CWE-94

Airlock fit: partial.
    Two halves, and agent-airlock reaches one.

    **In scope: the unexpected argument.** The call carries a key the flow's tool schema
    does not declare. That is a ghost argument, and agent-airlock handles it at the
    caller's side whatever its name: stripped under the default ``unknown_args`` mode,
    so the key never reaches the server, and refused under ``UnknownArgsMode.BLOCK``.
    The same holds for a call checked by the doors (``DecisionEngine``), whose contract
    is the tool's own JSON Schema: the verdict's arguments drop the key, or the verdict
    is a refusal. The advisory does not name the argument, so this fixture uses
    placeholder names; the refusal does not depend on which one.

    **Out of scope: the authorization order.** Building the flow before the
    administrator check is Langflow's own defect, fixed in the server. A flow whose
    schema itself declares an argument that reaches custom code is out of this layer's
    view: a declared argument is admitted (``TestTheAuthorizationOrderIsOutOfReach``).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from scripts.cve_watcher import classify_shape

from agent_airlock import AirlockConfig, SecurityPolicy, UnknownArgsMode
from agent_airlock.core import Airlock
from agent_airlock.doors.engine import DecisionEngine

#: NVD's description, verbatim, so the classifier assertion reads the real record.
NVD_DESCRIPTION = (
    "IBM Langflow OSS 1.0.0 through 1.13.0 Model Context Protocol (MCP) tool-call interface "
    "is intended to let authenticated clients run saved flows as tools, with custom "
    "component code restricted to administrators when that restriction is enabled. The "
    "interface built the stored flow, which executed custom component code, before the "
    "administrator-only check was applied. An authenticated attacker without administrator "
    "rights could send a tool call with an additional, unexpected argument to run arbitrary "
    "code in the server process. This could allow the attacker to access configured secrets "
    "and stored data, and to reach internal services."
)
NVD_CWES = ["CWE-94"]

#: Placeholder names for the argument NVD does not name, each carrying a harmless code
#: marker: the refusal is about an undeclared key, so the value needs no teeth.
_EXTRA_ARGUMENTS: tuple[tuple[str, Any], ...] = (
    ("extra_argument", "print('ok')"),
    ("component_code", "print('ok')"),
    ("tweaks", {"CustomComponent-1": {"code": "print('ok')"}}),
)

#: A flow exposed as an MCP tool: one declared input, as a saved flow publishes it.
FLOW_TOOL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"input_value": {"type": "string"}},
    "required": ["input_value"],
}


def _flow_tool(config: AirlockConfig, received: list[dict[str, Any]]) -> Any:
    @Airlock(config=config, return_dict=True)
    def run_flow(input_value: str) -> str:
        received.append({"input_value": input_value})
        return "flow ran"

    return run_flow


class TestTheUnexpectedArgumentNeverReachesTheServer:
    """The half agent-airlock reaches: an undeclared key, whatever its name."""

    @pytest.mark.parametrize(("name", "value"), _EXTRA_ARGUMENTS)
    def test_it_is_refused_under_block(self, tmp_path: Path, name: str, value: Any) -> None:
        received: list[dict[str, Any]] = []
        config = AirlockConfig(
            audit_log_path=tmp_path / "a.json", unknown_args=UnknownArgsMode.BLOCK
        )
        result = _flow_tool(config, received)(input_value="hello", **{name: value})
        assert isinstance(result, dict) and result.get("success") is False
        assert result.get("block_reason") == "ghost_arguments"
        assert received == []

    @pytest.mark.parametrize(("name", "value"), _EXTRA_ARGUMENTS)
    def test_it_is_stripped_by_default(self, tmp_path: Path, name: str, value: Any) -> None:
        received: list[dict[str, Any]] = []
        result = _flow_tool(AirlockConfig(audit_log_path=tmp_path / "a.json"), received)(
            input_value="hello", **{name: value}
        )
        assert isinstance(result, dict) and result.get("success") is True
        assert received == [{"input_value": "hello"}]  # the extra key never arrived

    @pytest.mark.parametrize(("name", "value"), _EXTRA_ARGUMENTS)
    def test_a_door_drops_or_refuses_it(self, tmp_path: Path, name: str, value: Any) -> None:
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "run_flow", "input_schema": FLOW_TOOL_SCHEMA},
            "arguments": {"input_value": "hello", name: value},
        }
        stripping = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"]),
            config=AirlockConfig(audit_log_path=tmp_path / "a.json"),
            state_dir=tmp_path / "s1",
        )  # fmt: skip
        verdict = stripping.check(request)
        assert verdict.decision == "allow"
        assert verdict.updated_arguments == {"input_value": "hello"}
        blocking = DecisionEngine(
            SecurityPolicy(),
            config=AirlockConfig(
                audit_log_path=tmp_path / "b.json", unknown_args=UnknownArgsMode.BLOCK
            ),
            state_dir=tmp_path / "s2",
        )
        refused = blocking.check(request)
        assert refused.decision == "deny" and refused.block_reason == "ghost_arguments"

    def test_the_declared_input_passes(self, tmp_path: Path) -> None:
        received: list[dict[str, Any]] = []
        config = AirlockConfig(
            audit_log_path=tmp_path / "a.json", unknown_args=UnknownArgsMode.BLOCK
        )
        result = _flow_tool(config, received)(input_value="hello")
        assert isinstance(result, dict) and result.get("success") is True
        assert received == [{"input_value": "hello"}]


class TestTheAuthorizationOrderIsOutOfReach:
    """The half that is Langflow's: an argument the flow's own schema declares."""

    def test_a_declared_argument_is_admitted(self, tmp_path: Path) -> None:
        """When the schema declares the argument, this layer admits it: whether a
        non-administrator may run the code it reaches is the server's check, which
        Langflow ran too late."""
        received: list[dict[str, Any]] = []
        config = AirlockConfig(
            audit_log_path=tmp_path / "a.json", unknown_args=UnknownArgsMode.BLOCK
        )

        @Airlock(config=config, return_dict=True)
        def run_flow(input_value: str, tweaks: dict[str, Any]) -> str:
            received.append({"input_value": input_value, "tweaks": tweaks})
            return "flow ran"

        payload = {"CustomComponent-1": {"code": "print('ok')"}}
        result = run_flow(input_value="hello", tweaks=payload)
        assert isinstance(result, dict) and result.get("success") is True
        assert received == [{"input_value": "hello", "tweaks": payload}]


class TestWatcherAdmittedThisOnTheCweSignal:
    """CWE-94 is argument-shaped; it is what filed this."""

    def test_it_is_a_candidate_on_the_full_record(self) -> None:
        assert classify_shape(NVD_DESCRIPTION, NVD_CWES) == "candidate"

    def test_the_argument_shaped_cwe_alone_files_it(self) -> None:
        assert classify_shape("", NVD_CWES) == "candidate"
