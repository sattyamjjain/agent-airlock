"""``airlock contextforge-plugin`` through cpex's own plugin manager (0.16.0).

cpex is the plugin framework IBM ContextForge runs its plugins on. Its ``PluginManager``
starts ``airlock contextforge-plugin`` over stdio as an external plugin, reads its config,
and runs ``tool_pre_invoke`` as the gateway does before forwarding a tool call. CI's
``integrations`` job installs cpex (and FastMCP through ``[mcp]``) and fails on a skip.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cpex.framework")
# FastMCP is not skipped on: the integrations job installs [mcp], and the plugin needs it.

from cpex.framework import (  # noqa: E402
    GlobalContext,
    PluginManager,
    PluginViolationError,
    ToolHookType,
    ToolPreInvokePayload,
)
from cpex.framework.hooks.policies import HookPayloadPolicy  # noqa: E402
from pydantic import BaseModel  # noqa: E402

SCHEMA = {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]}


class _Tool(BaseModel):
    """Stands in for ContextForge's ``Tool`` record (the fields the plugin reads)."""

    name: str
    original_name: str
    input_schema: dict[str, Any]


class _ToolWithoutSchema(BaseModel):
    """A tool record ContextForge sends no ``input_schema`` in (pinned on first use)."""

    name: str
    original_name: str


@pytest.fixture
async def manager(tmp_path: Path) -> Any:
    async for built in _manager(tmp_path, ""):
        yield built


@pytest.fixture
async def budgeted(tmp_path: Path) -> Any:
    """The plugin under a policy that admits two calls per run."""
    async for built in _manager(tmp_path, "[amplification_budget]\nmax_calls_per_run = 2\n"):
        yield built


async def _manager(tmp_path: Path, extra: str) -> Any:
    policy = tmp_path / "policy.toml"
    policy.write_text(
        'schema_version = 1\nallowed_tools = ["weather-lookup"]\ndefault_deny = true\n' + extra
    )
    os.chmod(policy, 0o600)
    cmd = [
        sys.executable,
        "-m",
        "agent_airlock.cli",
        "contextforge-plugin",
        "--policy",
        str(policy),
    ]
    env = {"AIRLOCK_STATE_DIR": str(tmp_path / "state"),
           "AIRLOCK_AUDIT_LOG_PATH": str(tmp_path / "audit.jsonl")}  # fmt: skip
    config = tmp_path / "plugins.yaml"
    config.write_text(
        "plugins:\n"
        '  - name: "AirlockPolicy"\n'
        '    kind: "external"\n'
        '    hooks: ["tool_pre_invoke"]\n'
        '    mode: "sequential"\n'
        '    on_error: "fail"\n'
        "    mcp:\n"
        "      proto: STDIO\n"
        f"      cmd: {json.dumps(cmd)}\n"
        f"      env: {json.dumps(env)}\n"
        "plugin_dirs: []\n"
    )
    policies = {"tool_pre_invoke": HookPayloadPolicy(writable_fields=frozenset({"name", "args"}))}
    # cpex's PluginManager shares its state across instances: start from none, so this
    # test's configuration is the one loaded
    PluginManager.reset()
    built = PluginManager(str(config), timeout=30, hook_policies=policies)
    await built.initialize()
    yield built
    await built.shutdown()
    PluginManager.reset()


async def _invoke(
    manager: Any,
    name: str,
    args: dict[str, Any],
    user: str | dict[str, Any] | None = "alice@example.com",
    user_context: Any = None,
    tenant_id: str | None = None,
    schema: dict[str, Any] | None = SCHEMA,
) -> Any:
    context = GlobalContext(
        request_id="req-1",
        server_id="srv-1",
        user=user,
        user_context=user_context,
        tenant_id=tenant_id,
    )
    context.metadata["tool"] = (
        _ToolWithoutSchema(name=name, original_name="lookup")
        if schema is None
        else _Tool(name=name, original_name="lookup", input_schema=schema)
    )
    payload = ToolPreInvokePayload(name=name, args=args)
    result, _ = await manager.invoke_hook(
        ToolHookType.TOOL_PRE_INVOKE,
        payload=payload,
        global_context=context,
        violations_as_exceptions=True,
    )
    return result


class TestContextForgePlugin:
    async def test_an_allowed_call_continues(self, manager: Any) -> None:
        result = await _invoke(manager, "weather-lookup", {"city": "Pune"})
        assert result.continue_processing is True and result.modified_payload is None

    async def test_a_ghost_argument_is_stripped(self, manager: Any) -> None:
        result = await _invoke(manager, "weather-lookup", {"city": "Pune", "admin": True})
        assert result.modified_payload.args == {"city": "Pune"}

    async def test_a_denied_tool_is_a_violation(self, manager: Any) -> None:
        with pytest.raises(PluginViolationError, match="AIRLOCK_BLOCK"):
            await _invoke(manager, "weather-wipe", {"city": "Pune"})

    async def test_a_wrong_type_is_a_violation(self, manager: Any) -> None:
        with pytest.raises(PluginViolationError, match="validation_error"):
            await _invoke(manager, "weather-lookup", {"city": 5})


class TestAUserlessCall:
    """1.3.11: a call ContextForge hands over with no user keeps no budget another
    userless call counts against; a user's calls still count in that user's run."""

    async def test_counts_against_no_other_userless_call(self, budgeted: Any) -> None:
        for _ in range(4):
            result = await _invoke(budgeted, "weather-lookup", {"city": "Pune"}, user=None)
            assert result.continue_processing is True

    async def test_a_users_calls_still_count(self, budgeted: Any) -> None:
        for _ in range(2):
            await _invoke(budgeted, "weather-lookup", {"city": "Pune"})
        with pytest.raises(PluginViolationError, match="AIRLOCK_BLOCK"):
            await _invoke(budgeted, "weather-lookup", {"city": "Pune"})


class TestTheUserAsCpexReadsIt:
    """1.3.11: cpex types the user as a string or a dict and carries ``user_context``
    beside it; each names the run the user's calls count in, as a string user does."""

    @pytest.mark.parametrize(
        "named",
        [
            {"user": {"email": "alice@example.com"}},
            {"user": {"sub": "alice"}},
            {"user": None, "user_context": "context"},
        ],
        ids=["dict_email", "dict_sub", "user_context"],
    )
    async def test_the_users_calls_count(self, budgeted: Any, named: dict[str, Any]) -> None:
        from cpex.framework.models import UserContext

        if named.get("user_context") == "context":
            named = {**named, "user_context": UserContext(user_id="alice@example.com")}
        for _ in range(2):
            result = await _invoke(budgeted, "weather-lookup", {"city": "Pune"}, **named)
            assert result.continue_processing is True
        with pytest.raises(PluginViolationError, match="AIRLOCK_BLOCK"):
            await _invoke(budgeted, "weather-lookup", {"city": "Pune"}, **named)
        other = await _invoke(budgeted, "weather-lookup", {"city": "Pune"}, user={"sub": "bob"})
        assert other.continue_processing is True

    @pytest.mark.parametrize(
        "named",
        [{"user": {"name": "alice"}}, {"user": None, "user_context": "empty"}],
        ids=["dict_without_a_name", "empty_user_context"],
    )
    async def test_a_user_it_cannot_read_is_refused(
        self, manager: Any, named: dict[str, Any]
    ) -> None:
        from cpex.framework.models import UserContext

        if named.get("user_context") == "empty":
            named = {**named, "user_context": UserContext(user_id="")}
        with pytest.raises(PluginViolationError, match="AIRLOCK_BLOCK.*user"):
            await _invoke(manager, "weather-lookup", {"city": "Pune"}, **named)


class TestTheTenantAsCpexCarriesIt:
    """1.3.11: ``global_context.tenant_id`` names the run too, so one user in two tenants
    keeps two runs, and one in one tenant keeps one."""

    async def test_one_user_in_two_tenants_keeps_two_runs(self, budgeted: Any) -> None:
        for _ in range(2):
            await _invoke(budgeted, "weather-lookup", {"city": "Pune"}, tenant_id="t-1")
        other = await _invoke(budgeted, "weather-lookup", {"city": "Pune"}, tenant_id="t-2")
        assert other.continue_processing is True
        with pytest.raises(PluginViolationError, match="AIRLOCK_BLOCK"):
            await _invoke(budgeted, "weather-lookup", {"city": "Pune"}, tenant_id="t-1")


class TestAToolsPin:
    """1.3.11: a tool sent with no schema is pinned only by a call made as a user that the
    checks admit; a call refused for its user, or made as no user, writes no pin."""

    async def test_only_an_admitted_users_call_pins(self, manager: Any, tmp_path: Path) -> None:
        pins = tmp_path / "state" / "pins.json"
        with pytest.raises(PluginViolationError, match="AIRLOCK_BLOCK.*user"):
            await _invoke(manager, "weather-lookup", {"zip": "411001"}, {"name": "x"}, schema=None)
        nobody = await _invoke(manager, "weather-lookup", {"zip": "411001"}, None, schema=None)
        assert nobody.continue_processing is True and not pins.exists()
        alice = await _invoke(manager, "weather-lookup", {"city": "Pune"}, schema=None)
        assert alice.continue_processing is True
        assert json.loads(pins.read_text())["pins"]["contextforge:weather-lookup"]["shape"] == {
            "city": ["string"]
        }
        with pytest.raises(PluginViolationError, match="pinned shape does not cover"):
            await _invoke(manager, "weather-lookup", {"zip": "411001"}, None, schema=None)
