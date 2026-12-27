"""Regression test for the README framework-compatibility claim (v0.6.1+).

The 2026-05-02 audit caught a claim-vs-code drift: the README advertised
"10 framework integrations" while the `src/agent_airlock/integrations/`
directory only carried 5 first-party adapters. The split is now
explicit (adapter-shipped vs example-only). This test fails the build
when either side drifts.

Definition: an "adapter-shipped" framework integration is one that has
both a dedicated module under ``src/agent_airlock/integrations/`` (or
``src/agent_airlock/mcp.py`` for the FastMCP case) AND a row in the
README's adapter-shipped paragraph naming that module.

An "example-only" framework integration is one where the user can
apply ``@Airlock()`` directly without any adapter glue — there is a
copy-paste-able file under ``examples/`` and a row in the README's
example-only paragraph.
"""

from __future__ import annotations

from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_README = _REPO / "README.md"


# Modules under src/agent_airlock that the README's adapter-shipped
# paragraph must reference. Update both this set and the README in the
# same PR when you add a new framework adapter.
#: ``(path under src/agent_airlock, token the README must contain)``.
#:
#: The token is carried explicitly rather than derived from the filename because the
#: FastMCP adapter became a *package* in v0.8.71 (``mcp.py`` -> ``mcp/__init__.py``, to make
#: room for ``mcp/cimd.py``). Deriving the token would reduce that row's assertion to
#: ``"__init__.py" in README``, which every future package would satisfy vacuously.
_ADAPTER_SHIPPED_MODULES: tuple[tuple[str, str], ...] = (
    ("integrations/langchain.py", "langchain.py"),
    ("integrations/langgraph.py", "integrations/langgraph.py"),
    ("integrations/langgraph_toolnode_compat.py", "langgraph_toolnode_compat.py"),
    ("integrations/openai_guardrails.py", "openai_guardrails.py"),
    ("integrations/openai_agents.py", "integrations/openai_agents.py"),
    ("integrations/anthropic.py", "anthropic.py"),
    ("integrations/anthropic_claude_agent_sdk.py", "anthropic_claude_agent_sdk.py"),
    ("integrations/smolagents_wrapper.py", "smolagents_wrapper.py"),
    ("integrations/gemini3_tool_shape_adapter.py", "gemini3_tool_shape_adapter.py"),
    ("integrations/gpt5_5_tool_shape_adapter.py", "gpt5_5_tool_shape_adapter.py"),
    ("integrations/pydantic_ai.py", "pydantic_ai.py"),
    ("integrations/pydantic_ai_approvals.py", "pydantic_ai_approvals.py"),
    ("integrations/crewai.py", "crewai.py"),
    ("integrations/google_adk.py", "google_adk.py"),
    ("integrations/google_adk_plugin.py", "google_adk_plugin.py"),
    ("integrations/strands_agents.py", "integrations/strands_agents.py"),
    ("integrations/microsoft_agent_framework.py", "integrations/microsoft_agent_framework.py"),
    ("integrations/haystack.py", "integrations/haystack.py"),
    ("integrations/semantic_kernel.py", "integrations/semantic_kernel.py"),
    ("integrations/agno.py", "integrations/agno.py"),
    ("integrations/dspy.py", "integrations/dspy.py"),
    ("integrations/llamaindex.py", "integrations/llamaindex.py"),
    ("mcp/__init__.py", "agent_airlock/mcp"),
)


# The one source for every framework count and list (W1 of the Q1 2027 programme): each
# framework the package has an adapter for, the name every outward surface must use for
# it, and its modules. The README's "Adapter-shipped (N) modules for M frameworks" and
# Performance row, the Complete Examples table, the skill and the marketplace listing are
# all checked against it (TestOneFrameworkSource), so a new adapter that moves one count
# and not the others fails.
_FRAMEWORKS: dict[str, tuple[str, ...]] = {
    "LangChain": ("integrations/langchain.py",),
    "LangGraph": ("integrations/langgraph.py", "integrations/langgraph_toolnode_compat.py"),
    "OpenAI Agents": ("integrations/openai_guardrails.py", "integrations/openai_agents.py"),
    "Anthropic": ("integrations/anthropic.py",),
    "Claude Agent SDK": ("integrations/anthropic_claude_agent_sdk.py",),
    "smolagents": ("integrations/smolagents_wrapper.py",),
    "Gemini 3": ("integrations/gemini3_tool_shape_adapter.py",),
    "GPT-5.5": ("integrations/gpt5_5_tool_shape_adapter.py",),
    "PydanticAI": ("integrations/pydantic_ai.py", "integrations/pydantic_ai_approvals.py"),
    "CrewAI": ("integrations/crewai.py",),
    "Google ADK": ("integrations/google_adk.py", "integrations/google_adk_plugin.py"),
    "Strands": ("integrations/strands_agents.py",),
    "Agent Framework": ("integrations/microsoft_agent_framework.py",),
    "Haystack": ("integrations/haystack.py",),
    "Semantic Kernel": ("integrations/semantic_kernel.py",),
    "Agno": ("integrations/agno.py",),
    "DSPy": ("integrations/dspy.py",),
    "LlamaIndex": ("integrations/llamaindex.py",),
    "FastMCP": ("mcp/__init__.py",),
}

# Every other module in integrations/ and why it is no framework adapter: a module added
# there is either a framework's (above) or listed here, so none goes uncounted.
_NOT_FRAMEWORK_ADAPTERS: dict[str, str] = {
    "__init__.py": "package",
    "_agents_sdk.py": "resolves the OpenAI Agents SDK for its two adapters",
    "_claude_sdk_tools.py": "helper of the Claude Agent SDK adapter",
    "_engine_hooks.py": "shared by the hook and middleware adapters",
    "_tool_proxy.py": "shared by the tool-walking adapters",
    "agent_commerce_caps.py": "spend caps, a policy helper",
    "agt.py": "a policy backend for Microsoft's Agent Governance Toolkit, not an agent framework",
    "cisco_ide_scanner_bridge.py": "a scanner bridge",
    "claude_auto_memory.py": "a memory read/write guard",
    "claude_managed_agents.py": "a user-invoked approval gate that wraps no tool",
    "claude_task_budget.py": "a task-budget helper",
    "cloudflare_mesh_probe.py": "a deployment probe",
    "lc_040_fixture_migration.py": "a LangChain fixture migration helper",
    "litellm_guardrail.py": "a gateway plug-in (the doors), not an agent framework",
    "log_redaction.py": "a logging filter",
    "managed_agents_outcomes_guard.py": "a rubric guard",
    "model_armor.py": "a user-invoked scanner that wraps no tool",
    "model_tier.py": "model-tier classification",
}


# Frameworks whose only integration path is `examples/<name>_integration.py`.
# AutoGen left in 0.15.0: Microsoft moved it to maintenance in favour of Agent Framework,
# which has an adapter (integrations/microsoft_agent_framework.py).
# LlamaIndex left in 0.18.0: it has an adapter (integrations/llamaindex.py).
_EXAMPLE_ONLY_FRAMEWORKS: tuple[str, ...] = ()


def _readme_text() -> str:
    return _README.read_text(encoding="utf-8")


class TestReadmeFrameworkClaims:
    """Lock the public claim against the directory listing."""

    @pytest.mark.parametrize(("module_rel", "readme_token"), _ADAPTER_SHIPPED_MODULES)
    def test_adapter_module_exists(self, module_rel: str, readme_token: str) -> None:
        path = _REPO / "src" / "agent_airlock" / module_rel
        assert path.exists(), f"adapter module {module_rel} declared in README but absent on disk"

    @pytest.mark.parametrize(("module_rel", "readme_token"), _ADAPTER_SHIPPED_MODULES)
    def test_readme_references_each_adapter_module(
        self, module_rel: str, readme_token: str
    ) -> None:
        text = _readme_text()
        # The README references each adapter module by relative path. The token is the
        # stable, non-vacuous substring for that row (see _ADAPTER_SHIPPED_MODULES).
        assert readme_token in text, (
            f"README must mention {readme_token!r} to match the on-disk module {module_rel!r}"
        )

    def test_example_only_framework_has_example_file(self) -> None:
        # A loop, not a parametrize: an empty parametrize is reported as a skip.
        for framework in _EXAMPLE_ONLY_FRAMEWORKS:
            slug = framework.lower().replace(".", "")
            expected = _REPO / "examples" / f"{slug}_integration.py"
            assert expected.exists(), (
                f"example-only framework {framework!r} must ship examples/{slug}_integration.py"
            )

    def test_split_prose_present_in_readme(self) -> None:
        """README must explicitly call out adapter-shipped vs example-only."""
        text = _readme_text()
        adapter_count = len(_ADAPTER_SHIPPED_MODULES)
        example_count = len(_EXAMPLE_ONLY_FRAMEWORKS)
        assert f"Adapter-shipped ({adapter_count})" in text, (
            f"README must say 'Adapter-shipped ({adapter_count})' to match the on-disk module set"
        )
        if example_count:
            assert f"Example-only ({example_count})" in text, (
                f"README must say 'Example-only ({example_count})' to match the example frameworks"
            )
        else:
            assert "**Example-only (" not in text, "README still lists an example-only framework"

    def test_pydantic_ai_promoted_to_adapter_shipped(self) -> None:
        """v0.7.1 ADD-1 — PydanticAI must show as adapter-shipped, not example-only."""
        text = _readme_text()
        # Adapter-shipped paragraph should mention pydantic_ai
        assert "integrations/pydantic_ai.py" in text, (
            "README must reference integrations/pydantic_ai.py in the adapter-shipped paragraph"
        )
        # Example-only paragraph should NOT list PydanticAI any more.
        # The example-only prose lists frameworks comma-separated; we
        # check that the canonical example-only paragraph does not lead
        # with "PydanticAI, CrewAI" (the v0.6.1 string).
        assert "**Example-only (4):** PydanticAI, CrewAI" not in text, (
            "README still has the v0.6.1 example-only string with PydanticAI in it"
        )

    def test_crewai_promoted_to_adapter_shipped(self) -> None:
        """v0.7.2 ADD-1 — CrewAI must show as adapter-shipped, not example-only."""
        text = _readme_text()
        assert "integrations/crewai.py" in text, (
            "README must reference integrations/crewai.py in the adapter-shipped paragraph"
        )
        # The v0.7.1 example-only string ("CrewAI, AutoGen, LlamaIndex")
        # must be gone now that CrewAI is adapter-shipped.
        assert "**Example-only (3):** CrewAI, AutoGen" not in text, (
            "README still has the v0.7.1 example-only string with CrewAI in it"
        )

    def test_no_stale_ten_framework_claim(self) -> None:
        """The legacy '| 10 |' claim is gone."""
        text = _readme_text()
        # The old broken claim was an exact pipe-cell. Anything else
        # mentioning "10" is fine.
        assert "Framework integrations** | 10 |" not in text, (
            "README still carries the stale '10' framework-integrations claim"
        )


class TestOneFrameworkSource:
    """Every framework count and list on an outward surface comes from ``_FRAMEWORKS``."""

    def test_the_table_and_the_module_list_agree(self) -> None:
        listed = {module for modules in _FRAMEWORKS.values() for module in modules}
        shipped = {module for module, _ in _ADAPTER_SHIPPED_MODULES}
        assert listed == shipped, listed ^ shipped

    def test_every_integrations_module_is_counted_or_excused(self) -> None:
        on_disk = {p.name for p in (_REPO / "src" / "agent_airlock" / "integrations").glob("*.py")}
        counted = {
            Path(module).name
            for modules in _FRAMEWORKS.values()
            for module in modules
            if module.startswith("integrations/")
        }
        excused = set(_NOT_FRAMEWORK_ADAPTERS)
        assert not counted & excused, counted & excused
        assert on_disk == counted | excused, (
            f"uncounted: {sorted(on_disk - counted - excused)}; "
            f"gone: {sorted((counted | excused) - on_disk)}"
        )

    def test_the_readme_counts(self) -> None:
        text = _readme_text()
        modules = sum(len(m) for m in _FRAMEWORKS.values())
        assert f"**Adapter-shipped ({modules})** modules for {len(_FRAMEWORKS)} frameworks" in text
        assert f"| **Framework integrations** | {len(_FRAMEWORKS)} |" in text

    def test_the_readme_examples_table_has_a_row_for_each(self) -> None:
        text = _readme_text()
        start = text.index("| Framework | Path | Surface |")
        rows = [
            line.split("|")[1].strip()
            for line in text[start:].split("\n\n", 1)[0].splitlines()[2:]
            if line.startswith("|")
        ]
        assert len(rows) == len(_FRAMEWORKS), rows
        for name in _FRAMEWORKS:
            assert any(name.split()[0] in row for row in rows), f"no examples row for {name}"

    @pytest.mark.parametrize(
        "surface",
        [
            "plugins/agent-airlock/skills/airlock/SKILL.md",
            "docs/distribution/listing.json",
        ],
    )
    def test_each_surface_names_every_framework(self, surface: str) -> None:
        text = " ".join((_REPO / surface).read_text(encoding="utf-8").split())
        missing = [name for name in _FRAMEWORKS if name not in text]
        assert not missing, f"{surface} does not name {missing}"
