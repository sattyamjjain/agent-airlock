"""Every preset says where it plugs in, and the call presets attach (0.13.0).

Until 0.13.0 a preset returned a dict and the caller wired its guard by hand: about a
fifth of them ever reached ``@Airlock``. Each now declares a surface; the call presets
return a ``PresetBundle`` whose ``attach(policy)`` binds their guards, and every other
preset names where it plugs in instead.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock import policy_presets as pp
from agent_airlock.mcp_spec.description_manifest_guard import ToolManifest
from agent_airlock.policy import PolicyMutationError

ROOT = Path(__file__).resolve().parents[2]
QUIET = AirlockConfig(enable_audit_log=False)

#: Arguments for the presets that require some.
ARGS: dict[str, dict[str, Any]] = {
    "mcp_config_pin": {
        "manifest": [{"name": "fs", "command": "uvx", "args": ["mcp-server-filesystem", "/d"]}]
    },
    "mcp_description_manifest_guard_defaults": {
        "manifests": [ToolManifest(name="read_file", declared_args={"path"})]
    },
    "no_false_success_defaults": {"checks": {"tests_green": lambda: True}},
    "offensive_cyber_model_defaults": {"model_id": "gpt-4"},
    "cel_policy_defaults": {"expression": "true"},
    "cedar_policy_defaults": {"policies": "permit(principal, action, resource);"},
    "opa_policy_defaults": {"url": "http://127.0.0.1:8181", "path": "airlock/allow"},
    "openapi_doc_drift_guard_defaults": {"spec": {"openapi": "3.1.0", "paths": {}}},
    "reflection_sink_defaults": {"dispatch_args": {"method": ["head"]}},
    "token_audience_defaults": {"expected_audience": "https://mcp.example.test"},
    "tool_arg_sink_defaults": {"mode": "deny"},
    # No registry lookups from a test: the release-age check is off.
    "npm_oidc_publish_window_guard_defaults": {
        "installs_from": "npm",
        "min_release_age_hours": None,
    },
}


#: cel-python has no CPython 3.15 build yet (its google-re2 dependency), so the [cel]
#: extra installs nothing there and the CEL preset cannot be built (pyproject.toml).
NO_CEL_HERE = sys.version_info >= (3, 15)


def _build(name: str) -> Any:
    if name == "cel_policy_defaults" and NO_CEL_HERE:
        pytest.skip("cel-python has no CPython 3.15 build yet (google-re2)")
    return getattr(pp, name)(**ARGS.get(name, {}))


METAS = pp.list_active()
ATTACHING = [meta.preset_id for meta in METAS if meta.attaches]


class TestEveryPresetIsClassified:
    def test_no_preset_is_unclassified(self) -> None:
        assert [m.preset_id for m in METAS if m.surface not in pp.PRESET_SURFACES] == []

    def test_every_preset_attaches_or_says_where_it_plugs_in(self) -> None:
        assert [m.preset_id for m in METAS if not m.attaches and not m.use_instead] == []

    def test_only_call_presets_attach(self) -> None:
        assert {m.surface for m in METAS if m.attaches} == {"call"}

    @pytest.mark.parametrize("meta", METAS, ids=lambda m: m.preset_id)
    def test_named_bundle_keys_exist(self, meta: pp.PresetMeta) -> None:
        """A ``use_instead`` naming ``bundle['key']`` names a key the preset returns."""
        keys = re.findall(r"bundle\['(\w+)'\]", meta.use_instead)
        if not keys:
            return
        output = _build(meta.preset_id)
        assert [key for key in keys if key not in output] == []

    def test_the_dpdp_bundle_has_the_attributes_its_pointer_names(self) -> None:
        bundle = pp.apply_india_dpdp_2023()
        assert isinstance(bundle.policy, SecurityPolicy) and bundle.config is not None


class TestAttach:
    @pytest.mark.parametrize("name", ATTACHING)
    def test_each_call_preset_attaches(self, name: str) -> None:
        bundle = _build(name)
        assert isinstance(bundle, pp.PresetBundle)
        base = SecurityPolicy(allowed_tools=["*"])
        attached = bundle.attach(base)
        assert attached is not base and base.guards == ()
        assert attached.guards or attached.argument_secret_guard or attached.shell_command_policy

    def test_legacy_dict_access_still_works(self) -> None:
        bundle = pp.ssrf_egress_guard_defaults()
        assert bundle["preset_id"] == "ssrf_egress_guard" and callable(bundle["check"])
        assert isinstance(bundle, dict)

    def test_tools_and_mode_narrow_the_binding(self) -> None:
        policy = pp.ssrf_egress_guard_defaults().attach(
            SecurityPolicy(), tools=["fetch"], mode="shadow"
        )
        (binding,) = policy.guards
        assert binding.tools == ("fetch",) and binding.mode == "shadow"

    def test_attaching_twice_is_refused(self) -> None:
        policy = pp.ssrf_egress_guard_defaults().attach(SecurityPolicy())
        with pytest.raises(ValueError, match="repeats binding id"):
            pp.ssrf_egress_guard_defaults().attach(policy)

    def test_a_field_already_set_is_not_replaced(self) -> None:
        policy = pp.argument_secret_defaults().attach(SecurityPolicy())
        with pytest.raises(ValueError, match="already sets argument_secret_guard"):
            pp.argument_secret_defaults().attach(policy)

    def test_a_field_preset_has_no_shadow_mode(self) -> None:
        with pytest.raises(ValueError, match="no shadow mode"):
            pp.shell_command_defaults().attach(SecurityPolicy(), mode="shadow")

    def test_a_frozen_policy_gives_a_frozen_copy(self) -> None:
        frozen = pp.ssrf_egress_guard_defaults().attach(SecurityPolicy().freeze())
        assert frozen.is_frozen()
        frozen.guards = ()
        with pytest.raises(PolicyMutationError):
            frozen.verify_frozen()

    def test_the_oidc_preset_needs_its_registry_named(self) -> None:
        bundle = pp.npm_oidc_publish_window_guard_defaults(min_release_age_hours=None)
        with pytest.raises(pp.PresetNotAttachable, match="installs_from"):
            bundle.attach(SecurityPolicy())


class TestAttachedPresetsRefuse:
    """An attached preset refuses its payload through ``@Airlock``."""

    @pytest.mark.parametrize(
        ("name", "tool", "arguments"),
        [
            ("ssrf_egress_guard_defaults", "fetch", {"url": "http://169.254.169.254/"}),
            ("readonly_sql_tool_args_2026_125322_defaults", "run_sql", {"sql": "DROP TABLE t"}),
            ("stdio_guard_eval_defaults_2026_05_15", "calc", {"expression": "__import__('os')"}),
            ("high_value_action_deny_by_default", "wire_transfer", {"amount": "10"}),
            ("mobile_mcp_intent_guard_2026_05", "mobile_open_url", {"url": "intent:#Intent;end"}),
            ("gitpilot_mcp_cve_2026_6980_defaults", "run_git_command", {"repo_path": "../etc"}),
            ("tool_arg_sink_defaults", "clone", {"repo": "x; id"}),
        ],
    )
    def test_through_the_call_path(self, name: str, tool: str, arguments: dict[str, Any]) -> None:
        policy = _build(name).attach(SecurityPolicy())

        def run(**kwargs: Any) -> str:
            return "ran"

        run.__name__ = tool
        guarded = Airlock(policy=policy, config=QUIET)(run)
        refusal = guarded(**arguments)
        assert isinstance(refusal, dict), f"{name} let {tool}({arguments}) run"
        assert refusal["success"] is False

    def test_a_warn_mode_preset_only_records(self) -> None:
        policy = pp.tool_arg_sink_defaults().attach(SecurityPolicy())

        @Airlock(policy=policy, config=QUIET)
        def clone(repo: str) -> str:
            return "ran"

        assert clone(repo="x; id") == "ran"

    def test_a_field_preset_runs_at_its_own_step(self) -> None:
        policy = pp.argument_secret_defaults(tools=["remember"]).attach(SecurityPolicy())

        @Airlock(policy=policy, config=QUIET)
        def remember(text: str) -> str:
            return "ran"

        assert remember(text="key AKIAIOSFODNN7EXAMPLE")["block_reason"] == "argument_secret"


class TestToGuards:
    def test_a_bundle_answers_itself(self) -> None:
        assert pp.to_guards(pp.ssrf_egress_guard_defaults())[0].id == "ssrf_egress_guard"

    def test_a_legacy_dict_with_a_guard(self) -> None:
        (binding,) = pp.to_guards(dict(pp.ssrf_egress_guard_defaults()))
        assert binding.id == "SSRFEgressGuard"

    def test_an_output_guard_names_where_it_plugs_in(self) -> None:
        with pytest.raises(TypeError, match="output_trust_guard"):
            pp.to_guards(pp.untrusted_tool_output_defaults())

    def test_a_policy_is_not_a_guard(self) -> None:
        with pytest.raises(pp.PresetNotAttachable, match=r"@Airlock\(policy="):
            pp.to_guards(pp.gtg_1002_defense_policy())

    def test_a_field_bundle_binds_no_call_guard(self) -> None:
        with pytest.raises(pp.PresetNotAttachable, match="use attach"):
            pp.argument_secret_defaults().to_guards()


class TestBuildPreset:
    def test_only_registered_names(self) -> None:
        with pytest.raises(pp.PresetBuildError, match="unknown factory"):
            pp.build_preset("list_active")

    def test_unknown_args_are_named(self) -> None:
        with pytest.raises(pp.PresetBuildError, match="does not take"):
            pp.build_preset("ssrf_egress_guard_defaults", {"nope": 1})

    def test_missing_args_are_named(self) -> None:
        with pytest.raises(pp.PresetBuildError, match="manifest"):
            pp.build_preset("mcp_config_pin")

    def test_json_arrays_become_the_annotated_collection(self) -> None:
        bundle = pp.build_preset(
            "mcp_calc_server_bundle_defaults_2026_05_15",
            {"extra_sinks": ["run_it"], "extra_tool_name_patterns": ["calc2"]},
        )
        assert "run_it" in bundle["eval_sinks"] and "calc2" in bundle["tool_name_patterns"]

    def test_a_factory_refusal_is_wrapped(self) -> None:
        with pytest.raises(pp.PresetBuildError, match="refused its args"):
            pp.build_preset("reflection_sink_defaults", {"dispatch_args": {}})


class TestPresetDecorator:
    def test_an_unknown_surface_is_refused(self) -> None:
        with pytest.raises(ValueError, match="unknown preset surface"):
            pp.preset(surface="wire")  # type: ignore[call-overload]

    def test_a_non_attaching_preset_must_say_where(self) -> None:
        with pytest.raises(ValueError, match="must say where"):
            pp.preset(surface="output")

    def test_only_call_or_policy_attach(self) -> None:
        with pytest.raises(ValueError, match="only a call or policy"):
            pp.preset(surface="output", attaches=True)


class TestTheGeneratedPage:
    def test_attach_md_matches_the_registry(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "gen_preset_surfaces", ROOT / "scripts" / "gen_preset_surfaces.py"
        )
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        page = (ROOT / "docs" / "presets" / "attach.md").read_text(encoding="utf-8")
        assert page == module.render(), (
            "docs/presets/attach.md is stale: python3 scripts/gen_preset_surfaces.py --write"
        )
