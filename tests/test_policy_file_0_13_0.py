"""A SecurityPolicy from a declarative TOML or JSON file, reloaded live (0.13.0).

Until 0.13.0 a policy existed only as Python. ``agent_airlock.policy_file`` builds one
(and an ``AirlockConfig``) from a file that names the same fields, refuses anything it
cannot read exactly, and ``PolicyFile`` reloads it without handing every agent a fresh
rate-limit bucket.
"""

from __future__ import annotations

import dataclasses
import json
import os
from importlib import resources
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock import policy_file as pf
from agent_airlock.capabilities import Capability
from agent_airlock.cli.policy import main as policy_cli
from agent_airlock.guards import GuardCall, GuardResult
from agent_airlock.sanitizer import SensitiveDataType

QUIET = AirlockConfig(enable_audit_log=False)

BASE = """schema_version = 1
allowed_tools = ["run_sql", "fetch", "remember"]
default_deny = true
rate_limits = { run_sql = "1/hour" }

[capability_policy]
granted = ["FILESYSTEM_READ", "NETWORK_HTTPS"]
denied = ["PROCESS_SHELL"]

[tool_arg_sink_guard]
shell_args = ["repo"]

[argument_secret_guard]
detectors = ["aws_key"]
tools = ["remember"]

[model_tier_budget]
strict_tier = "standard"
tiers = { standard = { max_cost_cents = 50 } }

[[guards]]
preset = "ssrf_egress_guard_defaults"
tools = ["fetch"]

[[guards]]
ref = "no_drop"
id = "no_drop"
tools = ["run_sql"]

[airlock]
mask_secrets = true
"""


class NoDrop:
    def check_call(self, call: GuardCall) -> GuardResult:
        if "drop" in str(call.arguments.get("sql", "")).lower():
            return GuardResult.deny("no_drop", "no DROP")
        return GuardResult.allow()


REFS: dict[str, Any] = {"no_drop": NoDrop()}


def _write(tmp_path: Path, text: str, name: str = "policy.toml", mode: int = 0o600) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


def _with(text: str) -> str:
    """BASE with ``text`` inserted after the schema_version line."""
    return BASE.replace("schema_version = 1\n", f"schema_version = 1\n{text}\n", 1)


class TestEveryFieldHasASpelling:
    def test_every_public_policy_field_is_spelled_or_excused(self) -> None:
        public = {f.name for f in dataclasses.fields(SecurityPolicy) if not f.name.startswith("_")}
        spelled = (
            set(pf.SCALAR_FIELDS)
            | set(pf.SECTION_FIELDS)
            | set(pf.REF_FIELDS)
            | set(pf.LIST_FIELDS)
            | set(pf._NOT_IN_FILE)
        )
        assert public == spelled

    def test_the_document_model_matches(self) -> None:
        names = set(pf.PolicyDocument.model_fields) - {"schema_version", "freeze", "airlock"}
        assert names == set(pf.SCALAR_FIELDS) | set(pf.SECTION_FIELDS) | set(pf.REF_FIELDS) | set(
            pf.LIST_FIELDS
        )
        assert set(pf._section_classes()) == set(pf.SECTION_FIELDS)


class TestLoad:
    def test_the_toml_file_builds_its_policy(self, tmp_path: Path) -> None:
        loaded = pf.load_policy_file(_write(tmp_path, BASE), refs=REFS)
        policy = loaded.policy
        assert policy.is_frozen()
        assert [b.id for b in policy.guards] == ["ssrf_egress_guard", "no_drop"]
        assert policy.guards[0].tools == ("fetch",)
        assert policy.capability_policy is not None
        assert (
            policy.capability_policy.granted
            == Capability.FILESYSTEM_READ | Capability.NETWORK_HTTPS
        )
        assert policy.tool_arg_sink_guard is not None
        assert policy.tool_arg_sink_guard.shell_args == frozenset({"repo"})
        assert policy.argument_secret_guard is not None
        assert policy.argument_secret_guard.detectors == (SensitiveDataType.AWS_KEY,)
        assert policy.model_tier_budget is not None
        assert policy.model_tier_budget.tiers["standard"].max_cost_cents == 50
        assert loaded.config is not None and loaded.config.mask_secrets is True

    def test_json_spells_the_same_policy(self, tmp_path: Path) -> None:
        import tomllib

        document = tomllib.loads(BASE)
        toml = pf.load_policy_file(_write(tmp_path, BASE), refs=REFS)
        json_path = _write(tmp_path, json.dumps(document), "policy.json")
        assert pf.load_policy_file(json_path, refs=REFS).policy._compute_policy_digest() == (
            toml.policy._compute_policy_digest()
        )

    def test_it_drives_airlock(self, tmp_path: Path) -> None:
        policy = pf.load_policy_file(_write(tmp_path, BASE), refs=REFS).policy

        @Airlock(policy=policy, config=QUIET)
        def run_sql(sql: str) -> str:
            return "ran"

        assert run_sql(sql="DROP t")["block_reason"] == "guard_denied"

    def test_freeze_false_and_shadow(self, tmp_path: Path) -> None:
        text = _with('freeze = false\nenforcement = "shadow"')
        policy = pf.load_policy_file(_write(tmp_path, text), refs=REFS).policy
        assert not policy.is_frozen() and policy.enforcement == "shadow"

    def test_an_env_value(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_TEST_WATERMARK", "s3cret")
        text = BASE + (
            '\n[trace_redaction]\nenabled = true\ntenant_id = "t"\n'
            'watermark_secret = { env = "AIRLOCK_TEST_WATERMARK" }\n'
        )
        policy = pf.load_policy_file(_write(tmp_path, text), refs=REFS).policy
        assert policy.trace_redaction is not None
        assert policy.trace_redaction.watermark_secret == "s3cret"

    def test_a_regex_and_a_ref_inside_a_section(self, tmp_path: Path) -> None:
        text = BASE + (
            '\n[action_contradiction_gate]\nmarker_regex = "contradict"\n'
            'privileged_sinks = ["pay"]\npredicate = { ref = "pred" }\n'
        )

        def pred(_: Any) -> bool:
            return False

        policy = pf.load_policy_file(_write(tmp_path, text), refs={**REFS, "pred": pred}).policy
        gate = policy.action_contradiction_gate
        assert gate is not None and gate.marker_regex is not None
        assert gate.marker_regex.pattern == "contradict" and gate.predicate is pred


BAD = {
    "unknown top-level key": _with("allowed_tool = []"),
    "string for a bool": _with('require_agent_id = "true"'),
    "float for an int": _with("untrusted_reinvocation_threshold = 1.5"),
    "unknown section key": BASE.replace('shell_args = ["repo"]', 'shell_arg = ["repo"]'),
    "unknown capability": BASE.replace('"PROCESS_SHELL"', '"PROCESS_TELEPORT"'),
    "unknown detector": BASE.replace('"aws_key"', '"aws_kee"'),
    "not-a-number": BASE + "\n[amplification_budget]\nmax_amplification_ratio = nan\n",
    "private parameter": BASE.replace(
        'shell_args = ["repo"]', 'shell_args = ["repo"]\n_ordered = []'
    ),
    "preset that does not attach": BASE
    + '\n[[guards]]\npreset = "untrusted_tool_output_defaults"\n',
    "unknown preset": BASE + '\n[[guards]]\npreset = "SecurityPolicy"\n',
    "preset and ref": BASE + '\n[[guards]]\npreset = "ssrf_egress_guard_defaults"\nref = "x"\n',
    "unknown ref": BASE.replace('ref = "no_drop"', 'ref = "nope"'),
    "unset env": BASE + '\n[trace_redaction]\nwatermark_secret = { env = "AIRLOCK_UNSET_VAR_X" }\n',
    "unknown [airlock] key": BASE.replace("mask_secrets = true", "mask_secret = true"),
    "wrong schema version": BASE.replace("schema_version = 1", "schema_version = 2"),
}


class TestRefusals:
    @pytest.mark.parametrize("case", sorted(BAD))
    def test_refused(self, tmp_path: Path, case: str) -> None:
        with pytest.raises(pf.PolicyFileError):
            pf.load_policy_file(_write(tmp_path, BAD[case]), refs=REFS)

    def test_a_duplicate_json_key(self, tmp_path: Path) -> None:
        text = '{"schema_version": 1, "default_deny": true, "default_deny": false}'
        with pytest.raises(pf.PolicyFileError, match="repeat"):
            pf.load_policy_file(_write(tmp_path, text, "policy.json"))

    @pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
    def test_a_group_writable_file(self, tmp_path: Path) -> None:
        with pytest.raises(pf.PolicyFileError, match="chmod go-w"):
            pf.load_policy_file(_write(tmp_path, BASE, mode=0o664), refs=REFS)

    def test_another_suffix(self, tmp_path: Path) -> None:
        with pytest.raises(pf.PolicyFileError, match=r"\.toml or \.json"):
            pf.load_policy_file(_write(tmp_path, BASE, "policy.yaml"), refs=REFS)


class TestCheck:
    def test_a_file_with_refs_lists_them(self, tmp_path: Path) -> None:
        result = pf.check_policy_file(_write(tmp_path, BASE))
        assert result.ok and result.refs_needed == ("no_drop",) and result.policy_digest is None

    def test_a_file_without_refs_gives_the_loaded_digest(self, tmp_path: Path) -> None:
        text = BASE.replace(
            '[[guards]]\nref = "no_drop"\nid = "no_drop"\ntools = ["run_sql"]\n', ""
        )
        path = _write(tmp_path, text)
        result = pf.check_policy_file(path)
        loaded = pf.load_policy_file(path).policy
        assert result.ok and result.policy_digest == loaded._compute_policy_digest()

    def test_an_invalid_file(self, tmp_path: Path) -> None:
        result = pf.check_policy_file(_write(tmp_path, BAD["unknown section key"]))
        assert not result.ok and "shell_arg" in result.errors[0]

    def test_the_cli(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        good = _write(tmp_path, BASE)
        bad = _write(tmp_path, BAD["string for a bool"], "bad.toml")
        assert policy_cli(["check", str(good)]) == 0
        assert policy_cli(["check", str(bad)]) == 1
        assert policy_cli(["check"]) == 2
        capsys.readouterr()
        assert policy_cli(["check", str(good), "--json"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["ok"] and report["refs_needed"] == ["no_drop"]


class TestSchema:
    SHIPPED = resources.files("agent_airlock").joinpath("schemas/policy_v1.json")

    def test_the_shipped_schema_is_current(self) -> None:
        assert self.SHIPPED.read_text("utf-8") == pf.policy_file_schema_text(), (
            "regenerate: airlock policy check --schema > src/agent_airlock/schemas/policy_v1.json"
        )

    def test_the_cli_prints_it(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert policy_cli(["check", "--schema"]) == 0
        assert capsys.readouterr().out == pf.policy_file_schema_text()

    def test_it_accepts_the_example_and_refuses_an_unknown_key(self) -> None:
        import tomllib

        schema = json.loads(self.SHIPPED.read_text("utf-8"))
        jsonschema.validate(tomllib.loads(BASE), schema)
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(tomllib.loads(BAD["unknown section key"]), schema)


class TestReload:
    def _resolver(self, path: Path, **kwargs: Any) -> pf.PolicyFile:
        return pf.PolicyFile(path, refs=REFS, check_interval=0, **kwargs)

    def test_a_change_is_picked_up(self, tmp_path: Path) -> None:
        path = _write(tmp_path, BASE)
        resolver = self._resolver(path)
        _write(tmp_path, BASE.replace('"remember"]', '"remember", "search"]'))
        os.utime(path, ns=(1, 1))
        assert "search" in resolver(None).allowed_tools  # type: ignore[union-attr]

    def test_rate_limit_buckets_carry_over(self, tmp_path: Path) -> None:
        path = _write(tmp_path, BASE)
        resolver = self._resolver(path)

        @Airlock(policy=resolver, config=QUIET)
        def run_sql(sql: str) -> str:
            return "ran"

        assert run_sql(sql="select 1") == "ran"
        _write(tmp_path, BASE.replace('"remember"]', '"remember", "search"]'))
        os.utime(path, ns=(2, 2))
        assert run_sql(sql="select 1")["block_reason"] == "rate_limit"

    def test_a_stateful_guard_keeps_its_object_and_a_ref_guard_is_the_same(
        self, tmp_path: Path
    ) -> None:
        text = BASE + (
            '\n[sequence_guard]\nmode = "declared"\naction = "block"\n'
            'dag = { "__entry__" = ["run_sql"], run_sql = [] }\n'
        )
        path = _write(tmp_path, text)
        resolver = self._resolver(path)
        before = resolver.policy
        _write(tmp_path, text.replace('"remember"]', '"remember", "search"]'))
        os.utime(path, ns=(3, 3))
        after = resolver(None)
        assert after is not None and after is not before
        assert after.sequence_guard is before.sequence_guard
        assert after.guards[1].guard is before.guards[1].guard
        after.verify_frozen()

    def test_a_stateless_guard_is_built_fresh(self, tmp_path: Path) -> None:
        path = _write(tmp_path, BASE)
        resolver = self._resolver(path)
        before = resolver.policy
        _write(tmp_path, BASE.replace('"remember"]', '"remember", "search"]'))
        os.utime(path, ns=(9, 9))
        after = resolver(None)
        assert after is not None and after.tool_arg_sink_guard is not before.tool_arg_sink_guard

    def test_a_changed_guard_is_rebuilt(self, tmp_path: Path) -> None:
        path = _write(tmp_path, BASE)
        resolver = self._resolver(path)
        before = resolver.policy
        _write(tmp_path, BASE.replace('shell_args = ["repo"]', 'shell_args = ["repo", "ref"]'))
        os.utime(path, ns=(4, 4))
        after = resolver(None)
        assert after is not None and after.tool_arg_sink_guard is not before.tool_arg_sink_guard

    def test_revoked_grants_stay_revoked(self, tmp_path: Path) -> None:
        text = (
            BASE
            + '\n[[standing_grants]]\ntool = "run_sql"\narguments = { sql = "select 1" }\ngrant_id = "g1"\n'
        )
        path = _write(tmp_path, text)
        resolver = self._resolver(path)
        resolver.policy.revoke_standing_grant("g1")
        _write(tmp_path, text.replace('"remember"]', '"remember", "search"]'))
        os.utime(path, ns=(5, 5))
        after = resolver(None)
        assert after is not None and "g1" in after._revoked_grants

    def test_a_broken_edit_keeps_the_last_good_policy(self, tmp_path: Path) -> None:
        path = _write(tmp_path, BASE)
        resolver = self._resolver(path)
        before = resolver.policy
        _write(tmp_path, BAD["string for a bool"])
        os.utime(path, ns=(6, 6))
        assert resolver(None) is before

    def test_deny_refuses_until_it_loads_again(self, tmp_path: Path) -> None:
        path = _write(tmp_path, BASE)
        resolver = self._resolver(path, on_reload_error="deny")

        @Airlock(policy=resolver, config=QUIET)
        def fetch(url: str) -> str:
            return "fetched"

        _write(tmp_path, BAD["string for a bool"])
        os.utime(path, ns=(7, 7))
        assert fetch(url="https://example.com")["success"] is False
        _write(tmp_path, BASE)
        os.utime(path, ns=(8, 8))
        assert fetch(url="https://example.com") == "fetched"

    def test_the_first_load_must_succeed(self, tmp_path: Path) -> None:
        with pytest.raises(pf.PolicyFileError):
            pf.PolicyFile(_write(tmp_path, BAD["string for a bool"]), refs=REFS)

    def test_a_bad_interval(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="check_interval"):
            pf.PolicyFile(_write(tmp_path, BASE), refs=REFS, check_interval=float("nan"))
