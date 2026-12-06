"""Preset files and packs: the schema, ``args`` and composing a policy (0.13.0).

The JSON Schema ships in the package (``agent_airlock/schemas/preset_v1.json``); the
loader checks the same rules by hand, and these tests hold the two to the same verdicts.
Until 0.13.0 the loader skipped a factory that needed arguments, resolved factory names
with ``getattr`` on the module, and accepted keys nothing read.
"""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.pack.installer import PackInstaller, find_shipped_pack
from agent_airlock.pack.manifest import (
    PackManifestError,
    load_manifest,
    manifest_canonical_bytes,
)
from agent_airlock.policy_presets import PresetNotAttachable
from agent_airlock.preset_loader import (
    PresetParseError,
    _parse_yaml_restricted,
    _validate_schema,
    compose_policy,
    compose_preset_factories,
    load_yaml_preset,
)

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads(
    resources.files("agent_airlock").joinpath("schemas/preset_v1.json").read_text("utf-8")
)

GOOD = """schema_version: 1
preset_id: sample
primary_source: https://example.com/a
disclosed_at: "2026-04"
presets:
  - id: ssrf
    factory: ssrf_egress_guard_defaults
    primary_source: https://example.com/b
  - id: sql
    factory: readonly_sql_tool_args_2026_125322_defaults
    primary_source: https://example.com/c
    args: {"dialect": "postgres", "statement_fields": ["sql", "query"]}
"""


def _schema_accepts(document: dict[str, Any]) -> bool:
    try:
        jsonschema.validate(document, SCHEMA)
    except jsonschema.ValidationError:
        return False
    return True


def _loader_accepts(document: dict[str, Any]) -> bool:
    try:
        _validate_schema(json.loads(json.dumps(document)))
    except PresetParseError:
        return False
    return True


def _base() -> dict[str, Any]:
    return _parse_yaml_restricted(GOOD)


def _with(path: tuple[Any, ...], value: Any) -> dict[str, Any]:
    document = _base()
    target: Any = document
    for key in path[:-1]:
        target = target[key]
    if value is _DELETE:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return document


_DELETE = object()

#: Documents both validators must refuse, each breaking one rule.
BAD = {
    "schema_version 2": (("schema_version",), 2),
    "no preset_id": (("preset_id",), _DELETE),
    "preset_id with capitals": (("preset_id",), "Bad_ID"),
    "unknown top-level key": (("extra",), "x"),
    "non-URL primary_source": (("primary_source",), "example.com"),
    "bare integer date": (("disclosed_at",), 2026),
    "malformed date": (("disclosed_at",), "2026-4"),
    "empty presets": (("presets",), []),
    "entry without factory": (("presets", 0, "factory"), _DELETE),
    "unknown entry key": (("presets", 0, "weight"), 3),
    "allowlist_fallback (never read)": (("presets", 0, "allowlist_fallback"), True),
    "string enabled": (("presets", 0, "enabled"), "yes"),
    "malformed cve_id": (("presets", 0, "cve_id"), "CVE-26-1"),
    "args not an object": (("presets", 1, "args"), [1, 2]),
    "args key not a name": (("presets", 1, "args"), {"bad key": 1}),
}


class TestSchemaParity:
    def test_the_good_document_passes_both(self) -> None:
        document = _base()
        document["presets"][1]["args"] = json.loads(document["presets"][1]["args"])
        assert _schema_accepts(document) and _loader_accepts(document)

    @pytest.mark.parametrize("case", sorted(BAD))
    def test_both_refuse(self, case: str) -> None:
        path, value = BAD[case]
        document = _with(path, value)
        assert not _schema_accepts(document), f"schema accepted: {case}"
        assert not _loader_accepts(document), f"loader accepted: {case}"

    @pytest.mark.parametrize("path", sorted((ROOT / "presets").glob("*.yaml")), ids=str)
    def test_every_shipped_file_passes_both(self, path: Path) -> None:
        document = _parse_yaml_restricted(path.read_text(encoding="utf-8"))
        assert _schema_accepts(document) and _loader_accepts(document)


class TestArgs:
    def _load(self, tmp_path: Path, text: str = GOOD) -> Any:
        path = tmp_path / "p.yaml"
        path.write_text(text, encoding="utf-8")
        return load_yaml_preset(path)

    def test_args_reach_the_factory(self, tmp_path: Path) -> None:
        composed = compose_preset_factories(self._load(tmp_path))
        assert composed["sql"]["dialect"] == "postgres"
        assert composed["sql"]["statement_fields"] == frozenset({"sql", "query"})

    @pytest.mark.parametrize(
        "args", ['{"dialect": NaN}', "{not json}", '{"a": ' + "[" * 40 + "]" * 40 + "}"]
    )
    def test_bad_args_are_refused(self, tmp_path: Path, args: str) -> None:
        with pytest.raises(PresetParseError, match="args"):
            self._load(
                tmp_path,
                GOOD.replace('{"dialect": "postgres", "statement_fields": ["sql", "query"]}', args),
            )

    def test_a_factory_that_needs_args_is_refused_not_skipped(self, tmp_path: Path) -> None:
        text = GOOD.replace("readonly_sql_tool_args_2026_125322_defaults", "mcp_config_pin")
        text = text.replace(
            '    args: {"dialect": "postgres", "statement_fields": ["sql", "query"]}\n', ""
        )
        with pytest.raises(PresetParseError, match="manifest"):
            compose_preset_factories(self._load(tmp_path, text))

    def test_a_module_attribute_is_not_a_factory(self, tmp_path: Path) -> None:
        text = GOOD.replace("ssrf_egress_guard_defaults", "SecurityPolicy")
        with pytest.raises(PresetParseError, match="unknown factory"):
            compose_preset_factories(self._load(tmp_path, text))


class TestComposePolicy:
    def test_every_entry_attaches(self, tmp_path: Path) -> None:
        path = tmp_path / "p.yaml"
        path.write_text(GOOD, encoding="utf-8")
        policy = compose_policy(load_yaml_preset(path), SecurityPolicy(allowed_tools=["*"]))
        assert [b.id for b in policy.guards] == [
            "ssrf_egress_guard",
            "readonly_sql_tool_args_2026_125322",
        ]

    def test_the_shipped_ox_file_raises_by_default_and_skips_on_request(self) -> None:
        loaded = load_yaml_preset(ROOT / "presets" / "ox-mcp-2026-04.yaml")
        with pytest.raises(PresetNotAttachable):
            compose_policy(loaded)
        policy = compose_policy(loaded, unattachable="skip")
        assert {b.id for b in policy.guards} == {
            "gitpilot_mcp_cve_2026_6980_defaults",
            "flux159_mcp_kubernetes_cve_2026_39884_defaults",
        }


class TestPacks:
    def test_a_manifest_without_args_keeps_its_signed_bytes(self) -> None:
        path = find_shipped_pack("claude-code-ci")
        assert path is not None
        assert b'"args"' not in manifest_canonical_bytes(load_manifest(path))

    def _manifest(self, tmp_path: Path, entry: str) -> Path:
        path = tmp_path / "manifest.yaml"
        path.write_text(
            "pack_id: p\nversion: 1\nprimary_source: https://example.com\npresets:\n" + entry,
            encoding="utf-8",
        )
        return path

    def test_args_are_signed_and_reach_the_factory(self, tmp_path: Path) -> None:
        path = self._manifest(
            tmp_path,
            "  - factory: reflection_sink_defaults\n"
            '    args: {"dispatch_args": {"method": ["head"]}}\n',
        )
        manifest = load_manifest(path)
        assert b'"args"' in manifest_canonical_bytes(manifest)
        installed = PackInstaller().install(manifest)
        assert [b.id for b in installed.attach().guards] == ["reflection_sink"]

    def test_a_string_enabled_is_refused(self, tmp_path: Path) -> None:
        path = self._manifest(
            tmp_path, "  - factory: ssrf_egress_guard_defaults\n    enabled: no\n"
        )
        with pytest.raises(PackManifestError, match="enabled"):
            load_manifest(path)

    def test_a_factory_needing_args_is_refused(self, tmp_path: Path) -> None:
        manifest = load_manifest(self._manifest(tmp_path, "  - factory: mcp_config_pin\n"))
        with pytest.raises(PackManifestError, match="manifest"):
            PackInstaller().install(manifest)

    def test_a_shipped_pack_attaches_with_skip(self) -> None:
        path = find_shipped_pack("claude-code-ci")
        assert path is not None
        installed = PackInstaller().install(load_manifest(path))
        with pytest.raises(PresetNotAttachable):
            installed.attach()
        assert installed.attach(unattachable="skip").guards == ()
