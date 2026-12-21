"""Regression tests for the 0.12.1 truth-and-trust fixes.

Each class pins one defect found by the December 2026 completeness audit, where
the code did less than its docs or docstrings said.
"""

from __future__ import annotations

import enum
import sys
import types
from pathlib import Path
from typing import Any

import pytest

import agent_airlock
from agent_airlock.audit_otel import EnhancedAuditRecord, OTelAuditExporter
from agent_airlock.observability import OpenTelemetryProvider
from agent_airlock.trace_redaction import ProtectedFieldClass, TraceRedactionPolicy


class _FakeSpan:
    def __init__(self, name: str) -> None:
        self.name = name
        self.attributes: dict[str, Any] = {}
        self.status: tuple[Any, str | None] | None = None

    def set_attribute(self, key: str, value: Any) -> None:
        self.attributes[key] = value

    def set_status(self, code: Any, description: str | None = None) -> None:
        self.status = (code, description)

    def __enter__(self) -> _FakeSpan:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class _FakeTracer:
    def __init__(self) -> None:
        self.spans: list[_FakeSpan] = []

    def start_span(self, name: str) -> _FakeSpan:
        span = _FakeSpan(name)
        self.spans.append(span)
        return span


@pytest.fixture
def fake_otel_trace(monkeypatch: pytest.MonkeyPatch) -> None:
    """A minimal ``opentelemetry.trace`` so the exporter runs without the SDK."""

    class StatusCode(enum.Enum):
        OK = "ok"
        ERROR = "error"

    trace_mod = types.ModuleType("opentelemetry.trace")
    trace_mod.StatusCode = StatusCode  # type: ignore[attr-defined]
    root = types.ModuleType("opentelemetry")
    root.trace = trace_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "opentelemetry", root)
    monkeypatch.setitem(sys.modules, "opentelemetry.trace", trace_mod)


def _exporter(policy: TraceRedactionPolicy | None) -> tuple[OTelAuditExporter, _FakeTracer]:
    exporter = OTelAuditExporter(redaction_policy=policy)
    tracer = _FakeTracer()
    exporter._tracer = tracer  # type: ignore[assignment]
    exporter._initialized = True
    return exporter, tracer


def _record() -> EnhancedAuditRecord:
    return EnhancedAuditRecord(
        timestamp="2026-12-06T00:00:00+00:00",
        tool_name="fetch",
        blocked=True,
        block_reason="endpoint_blocked",
        error="secret-recipe: threshold 0.73 tuned on customer data",
        egress_domains=["internal.example.net"],
    )


class TestTheExporterSendsWhatRedactionLeft:
    """Until 0.12.1 the redacted record was discarded and raw values exported."""

    def test_a_field_the_policy_protects_is_exported_as_the_placeholder(
        self, fake_otel_trace: None
    ) -> None:
        def classifier(name: str, value: Any) -> ProtectedFieldClass | None:
            if name in {"error", "egress_domains"}:
                return ProtectedFieldClass.GENERIC_PROTECTED
            return None

        policy = TraceRedactionPolicy(enabled=True, tenant_id="t1", classifier=classifier)
        exporter, tracer = _exporter(policy)
        exporter.export(_record())
        attrs = tracer.spans[0].attributes
        assert attrs["airlock.error"] == policy.placeholder
        assert attrs["airlock.egress_domains"] == policy.placeholder
        assert "secret-recipe" not in repr(attrs)
        assert "internal.example.net" not in repr(attrs)
        # Verifier-critical evidence survives.
        assert attrs["airlock.tool_name"] == "fetch"
        assert attrs["airlock.blocked"] is True
        assert attrs["airlock.block_reason"] == "endpoint_blocked"
        assert attrs["airlock.trace_redacted"] is True

    def test_without_a_policy_the_record_is_exported_as_given(self, fake_otel_trace: None) -> None:
        exporter, tracer = _exporter(None)
        exporter.export(_record())
        attrs = tracer.spans[0].attributes
        assert attrs["airlock.error"].startswith("secret-recipe")
        assert attrs["airlock.egress_domains"] == "internal.example.net"
        assert "airlock.trace_redacted" not in attrs


class TestTheProviderReportsTheRealVersion:
    """Until 0.12.1 every provider span said ``airlock.version = 0.4.0``."""

    def test_the_span_carries_the_installed_version(self) -> None:
        provider = OpenTelemetryProvider()
        tracer = _FakeTracer()
        provider._tracer = tracer
        provider._initialized = True
        provider.start_span("op", tool_name="t")
        assert tracer.spans[0].attributes["airlock.version"] == agent_airlock.__version__


class TestTomlSettingsKeepTheirTypes:
    """Until 0.12.1 ``bool("false")`` turned settings on and strings became letter lists."""

    @staticmethod
    def _load(tmp_path: Path, body: str) -> Any:
        from agent_airlock import AirlockConfig

        path = tmp_path / "airlock.toml"
        path.write_text("[airlock]\n" + body, encoding="utf-8")
        return AirlockConfig.from_toml(path)

    def test_a_quoted_boolean_is_refused_naming_the_key(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="mask_pii"):
            self._load(tmp_path, 'mask_pii = "false"\n')

    def test_a_string_where_a_list_belongs_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="network.allowed_hosts"):
            self._load(tmp_path, '[airlock.network]\nallowed_hosts = "api.example.test"\n')

    def test_a_port_must_be_an_integer(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="network.allowed_ports"):
            self._load(tmp_path, '[airlock.network]\nallowed_ports = ["443"]\n')

    def test_well_typed_settings_still_load(self, tmp_path: Path) -> None:
        config = self._load(
            tmp_path,
            "mask_pii = false\nmax_output_chars = 2000\n"
            '[airlock.network]\nallowed_hosts = ["api.example.test"]\nallowed_ports = [443]\n',
        )
        assert config.mask_pii is False
        assert config.max_output_chars == 2000
        assert config.network_policy.allowed_hosts == ["api.example.test"]
        assert config.network_policy.allowed_ports == [443]


class TestTheConsoleReadsRealAuditRecords:
    """It looked for keys no audit record carries and re-read the whole file each time."""

    def test_blocks_show_as_blocks_and_nothing_repeats(self, tmp_path: Path) -> None:
        from agent_airlock.audit import AuditLogger
        from agent_airlock.cli.console import ConsoleState

        log_path = tmp_path / "audit.jsonl"
        logger = AuditLogger(log_path)
        logger.log("transfer", blocked=True, block_reason="validation_error", rule_id="r1")
        logger.log("read_file", blocked=False)
        state = ConsoleState(audit_log_path=log_path)

        assert state.ingest_jsonl() == 2
        verdicts = {v.tool_name: v for v in state.last_verdicts}
        assert verdicts["transfer"].verdict == "block"
        assert verdicts["transfer"].detail == "validation_error"
        assert verdicts["transfer"].guard == "r1"
        assert verdicts["read_file"].verdict == "allow"

        assert state.ingest_jsonl() == 0
        logger.log("search", blocked=False)
        assert state.ingest_jsonl() == 1
        assert len(state.last_verdicts) == 3


@pytest.mark.parametrize(
    ("argv", "banner"),
    [
        (["studio", "--port", "0"], "airlock studio serving on"),
        (["graph", "serve", "--port", "0"], "airlock graph serving on"),
    ],
)
def test_the_local_servers_answer_requests(tmp_path: Path, argv: list[str], banner: str) -> None:
    """``airlock studio`` and ``airlock graph serve`` accepted connections and never answered."""
    import os
    import subprocess
    import urllib.request

    log = tmp_path / "audit.json"
    log.write_text("", encoding="utf-8")
    env = {**os.environ, "AIRLOCK_AUDIT_LOG_PATH": str(log)}
    proc = subprocess.Popen(  # noqa: S603 - fixed argv, test only
        [sys.executable, "-m", "agent_airlock.cli", *argv],
        cwd=tmp_path,
        env=env,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stderr is not None
        url = ""
        for _ in range(50):
            line = proc.stderr.readline()
            if banner in line:
                url = line.strip().rsplit(" ", 1)[-1]
                break
        assert url, "the server never printed its address"
        with urllib.request.urlopen(f"{url}/api/healthz", timeout=10) as response:  # noqa: S310 - http to the server the test started
            assert response.status == 200
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def _nested(depth: int) -> Any:
    value: Any = "leaf"
    for _ in range(depth):
        value = {"k": value}
    return value


class TestNestingIsJudgedTheSameOnEveryPython:
    """From Python 3.14 json.dumps no longer raised RecursionError at the depths three
    guards relied on, so a definition refused as uninspectable on 3.13 was digested on
    3.14. The limit is explicit now (``_nesting.MAX_ENCODE_DEPTH``)."""

    def test_the_limit_is_explicit(self) -> None:
        from agent_airlock._nesting import MAX_ENCODE_DEPTH, nesting_exceeds

        assert not nesting_exceeds(_nested(MAX_ENCODE_DEPTH - 1))
        assert nesting_exceeds(_nested(MAX_ENCODE_DEPTH + 1))

    def test_a_cycle_ends_the_walk(self) -> None:
        from agent_airlock._nesting import nesting_exceeds

        loop: dict[str, Any] = {}
        loop["self"] = loop
        assert nesting_exceeds(loop) is False  # json.dumps refuses the cycle itself

    def test_each_guard_refuses_past_the_limit(self) -> None:
        from agent_airlock._nesting import MAX_ENCODE_DEPTH
        from agent_airlock.mcp_spec.supply_chain import (
            ToolManifestUnreadable,
            compute_tool_manifest_digest,
        )
        from agent_airlock.mcp_spec.tool_definition_pin_guard import (
            ToolDefinitionPinGuard,
            ToolDefinitionVerdict,
        )

        deep = _nested(MAX_ENCODE_DEPTH + 10)
        decision = ToolDefinitionPinGuard().check({"name": "t", "inputSchema": deep})
        assert decision.verdict == ToolDefinitionVerdict.DENY_UNINSPECTABLE
        with pytest.raises(ToolManifestUnreadable):
            compute_tool_manifest_digest({"params": deep})


class TestCoroutineDetectionDoesNotWarn:
    def test_no_deprecation_warning_and_the_same_answer(self) -> None:
        import warnings

        from agent_airlock._coro import is_coroutine_function

        async def coro() -> None:
            return None

        def plain() -> None:
            return None

        with warnings.catch_warnings():
            warnings.simplefilter("error")
            assert is_coroutine_function(coro) is True
            assert is_coroutine_function(plain) is False


class TestReviewFollowUps:
    """Points from the 0.12.1 review."""

    def test_a_protected_tool_name_stays_out_of_the_span_name(self, fake_otel_trace: None) -> None:
        def classifier(name: str, value: Any) -> ProtectedFieldClass | None:
            return ProtectedFieldClass.GENERIC_PROTECTED if name == "tool_name" else None

        policy = TraceRedactionPolicy(
            enabled=True, tenant_id="t", classifier=classifier, preserved_fields=frozenset()
        )
        exporter, tracer = _exporter(policy)
        exporter.export(_record())
        assert "fetch" not in tracer.spans[0].name
        assert tracer.spans[0].attributes["airlock.tool_name"] == policy.placeholder

    def test_a_whole_number_float_still_loads_as_an_integer(self, tmp_path: Path) -> None:
        config = TestTomlSettingsKeepTheirTypes._load(tmp_path, "max_output_chars = 2000.0\n")
        assert config.max_output_chars == 2000

    def test_a_fractional_integer_setting_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="max_output_chars"):
            TestTomlSettingsKeepTheirTypes._load(tmp_path, "max_output_chars = 20.5\n")

    def test_an_unreadable_verdict_draws_as_warn_not_allow(self) -> None:
        from agent_airlock.graph.builder import build_snapshot

        snap = build_snapshot([{"tool_name": "t", "agent_id": "a", "verdict": "garbled"}])
        assert {e.verdict for e in snap.edges} == {"warn"}


class TestTomlTyposAreRefused:
    """A typo or an unknown value used to be logged and ignored, weakening the setting."""

    def _load(self, tmp_path: Path, body: str) -> Any:
        return TestTomlSettingsKeepTheirTypes._load(tmp_path, body)

    def test_a_misspelled_nested_key_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match=r"\[airlock.network\].*allow_egres"):
            self._load(tmp_path, "[airlock.network]\nallow_egres = false\n")

    def test_a_misspelled_top_level_key_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="mask_secret"):
            self._load(tmp_path, "mask_secret = true\n")

    def test_an_unknown_capability_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="DANGERUS"):
            self._load(tmp_path, '[airlock.capabilities]\nrequire_sandbox_for = ["DANGERUS"]\n')

    def test_an_unknown_unknown_args_mode_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="unknown_args"):
            self._load(tmp_path, 'unknown_args = "blok"\n')

    def test_the_environment_variable_is_checked_too(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from agent_airlock import AirlockConfig

        monkeypatch.setenv("AIRLOCK_UNKNOWN_ARGS", "blok")
        with pytest.raises(ValueError, match="AIRLOCK_UNKNOWN_ARGS"):
            AirlockConfig()

    @pytest.mark.parametrize("value", ["nan", "inf", "-inf"])
    def test_a_non_finite_number_is_refused(self, tmp_path: Path, value: str) -> None:
        # Until 1.0.0 this held [airlock.anomaly] max_error_rate; that table is gone, and
        # audit_retention_days is the one number left that is not an integer.
        with pytest.raises(ValueError, match="audit_retention_days"):
            self._load(tmp_path, f"audit_retention_days = {value}\n")


class TestTheEncodeCheckIsExact:
    """Review follow-up: a shared container was measured at its first visit's depth."""

    def test_the_order_of_shared_containers_does_not_change_the_answer(self) -> None:
        from agent_airlock._nesting import MAX_ENCODE_DEPTH, encode_problem

        inner = _nested(MAX_ENCODE_DEPTH - 12)
        wrapper: Any = inner
        for _ in range(100):
            wrapper = [wrapper]
        assert encode_problem([wrapper, inner]) is not None
        assert encode_problem([inner, wrapper]) is not None

    def test_a_shared_container_that_would_explode_is_refused_quickly(self) -> None:
        from agent_airlock._nesting import encode_problem

        node: Any = ["leaf"]
        for _ in range(40):
            node = [node, node]
        problem = encode_problem(node)
        assert problem is not None and "values" in problem

    def test_a_cycle_is_left_to_json(self) -> None:
        from agent_airlock._nesting import encode_problem

        loop: list[Any] = []
        loop.append(loop)
        assert encode_problem(loop) is None


class TestTheLegacyCoroutineMarkerCountsEverywhere:
    def test_a_callable_carrying_asyncios_marker_is_a_coroutine_function(self) -> None:
        import asyncio

        from agent_airlock._coro import is_coroutine_function

        def legacy() -> None:
            return None

        legacy._is_coroutine = asyncio.coroutines._is_coroutine  # type: ignore[attr-defined]
        assert is_coroutine_function(legacy) is True


class TestTheConsoleNoticesRotationAndBadLines:
    def test_a_rotated_log_is_read_from_the_start(self, tmp_path: Path) -> None:
        import json as _json

        from agent_airlock.cli.console import ConsoleState

        log = tmp_path / "audit.jsonl"
        log.write_text(
            "".join(
                _json.dumps({"tool_name": f"old{i}", "blocked": False}) + "\n" for i in range(5)
            )
        )
        state = ConsoleState(audit_log_path=log)
        assert state.ingest_jsonl() == 5
        rotated = tmp_path / "rotated.jsonl"
        rotated.write_text(
            "".join(_json.dumps({"tool_name": f"new{i}", "blocked": True}) + "\n" for i in range(8))
        )
        rotated.replace(log)  # a new inode at the same path, larger than the old offset
        assert state.ingest_jsonl() == 8
        assert sum(v.verdict == "block" for v in state.last_verdicts) == 8

    def test_unreadable_lines_are_counted_not_dropped(self, tmp_path: Path) -> None:
        from agent_airlock.cli.console import ConsoleState

        log = tmp_path / "audit.jsonl"
        log.write_bytes(b'{"tool_name": "t", "blocked": false}\n{not json\n\xff\xfe\n')
        state = ConsoleState(audit_log_path=log)
        assert state.ingest_jsonl() == 1
        assert state.unreadable_lines == 2
        assert state.snapshot()["unreadable_lines"] == 2

    def test_a_missing_log_is_an_error_not_an_empty_view(self, tmp_path: Path) -> None:
        from agent_airlock.cli.console import main as console_main
        from agent_airlock.cli.graph import main as graph_main

        missing = str(tmp_path / "nope.jsonl")
        assert console_main(["--no-tui", "--audit-log", missing]) == 2
        assert graph_main(["serve", "--port", "0", "--audit-log", missing]) == 2
