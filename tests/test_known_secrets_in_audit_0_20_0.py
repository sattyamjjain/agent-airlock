"""Known secrets are masked in audit previews and log lines too (0.20.0).

``AirlockConfig.known_secrets`` (0.10.38) masked a value the host holds wherever it appeared
in a *result*. Audit previews and log lines ran the default detectors only, so a known secret
passed as an *argument*, which has neither a label nor a known shape, was written to
``args_preview`` as given (and to ``requested_args_preview`` when it rode in a ghost
argument). On 0.19.3 every record below held the raw value. ``@Airlock`` now opens
``audit.known_secrets_scope`` around each call, and the previews and ``masked_for_log`` mask
the values by exact value, URL-encoded or base64-encoded, as the output sanitizer does.
"""

from __future__ import annotations

import asyncio
import base64
import json
import threading
import warnings
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy, UnknownArgsMode
from agent_airlock import audit as audit_module
from agent_airlock import core as core_module
from agent_airlock.audit import known_secrets_scope, masked_for_log
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.network import EndpointPolicy

SECRET = "Zq8-known-Secret-Value-41"  # no label, no shape the default detectors know
OTHER = "Pw7-other-Known-Value-92"
FORMS = (SECRET, quote(SECRET, safe=""), base64.b64encode(SECRET.encode()).decode())
ALLOW_ALL = SecurityPolicy(allowed_tools=["*"])


class _Logs:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def _record(self, event: str, **fields: Any) -> None:
        self.lines.append(json.dumps({"event": event, **fields}, default=str))

    debug = info = warning = error = exception = _record

    def text(self) -> str:
        return "\n".join(self.lines)


@pytest.fixture
def logs(monkeypatch: pytest.MonkeyPatch) -> _Logs:
    recorder = _Logs()
    monkeypatch.setattr(core_module, "logger", recorder)
    return recorder


def _config(tmp_path: Path, **extra: Any) -> AirlockConfig:
    return AirlockConfig(
        audit_log_path=tmp_path / "audit.jsonl",
        known_secrets=(SECRET,),
        unknown_args=UnknownArgsMode.STRIP_AND_LOG,
        **extra,
    )


def _audit_text(tmp_path: Path) -> str:
    return (tmp_path / "audit.jsonl").read_text(encoding="utf-8")


def _holds_a_form(text: str) -> bool:
    return any(form in text for form in FORMS)


class TestArgumentPreviews:
    @pytest.mark.parametrize("value", FORMS, ids=["exact", "url-encoded", "base64"])
    def test_an_argument_is_masked_in_the_audit_file(self, tmp_path: Path, value: str) -> None:
        @Airlock(config=_config(tmp_path), policy=ALLOW_ALL)
        def note(text: str) -> str:
            return "stored"

        assert note(text=f"x {value} y") == "stored"
        audit = _audit_text(tmp_path)
        assert value not in audit and "[REDACTED]" in audit

    def test_a_ghost_argument_is_masked_in_the_requested_preview(self, tmp_path: Path) -> None:
        @Airlock(config=_config(tmp_path), policy=ALLOW_ALL)
        def note(text: str) -> str:
            return "stored"

        note(text="a", extra=SECRET)  # type: ignore[call-arg]
        record = json.loads(_audit_text(tmp_path).splitlines()[-1])
        assert record["stripped_args"] == ["extra"]
        assert not _holds_a_form(json.dumps(record))

    def test_a_refused_call_and_a_failed_validation_are_masked(self, tmp_path: Path) -> None:
        config = _config(tmp_path)

        @Airlock(config=config, policy=SecurityPolicy(allowed_tools=["other"]))
        def refused(text: str) -> str:
            return text

        @Airlock(config=config, policy=ALLOW_ALL)
        def count(n: int) -> int:
            return n

        assert refused(text=SECRET)["success"] is False  # type: ignore[index]
        assert count(n=SECRET)["success"] is False  # type: ignore[arg-type,index]
        assert not _holds_a_form(_audit_text(tmp_path))

    def test_a_result_preview_is_masked_with_output_masking_off(self, tmp_path: Path) -> None:
        """The preview masks whatever ``sanitize_output`` says, as the default detectors do;
        the caller still gets the raw result, as it asked."""

        @Airlock(config=_config(tmp_path, sanitize_output=False), policy=ALLOW_ALL)
        def echo(text: str) -> str:
            return text

        assert echo(text=SECRET) == SECRET
        assert not _holds_a_form(_audit_text(tmp_path))

    def test_previews_are_masked_with_mask_secrets_off(self, tmp_path: Path) -> None:
        @Airlock(config=_config(tmp_path, mask_secrets=False), policy=ALLOW_ALL)
        def echo(text: str) -> str:
            return text

        assert echo(text=SECRET) == SECRET  # the result is not masked: mask_secrets is off
        assert not _holds_a_form(_audit_text(tmp_path))

    def test_an_environment_value_is_masked_too(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("AIRLOCK_TEST_VAULT_TOKEN_0200", OTHER)
        config = AirlockConfig(
            audit_log_path=tmp_path / "audit.jsonl",
            known_secret_env=("AIRLOCK_TEST_VAULT_TOKEN_0200",),
        )

        @Airlock(config=config, policy=ALLOW_ALL)
        def note(text: str) -> str:
            return "stored"

        note(text=OTHER)
        assert OTHER not in _audit_text(tmp_path)

    def test_an_async_tool_is_masked(self, tmp_path: Path) -> None:
        @Airlock(config=_config(tmp_path), policy=ALLOW_ALL)
        async def note(text: str) -> str:
            return "stored"

        assert asyncio.run(note(text=SECRET)) == "stored"
        assert not _holds_a_form(_audit_text(tmp_path))


class TestLogLines:
    def test_a_refused_path_is_masked_in_its_log_line(self, tmp_path: Path, logs: _Logs) -> None:
        root = tmp_path / "root"
        root.mkdir()
        config = _config(tmp_path, filesystem_policy=FilesystemPolicy(allowed_roots=[root]))

        @Airlock(config=config, policy=ALLOW_ALL)
        def read_file(path: str) -> str:
            return "read"

        assert read_file(path=f"/etc/{SECRET}/passwd")["success"] is False  # type: ignore[index]
        assert any("path_validation_failed" in line for line in logs.lines)
        assert not _holds_a_form(logs.text())
        assert not _holds_a_form(_audit_text(tmp_path))

    def test_a_refused_url_is_masked_in_its_log_line(self, tmp_path: Path, logs: _Logs) -> None:
        policy = EndpointPolicy(allowed_endpoints=["api.example.com"], resolve_hostnames=False)
        config = _config(tmp_path, endpoint_policies={"fetch": policy})

        @Airlock(config=config, policy=ALLOW_ALL)
        def fetch(url: str) -> str:
            return "fetched"

        assert fetch(url=f"https://evil.test/?key={SECRET}")["success"] is False  # type: ignore[index]
        assert any("endpoint_policy_violation" in line for line in logs.lines)
        assert not _holds_a_form(logs.text())

    def test_masked_for_log_masks_inside_a_scope_and_not_after(self) -> None:
        config = AirlockConfig(known_secrets=(SECRET,))
        with known_secrets_scope(config):
            assert SECRET not in masked_for_log(f"value {SECRET}")
        assert SECRET in masked_for_log(f"value {SECRET}")  # no call in progress


class TestGuardLogLines:
    """The guard log lines that quoted an argument (``snippet``, ``path``) go through
    ``masked_for_log`` since 0.20.0, so the call's known secrets are masked there too."""

    def test_the_eval_guard_snippet_is_masked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.mcp_spec import eval_rce_guard
        from agent_airlock.mcp_spec.eval_rce_guard import EvalRCEGuard

        recorded = _Logs()
        monkeypatch.setattr(eval_rce_guard, "logger", recorded)
        policy = SecurityPolicy(allowed_tools=["*"], guards=(EvalRCEGuard(),))

        @Airlock(config=_config(tmp_path), policy=policy)
        def run(code: str) -> str:
            return "ran"

        assert run(code=f"eval('{SECRET}')")["success"] is False  # type: ignore[index]
        assert any("snippet" in line for line in recorded.lines)
        assert not _holds_a_form(recorded.text())
        assert not _holds_a_form(_audit_text(tmp_path))

    def test_the_stdio_guard_snippet_and_path_are_masked(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.mcp_spec import stdio_command_injection_guard as module

        recorded = _Logs()
        monkeypatch.setattr(module, "logger", recorded)
        guard = module.StdioCommandInjectionGuard(cwd_allowlist=("/srv/app",))
        with known_secrets_scope(AirlockConfig(known_secrets=(SECRET,))):
            metachar = guard.evaluate({"command": "node", "args": [f"{SECRET}; id"]})
            traversal = guard.evaluate({"command": "node", "args": [f"../../{SECRET}"]})
        assert not metachar.allowed and not traversal.allowed
        assert len(recorded.lines) == 2
        assert not _holds_a_form(recorded.text())


class TestTheScope:
    def test_a_nested_call_masks_the_outer_calls_secrets_too(self, tmp_path: Path) -> None:
        inner_config = AirlockConfig(
            audit_log_path=tmp_path / "inner.jsonl", known_secrets=(OTHER,)
        )

        @Airlock(config=inner_config, policy=ALLOW_ALL)
        def inner(text: str) -> str:
            return "inner"

        @Airlock(config=_config(tmp_path), policy=ALLOW_ALL)
        def outer(text: str) -> str:
            return inner(text=f"{text} {OTHER}")  # type: ignore[return-value]

        assert outer(text=SECRET) == "inner"
        inner_audit = (tmp_path / "inner.jsonl").read_text(encoding="utf-8")
        assert SECRET not in inner_audit and OTHER not in inner_audit

    def test_threads_do_not_share_a_scope(self) -> None:
        seen: list[str] = []
        entered, release = threading.Event(), threading.Event()

        def hold() -> None:
            with known_secrets_scope(AirlockConfig(known_secrets=(SECRET,))):
                entered.set()
                release.wait(5)

        worker = threading.Thread(target=hold)
        worker.start()
        entered.wait(5)
        seen.append(masked_for_log(SECRET))  # another thread's call does not mask here
        release.set()
        worker.join(5)
        assert seen == [SECRET]

    def test_a_short_value_still_warns_once_per_call(self, tmp_path: Path) -> None:
        config = AirlockConfig(
            audit_log_path=tmp_path / "audit.jsonl", known_secrets=("abc123", SECRET)
        )

        @Airlock(config=config, policy=ALLOW_ALL)
        def note(text: str) -> str:
            return f"stored {text}"

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            note(text="abc123 and more")
        short = [w for w in caught if "shorter than" in str(w.message)]
        assert len(short) == 1

    def test_the_scope_never_shows_a_value(self) -> None:
        config = AirlockConfig(known_secrets=(SECRET,))
        with known_secrets_scope(config):
            cell = audit_module._CALL_SECRETS.get()
            assert cell is not None and SECRET not in repr(cell)
