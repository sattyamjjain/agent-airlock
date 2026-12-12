"""0.20.0: the fail-open review of known-secret masking in audit records and log lines.

An independent review of the 0.20.0 masking (``audit.known_secrets_scope``) found five ways
a configured known secret still reached the audit file or a log line, or broke the call:

1. A deferred result (a generator, an async generator, a returned coroutine or a lazy
   iterator) refused mid-stream was audited after the call's scope had closed, so its
   ``args_preview`` held the value as given.
2. A value with a backslash, a newline, a tab, a non-printable character or both quote
   kinds appears escaped in a ``repr``, which is how previews and log lines show a value.
3. A ``known_secret_env`` value POSIX could not decode (``surrogateescape``) raised
   ``UnicodeEncodeError`` from every guarded call.
4. A known secret used as an argument *name* (a ghost argument, a ``**kwargs`` key) was
   written as given to ``stripped_args``, the preview keys and two log lines.
5. A value read from a file ends in a newline; the bare value was not masked.

Each test here fails on the 0.20.0 masking before the review's fixes.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import socket
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy, UnknownArgsMode
from agent_airlock import core as core_module
from agent_airlock import unknown_args as unknown_args_module
from agent_airlock.audit import (
    AuditLogger,
    known_secrets_scope,
    masked_for_log,
    reentered_known_secrets,
)
from agent_airlock.network import NO_NETWORK_POLICY
from agent_airlock.sanitizer import _known_secret_forms, sanitize_output

SECRET = "plainwordvaultvalue42"  # nothing the default detectors know
ALLOW_ALL = SecurityPolicy(allowed_tools=["*"])


class _Logs:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def _record(self, event: str, **fields: Any) -> None:
        self.lines.append(json.dumps({"event": event, **fields}, default=str))

    debug = info = warning = error = exception = _record

    def text(self) -> str:
        return "\n".join(self.lines)


def _records(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.startswith("{")]


def _reach_the_network() -> None:
    """The airgap refuses this before any packet leaves (``NO_NETWORK_POLICY``)."""
    socket.create_connection(("127.0.0.1", 9), timeout=0.1)


class TestDeferredResults:
    """Finding 1: a refusal a deferred result raises is audited with the secret masked."""

    @pytest.fixture
    def config(self, tmp_path: Path) -> AirlockConfig:
        AuditLogger.close_all()
        return AirlockConfig(
            known_secrets=(SECRET,),
            network_policy=NO_NETWORK_POLICY,
            audit_log_path=tmp_path / "audit.jsonl",
        )

    def _assert_refused_and_masked(self, config: AirlockConfig) -> None:
        records = _records(config.audit_log_path)  # type: ignore[arg-type]
        assert any(r["blocked"] and r["block_reason"] == "network_blocked" for r in records)
        assert SECRET not in config.audit_log_path.read_text()  # type: ignore[union-attr]

    def test_a_generator(self, config: AirlockConfig) -> None:
        @Airlock(config=config, policy=ALLOW_ALL)
        def stream(note: str) -> Iterator[str]:
            yield "first"
            _reach_the_network()
            yield "second"

        with pytest.raises(Exception, match="blocked"):
            list(stream(note=SECRET))
        self._assert_refused_and_masked(config)

    def test_an_async_generator(self, config: AirlockConfig) -> None:
        @Airlock(config=config, policy=ALLOW_ALL)
        async def stream(note: str) -> AsyncIterator[str]:
            yield "first"
            _reach_the_network()
            yield "second"

        async def consume() -> None:
            async for _ in stream(note=SECRET):
                pass

        with pytest.raises(Exception, match="blocked"):
            asyncio.run(consume())
        self._assert_refused_and_masked(config)

    def test_a_returned_coroutine(self, config: AirlockConfig) -> None:
        async def body() -> str:
            _reach_the_network()
            return "x"

        @Airlock(config=config, policy=ALLOW_ALL)
        def returns_coroutine(note: str) -> Any:
            return body()

        async def consume() -> None:
            await returns_coroutine(note=SECRET)

        with pytest.raises(Exception, match="blocked"):
            asyncio.run(consume())
        self._assert_refused_and_masked(config)

    def test_a_lazy_iterator(self, config: AirlockConfig) -> None:
        def lazy() -> Iterator[int]:
            _reach_the_network()
            yield 1

        @Airlock(config=config, policy=ALLOW_ALL)
        def returns_iterator(note: str) -> Any:
            return map(int, lazy())

        with pytest.raises(Exception, match="blocked"):
            list(returns_iterator(note=SECRET))
        self._assert_refused_and_masked(config)

    def test_a_step_masks_both_its_call_and_the_consumers_call(self) -> None:
        inner = AirlockConfig(known_secrets=(SECRET,))
        outer = AirlockConfig(known_secrets=("outercallsecretvalue9",))
        with known_secrets_scope(inner):
            from agent_airlock.audit import current_call_secrets

            captured = current_call_secrets()
        with known_secrets_scope(outer), reentered_known_secrets(captured):
            text = masked_for_log(f"{SECRET} outercallsecretvalue9")
        assert SECRET not in text and "outercallsecretvalue9" not in text
        assert SECRET in masked_for_log(SECRET)  # re-entry ends with its block


ESCAPED = {
    "backslash": "vault\\value\\4242",
    "both-quotes": "vault'value\"4242",
    "newline": "line1value\nline2value",
    "tab": "vault\tvalue4242",
    "bell": "vault\x07value4242",
    "non-ascii": "café-vault-value-42",
}


class _Model(BaseModel):
    note: str


@dataclasses.dataclass
class _Record:
    note: str


def _shapes(secret: str) -> list[Any]:
    return [
        secret,
        [secret],
        {"k": secret},
        secret.encode(),
        _Model(note=secret),
        _Record(note=secret),
        ValueError(secret),
    ]


def _escapes(secret: str) -> set[str]:
    return {secret, repr(secret)[1:-1], ascii(secret)[1:-1], repr(secret.encode())[2:-1]}


class TestEscapedForms:
    """Finding 2: previews and log lines show values through ``repr``."""

    @pytest.mark.parametrize("secret", list(ESCAPED.values()), ids=list(ESCAPED))
    def test_masked_for_log_masks_every_shape(self, secret: str) -> None:
        config = AirlockConfig(known_secrets=(secret,))
        with known_secrets_scope(config):
            for shape in _shapes(secret):
                text = masked_for_log(shape)
                assert not any(form in text for form in _escapes(secret)), (shape, text)

    @pytest.mark.parametrize("secret", list(ESCAPED.values()), ids=list(ESCAPED))
    def test_an_argument_preview_masks_it(self, secret: str, tmp_path: Path) -> None:
        AuditLogger.close_all()
        config = AirlockConfig(known_secrets=(secret,), audit_log_path=tmp_path / "a.jsonl")

        @Airlock(config=config, policy=ALLOW_ALL)
        def echo(note: Any) -> str:
            return "ok"

        for shape in (secret, [secret], {"k": secret}, secret.encode()):
            echo(note=shape)
        audit = (tmp_path / "a.jsonl").read_text()
        # json.loads undoes the file's own escaping, leaving the preview text.
        previews = [r["args_preview"]["note"] for r in _records(tmp_path / "a.jsonl")]
        assert len(previews) == 4
        for preview in previews:
            assert not any(form in preview for form in _escapes(secret)), preview
        assert secret not in audit

    def test_a_result_holding_the_escaped_form_is_masked(self) -> None:
        secret = ESCAPED["newline"]
        content = json.dumps({"key": secret})  # the JSON body escapes the newline
        assert repr(secret)[1:-1] in content
        masked = sanitize_output(content, known_secrets=[secret]).content
        assert repr(secret)[1:-1] not in masked


class TestUndecodableEnvironmentValue:
    """Finding 3: preparing the forms never raises."""

    NAME = b"AIRLOCK_TEST_UNDECODABLE_SECRET_0200"

    @pytest.fixture(autouse=True)
    def undecodable(self) -> Iterator[None]:
        os.environb[self.NAME] = b"vault\xffvalue4242"
        try:
            yield
        finally:
            del os.environb[self.NAME]

    @pytest.mark.parametrize("mask_secrets", [True, False])
    @pytest.mark.parametrize("sanitize", [True, False])
    def test_a_call_runs_and_masks(
        self, mask_secrets: bool, sanitize: bool, tmp_path: Path
    ) -> None:
        AuditLogger.close_all()
        config = AirlockConfig(
            known_secret_env=(self.NAME.decode(),),
            mask_secrets=mask_secrets,
            sanitize_output=sanitize,
            audit_log_path=tmp_path / "a.jsonl",
        )
        value = os.environ[self.NAME.decode()]

        @Airlock(config=config, policy=ALLOW_ALL)
        def tool(note: str) -> str:
            return "ran"

        assert tool(note=value) == "ran"
        assert "vault" not in json.dumps(_records(tmp_path / "a.jsonl")[-1]["args_preview"])

    def test_the_refusal_still_refuses(self) -> None:
        config = AirlockConfig(known_secret_env=(self.NAME.decode(),))

        @Airlock(config=config, policy=SecurityPolicy())
        def tool(note: str) -> str:
            return "ran"

        assert tool(note="x")["block_reason"] == "policy_violation"  # type: ignore[index]

    @pytest.mark.parametrize("value", ["vault\ud800value4242", "vault\udcffvalue4242"])
    def test_a_lone_surrogate_never_raises(self, value: str) -> None:
        forms = _known_secret_forms([value])
        assert forms is not None and value in forms


class TestArgumentNames:
    """Finding 4: a known secret arriving as an argument's name."""

    @pytest.fixture
    def logs(self, monkeypatch: pytest.MonkeyPatch) -> _Logs:
        recorder = _Logs()
        monkeypatch.setattr(core_module, "logger", recorder)
        monkeypatch.setattr(unknown_args_module, "logger", recorder)
        return recorder

    @pytest.mark.parametrize("mode", [UnknownArgsMode.STRIP_AND_LOG, UnknownArgsMode.BLOCK])
    def test_a_ghost_argument_named_by_the_secret(
        self, mode: UnknownArgsMode, tmp_path: Path, logs: _Logs
    ) -> None:
        AuditLogger.close_all()
        config = AirlockConfig(
            known_secrets=(SECRET,), unknown_args=mode, audit_log_path=tmp_path / "a.jsonl"
        )

        @Airlock(config=config, policy=ALLOW_ALL)
        def tool(note: str) -> str:
            return "ok"

        tool(note="hi", **{SECRET: "x"})
        record = _records(tmp_path / "a.jsonl")[-1]
        assert SECRET not in json.dumps(record)
        if mode is UnknownArgsMode.STRIP_AND_LOG:
            assert record["stripped_args"] == ["[REDACTED]"]
            assert any("unknown_args_stripped" in line for line in logs.lines)
        assert any("airlock_intercept" in line for line in logs.lines)
        assert SECRET not in logs.text()

    def test_a_kwargs_key_named_by_the_secret(self, tmp_path: Path, logs: _Logs) -> None:
        AuditLogger.close_all()
        config = AirlockConfig(known_secrets=(SECRET,), audit_log_path=tmp_path / "a.jsonl")

        @Airlock(config=config, policy=ALLOW_ALL)
        def open_tool(**kwargs: str) -> str:
            return "ok"

        assert open_tool(**{SECRET: "x", "plain": "y"}) == "ok"
        record = _records(tmp_path / "a.jsonl")[-1]
        assert record["args_preview"] == {"[REDACTED]": "'x'", "plain": "'y'"}
        assert SECRET not in logs.text()

    def test_two_names_that_mask_alike_keep_both_previews(self, tmp_path: Path) -> None:
        AuditLogger.close_all()
        other = "anotherwordvaultvalue7"
        config = AirlockConfig(known_secrets=(SECRET, other), audit_log_path=tmp_path / "a.jsonl")

        @Airlock(config=config, policy=ALLOW_ALL)
        def open_tool(**kwargs: str) -> str:
            return "ok"

        open_tool(**{SECRET: "1", other: "2"})
        preview = _records(tmp_path / "a.jsonl")[-1]["args_preview"]
        assert sorted(preview.values()) == ["'1'", "'2'"]
        assert set(preview) == {"[REDACTED]", "[REDACTED] #2"}

    def test_a_name_the_detectors_know_is_masked_too(self) -> None:
        from agent_airlock.audit import masked_name

        assert masked_name("AKIAIOSFODNN7EXAMPLE") != "AKIAIOSFODNN7EXAMPLE"


class TestTrailingWhitespace:
    """Finding 5: a value read from a file keeps its newline; the bare value is masked."""

    def test_the_bare_value_is_masked(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_TEST_FILE_SECRET_0200", f"{SECRET}\n")
        config = AirlockConfig(known_secret_env=("AIRLOCK_TEST_FILE_SECRET_0200",))
        with known_secrets_scope(config):
            assert SECRET not in masked_for_log(f"key is {SECRET} ok")
            assert SECRET not in masked_for_log(f"key is {SECRET}\n ok")

    def test_a_configured_value_with_spaces_is_masked_bare(self) -> None:
        assert SECRET not in sanitize_output(SECRET, known_secrets=[f"  {SECRET}\t"]).content

    def test_a_bare_value_too_short_to_mask_is_not_added(self) -> None:
        """``"abc123\\n\\n"`` is 8 characters; ``"abc123"`` would mask ordinary words."""
        assert sanitize_output("abc123 here", known_secrets=["abc123\n\n"]).content == (
            "abc123 here"
        )
