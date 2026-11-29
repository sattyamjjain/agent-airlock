"""Masking values the host already holds (0.10.38).

Output masking finds a secret by its label or its shape, so a value that has neither
(``vault returned <hex>``, a dashed key, a symbol password on its own) came back raw. The
host often holds the exact value it handed a tool, so ``known_secrets`` (and
``known_secret_env``, environment variables read at each call) masks it wherever it
appears, exactly, URL-encoded or base64-encoded, as a ``password`` detection that carries
the type and span and never the value.
"""

from __future__ import annotations

import base64
import logging
import re
import warnings
from collections.abc import Generator
from typing import Any
from urllib.parse import quote

import pytest

from agent_airlock import Airlock, AirlockConfig
from agent_airlock.sanitizer import (
    detect_sensitive_data,
    sanitize_output,
    sanitize_structured,
)
from agent_airlock.streaming import StreamingAirlock

HEX = "4f9a1c2e7b3d5a8f0e6c9b2d1a7f3e5c"
DASHED = "9fK2-qZx7-Lw3p-Rt8v-Hn4c"
SYMBOLS = "Xq7!vR#2mZ@9pR4k"  # 16 characters, no label, no known shape

# The five strings of the work order, the value each holds, and what masking found
# before 0.10.38 (and still finds with no list).
CASES = [
    (f"token: {HEX}", HEX, 1),
    (f"vault returned {HEX}", HEX, 0),
    (DASHED, DASHED, 0),
    (f"tool result: {DASHED}", DASHED, 0),
    (SYMBOLS, SYMBOLS, 0),
]
IDS = ["labelled-hex", "bare-hex", "dashed", "dashed-after-text", "symbols"]


class TestTheFiveStrings:
    @pytest.mark.parametrize(("text", "value", "_before"), CASES, ids=IDS)
    def test_a_registered_value_is_masked(self, text: str, value: str, _before: int) -> None:
        result = sanitize_output(text, known_secrets=[value])
        assert value not in result.content
        assert result.detection_count == 1

    @pytest.mark.parametrize(("text", "value", "before"), CASES, ids=IDS)
    def test_without_a_list_nothing_changes(self, text: str, value: str, before: int) -> None:
        result = sanitize_output(text)
        assert result.detection_count == before
        assert (value in result.content) is (before == 0)


class TestEncodedForms:
    @pytest.mark.parametrize(
        "encoded",
        [
            quote(SYMBOLS, safe=""),
            re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), quote(SYMBOLS, safe="")),
            base64.b64encode(SYMBOLS.encode()).decode(),
            base64.urlsafe_b64encode(SYMBOLS.encode()).decode().rstrip("="),
        ],
        ids=["url", "url-lowercase-escapes", "base64", "urlsafe-base64-unpadded"],
    )
    def test_url_and_base64_forms_are_masked(self, encoded: str) -> None:
        result = sanitize_output(f"redirect?key={encoded}&x=1", known_secrets=[SYMBOLS])
        assert encoded not in result.content
        assert result.detection_count == 1

    def test_every_occurrence_is_masked(self) -> None:
        result = sanitize_output(f"{HEX} and again {HEX}", known_secrets=[HEX])
        assert HEX not in result.content
        assert result.detection_count == 2


class TestTheValueIsNeverCarried:
    def test_a_detection_has_the_type_and_span_only(self) -> None:
        (found,) = detect_sensitive_data(f"vault returned {HEX}", known_secrets=[HEX])
        assert found == {"type": "password", "start": 15, "end": 47, "known_secret": True}

    def test_a_cluster_with_another_detector_drops_the_value_too(self) -> None:
        result = sanitize_output(f"token: {HEX}", known_secrets=[HEX])
        assert all("value" not in d and "full_match" not in d for d in result.detections)
        assert HEX not in repr(result.detections)

    def test_a_hash_tag_for_it_is_not_put_in_the_reverse_map(self) -> None:
        from agent_airlock.sanitizer import MaskingStrategy, SensitiveDataType

        reverse: dict[str, str] = {}
        sanitize_output(
            f"vault returned {HEX}",
            known_secrets=[HEX],
            mask_config={SensitiveDataType.PASSWORD: MaskingStrategy.HASH},
            reverse_map=reverse,
        )
        assert HEX not in reverse.values()

    def test_nothing_logged_or_printed_holds_it(
        self, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
    ) -> None:
        caplog.set_level(logging.DEBUG)
        config = AirlockConfig(known_secrets=(HEX,))

        @Airlock(config=config)
        def read_vault(path: str) -> str:
            return f"vault returned {HEX}"

        assert HEX not in read_vault(path="kv/app")
        out = capsys.readouterr()
        assert HEX not in caplog.text and HEX not in out.out and HEX not in out.err
        assert HEX not in repr(config)


class TestShortValues:
    def test_a_six_character_value_is_ignored_with_one_warning(self) -> None:
        with pytest.warns(UserWarning, match=r"2 value\(s\) shorter than 8") as caught:
            result = sanitize_output("abc123 zz9988", known_secrets=["abc123", "zz9988"])
        assert len(caught) == 1
        assert "abc123" not in str(caught[0].message)
        assert result.content == "abc123 zz9988"

    def test_a_structure_warns_once_for_every_leaf(self) -> None:
        with pytest.warns(UserWarning) as caught:
            sanitize_structured(
                {"a": "abc123", "b": ["abc123", "abc123"]}, known_secrets=["abc123"]
            )
        assert len(caught) == 1

    def test_one_string_is_not_a_list_of_values(self) -> None:
        with pytest.raises(TypeError, match="not one string"):
            sanitize_output("x", known_secrets=HEX)


class TestTheDecoratorPath:
    def test_a_string_and_a_dict_result_are_masked(self) -> None:
        config = AirlockConfig(known_secrets=(DASHED,))

        @Airlock(config=config)
        def text_tool() -> str:
            return f"tool result: {DASHED}"

        @Airlock(config=config)
        def dict_tool() -> dict[str, Any]:
            return {"items": [{"note": f"use {DASHED} to sign"}]}

        assert DASHED not in text_tool()
        assert DASHED not in repr(dict_tool())

    def test_a_value_from_an_environment_variable_is_masked(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("VAULT_READ_TOKEN", SYMBOLS)
        config = AirlockConfig(known_secret_env=("VAULT_READ_TOKEN", "NOT_SET_ANYWHERE_XYZ"))

        @Airlock(config=config)
        def tool() -> str:
            return f"session {SYMBOLS} opened"

        assert SYMBOLS not in tool()

    def test_the_variable_is_read_at_each_call(self, monkeypatch: pytest.MonkeyPatch) -> None:
        config = AirlockConfig(known_secret_env=("ROTATING_TOKEN_ABC",))

        @Airlock(config=config)
        def echo(text: str) -> str:
            return text

        monkeypatch.setenv("ROTATING_TOKEN_ABC", HEX)
        assert HEX not in echo(text=f"now {HEX}")
        monkeypatch.setenv("ROTATING_TOKEN_ABC", DASHED)
        assert DASHED not in echo(text=f"now {DASHED}")

    def test_mask_secrets_off_turns_it_off(self) -> None:
        config = AirlockConfig(known_secrets=(HEX,), mask_secrets=False)

        @Airlock(config=config)
        def tool() -> str:
            return f"vault returned {HEX}"

        assert HEX in tool()

    def test_a_streamed_chunk_is_masked(self) -> None:
        streamer = StreamingAirlock(AirlockConfig(known_secrets=(HEX,)), tool_name="gen")

        def gen() -> Generator[str, None, None]:
            yield f"vault returned {HEX}"

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)  # the startup-hook notice
            chunks = list(streamer.wrap_generator(gen()))
        assert all(HEX not in chunk for chunk in chunks)

    @pytest.mark.parametrize(
        "kwargs",
        [{"known_secrets": HEX}, {"known_secrets": (HEX, 7)}, {"known_secret_env": "TOKEN"}],
        ids=["one-string", "not-a-str", "env-one-string"],
    )
    def test_a_field_that_is_not_a_list_of_str_is_refused(self, kwargs: dict[str, Any]) -> None:
        with pytest.raises(TypeError, match="AirlockConfig.known_secret"):
            AirlockConfig(**kwargs)
