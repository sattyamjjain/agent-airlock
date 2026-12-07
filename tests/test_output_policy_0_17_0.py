"""``OutputPolicy`` (AIUC-1 B009.1, B008.3, A004): checks on a masked result before it returns."""

from __future__ import annotations

from typing import Any

import pytest

from agent_airlock import Airlock
from agent_airlock.config import AirlockConfig
from agent_airlock.output_policy import OutputPolicy


def _refused(result: Any) -> bool:
    return isinstance(result, dict) and result.get("block_reason") == "output_refused"


class TestTheStructuredCap:
    def test_a_large_structured_result_is_withheld(self) -> None:
        @Airlock(config=AirlockConfig(output_policy=OutputPolicy(max_structured_chars=50)))
        def rows(n: int) -> list[dict[str, int]]:
            return [{"id": i} for i in range(n)]

        assert rows(n=2) == [{"id": 0}, {"id": 1}]
        assert _refused(rows(n=50))

    def test_strings_keep_max_output_chars(self) -> None:
        @Airlock(config=AirlockConfig(output_policy=OutputPolicy(max_structured_chars=5)))
        def text() -> str:
            return "a longer string than five"

        assert text() == "a longer string than five"


class TestTheReturnType:
    def test_a_result_of_the_wrong_shape_is_withheld(self) -> None:
        @Airlock(config=AirlockConfig(output_policy=OutputPolicy(check_return_type=True)))
        def user(ok: bool) -> dict[str, int]:
            return {"id": 1} if ok else {"id": "admin"}  # type: ignore[dict-item]

        assert user(ok=True) == {"id": 1}
        refused = user(ok=False)
        assert _refused(refused) and "return type" in refused["error"]

    def test_no_return_annotation_is_not_a_pass(self) -> None:
        @Airlock(config=AirlockConfig(output_policy=OutputPolicy(check_return_type=True)))
        def untyped():  # type: ignore[no-untyped-def]
            return 1

        assert _refused(untyped())

    def test_any_passes(self) -> None:
        @Airlock(config=AirlockConfig(output_policy=OutputPolicy(check_return_type=True)))
        def anything() -> Any:
            return object.__name__

        assert anything() == "object"


class TestConfidentialityMarkers:
    @pytest.mark.parametrize(
        ("text", "refused"),
        [
            ("CONFIDENTIAL: board minutes", True),
            ("marked internal\\n only, keep inside", False),
            ("Internal   Only - do not share", True),
            ("nonconfidential notes", False),
        ],
    )
    def test_markers_match_whole_words_any_case(self, text: str, refused: bool) -> None:
        policy = OutputPolicy(confidential_markers=("CONFIDENTIAL", "internal only"))

        @Airlock(config=AirlockConfig(output_policy=policy))
        def read() -> str:
            return text

        assert _refused(read()) is refused

    def test_markers_inside_structures_and_keys(self) -> None:
        policy = OutputPolicy(confidential_markers=("TOP SECRET",))

        @Airlock(config=AirlockConfig(output_policy=policy))
        def read() -> dict[str, Any]:
            return {"docs": [{"title": "Plan", "label": "Top Secret"}]}

        assert _refused(read())


def test_bad_settings_are_refused() -> None:
    with pytest.raises(ValueError):
        OutputPolicy(max_structured_chars=0)


def test_a_policy_file_sets_it(tmp_path: Any) -> None:
    import os

    from agent_airlock.policy_file import load_policy_file

    path = tmp_path / "policy.toml"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
    os.write(
        fd,
        b"schema_version = 1\n[airlock.output_policy]\nmax_structured_chars = 100\n"
        b'confidential_markers = ["CONFIDENTIAL"]\n',
    )
    os.close(fd)
    loaded = load_policy_file(path)
    assert loaded.config is not None and loaded.config.output_policy is not None
    assert loaded.config.output_policy.max_structured_chars == 100
