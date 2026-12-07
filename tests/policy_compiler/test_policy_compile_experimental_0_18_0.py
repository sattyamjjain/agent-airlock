"""``airlock policy compile`` is marked experimental everywhere (0.18.0).

A compiled ``PolicyChain`` is a draft that nothing in agent-airlock loads or enforces, and
five of its six conditions have no call-path gate to map to without information a chain
does not carry (``policy_compiler/compiler.py`` lists them), so the command stays a drafting
aid and says so: in its help, on stderr every run, as a ``FutureWarning`` from the library,
in the docstrings and on the docs page. The restricted loader also refuses a condition or
an action outside the vocabulary now; until 0.18.0 the docs said it did while it accepted
any string.
"""

from __future__ import annotations

import warnings
from collections.abc import Iterator
from pathlib import Path

import pytest

import agent_airlock.policy_compiler as policy_compiler
from agent_airlock.cli.policy import main
from agent_airlock.policy_compiler import EXPERIMENTAL_NOTE, PolicyCompiler, register_llm_backend
from agent_airlock.policy_compiler.compiler import _REGISTRY, PolicyCompileError

_DOCS = Path(__file__).resolve().parents[2] / "docs" / "cli" / "policy-compile-explain.md"


@pytest.fixture(autouse=True)
def _shipped_stub(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """``_REGISTRY`` is module-global: start from the CLI's own default backend."""
    monkeypatch.delitem(_REGISTRY, "stub", raising=False)
    yield


def _backend(yaml_text: str) -> str:
    name = f"fixed_{abs(hash(yaml_text))}"
    register_llm_backend(name, lambda *_args: yaml_text)
    return name


class TestTheLibraryWarns:
    def test_constructing_a_compiler_issues_a_future_warning(self) -> None:
        with pytest.warns(FutureWarning, match="experimental"):
            PolicyCompiler(backend="stub")

    def test_the_warning_points_at_the_policy_file(self) -> None:
        assert "airlock policy check" in EXPERIMENTAL_NOTE
        assert "nothing in agent-airlock loads or enforces" in EXPERIMENTAL_NOTE

    def test_the_docstrings_say_experimental(self) -> None:
        assert policy_compiler.__doc__ is not None
        assert "EXPERIMENTAL" in policy_compiler.__doc__
        assert PolicyCompiler.__doc__ is not None
        assert "Experimental" in PolicyCompiler.__doc__


class TestTheCliSaysSo:
    def test_the_help_says_experimental(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit):
            main(["--help"])
        assert "EXPERIMENTAL" in capsys.readouterr().out
        with pytest.raises(SystemExit):
            main(["compile", "--help"])
        out = capsys.readouterr().out
        assert "EXPERIMENTAL" in out
        assert "airlock policy check" in out

    @pytest.mark.parametrize(
        "text",
        ["block any MCP server bound to 0.0.0.0 without auth", "block deletes"],
        ids=["keywords-matched", "nothing-matched"],
    )
    def test_every_run_notes_it_on_stderr_only(
        self, text: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("error", FutureWarning)  # the CLI says it in its own words
            assert main(["compile", text]) == 0
        captured = capsys.readouterr()
        assert f"note: {EXPERIMENTAL_NOTE}" in captured.err
        assert "experimental" not in captured.out
        assert captured.out.startswith("policy_id:")


class TestTheLoaderRefusesUnknownRules:
    _RULE = "policy_id: p\ndescription: d\nrules:\n  - rule_id: r\n    condition: {c}\n    action: {a}\n"

    @pytest.mark.parametrize(
        ("condition", "action", "match"),
        [
            ("delete_records", "block", "unknown condition"),
            ("bind_address_public", "allow_forever", "unknown action"),
        ],
    )
    def test_a_rule_outside_the_vocabulary_is_refused(
        self, condition: str, action: str, match: str
    ) -> None:
        backend = _backend(self._RULE.format(c=condition, a=action))
        with pytest.warns(FutureWarning):
            compiler = PolicyCompiler(backend=backend)
        try:
            with pytest.raises(PolicyCompileError, match=match):
                compiler.compile("anything")
        finally:
            _REGISTRY.pop(backend, None)

    def test_each_condition_in_the_vocabulary_parses(self) -> None:
        from typing import get_args

        from agent_airlock.policy_compiler.compiler import Condition

        for condition in get_args(Condition):
            backend = _backend(self._RULE.format(c=condition, a="warn"))
            with pytest.warns(FutureWarning):
                compiled = PolicyCompiler(backend=backend).compile(condition)
            _REGISTRY.pop(backend, None)
            assert compiled.chain.rules[0].condition == condition


class TestTheDocsPage:
    def test_the_page_says_experimental_and_names_the_policy_file(self) -> None:
        page = _DOCS.read_text(encoding="utf-8")
        assert "Experimental since 0.18.0" in page
        assert "airlock policy check" in page

    def test_the_page_maps_every_condition(self) -> None:
        """The table of why a chain is not a policy file names each condition."""
        from typing import get_args

        from agent_airlock.policy_compiler.compiler import Condition

        page = _DOCS.read_text(encoding="utf-8")
        for condition in get_args(Condition):
            assert f"| `{condition}` |" in page, condition
