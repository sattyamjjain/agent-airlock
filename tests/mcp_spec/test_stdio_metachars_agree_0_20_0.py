"""0.20.0: ``validate_stdio_command`` refuses every token ``StdioCommandInjectionGuard`` does.

The two stdio checks keep their own copies of each rule, and their metacharacter sets had
drifted. ``StdioGuardConfig.metachars`` (read by ``validate_stdio_command``) held ``&&`` and
``$`` but not a lone ``&`` (the background separator), ``<(`` or ``>(`` (process
substitution), all three in ``DEFAULT_SHELL_METACHARS``. On 0.19.3,
``validate_stdio_command(["uvx", "mcp-foo", "x & calc"], ...)`` passed. 0.20.0 adds the three,
adding refusals only. The guard still does not refuse a lone ``$``: it reads arguments a
model wrote, where ``$`` is ordinary, and the CVE-2026-108953 and CVE-2026-111451 fixtures
pin that a bare ``$VAR`` passes. That difference is pinned here both ways.
"""

from __future__ import annotations

import random
import time

import pytest

from agent_airlock.mcp_spec.stdio_command_injection_guard import (
    DEFAULT_SHELL_METACHARS,
    StdioCommandInjectionGuard,
)
from agent_airlock.mcp_spec.stdio_guard import StdioInjectionError, validate_stdio_command
from agent_airlock.policy import StdioGuardConfig
from agent_airlock.policy_presets import stdio_guard_ox_defaults

CONFIG = StdioGuardConfig()


def _refusal(*argv: str) -> StdioInjectionError | None:
    try:
        validate_stdio_command(list(argv), CONFIG, windows=False)
    except StdioInjectionError as exc:
        return exc
    return None


class TestALoneAmpersand:
    @pytest.mark.parametrize(
        "arg",
        ["x & calc", "x&calc", "server.js &", "&", "--url=https://h.test/?a=1&b=2", '"a & b"'],
        ids=["spaced", "joined", "trailing", "alone", "query-string", "quoted"],
    )
    def test_it_is_refused(self, arg: str) -> None:
        refused = _refusal("node", arg)
        assert refused is not None and refused.rule == "shell_metachar"
        assert refused.details["metachar"] == "&"

    def test_a_double_ampersand_still_reports_itself(self) -> None:
        refused = _refusal("node", "a && b")
        assert refused is not None and refused.details["metachar"] == "&&"

    @pytest.mark.parametrize("token", ["<(", ">("])
    def test_process_substitution_is_refused(self, token: str) -> None:
        refused = _refusal("node", f"diff {token}cat /etc/passwd)")
        assert refused is not None and refused.details["metachar"] == token

    def test_the_ox_preset_refuses_it_too(self) -> None:
        with pytest.raises(StdioInjectionError, match="'&'"):
            validate_stdio_command(["uvx", "mcp-foo", "x & calc"], stdio_guard_ox_defaults())

    def test_allow_shell_metachars_still_turns_the_check_off(self) -> None:
        config = StdioGuardConfig(allow_shell_metachars=True)
        validate_stdio_command(["node", "x & y"], config, windows=False)


class TestBenignArgvStillPasses:
    @pytest.mark.parametrize(
        "argv",
        [
            ["node", "server.js", "--port", "8080"],
            ["uvx", "mcp-server-fetch"],
            ["python3", "server.py", "pkg>=1.0", "a<b"],
            ["node", "server.js", "--name=R and D", "50% off", "(grouped)"],
        ],
    )
    def test_it_passes(self, argv: list[str]) -> None:
        assert _refusal(*argv) is None


class TestTheTwoChecksAgree:
    @pytest.mark.parametrize("token", sorted(DEFAULT_SHELL_METACHARS))
    def test_every_guard_token_is_refused_by_both(self, token: str) -> None:
        arg = f"a{token}b"
        assert _refusal("node", arg) is not None
        assert StdioCommandInjectionGuard().evaluate(
            {"command": "node", "args": [arg]}
        ).allowed is (False)

    def test_the_config_holds_every_guard_token(self) -> None:
        assert set(DEFAULT_SHELL_METACHARS) <= set(StdioGuardConfig().metachars)

    def test_a_lone_dollar_is_the_one_difference_and_it_is_on_purpose(self) -> None:
        """``validate_stdio_command`` refuses ``$`` (since v0.5.1); the guard passes a bare
        ``$VAR``, as its CVE fixtures pin. ``$(`` is refused by both."""
        assert set(StdioGuardConfig().metachars) - set(DEFAULT_SHELL_METACHARS) == {"$"}
        assert _refusal("echo", "$HOME") is not None
        guard = StdioCommandInjectionGuard()
        assert guard.evaluate({"command": "echo", "args": ["$HOME"]}).allowed is True
        assert guard.evaluate({"command": "echo", "args": ["$(id)"]}).allowed is False
        assert _refusal("echo", "$(id)") is not None

    def test_whatever_the_guard_refuses_for_a_metachar_validate_refuses(self) -> None:
        """A seeded differential: every element the guard refuses as a shell metachar is
        refused by ``validate_stdio_command`` too."""
        alphabet = 'ab -=/.&;|`$()<>\n\r%!\\"'
        rng = random.Random(20261212)
        guard = StdioCommandInjectionGuard()
        for _ in range(5_000):
            arg = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 12)))
            decision = guard.evaluate({"command": "node", "args": [arg]})
            if decision.verdict.value == "deny_shell_metachar":
                refused = _refusal("node", arg)
                assert refused is not None and refused.rule == "shell_metachar", repr(arg)


class TestLinearTime:
    @pytest.mark.timing
    def test_a_long_element_is_read_in_linear_time(self) -> None:
        """The metacharacter check is a substring scan per token: a 2 MB element with none
        of them costs one pass per token."""
        arg = "a-" * 1_000_000
        start = time.perf_counter()
        assert _refusal("node", arg) is None
        assert time.perf_counter() - start < 3.0


class TestArgvShape:
    """0.20.0: only a sequence of strings is an argv. A bare command-line string was read one
    character at a time, so ``"node server.js --port 8080"`` passed; a generator or a dict
    raised ``TypeError`` / ``KeyError`` instead of the guard's own refusal."""

    @pytest.mark.parametrize(
        "cmd",
        [
            "node server.js --port 8080",
            "x & calc",
            b"node server.js",
            bytearray(b"node"),
            (arg for arg in ["node", "server.js"]),
            {"command": "node"},
            {0: "node"},
            None,
            42,
            {"node", "server.js"},
        ],
        ids=["str", "str-metachar", "bytes", "bytearray", "generator", "dict", "int-dict",
             "none", "int", "set"],
    )  # fmt: skip
    def test_anything_but_a_sequence_of_strings_is_refused(self, cmd: object) -> None:
        with pytest.raises(StdioInjectionError) as refused:
            validate_stdio_command(cmd, CONFIG, windows=False)  # type: ignore[arg-type]
        assert refused.value.rule == "argv_shape"
        assert "list or tuple of strings" in str(refused.value)

    @pytest.mark.parametrize("cmd", [["node", "server.js"], ("node", "server.js")])
    def test_a_list_or_tuple_passes(self, cmd: list[str]) -> None:
        validate_stdio_command(cmd, CONFIG, windows=False)

    def test_an_empty_list_is_still_empty_argv(self) -> None:
        with pytest.raises(StdioInjectionError) as refused:
            validate_stdio_command([], CONFIG, windows=False)
        assert refused.value.rule == "empty_argv"
