"""The Atheris targets fail when a parser admits what its reference refuses.

Atheris is installed only where ClusterFuzzLite builds, so a stand-in hands each target its
input. Until 1.4.0 the targets looked for crashes alone: a guard that admitted everything
passed all of them.
"""

from __future__ import annotations

import contextlib
import importlib.util
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from fuzz import _references

FUZZ = Path(__file__).resolve().parents[2] / "fuzz"


class _Provider:
    """``FuzzedDataProvider`` over UTF-8 text: the first choice of each range, and True."""

    def __init__(self, data: bytes) -> None:
        self._text = data.decode("utf-8", "surrogatepass")

    def ConsumeUnicode(self, _count: int) -> str:  # noqa: N802 - Atheris's name
        return self._text

    def ConsumeBool(self) -> bool:  # noqa: N802 - Atheris's name
        return True

    def ConsumeIntInRange(self, low: int, _high: int) -> int:  # noqa: N802 - Atheris's name
        return low


Loader = Callable[[str], Any]


@pytest.fixture
def load(monkeypatch: pytest.MonkeyPatch) -> Loader:
    atheris = ModuleType("atheris")
    vars(atheris).update(instrument_imports=contextlib.nullcontext, FuzzedDataProvider=_Provider)
    monkeypatch.setitem(sys.modules, "atheris", atheris)
    monkeypatch.setitem(sys.modules, "_references", _references)

    def _load(name: str) -> Any:
        spec = importlib.util.spec_from_file_location(f"_target_{name}", FUZZ / f"{name}.py")
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    return _load


def _admit(*_args: object, **_kwargs: object) -> SimpleNamespace:
    return SimpleNamespace(unreadable=False, allowed=True, verdict="allow")


_METADATA = b"169.254.169.254/latest/meta-data/"


class TestAWeakenedCheckFailsItsTarget:
    def test_the_ssrf_guard(self, load: Loader, monkeypatch: pytest.MonkeyPatch) -> None:
        target = load("fuzz_url")
        target.TestOneInput(_METADATA)
        monkeypatch.setattr(target._GUARD.__class__, "check_url", _admit)
        with pytest.raises(AssertionError, match="SSRFEgressGuard admitted .*metadata"):
            target.TestOneInput(_METADATA)

    def test_validate_endpoint(self, load: Loader, monkeypatch: pytest.MonkeyPatch) -> None:
        target = load("fuzz_url")
        monkeypatch.setattr(target, "validate_endpoint", _admit)
        with pytest.raises(AssertionError, match="validate_endpoint admitted"):
            target.TestOneInput(_METADATA)

    def test_safe_url(self, load: Loader, monkeypatch: pytest.MonkeyPatch) -> None:
        target = load("fuzz_url")
        monkeypatch.setattr(target, "_SAFE_URL", _admit)
        with pytest.raises(AssertionError, match="SafeURL admitted"):
            target.TestOneInput(_METADATA)

    @pytest.mark.parametrize("path", ["escape/secret.txt", ".ssh/id_rsa", "../x"])
    def test_the_path_validator(
        self, load: Loader, monkeypatch: pytest.MonkeyPatch, path: str
    ) -> None:
        target = load("fuzz_paths")
        target.TestOneInput(path.encode())
        monkeypatch.setattr(target, "_ROOTED", lambda text: Path(target._ROOT, text))
        with pytest.raises(AssertionError, match="SafePathValidator admitted"):
            target.TestOneInput(path.encode())

    @pytest.mark.parametrize("path", ["escape/secret.txt", ".ssh/id_rsa", "linked_src/app.py"])
    def test_validate_path(self, load: Loader, monkeypatch: pytest.MonkeyPatch, path: str) -> None:
        target = load("fuzz_paths")
        target.TestOneInput(path.encode())
        monkeypatch.setattr(target, "validate_path", lambda text, *_a, **_k: Path(text))
        with pytest.raises(AssertionError, match="validate_path admitted"):
            target.TestOneInput(path.encode())

    def test_the_sql_guard(self, load: Loader, monkeypatch: pytest.MonkeyPatch) -> None:
        target = load("fuzz_sql")
        target.TestOneInput(b"DELETE FROM users")
        monkeypatch.setattr(target._GUARDS[0].__class__, "evaluate", _admit)
        with pytest.raises(AssertionError, match="ReadOnlySQLGuard .generic. admitted"):
            target.TestOneInput(b"DELETE FROM users")
        target.TestOneInput(b"SELECT name FROM users")

    def test_the_bridge_guard(self, load: Loader, monkeypatch: pytest.MonkeyPatch) -> None:
        target = load("fuzz_bridge")
        target.TestOneInput(b"from js import Deno")
        monkeypatch.setattr(target._GUARD.__class__, "evaluate", _admit)
        with pytest.raises(AssertionError, match="CodeSandboxBridgeGuard admitted"):
            target.TestOneInput(b"from js import Deno")
        target.TestOneInput(b"print(1)")

    def test_the_shell_policy(self, load: Loader, monkeypatch: pytest.MonkeyPatch) -> None:
        target = load("fuzz_shell")
        target.TestOneInput(_METADATA)
        monkeypatch.setattr(target._POLICIES[0].__class__, "decide", _admit)
        with pytest.raises(AssertionError, match="ShellCommandPolicy allowed"):
            target.TestOneInput(_METADATA)


class TestTheTargetsAreBuilt:
    def test_the_shared_module_is_not_built_as_a_target(self) -> None:
        build = (FUZZ.parent / ".clusterfuzzlite" / "build.sh").read_text(encoding="utf-8")
        assert "/fuzz/fuzz_*.py" in build
        assert not Path(_references.__file__ or "").name.startswith("fuzz_")

    def test_the_build_has_the_benchmarks_package(self) -> None:
        """The bundler looks for it in the checkout, and the fuzz image's own ignore file
        is the repository's but for keeping it."""
        config = FUZZ.parent / ".clusterfuzzlite"
        build = (config / "build.sh").read_text(encoding="utf-8")
        assert '--paths "$SRC/agent-airlock"' in build
        shared, own = (
            {line for line in path.read_text(encoding="utf-8").splitlines() if line[:1] != "#"}
            for path in (FUZZ.parent / ".dockerignore", config / "Dockerfile.dockerignore")
        )
        assert shared - own == {"benchmarks/"}
        assert not own - shared
