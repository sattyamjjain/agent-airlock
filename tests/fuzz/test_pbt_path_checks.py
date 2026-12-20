"""Property tests for the two path checks: ``SafePathValidator`` and ``validate_path``.

Four properties, over path text biased toward the shapes path checks get wrong (``..``,
mixed separators, case, trailing dots and spaces, NUL, ``~``, absolute paths, symlinks),
against a real tree: ordinary files, a symlink out of the root, a symlinked directory, and
files named like the deny lists' own entries (``.ssh/id_rsa``, ``.env``, ``.git/config``,
``.codex/hooks.json``, ``.vscode/settings.json``).

1. Each check returns or raises its own refusal (``SafePathValidationError``,
   ``PathValidationError``) for any text, and never raises anything else.
2. It stays linear: a path four times as long costs about four times as much.
3. What it cannot read (a NUL, a lone surrogate, more components than the policy allows, a
   ``~user`` that names no user, a symlink loop) is refused, never admitted.
4. When it admits a path, the operating system agrees: ``os.path.realpath`` of it lies in
   the root's realpath, it is not one of the deny-named files (by the deny lists and by
   file identity), and with symlinks disallowed no component of it is a symlink.

The tree's root is realpath'd (macOS ``/tmp`` and ``/var`` are symlinks into
``/private``).
"""

from __future__ import annotations

import contextlib
import fnmatch
import gc
import os
import stat
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from agent_airlock.filesystem import FilesystemPolicy, PathValidationError, validate_path
from agent_airlock.safe_types import (
    _CASELESS_PATTERNS,
    DEFAULT_PATH_DENY_PATTERNS,
    SafePathValidationError,
    SafePathValidator,
)
from tests._coverage_state import coverage_active

ORDINARY = ("src/app.py", "src/lib/util.py", "docs/readme.md", "data.txt")
DENY_NAMED = (".ssh/id_rsa", ".env", ".git/config", ".codex/hooks.json", ".vscode/settings.json")
#: The names ``validate_path``'s test policy denies, as components of the resolved path.
POLICY_DENY = [".ssh", ".env", ".git", ".codex", ".vscode", "id_rsa", "*.env", "*.pem"]


@dataclass(frozen=True)
class Tree:
    """A realpath'd root, the directory outside it, and the deny-named files' identities."""

    root: Path
    outside: Path
    deny_ids: frozenset[tuple[int, int]]


def _build(base: Path, outside: Path, *, loops: bool) -> Tree:
    root = Path(os.path.realpath(base))
    for name in (*ORDINARY, *DENY_NAMED):
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x")
    (outside / "secret.txt").write_text("x")
    (root / "escape").symlink_to(outside, target_is_directory=True)
    (root / "escape_file").symlink_to(outside / "secret.txt")
    (root / "linked_src").symlink_to(root / "src", target_is_directory=True)
    (root / "docs" / "up").symlink_to(root, target_is_directory=True)
    if loops:
        (root / "loop").symlink_to("loop")
        (root / "ping").symlink_to("pong")
        (root / "pong").symlink_to("ping")
    ids = frozenset((st_.st_dev, st_.st_ino) for st_ in (os.stat(root / n) for n in DENY_NAMED))
    return Tree(root=root, outside=Path(os.path.realpath(outside)), deny_ids=ids)


@pytest.fixture(scope="module")
def tree(tmp_path_factory: pytest.TempPathFactory) -> Tree:
    """The tree every reference property reads: no symlink loop in it."""
    return _build(tmp_path_factory.mktemp("root"), tmp_path_factory.mktemp("outside"), loops=False)


@pytest.fixture(scope="module")
def looped(tmp_path_factory: pytest.TempPathFactory) -> Tree:
    """The same tree plus symlink loops (``loop -> loop``, ``ping -> pong -> ping``)."""
    return _build(
        tmp_path_factory.mktemp("looped"), tmp_path_factory.mktemp("outside2"), loops=True
    )


# Components the tree holds, the deny lists name, and the spellings path checks get wrong.
_COMPONENTS = (
    *("src", "app.py", "lib", "util.py", "docs", "readme.md", "data.txt", "new.txt", "x"),
    *("escape", "escape_file", "secret.txt", "linked_src", "up", "loop", "ping"),
    *(".ssh.", ".env.", ".env ", ".git. ", "id_rsa..", ".", "..", "...", ". .", "~", "~root"),
    *("C:", "c:", "\\\\?\\", "%2e%2e", "\u2024\u2024", "\uff0e\uff0e", "ｓｒｃ", "e\u0301", " "),
    *("", "\t", "\n", "a" * 300, "*", "?", "[", "]"),
)
#: The deny-named files' own components, each drawn as written or with its case changed.
_DENY_COMPONENTS = tuple(sorted({part for name in DENY_NAMED for part in name.split("/")}))
_SEPARATORS = ("/", "/", "/", "\\", "//", "/./", "\\/")
_component = st.one_of(
    st.sampled_from(_COMPONENTS),
    st.sampled_from(_DENY_COMPONENTS).flatmap(
        lambda part: st.sampled_from((part, part.upper(), part.title(), part.swapcase()))
    ),
    st.text(st.characters(codec="utf-8", exclude_characters="\x00"), max_size=6),
)
_path_text = st.builds(
    lambda lead, parts, seps: (
        lead
        + "".join(part + seps[i % len(seps)] for i, part in enumerate(parts[:-1]))
        + (parts[-1] if parts else "")
    ),
    st.sampled_from(("", "", "", "/", "./", "\\", "~/", "//")),
    st.lists(_component, min_size=1, max_size=6),
    st.lists(st.sampled_from(_SEPARATORS), min_size=1, max_size=3),
)
#: The tree's own paths, each component as written or respelled the ways a file system may
#: still open it (case, trailing dots and spaces), joined by any separator.
_TREE_PATHS = (*ORDINARY, *DENY_NAMED, "linked_src/app.py", "docs/up/data.txt", "escape_file")
_RESPELLINGS: tuple[Callable[[str], str], ...] = (
    *(str, str, str.upper, str.title, str.swapcase),
    *(lambda part: part + ".", lambda part: part + " ", lambda part: part + ". ."),
)
_tree_path = st.builds(
    lambda path, spellings, seps: "".join(
        spellings[i % len(spellings)](part) + (seps[i % len(seps)] if i < path.count("/") else "")
        for i, part in enumerate(path.split("/"))
    ),
    st.sampled_from(_TREE_PATHS),
    st.lists(st.sampled_from(_RESPELLINGS), min_size=1, max_size=3),
    st.lists(st.sampled_from(_SEPARATORS), min_size=1, max_size=2),
)
#: What the reference properties draw: path-shaped text, half of it the tree's own paths.
_reference_text = st.one_of(_path_text, _tree_path)
_any_char = st.characters(exclude_categories=())
_any_text = st.one_of(
    _path_text,
    st.text(_any_char, max_size=40),
    st.tuples(_path_text, st.sampled_from(("\x00", "\ud800", "\udc80")), _path_text).map("".join),
)


def _with_root(root: Path, text: str, absolute: bool) -> str:
    return os.path.join(str(root), text) if absolute else text


def _is_deny_named(relative: PurePosixPath) -> bool:
    """Whether a path relative to the root is one the module's default lists name. The
    ``~`` patterns name the home directory, which a realpath under the root is not in: a
    directory the root holds may be called ``~``."""
    text = relative.as_posix()
    for pattern in DEFAULT_PATH_DENY_PATTERNS:
        if pattern.startswith("~"):
            continue
        target = text.casefold() if pattern in _CASELESS_PATTERNS else text
        wanted = pattern.casefold() if pattern in _CASELESS_PATTERNS else pattern
        if target == wanted or target.endswith("/" + wanted):
            return True
        if fnmatch.fnmatchcase(relative.name, wanted) or fnmatch.fnmatchcase(target, wanted):
            return True
    return False


def _identity(path: str) -> tuple[int, int] | None:
    try:
        found = os.stat(path)
    except (OSError, ValueError):
        return None
    return (found.st_dev, found.st_ino)


def _symlinked_components(path: str) -> Iterator[str]:
    current = os.path.abspath(path)
    while True:
        try:
            if stat.S_ISLNK(os.lstat(current).st_mode):
                yield current
        except OSError:
            pass
        parent = os.path.dirname(current)
        if parent == current:
            return
        current = parent


def _policy(tree: Tree, allow_symlinks: bool) -> FilesystemPolicy:
    return FilesystemPolicy(
        allowed_roots=[tree.root], allow_symlinks=allow_symlinks, deny_patterns=POLICY_DENY
    )


class TestSafePathValidatorOnlyRefuses:
    """``SafePathValidator`` returns a path or raises ``SafePathValidationError``."""

    @given(_any_text)
    def test_without_a_root_any_text(self, text: str) -> None:
        with contextlib.suppress(SafePathValidationError):
            SafePathValidator()(text)

    @given(_path_text, st.booleans())
    @example("escape/secret.txt", False)
    @example("docs/up/docs/up/.env", False)
    def test_with_a_root_any_path_shaped_text(self, tree: Tree, text: str, absolute: bool) -> None:
        with contextlib.suppress(SafePathValidationError):
            SafePathValidator(root_dir=tree.root)(_with_root(tree.root, text, absolute))

    @given(_any_text, st.booleans())
    def test_with_a_root_any_text_and_symlink_loops(
        self, looped: Tree, text: str, absolute: bool
    ) -> None:
        with contextlib.suppress(SafePathValidationError):
            SafePathValidator(root_dir=looped.root)(_with_root(looped.root, text, absolute))


class TestValidatePathOnlyRefuses:
    """``validate_path`` returns a path or raises ``PathValidationError``."""

    @given(_any_text, st.booleans(), st.booleans())
    @example("x\x00y", True, True)
    @example("\ud800", True, False)
    @example("docs/up/docs/up", True, False)
    @example("~nosuchuser0/x", False, True)
    def test_any_text(self, tree: Tree, text: str, absolute: bool, links: bool) -> None:
        with contextlib.suppress(PathValidationError):
            validate_path(_with_root(tree.root, text, absolute), _policy(tree, links))

    @given(_any_text, st.booleans(), st.booleans())
    def test_any_text_and_symlink_loops(
        self, looped: Tree, text: str, absolute: bool, links: bool
    ) -> None:
        with contextlib.suppress(PathValidationError):
            validate_path(_with_root(looped.root, text, absolute), _policy(looped, links))

    @given(_any_text, st.booleans(), st.booleans())
    def test_any_text_that_must_exist(
        self, looped: Tree, text: str, absolute: bool, links: bool
    ) -> None:
        with contextlib.suppress(PathValidationError):
            path = _with_root(looped.root, text, absolute)
            validate_path(path, _policy(looped, links), must_exist=True)

    @given(_any_text)
    def test_a_path_object(self, tree: Tree, text: str) -> None:
        with contextlib.suppress(PathValidationError):
            validate_path(tree.root / text, _policy(tree, False))


#: ``\udc80`` to ``\udcff`` are left out: they are how Python spells a file name's raw bytes
#: 0x80 to 0xff (``surrogateescape``), which a POSIX file name may hold.
_unreadable_char = st.sampled_from(("\x00", "\ud800", "\udbff", "\udfff"))


class TestWhatItCannotReadIsRefused:
    """A NUL, a lone surrogate, a path deeper than allowed, an unknown ``~user`` or a
    symlink loop is refused, never admitted."""

    @given(_path_text, _unreadable_char, _path_text)
    def test_without_a_root(self, head: str, bad: str, tail: str) -> None:
        with pytest.raises(SafePathValidationError):
            SafePathValidator()(head + bad + tail)

    @given(_path_text, _unreadable_char, _path_text, st.booleans())
    def test_with_a_root(self, tree: Tree, head: str, bad: str, tail: str, absolute: bool) -> None:
        # The refusal's type is property 1's business; here it must not come back admitted.
        with pytest.raises(ValueError):
            SafePathValidator(root_dir=tree.root)(
                _with_root(tree.root, head + bad + tail, absolute)
            )

    @given(st.sampled_from(("loop", "loop/x", "ping", "ping/new.txt", "src/../loop")))
    def test_a_symlink_loop_with_a_root(self, looped: Tree, text: str) -> None:
        with pytest.raises(SafePathValidationError):
            SafePathValidator(root_dir=looped.root)(text)

    @given(_path_text, _unreadable_char, _path_text, st.booleans())
    def test_validate_path_unreadable_text(
        self, tree: Tree, head: str, bad: str, tail: str, links: bool
    ) -> None:
        with pytest.raises(PathValidationError):
            validate_path(os.path.join(str(tree.root), head + bad + tail), _policy(tree, links))

    @given(st.integers(min_value=21, max_value=200), st.sampled_from(("a", "a\\b", "\u00e9", "a.")))
    def test_validate_path_too_deep(self, tree: Tree, depth: int, part: str) -> None:
        text = "/".join([part] * depth)
        with pytest.raises(PathValidationError):
            validate_path(os.path.join(str(tree.root), text), _policy(tree, True))

    @given(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_", min_size=12, max_size=20))
    def test_validate_path_unknown_home(self, tree: Tree, user: str) -> None:
        with pytest.raises(PathValidationError):
            validate_path(f"~{user}/x", _policy(tree, True))

    @given(st.sampled_from(("loop", "loop/x", "ping", "pong/new.txt")))
    def test_validate_path_loop_without_symlinks(self, looped: Tree, text: str) -> None:
        with pytest.raises(PathValidationError):
            validate_path(os.path.join(str(looped.root), text), _policy(looped, False))


def _admitted_by_validator(tree: Tree, text: str, absolute: bool) -> Path | None:
    try:
        return SafePathValidator(root_dir=tree.root)(_with_root(tree.root, text, absolute))
    except SafePathValidationError:
        return None


def _under_root(root: Path, text: str, as_string: bool) -> str | Path:
    """``text`` under the root, as ``validate_path`` takes it: relative text would resolve
    against the working directory, not the root."""
    return os.path.join(str(root), text) if as_string else root / text


def _admitted_by_policy(tree: Tree, text: str, as_string: bool, links: bool) -> Path | None:
    try:
        return validate_path(_under_root(tree.root, text, as_string), _policy(tree, links))
    except PathValidationError:
        return None


_REFERENCE_EXAMPLES = (
    ("src/app.py", False),
    ("linked_src/app.py", False),
    ("docs/up/data.txt", False),
    ("escape/secret.txt", False),
    (".git./config", False),
    ("src\\..\\.env", False),
    (".vscode/settings.json", True),
)


def _examples(
    flag: str = "absolute", **fixed: bool
) -> Callable[[Callable[..., None]], Callable[..., None]]:
    """Add each reference example to a test, its flag as ``flag``, with ``fixed`` for the
    test's other arguments."""

    def add(test: Callable[..., None]) -> Callable[..., None]:
        for text, chosen in _REFERENCE_EXAMPLES:
            test = example(text=text, **{flag: chosen}, **fixed)(test)
        return test

    return add


class TestAdmittedMeansTheSystemAgrees:
    """Every path a check admits resolves, by the operating system's own ``realpath``, to
    a place inside the root and to no deny-named file. A refusal of a path the system would
    have allowed is fine: a check may be stricter."""

    @given(text=_reference_text, absolute=st.booleans())
    @_examples()
    def test_validator_stays_in_the_root(self, tree: Tree, text: str, absolute: bool) -> None:
        admitted = _admitted_by_validator(tree, text, absolute)
        if admitted is not None:
            real = os.path.realpath(os.path.join(str(tree.root), text))
            assert os.path.commonpath([real, str(tree.root)]) == str(tree.root), text

    @given(text=_reference_text, absolute=st.booleans())
    @_examples()
    def test_validator_reaches_no_name_its_lists_deny(
        self, tree: Tree, text: str, absolute: bool
    ) -> None:
        if _admitted_by_validator(tree, text, absolute) is not None:
            real = os.path.realpath(os.path.join(str(tree.root), text))
            relative = PurePosixPath(Path(real).relative_to(tree.root).as_posix())
            assert not _is_deny_named(relative), text

    @given(text=_reference_text, absolute=st.booleans())
    @_examples()
    def test_validator_opens_no_deny_named_file(
        self, tree: Tree, text: str, absolute: bool
    ) -> None:
        admitted = _admitted_by_validator(tree, text, absolute)
        if admitted is not None:
            assert _identity(str(admitted)) not in tree.deny_ids, text

    @given(text=_reference_text, as_string=st.booleans(), links=st.booleans())
    @_examples("as_string", links=False)
    def test_policy_stays_in_the_root(
        self, tree: Tree, text: str, as_string: bool, links: bool
    ) -> None:
        admitted = _admitted_by_policy(tree, text, as_string, links)
        if admitted is not None:
            given_path = os.fspath(_under_root(tree.root, text, as_string))
            real = os.path.realpath(given_path)
            assert os.path.commonpath([real, str(tree.root)]) == str(tree.root), text
            if not links:
                assert not list(_symlinked_components(given_path)), text
            parts = PurePosixPath(real).relative_to(tree.root.as_posix()).parts
            assert not any(fnmatch.fnmatchcase(p, d) for p in parts for d in POLICY_DENY), text

    @given(text=_reference_text, as_string=st.booleans(), links=st.booleans())
    @_examples("as_string", links=False)
    def test_policy_opens_no_deny_named_file(
        self, tree: Tree, text: str, as_string: bool, links: bool
    ) -> None:
        admitted = _admitted_by_policy(tree, text, as_string, links)
        if admitted is not None:
            assert _identity(str(admitted)) not in tree.deny_ids, text


def _best_of(evaluate: Callable[[], object], runs: int = 3) -> float:
    """The fastest of ``runs`` timings, the collector off while each runs."""
    best = float("inf")
    collecting = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        for _ in range(runs):
            start = time.perf_counter()
            evaluate()
            best = min(best, time.perf_counter() - start)
    finally:
        if collecting:
            gc.enable()
    return best


#: Four times the input costs about four times as much when a check reads linearly, and
#: about sixteen times on a quadratic path. Eight leaves room for noise; coverage slows
#: both sizes alike, so the ratio needs no widening, only a floor for runs too fast to time.
_RATIO = 8.0
_FLOOR = 0.004 * (6.0 if coverage_active() else 1.0)


def _quiet(check: Callable[[str], object], text: str) -> Callable[[], object]:
    def run() -> object:
        try:
            return check(text)
        except (SafePathValidationError, PathValidationError):
            return None

    return run


def _assert_linear(check: Callable[[str], object], shape: Callable[[int], str], small: int) -> None:
    # A quadratic path fails every attempt; a busy host's hiccup does not repeat three times.
    timings: list[tuple[float, float]] = []
    for _ in range(3):
        low = _best_of(_quiet(check, shape(small)))
        high = _best_of(_quiet(check, shape(small * 4)))
        if high < max(low * _RATIO, _FLOOR):
            return
        timings.append((low, high))
    raise AssertionError(f"four times the input cost more than {_RATIO} times as much: {timings}")


_SHAPES = ("a/", "a", "./", "a\\", "a. /", "*/", "x.env/", "\u00e9/")


class TestLinearTime:
    """Each check costs about four times as much at four times the length."""

    @pytest.mark.parametrize("unit", _SHAPES)
    def test_validator_without_a_root(self, unit: str) -> None:
        _assert_linear(SafePathValidator(), lambda n: unit * n, 500 // len(unit))

    @pytest.mark.parametrize("unit", _SHAPES)
    def test_validator_with_a_root(self, tree: Tree, unit: str) -> None:
        check = SafePathValidator(root_dir=tree.root)
        _assert_linear(check, lambda n: unit * n, 500 // len(unit))

    @pytest.mark.parametrize("unit", _SHAPES)
    def test_validate_path(self, tree: Tree, unit: str) -> None:
        policy = _policy(tree, False)

        def check(text: str) -> Path:
            return validate_path(os.path.join(str(tree.root), text), policy)

        _assert_linear(check, lambda n: unit * n, 500 // len(unit))

    @pytest.mark.parametrize(
        "unit",
        [
            pytest.param("a/"),
            pytest.param("\u00e9/"),
            pytest.param("a. /"),
            pytest.param("a", marks=()),
            pytest.param("a\\", marks=()),
        ],
    )
    @pytest.mark.parametrize("which", ["validator", "policy"])
    def test_many_components_resolved(self, tree: Tree, unit: str, which: str) -> None:
        """Resolution alone, at sizes where a cost per component that grows with the path
        shows: no deny patterns, and no cap on the number of components."""
        validator = SafePathValidator(root_dir=tree.root, deny_patterns=[])
        policy = FilesystemPolicy(allowed_roots=[tree.root], max_path_depth=1_000_000)

        def check(text: str) -> Path:
            if which == "validator":
                return validator(text)
            return validate_path(os.path.join(str(tree.root), text), policy)

        _assert_linear(check, lambda n: unit * n, 16_000 // len(unit))

    @settings(max_examples=max(6, settings().max_examples // 100), deadline=None)
    @given(st.lists(_component, min_size=1, max_size=3).map("/".join).filter(bool))
    @example(unit="\x99")  # deep profile, 2026-12-20
    def test_a_drawn_unit_repeated(self, tree: Tree, unit: str) -> None:
        """Sized in bytes, as ``PATH_MAX`` counts: sized in characters, a two-byte unit put
        the shorter path where its absolute form passes ``PATH_MAX`` (refused at once, 1.3.8)
        and the longer one past it as written (kept as written), so the two timed different
        outcomes."""
        check = SafePathValidator(root_dir=tree.root)
        _assert_linear(check, lambda n: unit * n, max(1, 500 // len(unit.encode())))
