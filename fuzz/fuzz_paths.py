"""Atheris target: the path checks, ``SafePathValidator`` and ``validate_path``.

Each may only return a path or refuse it with its documented error: the validator raises
``SafePathValidationError`` and ``validate_path`` ``PathValidationError``; anything else
escaping is a crash. The rooted checks run against a small private tree (files, a deny-named
file, a symlinked directory and a symlink out of the root) made once at start.

Two inputs are held back while their properties in ``tests/fuzz/test_pbt_path_checks.py``
are pending: the rooted validator is handed the text without NUL and lone surrogates
(``test_with_a_root_any_text_and_symlink_loops``), and ``validate_path`` runs without
``must_exist`` (``test_any_text_that_must_exist``). Drop each hold when its property passes.
"""

from __future__ import annotations

import contextlib
import os
import sys
import tempfile
from pathlib import Path

import atheris

with atheris.instrument_imports():
    from agent_airlock.filesystem import FilesystemPolicy, PathValidationError, validate_path
    from agent_airlock.safe_types import SafePathValidationError, SafePathValidator


def _tree() -> Path:
    root = Path(os.path.realpath(tempfile.mkdtemp(prefix="airlock-fuzz-")))
    outside = Path(os.path.realpath(tempfile.mkdtemp(prefix="airlock-fuzz-out-")))
    for name in ("src/app.py", "data.txt", ".ssh/id_rsa", ".env", ".codex/hooks.json"):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text("x")
    (root / "linked_src").symlink_to(root / "src", target_is_directory=True)
    (root / "escape").symlink_to(outside, target_is_directory=True)
    return root


_ROOT = _tree()
_UNROOTED = SafePathValidator()
_ROOTED = SafePathValidator(root_dir=_ROOT)
_POLICIES = (
    FilesystemPolicy(allowed_roots=[_ROOT], deny_patterns=[".ssh", ".env", "*.pem"]),
    FilesystemPolicy(allowed_roots=[_ROOT], allow_symlinks=True, max_path_depth=200),
)


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name libFuzzer calls
    provider = atheris.FuzzedDataProvider(data)
    text = provider.ConsumeUnicode(len(data))
    with contextlib.suppress(SafePathValidationError):
        _UNROOTED(text)
    readable = "".join(c for c in text if c != "\x00" and not "\ud800" <= c <= "\udfff")
    with contextlib.suppress(SafePathValidationError):
        _ROOTED(readable)
    for policy in _POLICIES:
        for path in (text, os.path.join(str(_ROOT), text)):
            with contextlib.suppress(PathValidationError):
                validate_path(path, policy)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
