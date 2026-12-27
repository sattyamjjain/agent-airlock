"""Atheris target: the path checks, ``SafePathValidator`` and ``validate_path``.

Each may only return a path or refuse it with its documented error: the validator raises
``SafePathValidationError`` and ``validate_path`` ``PathValidationError``; anything else
escaping is a crash. So is a path a rooted check admits that the system resolves outside the
root or to a deny-named file (``_references.py``). The tree is small and private, with
symlinks inside it and out of it, made once at start.
"""

from __future__ import annotations

import contextlib
import os
import sys
import tempfile
from pathlib import Path

import atheris
from _references import (
    POLICY_DENY,
    build_tree,
    policy_path_disagreement,
    validator_path_disagreement,
)

with atheris.instrument_imports():
    from agent_airlock.filesystem import FilesystemPolicy, PathValidationError, validate_path
    from agent_airlock.safe_types import SafePathValidationError, SafePathValidator


_TREE = build_tree(
    Path(tempfile.mkdtemp(prefix="airlock-fuzz-")),
    Path(tempfile.mkdtemp(prefix="airlock-fuzz-out-")),
    loops=False,
)
_ROOT = str(_TREE.root)
_UNROOTED = SafePathValidator()
_ROOTED = SafePathValidator(root_dir=_TREE.root)
_POLICIES = tuple(
    FilesystemPolicy(
        allowed_roots=[_TREE.root],
        allow_symlinks=links,
        deny_patterns=POLICY_DENY,
        max_path_depth=200,
    )
    for links in (False, True)
)


def _refused(check: str, given: str, finding: str | None) -> None:
    if finding is not None:
        raise AssertionError(f"{check} admitted {given!r}: {finding}")


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name libFuzzer calls
    provider = atheris.FuzzedDataProvider(data)
    text = provider.ConsumeUnicode(len(data))
    given = os.path.join(_ROOT, text)
    with contextlib.suppress(SafePathValidationError):
        _UNROOTED(text)
    with contextlib.suppress(SafePathValidationError):
        admitted = _ROOTED(text)
        _refused("SafePathValidator", given, validator_path_disagreement(_TREE, given, admitted))
    for policy in _POLICIES:
        for must_exist in (False, True):
            with contextlib.suppress(PathValidationError):
                validate_path(text, policy, must_exist=must_exist)
            with contextlib.suppress(PathValidationError):
                admitted = validate_path(given, policy, must_exist=must_exist)
                links = policy.allow_symlinks
                finding = policy_path_disagreement(_TREE, given, admitted, links=links)
                _refused("validate_path", given, finding)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
