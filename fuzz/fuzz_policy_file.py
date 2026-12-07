"""Atheris target: the TOML and JSON policy-file loader.

``load_policy_file`` may only return a policy or refuse the file with ``PolicyFileError``;
``PolicyFileInternalError`` (a crash in the builder, still refused) counts as a crash. Each input is
written to a private temporary file, as TOML or JSON by its first byte.
"""

from __future__ import annotations

import os
import sys
import tempfile

import atheris

with atheris.instrument_imports():
    from agent_airlock.policy_file import (
        PolicyFileError,
        PolicyFileInternalError,
        load_policy_file,
    )

_DIR = tempfile.mkdtemp(prefix="airlock-fuzz-")


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name libFuzzer calls
    if not data:
        return
    suffix = ".json" if data[0] & 1 else ".toml"
    path = os.path.join(_DIR, "policy" + suffix)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data[1:])
    finally:
        os.close(fd)
    try:
        load_policy_file(path)
    except PolicyFileInternalError:
        raise
    except PolicyFileError:
        pass


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
