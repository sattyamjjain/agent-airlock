"""The OpenAI Agents SDK (``openai-agents``), resolved in one place.

``openai_agents.py`` and ``openai_guardrails.py`` both read the SDK through
:func:`agents_sdk` and :func:`agents_module`. The adapters are written against the 0.x API,
imported as ``agents``. 1.x is in alpha on GitHub (not on PyPI) as of 2026-12-12; its
alphas move the SDK to ``openai_agents`` and keep the 0.x API under
``openai_agents.classic``, so an installed 1.x (pre-releases included) is refused here with
an ``ImportError`` that says what to install, before anything is imported. The extra pins
``openai-agents>=0.24.0,<1.0``. A version string that cannot be read is refused too.

Two places name the ``agents`` package without importing it, and are left as they are:
``_arg_walk._FRAMEWORK_DISTRIBUTIONS`` (which objects are the framework's own) and
``vaccine.FRAMEWORK_DECORATORS`` (which decorators ``vaccinate`` patches).
``docs/COMPATIBILITY.md`` lists both.
"""

from __future__ import annotations

import importlib
import importlib.metadata
import re
from typing import Any

#: The distribution the adapters read.
DISTRIBUTION = "openai-agents"

#: The pip requirement the ``[openai-agents]`` extra installs.
REQUIREMENT = "openai-agents>=0.24.0,<1.0"

V1_MESSAGE = (
    "agent-airlock supports openai-agents 0.x; 1.x moved the SDK to openai_agents "
    "(v0 API under openai_agents.classic). Install 'openai-agents<1.0'."
)

MISSING_MESSAGE = (
    "openai-agents is required: pip install 'agent-airlock[openai-agents]' "
    "(or 'openai-agents>=0.24.0,<1.0')"
)

_MAJOR = re.compile(r"\s*v?(\d+)(?:[.!]|\s*$|[a-zA-Z+-])")


def installed_version() -> str | None:
    """The installed ``openai-agents`` version, or None when the distribution is absent."""
    try:
        return importlib.metadata.version(DISTRIBUTION)
    except importlib.metadata.PackageNotFoundError:
        return None


def check_version(version: str | None) -> None:
    """Refuse an ``openai-agents`` the adapters were not written for.

    Args:
        version: The installed version, as :func:`installed_version` reads it. None (not
            installed) passes: the import that follows says what is missing.

    Raises:
        ImportError: ``version`` is 1.0 or later, a pre-release of one included, or cannot
            be read.
    """
    if version is None:
        return
    found = _MAJOR.match(version)
    if found is None:
        raise ImportError(
            f"cannot read the installed openai-agents version {version[:40]!r}; "
            "agent-airlock supports openai-agents 0.x. Install 'openai-agents<1.0'."
        )
    if int(found.group(1)) >= 1:
        raise ImportError(V1_MESSAGE)


def agents_sdk() -> Any:
    """The ``agents`` module of openai-agents 0.x, imported on first use.

    Raises:
        ImportError: openai-agents is not installed, or is 1.0 or later.
    """
    check_version(installed_version())
    try:
        return importlib.import_module("agents")
    except ImportError as exc:
        raise ImportError(MISSING_MESSAGE) from exc


def agents_module(name: str) -> Any:
    """A submodule of the SDK, such as ``tool_context``, after :func:`agents_sdk` passes.

    Args:
        name: The submodule's name under ``agents``.

    Raises:
        ImportError: As :func:`agents_sdk`, or the submodule is missing.
    """
    agents_sdk()
    try:
        return importlib.import_module(f"agents.{name}")
    except ImportError as exc:
        raise ImportError(f"{MISSING_MESSAGE}; agents.{name} is missing") from exc
