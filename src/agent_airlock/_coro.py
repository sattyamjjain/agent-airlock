"""Coroutine-function detection that does not warn on Python 3.14+ (0.12.1). Stdlib only."""

from __future__ import annotations

import asyncio
import inspect
import sys
from collections.abc import Awaitable, Callable
from typing import Any, TypeGuard


def is_coroutine_function(func: object) -> TypeGuard[Callable[..., Awaitable[Any]]]:
    """``inspect.iscoroutinefunction``, plus asyncio's legacy marker before Python 3.14.

    ``asyncio.iscoroutinefunction`` is deprecated from 3.14 (removal in 3.16) and warns on
    every call; before 3.14 it also recognised functions carrying asyncio's own marker, so
    those keep that answer there.
    """
    if inspect.iscoroutinefunction(func):
        return True
    if sys.version_info < (3, 14):
        return asyncio.iscoroutinefunction(func)
    return False
