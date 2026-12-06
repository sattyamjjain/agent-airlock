"""Coroutine-function detection that does not warn on Python 3.14+ (0.12.1). Stdlib only."""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Awaitable, Callable
from typing import Any, TypeGuard


def is_coroutine_function(func: object) -> TypeGuard[Callable[..., Awaitable[Any]]]:
    """``inspect.iscoroutinefunction``, plus asyncio's legacy coroutine marker.

    ``asyncio.iscoroutinefunction`` is deprecated from 3.14 (removal in 3.16) and warns on
    every call. It also recognised a callable carrying asyncio's own ``_is_coroutine``
    marker; that marker is read here directly, on every version, so a tool is wrapped the
    same way on 3.13 and 3.14 and no warning is issued.
    """
    if inspect.iscoroutinefunction(func):
        return True
    marker = getattr(asyncio.coroutines, "_is_coroutine", None)
    return marker is not None and getattr(func, "_is_coroutine", None) is marker
