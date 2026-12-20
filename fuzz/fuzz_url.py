"""Atheris target: the URL checks, ``SSRFEgressGuard``, ``validate_endpoint`` and ``SafeURL``.

Each may only decide or refuse with its documented error: ``check_url`` and ``check`` return
a decision, ``enforce`` raises ``SSRFEgressBlocked``, ``validate_endpoint``
``NetworkBlockedError`` and the ``SafeURL`` validator ``SafeURLValidationError``; anything
else escaping is a crash. No name is looked up: the resolvers answer a public address.
"""

from __future__ import annotations

import contextlib
import sys

import atheris

with atheris.instrument_imports():
    from agent_airlock.network import EndpointPolicy, NetworkBlockedError, validate_endpoint
    from agent_airlock.safe_types import SafeURLValidationError, SafeURLValidator
    from agent_airlock.ssrf_egress_guard import SSRFEgressBlocked, SSRFEgressGuard


def _public(_host: str) -> list[str]:
    return ["93.184.216.34"]


_GUARD = SSRFEgressGuard(resolver=_public)
_ENDPOINTS = (EndpointPolicy(resolver=_public), EndpointPolicy(resolve_hostnames=False))
_SAFE_URL = SafeURLValidator(allowed_schemes=["http", "https", "ws", "wss"])


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name libFuzzer calls
    provider = atheris.FuzzedDataProvider(data)
    url = provider.ConsumeUnicode(len(data))
    _GUARD.check_url(url)
    _GUARD.check({"url": url, "urls": [url], "nested": {"target": (url,)}})
    with contextlib.suppress(SSRFEgressBlocked):
        _GUARD.enforce(url)
    for policy in _ENDPOINTS:
        with contextlib.suppress(NetworkBlockedError):
            validate_endpoint(url, policy)
    with contextlib.suppress(SafeURLValidationError):
        _SAFE_URL(url)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
