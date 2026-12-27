"""Atheris target: the URL checks, ``SSRFEgressGuard``, ``validate_endpoint`` and ``SafeURL``.

Each may only decide or refuse with its documented error: ``check_url`` and ``check`` return
a decision, ``enforce`` raises ``SSRFEgressBlocked``, ``validate_endpoint``
``NetworkBlockedError`` and the ``SafeURL`` validator ``SafeURLValidationError``; anything
else escaping is a crash. So is a URL one of them admits that the standard library reads as
an internal address or a loopback or metadata name (``_references.py``). No name is looked
up: the resolver answers as a system's would, from the text alone.
"""

from __future__ import annotations

import contextlib
import sys

import atheris
from _references import reference_finding, system_like_resolver

with atheris.instrument_imports():
    from agent_airlock.network import EndpointPolicy, NetworkBlockedError, validate_endpoint
    from agent_airlock.safe_types import SafeURLValidationError, SafeURLValidator
    from agent_airlock.ssrf_egress_guard import SSRFEgressBlocked, SSRFEgressGuard


_GUARD = SSRFEgressGuard(resolver=system_like_resolver)
_ENDPOINTS = (
    EndpointPolicy(resolver=system_like_resolver),
    EndpointPolicy(resolve_hostnames=False),
)
_SAFE_URL = SafeURLValidator(allowed_schemes=["http", "https", "ws", "wss"])


def _admitted(check: str, url: str, *, reserved: bool) -> None:
    finding = reference_finding(url, reserved=reserved)
    if finding is not None:
        raise AssertionError(f"{check} admitted {url!r}: {finding}")


def _decide(url: str) -> None:
    if _GUARD.check_url(url).allowed:
        _admitted("SSRFEgressGuard", url, reserved=True)
    _GUARD.check({"url": url, "urls": [url], "nested": {"target": (url,)}})
    with contextlib.suppress(SSRFEgressBlocked):
        _GUARD.enforce(url)
    for policy in _ENDPOINTS:
        with contextlib.suppress(NetworkBlockedError):
            validate_endpoint(url, policy)
            _admitted("validate_endpoint", url, reserved=False)
    with contextlib.suppress(SafeURLValidationError):
        _SAFE_URL(url)
        _admitted("SafeURL", url, reserved=False)


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name libFuzzer calls
    provider = atheris.FuzzedDataProvider(data)
    in_url = provider.ConsumeBool()
    text = provider.ConsumeUnicode(len(data))
    # half the inputs spell a host: a random text is almost never a URL a check admits
    _decide(f"http://{text}" if in_url else text)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
