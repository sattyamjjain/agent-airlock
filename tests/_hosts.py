"""Where a URL or a mention points, for tests that assert on advisory links and hints.

A test that wrote ``"nvd.nist.gov" in url`` also passed for ``https://evil.test/nvd.nist.gov``,
and CodeQL's ``py/incomplete-url-substring-sanitization`` reads that shape as a URL check.
These helpers parse the host instead, which is the stricter assertion.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

_URL = re.compile(r"https?://[^\s\"'<>)\]]+")
_NAME = re.compile(r"[A-Za-z0-9*](?:[A-Za-z0-9.*-]*[A-Za-z0-9])?")


def _within(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def host_of(url: str) -> str:
    """The host of ``url``; a string with none fails the test."""
    host = urlsplit(url).hostname
    if host is None:
        raise AssertionError(f"not a URL with a host: {url!r}")
    return host


def on_host(url: str, domain: str) -> bool:
    """Whether ``url``'s host is ``domain`` or one of its subdomains."""
    return _within(host_of(url), domain)


def mentions_host(text: str, domain: str) -> bool:
    """Whether ``text`` holds a URL on ``domain``, or names ``domain`` (or a subdomain) bare.

    A bare name inside a URL's path or query (``https://evil.test/nvd.nist.gov``,
    ``?u=github.com``, ``file:///tmp/x.com``) is not a mention of that host.
    """
    if any(on_host(url, domain) for url in _URL.findall(text)):
        return True
    rest = _URL.sub(" ", text)
    for match in _NAME.finditer(rest):
        before = rest[match.start() - 1] if match.start() else " "
        if before not in "/?=#:" and _within(match.group(0).lower(), domain):
            return True
    return False
