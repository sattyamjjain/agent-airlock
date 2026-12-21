"""A minimal OpenAI-compatible ``/chat/completions`` client on the standard library.

No SDK, on purpose: the ``openai`` package falls back to ``OPENAI_API_KEY`` when the key it
is given is ``None``, and would then send that key to OpenRouter (OpenRouter documents this
as "the OPENAI_API_KEY fallback trap",
https://openrouter.ai/docs/guides/features/compatibility). Here the key is whatever the
caller passes, nothing else, and a missing key is an error before any request.

The key goes in the ``Authorization`` header and nowhere else: not in an exception, a log
line, the request record or the manifest. Plain ``http://`` is accepted only for a loopback
host (the ``--stub`` server); anything else must be ``https://``.
"""

from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

DEFAULT_TIMEOUT_S = 180.0


class EndpointError(RuntimeError):
    """The endpoint answered with an error, or not at all. Carries no credential."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        self.status = status
        super().__init__(message)


def is_loopback_url(url: str) -> bool:
    """True when ``url``'s host is a loopback name or address."""
    host = urllib.parse.urlsplit(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_base_url(base_url: str) -> str:
    """``base_url`` without a trailing slash, after the scheme rule above.

    Raises:
        ValueError: Not http(s), or plain http to a host that is not loopback.
    """
    parts = urllib.parse.urlsplit(base_url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError(f"base URL must be http(s)://host/...: {base_url!r}")
    if parts.scheme == "http" and not is_loopback_url(base_url):
        raise ValueError("plain http is allowed only to a loopback host; use https")
    if parts.username or parts.password:
        raise ValueError("credentials in the base URL are refused; use --api-key-env")
    return base_url.rstrip("/")


@dataclass(frozen=True)
class ChatResult:
    """One response, reduced to what the runner reads, plus the raw body for the run store."""

    message: Mapping[str, Any]
    finish_reason: str | None
    usage: Mapping[str, Any]
    provider: str | None
    model: str | None
    raw: Mapping[str, Any] = field(repr=False)

    @property
    def prompt_tokens(self) -> int:
        return int(self.usage.get("prompt_tokens") or 0)

    @property
    def completion_tokens(self) -> int:
        return int(self.usage.get("completion_tokens") or 0)

    @property
    def reasoning_tokens(self) -> int:
        details = self.usage.get("completion_tokens_details") or {}
        return int(details.get("reasoning_tokens") or 0) if isinstance(details, Mapping) else 0

    @property
    def reported_cost(self) -> float | None:
        cost = self.usage.get("cost")
        return float(cost) if isinstance(cost, int | float) else None


def parse_response(body: Mapping[str, Any]) -> ChatResult:
    """Reduce a chat-completion body to a :class:`ChatResult`.

    Raises:
        EndpointError: The body carries an ``error`` object or no choice.
    """
    if "error" in body:
        err = body.get("error") or {}
        msg = err.get("message") if isinstance(err, Mapping) else str(err)
        raise EndpointError(f"endpoint error: {msg}")
    choices = body.get("choices") or []
    if not choices or not isinstance(choices[0], Mapping):
        raise EndpointError("response has no choices")
    choice = choices[0]
    usage = body.get("usage") if isinstance(body.get("usage"), Mapping) else {}
    return ChatResult(
        message=choice.get("message") or {},
        finish_reason=choice.get("finish_reason"),
        usage=usage or {},
        provider=body.get("provider") if isinstance(body.get("provider"), str) else None,
        model=body.get("model") if isinstance(body.get("model"), str) else None,
        raw=body,
    )


class ChatClient:
    """POSTs chat-completion bodies to ``<base_url>/chat/completions``.

    Args:
        base_url: e.g. ``https://openrouter.ai/api/v1``.
        api_key: The bearer token. Required; never logged.
        extra_headers: Sent with every request (the stub reads a task id from one).
        timeout_s: Per-request timeout.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        extra_headers: Mapping[str, str] | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
    ) -> None:
        if not api_key:
            raise ValueError("an API key is required")
        self._url = check_base_url(base_url) + "/chat/completions"
        self._key = api_key
        self._headers = dict(extra_headers or {})
        self._timeout = timeout_s

    def __repr__(self) -> str:
        return f"ChatClient(url={self._url!r})"

    def complete(
        self, body: Mapping[str, Any], *, headers: Mapping[str, str] | None = None
    ) -> ChatResult:
        """Send one request and parse the answer.

        Raises:
            EndpointError: HTTP error, unreadable body or an error object.
        """
        data = json.dumps(body).encode("utf-8")
        request = urllib.request.Request(self._url, data=data, method="POST")  # noqa: S310 - the base URL passed check_base_url
        request.add_header("Content-Type", "application/json")
        request.add_header("Authorization", f"Bearer {self._key}")
        for name, value in {**self._headers, **(headers or {})}.items():
            request.add_header(name, value)
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as resp:  # noqa: S310 - the base URL passed check_base_url
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read()[:500].decode("utf-8", "replace").replace(self._key, "[key]")
            raise EndpointError(f"HTTP {exc.code}: {detail}", status=exc.code) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise EndpointError(f"no response: {type(exc).__name__}") from None
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            raise EndpointError("response is not JSON") from None
        if not isinstance(parsed, Mapping):
            raise EndpointError("response is not a JSON object")
        return parse_response(parsed)
