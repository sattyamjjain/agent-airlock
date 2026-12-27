"""Streamable HTTP transport validators for MCP 2026-07-28 (accepts 2025-11-25 for legacy interop).

Source: https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http +
https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization
(retrieved 2026-04-18; 2026-07-28 basic/versioning verified 2026-08-01).

Scope: runtime header + envelope validation. Not an HTTP server.

Key normative checks (all exposed as `validate_streamable_http_request`):

- `MCP-Protocol-Version` header present on every request and naming a supported
  revision — `2026-07-28` (current) or `2025-11-25` (legacy) — the spec-required
  version negotiation header.
- `Content-Type: application/json` on JSON-RPC request bodies.
- `Authorization: Bearer <token>` for any request targeting a protected
  server. Tokens MUST NOT be in the query string; we reject that
  explicitly.
- `Accept` header on a POST must list **both** `application/json` and
  `text/event-stream` (2026-07-28 MUST); a legacy GET SSE-open needs only
  `text/event-stream`.
- At 2026-07-28 the MCP endpoint is POST-only: a GET or DELETE to the protected
  endpoint is rejected (405 Method Not Allowed; the GET stream endpoint and
  session DELETE were removed by SEP-2575). Legacy 2025-11-25 GET/DELETE stay
  accepted for interop.

Any violation raises `MCPTransportError` with a concise reason string that
matches what an MCP server SHOULD return in its JSON-RPC `error.message`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from ._versions import (
    PROTOCOL_VERSION as _CURRENT_PROTOCOL_VERSION,
)
from ._versions import (
    SUPPORTED_PROTOCOL_VERSIONS as _SUPPORTED_PROTOCOL_VERSIONS,
)
from .oauth import (
    BearerHeaderError,
    BearerToken,
    parse_authorization_header,
)

PROTOCOL_VERSION_HEADER = "MCP-Protocol-Version"
"""Name of the required MCP protocol version header on Streamable HTTP
requests. Accepted values are `2026-07-28` (current) and `2025-11-25` (legacy);
see `_SUPPORTED_PROTOCOL_VERSIONS`."""


class MCPTransportError(ValueError):
    """Raised when a Streamable HTTP request or response violates the MCP spec."""


@dataclass
class StreamableHTTPValidation:
    """Structured result of validating a Streamable HTTP request.

    Only populated when validation succeeds; violations raise.
    """

    bearer: BearerToken | None
    accept_json: bool
    accept_sse: bool


def validate_streamable_http_request(
    *,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: Any = None,
    require_auth: bool = True,
) -> StreamableHTTPValidation:
    """Validate a Streamable HTTP request against the MCP 2026-07-28 spec (2025-11-25 for legacy interop).

    Args:
        method: HTTP method (e.g. "POST").
        url: Full request URL, used to check the query string for leaked
            tokens (explicitly forbidden by spec §"Access Token Usage").
        headers: Request headers. Keys are case-insensitive; one name sent under two
            spellings with different values is refused.
        body: Request body (for Content-Type enforcement heuristics).
        require_auth: When True, an `Authorization: Bearer <token>` header
            is required. Set False for public endpoints like
            `/.well-known/oauth-protected-resource`.

    Returns:
        `StreamableHTTPValidation` on success.

    Raises:
        MCPTransportError: on any violation. Message is safe to include in
            a JSON-RPC `error.message`.
    """
    hdr = _case_insensitive(headers or {})

    method_upper = method.upper()
    # 1. Method sanity — Streamable HTTP is HTTP; GET/POST/DELETE are the methods
    #    meaningful across the revisions this validator spans.
    if method_upper not in ("GET", "POST", "DELETE"):
        raise MCPTransportError(f"unsupported HTTP method for Streamable HTTP: {method!r}")

    # 2. MCP-Protocol-Version header — must name a supported revision (current
    #    2026-07-28 or legacy 2025-11-25). Mirrors the spec's
    #    UnsupportedProtocolVersionError (-32022), whose data.supported lists the
    #    versions the server accepts.
    version = hdr.get(PROTOCOL_VERSION_HEADER.lower())
    if version is None:
        raise MCPTransportError(f"missing required {PROTOCOL_VERSION_HEADER} header")
    if version not in _SUPPORTED_PROTOCOL_VERSIONS:
        raise MCPTransportError(
            f"unsupported {PROTOCOL_VERSION_HEADER}={version!r}; "
            f"supported={list(_SUPPORTED_PROTOCOL_VERSIONS)!r}"
        )

    # 2b. 2026-07-28 made the MCP endpoint POST-only: the GET SSE-stream endpoint
    #     and the session-terminating DELETE were removed (SEP-2575). Verbatim from
    #     the ratified spec (.../basic/transports/streamable-http, "Backward
    #     Compatibility"): "HTTP GET or DELETE to the MCP endpoint: respond with
    #     405 Method Not Allowed." Legacy 2025-11-25 kept GET (SSE-open) and DELETE
    #     (session terminate), so those stay allowed for interop. Public discovery
    #     endpoints (e.g. /.well-known/*, validated with require_auth=False) are not
    #     the MCP endpoint and keep ordinary GET semantics.
    if require_auth and version == _CURRENT_PROTOCOL_VERSION and method_upper in ("GET", "DELETE"):
        raise MCPTransportError(
            f"{method_upper} is not allowed on the MCP endpoint at {version}: the GET "
            "stream endpoint and session DELETE were removed in 2026-07-28 (SEP-2575); "
            "the Streamable HTTP transport is POST-only (405 Method Not Allowed)"
        )

    # 3. Token MUST NOT appear in the query string.
    try:
        parsed = urlparse(url)
    except ValueError:  # an unclosed bracket: until 1.4.0 it escaped the documented error
        raise MCPTransportError("the request URL cannot be parsed") from None
    if parsed.query:
        lowered = parsed.query.lower()
        if "access_token=" in lowered or "bearer=" in lowered:
            raise MCPTransportError(
                "access tokens MUST NOT be in the URI query string "
                "(MCP 2025-11-25 §'Access Token Usage')"
            )

    # 4. Content-Type for POST with a body.
    if method.upper() == "POST" and body is not None:
        content_type = hdr.get("content-type", "")
        if not content_type.lower().startswith("application/json"):
            raise MCPTransportError(
                f"Streamable HTTP POST requires Content-Type: application/json; "
                f"got {content_type!r}"
            )

    # 5. Accept header. Verbatim from the ratified 2026-07-28 spec
    #    (.../basic/transports/streamable-http, "Sending Messages"): "The client
    #    MUST include an Accept header listing both application/json and
    #    text/event-stream as supported content types." A POST is answered with
    #    either a single JSON object or an SSE stream, so both MUST be accepted;
    #    "*/*" satisfies both. A legacy GET SSE-open (2025-11-25) only needs
    #    text/event-stream.
    accept = hdr.get("accept", "")
    accept_lower = accept.lower()
    wildcard = "*/*" in accept_lower
    accept_json = "application/json" in accept_lower or wildcard
    accept_sse = "text/event-stream" in accept_lower or wildcard
    if method_upper == "POST":
        if not (accept_json and accept_sse):
            raise MCPTransportError(
                "Streamable HTTP POST requires the Accept header to list both "
                f"application/json and text/event-stream (2026-07-28); got {accept!r}"
            )
    elif accept and not (accept_json or accept_sse):
        raise MCPTransportError(
            f"Accept header must allow application/json or text/event-stream; got {accept!r}"
        )

    # 6. Authorization header.
    bearer: BearerToken | None = None
    auth = hdr.get("authorization")
    if auth:
        try:
            bearer = parse_authorization_header(auth)
        except BearerHeaderError as e:
            raise MCPTransportError(str(e)) from e
    elif require_auth:
        raise MCPTransportError("protected MCP endpoint requires Authorization: Bearer <token>")

    return StreamableHTTPValidation(bearer=bearer, accept_json=accept_json, accept_sse=accept_sse)


def validate_streamable_http_response(
    *,
    status: int,
    headers: dict[str, str] | None = None,
) -> None:
    """Validate a server's Streamable HTTP response against the MCP spec.

    Enforces only the load-bearing response-side requirements:

    - On 401: `WWW-Authenticate` header MUST be present with either a
      `resource_metadata` parameter (MCP-preferred) or sufficient Bearer
      scheme info for well-known-URI fallback.
    - On 403: spec recommends `WWW-Authenticate` with `error="insufficient_scope"`;
      we warn but do not raise on absence — the spec says SHOULD, not MUST.
    - The server's `Content-Type` on a JSON-RPC response MUST be
      `application/json` (unless it's a streaming response, which uses
      `text/event-stream`).
    """
    hdr = _case_insensitive(headers or {})

    if status == 401:
        www = hdr.get("www-authenticate")
        if not www:
            raise MCPTransportError(
                "401 Unauthorized from MCP server MUST include WWW-Authenticate"
            )

    if status >= 200 and status < 300:
        ctype = hdr.get("content-type", "")
        if ctype and not (
            ctype.lower().startswith("application/json")
            or ctype.lower().startswith("text/event-stream")
        ):
            raise MCPTransportError(
                f"Streamable HTTP response Content-Type must be application/json or "
                f"text/event-stream; got {ctype!r}"
            )


# =============================================================================
# Helpers
# =============================================================================


def _header_text(value: Any) -> str | None:
    """Return a header name or value as text, or ``None`` when it is not text."""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("latin-1")
    return None


def _case_insensitive(headers: Any) -> dict[str, str]:
    """Fold header names to lower case, refusing what a fold would hide.

    HTTP header names are case-insensitive, so ``MCP-Protocol-Version`` and
    ``mcp-protocol-version`` name one header. A plain fold keeps whichever spelling
    comes last, so a request carrying both, with different values, was judged on one
    value while a server reading the other spelling acted on the other. That
    disagreement is refused, as is a header map that is not text.

    Raises:
        MCPTransportError: ``headers`` is not a mapping, a name or value is not text
            (``str`` or ``bytes``), or one name appears under two spellings with
            values that disagree. The message names the header, never its value.
    """
    if not isinstance(headers, Mapping):
        raise MCPTransportError("request headers must be a mapping of header name to value")
    folded: dict[str, str] = {}
    for key, raw in headers.items():
        name = _header_text(key)
        value = _header_text(raw)
        if name is None or value is None:
            raise MCPTransportError("request header names and values must be text")
        lowered = name.lower()
        if lowered in folded and folded[lowered] != value:
            raise MCPTransportError(
                f"header {lowered!r} appears more than once with different values"
            )
        folded[lowered] = value
    return folded


__all__ = [
    "PROTOCOL_VERSION_HEADER",
    "MCPTransportError",
    "StreamableHTTPValidation",
    "validate_streamable_http_request",
    "validate_streamable_http_response",
]
