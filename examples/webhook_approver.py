"""Ask a person before a tool runs, through a signed webhook.

Airlock ships no approval channel: ``SecurityPolicy(escalate_tools=..., approver=...)``
hands an escalated call to an ``approver`` callable the host writes, and turns its
``OversightResponse`` into a run or a refusal. This file is one such approver, written for
you to copy and adapt. It is an example, not part of the installed package.

Run it from a checkout:

    python examples/webhook_approver.py              # you grant or deny in this terminal
    python examples/webhook_approver.py --auto deny  # no prompt, for CI

The file holds both sides, so it runs on its own:

* ``WebhookApprover`` is the agent's side, the ``approver`` of the policy. It posts the
  escalated call to an approval service (a Slack or Teams bot, a ticket queue, an on-call
  page) and turns the service's signed answer into an ``OversightResponse``.
* ``verify_request``, ``verify_poll``, ``pending_response`` and ``decision_response`` are
  the service's side, and ``ApprovalService`` is a loopback service built on them that
  asks the person at this terminal.

The wire format, ``airlock.approval/v1``:

* The approver sends ``POST <url>`` with a JSON body naming the call: the tool, the
  channel, the masked argument preview, ``args_preview_partial`` (the arguments the
  preview does not show whole), the argument digest, the agent and session, the policy
  digest and the deadline. The raw arguments are never sent, and a request with no
  argument digest is refused rather than sent. Control and other unprintable characters
  in the text fields arrive escaped (``\\x1b``, ``\\u202e``), and so do characters that
  draw as nothing and a backslash (as two), so a value cannot redraw what the person
  reads and no two names are written the same. A value shown whole is its Python
  ``repr``, written as it is; every other value is escaped the same way and listed in
  ``args_preview_partial``.
* The service answers ``200`` with a decision, or ``202`` while a person decides; the
  approver then asks ``GET <url>/<request_id>`` every ``poll_seconds`` until a decision or
  the deadline, which is a timeout.
* Both directions carry ``X-Airlock-Timestamp`` and ``X-Airlock-Signature: v1=<hex>``,
  HMAC-SHA256 under a secret both sides hold, over the timestamp, the direction, the
  request id and the body (``signature``). A decision whose signature, request id or
  argument digest does not match, or whose timestamp is more than ``max_skew_seconds``
  away, is refused, and so is anything else unexpected: the approver raises
  ``WebhookApprovalError``, and ``@Airlock`` refuses the call.

Redirects are refused, an answer's body is read up to 64 KiB as strict JSON (no duplicate keys,
no ``NaN`` or infinity), a signature or timestamp header sent twice is refused, and a
decision that arrives after the deadline is a timeout. The URL must be
``https://`` (``http://`` only to a loopback host); a loopback URL never goes through a
proxy. Standard library only.

Both sides hold the same secret. A real deployment reads it from a secret store on each
side and keeps it out of the agent's reach, since whoever holds it can grant calls; this
demo makes one per run because both sides are in this process. Its policy allows every
tool (``allowed_tools=["*"]``) so the escalation is the only gate on show: a real policy
also names its tools and requires an agent identity (``STRICT_POLICY``).
"""

from __future__ import annotations

import argparse
import email.message
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import math
import secrets
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from agent_airlock import Airlock, AirlockContext, SecurityPolicy
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict

logger = logging.getLogger("webhook_approver")

#: The ``type`` of each message.
REQUEST_TYPE = "airlock.approval_request/v1"
DECISION_TYPE = "airlock.approval_decision/v1"
PENDING_TYPE = "airlock.approval_pending/v1"

TIMESTAMP_HEADER = "X-Airlock-Timestamp"
SIGNATURE_HEADER = "X-Airlock-Signature"

#: Shortest secret accepted, in bytes.
MIN_SECRET_BYTES = 32
#: Largest answer read from the service (and largest request the demo service reads).
MAX_ANSWER_BYTES = 64 * 1024

#: Headers as a plain mapping or as ``http.server`` / ``http.client`` hand them over.
Headers = Mapping[str, str] | email.message.Message

_VERDICTS = {verdict.value: verdict for verdict in OversightVerdict}
_LOOPBACK_NAMES = frozenset({"localhost"})
#: Longest interval WebhookApprover takes (a socket or sleep refuses an endless one).
_MAX_INTERVAL_SECONDS = 86_400.0


class WebhookApprovalError(Exception):
    """The webhook gave no answer that can be read as a decision about this call.

    The message names what went wrong, never the secret, a signature or the URL.
    """

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


# --- signing, both sides ------------------------------------------------------------


def signature(secret: bytes, timestamp: str, direction: str, request_id: str, body: bytes) -> str:
    """The ``X-Airlock-Signature`` value for one message.

    Args:
        secret: The shared secret.
        timestamp: The ``X-Airlock-Timestamp`` value, Unix seconds as a decimal string.
        direction: ``"request"`` for what the approver sends, ``"decision"`` for answers.
        request_id: The approval request's id.
        body: The exact bytes sent (empty for a poll).

    Returns:
        ``"v1=" + hex(HMAC-SHA256(secret, timestamp \\n direction \\n request_id \\n body))``.
    """
    message = f"{timestamp}\n{direction}\n{request_id}\n".encode() + body
    return "v1=" + hmac.new(secret, message, hashlib.sha256).hexdigest()


def _fresh(timestamp: str | None, max_skew_seconds: float, now: float) -> bool:
    # isascii: str.isdigit() accepts digits int() refuses ("\u00b2")
    if not isinstance(timestamp, str) or not (timestamp.isascii() and timestamp.isdigit()):
        return False
    if len(timestamp) > 12:
        return False
    return abs(now - int(timestamp)) <= max_skew_seconds


def _check_secret(secret: object, who: str) -> bytes:
    """``secret`` as bytes when it is bytes of at least MIN_SECRET_BYTES; else raise."""
    if not isinstance(secret, bytes | bytearray):
        raise TypeError(f"{who} secret must be bytes")
    if len(secret) < MIN_SECRET_BYTES:
        raise ValueError(f"{who} secret must be at least {MIN_SECRET_BYTES} bytes")
    return bytes(secret)


def _signed(
    secret: bytes,
    headers: Headers,
    direction: str,
    request_id: str,
    body: bytes,
    *,
    max_skew_seconds: float,
) -> bool:
    timestamp = _one_header(headers, TIMESTAMP_HEADER)
    given = _one_header(headers, SIGNATURE_HEADER)
    if not _fresh(timestamp, max_skew_seconds, time.time()):
        return False
    if not isinstance(given, str) or timestamp is None or not isinstance(request_id, str):
        return False
    try:
        expected = signature(secret, timestamp, direction, request_id, body)
        return hmac.compare_digest(given.encode("ascii"), expected.encode("ascii"))
    except UnicodeEncodeError:  # a lone surrogate in the id, or a header past ASCII
        return False


def _one_header(headers: Headers, name: str) -> str | None:
    """The header's value when it is sent once; None when it is missing or repeated.

    Two signatures or two timestamps are not a message anyone signed: a reader that took
    the first and a proxy that took the last would check different ones.
    """
    if isinstance(headers, email.message.Message):
        values = headers.get_all(name) or []
    else:
        values = [value for key, value in headers.items() if key.lower() == name.lower()]
    return values[0] if len(values) == 1 and isinstance(values[0], str) else None


def _signed_headers(secret: bytes, direction: str, request_id: str, body: bytes) -> dict[str, str]:
    timestamp = str(int(time.time()))
    return {
        "Content-Type": "application/json",
        TIMESTAMP_HEADER: timestamp,
        SIGNATURE_HEADER: signature(secret, timestamp, direction, request_id, body),
    }


def _strict_json(body: bytes) -> Any:
    """``body`` as JSON, refusing duplicate keys and non-finite numbers (ValueError).

    ``NaN`` and ``Infinity`` are not JSON, and neither is a number too large for a float
    (``1e999``), which Python's reader would otherwise turn into infinity.
    """

    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        keys = [key for key, _ in pairs]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate key")
        return dict(pairs)

    def no_constant(name: str) -> Any:
        raise ValueError(f"{name} is not JSON")

    def finite(text: str) -> float:
        number = float(text)
        if not math.isfinite(number):
            raise ValueError("a number too large for a float")
        return number

    try:
        return json.loads(
            body, object_pairs_hook=no_duplicates, parse_constant=no_constant, parse_float=finite
        )
    except RecursionError:
        raise ValueError("nested too deeply") from None


def _dumps(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


# --- the approval service's side ----------------------------------------------------


def verify_request(
    secret: bytes,
    headers: Headers,
    body: bytes,
    *,
    max_skew_seconds: float = 300.0,
) -> dict[str, Any]:
    """Check a request the approver sent and return its fields.

    Raises:
        WebhookApprovalError: The body is not a v1 request, or its signature or
            timestamp does not check.
        ValueError: ``secret`` is shorter than ``MIN_SECRET_BYTES``.
    """
    secret = _check_secret(secret, "verify_request")
    try:
        fields = _strict_json(body)
    except ValueError:
        raise WebhookApprovalError("the request body is not JSON") from None
    if not isinstance(fields, dict) or fields.get("type") != REQUEST_TYPE:
        raise WebhookApprovalError("the body is not an airlock approval request")
    request_id = fields.get("request_id")
    if not isinstance(request_id, str) or not request_id:
        raise WebhookApprovalError("the request carries no request_id")
    if not _signed(secret, headers, "request", request_id, body, max_skew_seconds=max_skew_seconds):
        raise WebhookApprovalError("the request's signature or timestamp does not check")
    return fields


def verify_poll(
    secret: bytes,
    headers: Headers,
    request_id: str,
    *,
    max_skew_seconds: float = 300.0,
) -> bool:
    """True when a ``GET <url>/<request_id>`` poll was signed with ``secret``.

    Raises:
        ValueError: ``secret`` is shorter than ``MIN_SECRET_BYTES``.
    """
    secret = _check_secret(secret, "verify_poll")
    return _signed(secret, headers, "request", request_id, b"", max_skew_seconds=max_skew_seconds)


def decision_response(
    secret: bytes,
    request: Mapping[str, Any],
    verdict: OversightVerdict | str,
    *,
    approver: str | None = None,
    detail: str = "",
) -> tuple[dict[str, str], bytes]:
    """The signed ``200`` answer to a request: ``(headers, body)``.

    Args:
        secret: The shared secret.
        request: The fields ``verify_request`` returned.
        verdict: ``grant``, ``deny`` or ``timeout``.
        approver: Who decided, for the audit record.
        detail: A note for the audit record.

    Raises:
        ValueError: An unknown verdict, or a short secret.
    """
    secret = _check_secret(secret, "decision_response")
    value = OversightVerdict(verdict).value
    request_id = str(request["request_id"])
    body = _dumps(
        {
            "type": DECISION_TYPE,
            "request_id": request_id,
            "verdict": value,
            "args_digest": request.get("args_digest"),
            "approver": approver,
            "detail": detail,
        }
    )
    return _signed_headers(secret, "decision", request_id, body), body


def pending_response(secret: bytes, request: Mapping[str, Any]) -> tuple[dict[str, str], bytes]:
    """The signed ``202`` answer that says a person is still deciding: ``(headers, body)``.

    Raises:
        ValueError: ``secret`` is shorter than ``MIN_SECRET_BYTES``.
    """
    secret = _check_secret(secret, "pending_response")
    request_id = str(request["request_id"])
    body = _dumps({"type": PENDING_TYPE, "request_id": request_id})
    return _signed_headers(secret, "decision", request_id, body), body


# --- the agent's side: the approver ---------------------------------------------------


#: Printable characters that draw as nothing: the grapheme joiner, the Hangul fillers, the
#: Khmer inherent vowels, the variation selectors (Unicode's printable default-ignorable
#: code points) and the blank braille pattern.
_BLANK_CHARACTERS = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u2800\u3164\uffa0")
_BLANK_RANGES = ((0x180B, 0x180F), (0xFE00, 0xFE0F), (0xE0100, 0xE01EF))


def _unreadable(ch: str) -> bool:
    """Whether a terminal would not draw ``ch`` as itself."""
    if not ch.isprintable():
        return True
    code = ord(ch)
    return ch in _BLANK_CHARACTERS or any(low <= code <= high for low, high in _BLANK_RANGES)


def _verbatim(text: str) -> bool:
    """Whether ``text`` reads as it is: composed (NFC) and holding nothing unreadable."""
    return unicodedata.is_normalized("NFC", text) and not any(_unreadable(ch) for ch in text)


def _shown(value: object) -> str:
    """``value`` as text a terminal or chat client cannot be steered by, one way only.

    Every character ``str.isprintable`` refuses (controls, escape sequences, bidi
    overrides, zero-width characters, line breaks), and every one it accepts that draws as
    nothing (variation selectors, U+3164 and the other fillers), is written as its escape,
    and so is every character past ASCII in text that is not composed (NFC): ``cafe`` with
    a combining accent reads as ``café``. A backslash is written as two, so no two texts
    are written alike: otherwise ``Bcc`` plus a zero-width space and ``Bcc\\u200b`` would
    show as one name, and the person would see one value where the tool gets two. Letters
    of other scripts, Cyrillic ``a`` included, are written as they are.
    """
    text = str(value)
    spelled = not unicodedata.is_normalized("NFC", text)

    def escaped(ch: str) -> bool:
        return ch == "\\" or _unreadable(ch) or (spelled and not ch.isascii())

    if not any(escaped(ch) for ch in text):
        return text
    return "".join(ch.encode("unicode_escape").decode() if escaped(ch) else ch for ch in text)


def _preview_shown(request: OversightRequest) -> tuple[dict[str, str], list[str]]:
    """The preview the person reads, and the names of the values it does not show whole.

    A value shown whole is Airlock's preview of it, a Python ``repr``, written as it is, so
    ``'echo hi\\nrm'`` holds a line break and ``'echo hi\\\\nrm'`` a backslash. Any other
    value, one in ``args_preview_partial`` (raw text cut to length, masked, an object's
    ``repr``) or one that would not read as it is, is written by :func:`_shown` and listed:
    there each backslash is doubled, so ``\\n`` is a line break the text holds.
    """
    partial = set(request.args_preview_partial)
    preview: dict[str, str] = {}
    listed = [_shown(name) for name in request.args_preview_partial]
    for name, value in request.args_preview.items():
        text = str(value)
        whole = name not in partial and _verbatim(text)
        preview[_shown(name)] = text if whole else _shown(text)
        if not whole and _shown(name) not in listed:
            listed.append(_shown(name))
    if len(preview) != len(request.args_preview):
        # _shown writes no two texts alike, so this cannot happen; if it did, the person
        # would see fewer arguments than the tool gets
        raise WebhookApprovalError("two argument names read the same once escaped")
    return preview, listed


def _optional_shown(value: str | None) -> str | None:
    return None if value is None else _shown(value)


def _timeout_of(request: OversightRequest) -> float:
    """The request's timeout as a float: an int no float holds is infinite."""
    value: object = request.timeout_seconds
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise WebhookApprovalError("the request's timeout is not a number")
    try:
        return float(value)
    except OverflowError:
        return math.inf if value > 0 else -math.inf


def _request_body(request: OversightRequest) -> bytes:
    timeout = _timeout_of(request)
    preview, partial = _preview_shown(request)
    return _dumps(
        {
            "type": REQUEST_TYPE,
            "request_id": request.request_id,
            "tool_name": _shown(request.tool_name),
            "channel": _shown(request.channel),
            "args_digest": request.args_digest,
            "args_preview": preview,
            "args_preview_partial": partial,
            "agent_id": _optional_shown(request.agent_id),
            "session_id": _optional_shown(request.session_id),
            "policy_digest": request.policy_digest,
            "requested_at": request.requested_at,
            "expires_at": request.expires_at,
            # JSON has no infinity: no deadline is sent as null
            "timeout_seconds": timeout if math.isfinite(timeout) else None,
        }
    )


def _check_url(url: str) -> str:
    """``url`` when it is https, or http to a loopback host; else ValueError."""
    if not isinstance(url, str):
        raise TypeError("WebhookApprover url must be a str")
    if not url.isprintable() or any(ch.isspace() for ch in url):
        # urlsplit drops tabs and line breaks, so it would check another string
        raise ValueError("WebhookApprover url holds whitespace or control characters")
    if "#" in url or "?" in url:
        raise ValueError("WebhookApprover url carries a query or fragment; ids join its path")
    parts = urllib.parse.urlsplit(url)
    if parts.username is not None or parts.password is not None:
        raise ValueError("WebhookApprover url carries credentials")
    if "%" in parts.netloc:
        raise ValueError("WebhookApprover url's host is percent-encoded")
    try:
        parts.port  # noqa: B018 - read for its ValueError on a bad or out-of-range port
    except ValueError:
        raise ValueError("WebhookApprover url's port is not a port number") from None
    host = parts.hostname or ""
    if not host:
        raise ValueError("WebhookApprover url names no host")
    if parts.scheme == "https" or (parts.scheme == "http" and _loopback(host)):
        return url.rstrip("/")
    raise ValueError("WebhookApprover url must be https:// (http:// only to a loopback host)")


def _loopback(host: str) -> bool:
    if host.lower() in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        raise WebhookApprovalError("the webhook answered with a redirect")


@dataclass(frozen=True)
class _Answer:
    status: int
    headers: Headers
    body: bytes


class WebhookApprover:
    """Ask an approval service over HTTPS; an ``approver`` for ``SecurityPolicy``.

    Args:
        url: The service's endpoint. ``https://``, or ``http://`` to a loopback host.
        secret: The shared HMAC secret, at least ``MIN_SECRET_BYTES`` bytes. Keep it out
            of the agent's reach: whoever holds it can grant calls.
        poll_seconds: How often to ask again after a ``202``.
        request_timeout_seconds: The longest one HTTP exchange may take.
        max_skew_seconds: How far a decision's timestamp may be from this clock.

    Each interval is a number of seconds above 0 and at most a day.

    Raises:
        ValueError: A bad URL, a short secret or an interval out of range.
        TypeError: A secret that is not bytes.
    """

    def __init__(
        self,
        url: str,
        *,
        secret: bytes,
        poll_seconds: float = 2.0,
        request_timeout_seconds: float = 10.0,
        max_skew_seconds: float = 300.0,
    ) -> None:
        self._secret = _check_secret(secret, "WebhookApprover")
        for name, value in (
            ("poll_seconds", poll_seconds),
            ("request_timeout_seconds", request_timeout_seconds),
            ("max_skew_seconds", max_skew_seconds),
        ):
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise ValueError(f"WebhookApprover {name} must be a number of seconds")
            if not 0 < value <= _MAX_INTERVAL_SECONDS:  # NaN and infinity fail too
                raise ValueError(f"WebhookApprover {name} must be above 0 and at most a day")
        self._url = _check_url(url)
        self._poll = float(poll_seconds)
        self._exchange_timeout = float(request_timeout_seconds)
        self._skew = float(max_skew_seconds)
        handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
        if _loopback(urllib.parse.urlsplit(self._url).hostname or ""):
            # a proxy would carry a plain-HTTP request, preview and all, off this machine
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    def __repr__(self) -> str:
        return f"WebhookApprover(url={self._url!r})"

    def __call__(self, request: OversightRequest) -> OversightResponse:
        """Ask the service about ``request`` and return its decision.

        Raises:
            WebhookApprovalError: No readable, signed decision about this call, or a
                request with no ``args_digest``, which no decision could be bound to.
        """
        if not isinstance(request.args_digest, str):
            # Airlock refuses a call it cannot digest before it asks; a host that builds
            # its own request without one gets a refusal, not a grant that binds nothing
            raise WebhookApprovalError("the request has no args_digest to bind a decision to")
        try:
            request.request_id.encode("utf-8")
        except (AttributeError, UnicodeEncodeError):
            raise WebhookApprovalError("the request id is not text a signature covers") from None
        timeout = _timeout_of(request)
        # a timeout the request cannot hold (NaN, below 0) is no time at all
        deadline = time.monotonic() + (timeout if timeout >= 0 else 0.0)
        body = _request_body(request)
        headers = _signed_headers(self._secret, "request", request.request_id, body)
        answer = self._exchange("POST", self._url, headers, body, deadline)
        while answer is not None and answer.status == 202:
            self._pending(answer, request)
            left = deadline - time.monotonic()
            if left <= 0:
                answer = None
                break
            # never sleep past the deadline: near it, poll sooner (at least 50 ms apart)
            time.sleep(min(self._poll, max(left / 2, 0.05), left))
            answer = self._poll_once(request, deadline)
        if answer is None:
            return OversightResponse(
                request_id=request.request_id,
                verdict=OversightVerdict.TIMEOUT,
                detail="the webhook gave no decision before the deadline",
            )
        return self._decision(answer, request)

    def _poll_once(self, request: OversightRequest, deadline: float) -> _Answer | None:
        url = f"{self._url}/{urllib.parse.quote(request.request_id, safe='')}"
        headers = _signed_headers(self._secret, "request", request.request_id, b"")
        return self._exchange("GET", url, headers, None, deadline)

    def _exchange(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        deadline: float,
    ) -> _Answer | None:
        """One HTTP exchange, or None when the deadline passed before it finished.

        The exchange runs in a daemon thread this call waits for until the deadline, and at
        most ``request_timeout_seconds``: urllib's timeout bounds each read, not the
        exchange, so a service that sent its answer a byte at a time held the approver past
        both. Such a thread holds its connection while the service keeps sending, or until
        a read waits longer than ``request_timeout_seconds``; the approver's answer is a
        timeout or an error all the same.
        """
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        box: list[_Answer | None | BaseException] = []

        def run() -> None:
            try:
                box.append(self._exchange_now(method, url, headers, body, deadline))
            except BaseException as exc:  # noqa: BLE001 - handed back to the asking thread
                box.append(exc)

        worker = threading.Thread(target=run, name="webhook-approver-exchange", daemon=True)
        worker.start()
        bound = min(left, self._exchange_timeout)
        worker.join(bound)
        if not box:
            if bound == left:
                return None  # the deadline passed while the service was still answering
            raise WebhookApprovalError("the webhook did not answer in time")
        outcome = box[0]
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def _exchange_now(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        deadline: float,
    ) -> _Answer | None:
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        outgoing = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
        try:
            with self._opener.open(outgoing, timeout=min(self._exchange_timeout, left)) as reply:
                answer = _Answer(reply.status, reply.headers, _read(reply, deadline))
        except urllib.error.HTTPError as exc:
            raise WebhookApprovalError(f"the webhook answered HTTP {exc.code}") from None
        except WebhookApprovalError:
            raise
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
            reason = getattr(exc, "reason", None)
            timed_out = isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError)
            if timed_out and deadline - time.monotonic() <= 0:
                return None
            if timed_out:
                raise WebhookApprovalError("the webhook did not answer in time") from None
            cause = type(reason if isinstance(reason, BaseException) else exc).__name__
            logger.warning("webhook approver could not reach the service: %s", cause)
            raise WebhookApprovalError(f"the webhook could not be reached ({cause})") from None
        if time.monotonic() > deadline:
            return None  # an answer that came after the deadline is no answer
        return answer

    def _pending(self, answer: _Answer, request: OversightRequest) -> None:
        fields = self._verified(answer, request)
        if fields.get("type") != PENDING_TYPE:
            raise WebhookApprovalError("a 202 answer is not an airlock pending message")

    def _decision(self, answer: _Answer, request: OversightRequest) -> OversightResponse:
        if answer.status != 200:
            raise WebhookApprovalError(f"the webhook answered HTTP {answer.status}")
        fields = self._verified(answer, request)
        if fields.get("type") != DECISION_TYPE:
            raise WebhookApprovalError("the answer is not an airlock decision")
        named = fields.get("verdict")
        verdict = _VERDICTS.get(named) if isinstance(named, str) else None
        if verdict is None:
            raise WebhookApprovalError("the decision names no known verdict")
        if fields.get("args_digest") != request.args_digest:
            raise WebhookApprovalError("the decision is about other arguments")
        approver, detail = fields.get("approver"), fields.get("detail", "")
        if approver is not None and not isinstance(approver, str):
            raise WebhookApprovalError("the decision's approver is not a string")
        if not isinstance(detail, str):
            raise WebhookApprovalError("the decision's detail is not a string")
        return OversightResponse(
            request_id=request.request_id,
            verdict=verdict,
            detail=detail,
            approver=approver,
            args_digest=request.args_digest,
        )

    def _verified(self, answer: _Answer, request: OversightRequest) -> dict[str, Any]:
        if not _signed(
            self._secret,
            answer.headers,
            "decision",
            request.request_id,
            answer.body,
            max_skew_seconds=self._skew,
        ):
            raise WebhookApprovalError("the answer's signature or timestamp does not check")
        try:
            fields = _strict_json(answer.body)
        except ValueError:
            raise WebhookApprovalError("the answer is not JSON") from None
        if not isinstance(fields, dict) or fields.get("request_id") != request.request_id:
            raise WebhookApprovalError("the answer is about another request")
        return fields


def _read(response: Any, deadline: float) -> bytes:
    """The answer's body, at most MAX_ANSWER_BYTES, read only until ``deadline``."""
    chunks: list[bytes] = []
    size = 0
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError("the deadline passed while the answer was read")
        chunk: bytes = response.read1(8192)
        if not chunk:
            return b"".join(chunks)
        size += len(chunk)
        if size > MAX_ANSWER_BYTES:
            raise WebhookApprovalError("the webhook's answer is too large")
        chunks.append(chunk)


# --- the demo: a loopback service and a guarded tool ----------------------------------

Decide = Callable[[dict[str, Any]], str]
Reply = tuple[int, dict[str, str], bytes]

_ONE_PROMPT = threading.Lock()  # two calls in flight never share the terminal


class ApprovalService:
    """A loopback approval service: 202 at once, a person decides, the poll gets it.

    It checks each request's signature, refuses a request id it has seen before (a
    replayed request), answers ``202``, asks a person on a thread, and answers the next
    poll with the signed decision. Anything that goes wrong while asking is a deny.
    """

    def __init__(self, secret: bytes, decide: Decide) -> None:
        self._secret = secret
        self._decide = decide
        self._requests: dict[str, dict[str, Any]] = {}
        self._decisions: dict[str, str] = {}
        self._lock = threading.Lock()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_address[1]}/approvals"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def receive(self, headers: Headers, body: bytes) -> Reply:
        """Check a new request, start asking a person, and say it is pending."""
        try:
            fields = verify_request(self._secret, headers, body)
        except WebhookApprovalError:
            return 401, {}, b""
        with self._lock:
            if fields["request_id"] in self._requests:
                return 409, {}, b""  # a replay: this request was asked about already
            self._requests[fields["request_id"]] = fields
        threading.Thread(target=self._ask, args=(fields,), daemon=True).start()
        return 202, *pending_response(self._secret, fields)

    def poll(self, headers: Headers, request_id: str) -> Reply:
        """The decision about ``request_id``, or 202 while the person is deciding."""
        if not verify_poll(self._secret, headers, request_id):
            return 401, {}, b""
        with self._lock:
            fields = self._requests.get(request_id)
            verdict = self._decisions.get(request_id)
        if fields is None:
            return 404, {}, b""
        if verdict is None:
            return 202, *pending_response(self._secret, fields)
        return 200, *decision_response(self._secret, fields, verdict, approver="terminal")

    def _ask(self, fields: dict[str, Any]) -> None:
        try:
            verdict = self._decide(fields)
        except Exception:  # noqa: BLE001 - no answer from the person is a deny
            verdict = "deny"
        if verdict not in {"grant", "deny"}:
            verdict = "deny"
        with self._lock:
            self._decisions[fields["request_id"]] = verdict

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        service = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802 - http.server's name
                text = self.headers.get("Content-Length") or "0"
                length = int(text) if text.isascii() and text.isdigit() else -1
                if not 0 < length <= MAX_ANSWER_BYTES:
                    self._send((413, {}, b""))
                    return
                self._send(service.receive(self.headers, self.rfile.read(length)))

            def do_GET(self) -> None:  # noqa: N802 - http.server's name
                request_id = urllib.parse.unquote(self.path.rsplit("/", 1)[-1])
                self._send(service.poll(self.headers, request_id))

            def _send(self, reply: Reply) -> None:
                status, headers, body = reply
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return Handler


def ask_in_terminal(fields: dict[str, Any]) -> str:
    """Show the call to the person at this terminal and read their answer.

    The approver sends every text field with control characters escaped, so what prints
    here is what the argument holds.
    """
    with _ONE_PROMPT:
        print(f"\nAgent {fields['agent_id']} wants to call {fields['tool_name']}:")
        for name, value in fields["args_preview"].items():
            print(f"  {name} = {value}")
        partial = fields.get("args_preview_partial") or []
        if partial:
            print(f"  not shown whole: {', '.join(partial)} (grant only if you need not see them)")
        answer = input("grant or deny? [deny] ").strip().lower()
    return "grant" if answer in {"g", "grant", "y", "yes"} else "deny"


def make_tool(url: str, secret: bytes, *, timeout_seconds: float = 120.0) -> Any:
    """The agent's tool, guarded so every transfer waits for a person."""
    policy = SecurityPolicy(
        allowed_tools=["*"],
        escalate_tools={"transfer_funds": "a transfer needs a person"},
        approver=WebhookApprover(url, secret=secret, poll_seconds=0.2),
        escalation_timeout_seconds=timeout_seconds,
    )

    @Airlock(policy=policy)
    def transfer_funds(to_account: str, amount_usd: int) -> str:
        return f"sent {amount_usd} USD to {to_account}"

    return transfer_funds


def _always(verdict: str) -> Decide:
    return lambda _fields: verdict


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ask a person through a webhook.")
    parser.add_argument("--auto", choices=["grant", "deny"], help="answer without asking")
    args = parser.parse_args(argv)
    decide = _always(args.auto) if args.auto else ask_in_terminal
    secret = secrets.token_bytes(32)
    service = ApprovalService(secret, decide)
    try:
        transfer = make_tool(service.url, secret)
        with AirlockContext(agent_id="billing-agent", session_id="demo"):
            result = transfer(to_account="ACME-42", amount_usd=250)
    finally:
        service.close()
    ran = not isinstance(result, dict)
    denied = not ran and result.get("block_reason") == "escalation_denied"
    refused = "a person denied it" if denied else "no valid answer allowed it"
    print("ran: the transfer was sent" if ran else f"refused: {refused}")
    if args.auto == "grant" and not ran:
        return 1  # --auto grant must run the transfer
    if args.auto == "deny" and not denied:
        return 1  # --auto deny must be refused as a denial, nothing else
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
