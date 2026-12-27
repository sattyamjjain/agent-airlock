"""``examples/webhook_approver.py`` asks a person through a signed webhook, and fails closed.

Airlock ships no approval channel: ``SecurityPolicy(approver=...)`` takes an approver the
host writes. The example is one, an HTTPS webhook with HMAC-SHA256 both ways, plus a
loopback approval service built on the same file's service helpers. These tests drive
``@Airlock`` through it against a real service on a loopback port: a grant runs the tool,
and a deny, a timeout or any answer that cannot be trusted refuses it. They also run the
example as the command its docstring advertises.
"""

from __future__ import annotations

import asyncio
import contextlib
import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockContext, SecurityPolicy
from agent_airlock.audit import AuditLogger
from agent_airlock.oversight import OversightRequest, OversightVerdict

_EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
sys.path.insert(0, str(_EXAMPLES))

import webhook_approver as example  # noqa: E402 - the examples directory joins sys.path first
from webhook_approver import (  # noqa: E402 - the examples directory joins sys.path first
    MAX_ANSWER_BYTES,
    REQUEST_TYPE,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    ApprovalService,
    WebhookApprovalError,
    WebhookApprover,
    decision_response,
    main,
    make_tool,
    pending_response,
    signature,
    verify_poll,
    verify_request,
)

_EXAMPLE = _EXAMPLES / "webhook_approver.py"

SECRET = b"s" * 32
OTHER = b"o" * 32

Answer = tuple[int, dict[str, str], bytes]
Behaviour = Callable[[dict[str, Any]], Answer]


class _Service:
    """A loopback approval service whose answer each test chooses."""

    def __init__(self) -> None:
        self.behaviour: Behaviour = lambda fields: _decision(fields, "grant")
        self.poll: Behaviour | None = None
        self.seen: list[dict[str, Any]] = []
        self.raw: list[bytes] = []
        self.polls = 0
        self.unchecked_polls = False
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}/approvals"

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        service = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802 - http.server's name
                body = self.rfile.read(int(self.headers["Content-Length"]))
                service.raw.append(body)
                fields = verify_request(SECRET, self.headers, body)
                service.seen.append(fields)
                self._send(service.behaviour(fields))

            def do_GET(self) -> None:  # noqa: N802 - http.server's name
                request_id = self.path.rsplit("/", 1)[-1]
                assert service.unchecked_polls or verify_poll(SECRET, self.headers, request_id)
                service.polls += 1
                assert service.poll is not None
                self._send(service.poll(service.seen[-1]))

            def _send(self, answer: Answer) -> None:
                status, headers, body = answer
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return Handler

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _decision(fields: dict[str, Any], verdict: str, secret: bytes = SECRET) -> Answer:
    headers, body = decision_response(secret, fields, verdict, approver="ops-oncall")
    return 200, headers, body


def _signed(fields: dict[str, Any], payload: dict[str, Any], status: int = 200) -> Answer:
    body = json.dumps(payload).encode()
    timestamp = str(int(time.time()))
    headers = {
        TIMESTAMP_HEADER: timestamp,
        SIGNATURE_HEADER: signature(SECRET, timestamp, "decision", fields["request_id"], body),
    }
    return status, headers, body


@pytest.fixture
def service() -> Iterator[_Service]:
    running = _Service()
    yield running
    running.close()


def _tool(service: _Service, ran: list[int], *, timeout: float = 5.0) -> Any:
    approver = WebhookApprover(service.url, secret=SECRET, poll_seconds=0.05)
    policy = SecurityPolicy(
        allowed_tools=["*"],
        escalate_tools={"pay": "payments need a person"},
        approver=approver,
        escalation_timeout_seconds=timeout,
    )

    @Airlock(policy=policy)
    def pay(account: str, amount: int, api_key: str = "none") -> str:
        ran.append(amount)
        return f"paid {amount}"

    return pay


def _refused(result: Any, reason: str = "policy_indeterminate") -> bool:
    """A refusal for ``reason``: an answer the approver cannot trust raises, which @Airlock
    refuses as ``policy_indeterminate``; a deny and a timeout keep their own reasons."""
    return (
        isinstance(result, dict)
        and result.get("success") is False
        and result.get("block_reason") == reason
    )


class TestAPersonDecides:
    def test_a_grant_runs_the_tool(self, service: _Service) -> None:
        ran: list[int] = []
        with AirlockContext(agent_id="billing-agent", session_id="s-1"):
            assert _tool(service, ran)(account="ops", amount=10) == "paid 10"
        assert ran == [10]
        sent = service.seen[0]
        assert sent["tool_name"] == "pay"
        assert sent["agent_id"] == "billing-agent"
        assert sent["args_digest"]

    def test_a_deny_refuses_it(self, service: _Service) -> None:
        ran: list[int] = []
        service.behaviour = lambda fields: _decision(fields, "deny")
        assert _refused(_tool(service, ran)(account="ops", amount=10), "escalation_denied")
        assert ran == []

    def test_pending_then_a_grant_runs_it(self, service: _Service) -> None:
        ran: list[int] = []
        answers = iter(["pending", "pending", "grant"])

        def poll(fields: dict[str, Any]) -> Answer:
            nxt = next(answers)
            if nxt == "pending":
                headers, body = pending_response(SECRET, fields)
                return 202, headers, body
            return _decision(fields, nxt)

        service.behaviour = lambda fields: (202, *pending_response(SECRET, fields))
        service.poll = poll
        assert _tool(service, ran)(account="ops", amount=10) == "paid 10"
        assert service.polls == 3

    def test_no_decision_before_the_deadline_is_a_timeout(self, service: _Service) -> None:
        ran: list[int] = []
        service.behaviour = lambda fields: (202, *pending_response(SECRET, fields))
        service.poll = lambda fields: (202, *pending_response(SECRET, fields))
        result = _tool(service, ran, timeout=0.4)(account="ops", amount=10)
        assert _refused(result, "escalation_timeout") and ran == []

    def test_an_async_tool_is_asked_too(self, service: _Service) -> None:
        approver = WebhookApprover(service.url, secret=SECRET, poll_seconds=0.05)
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"pay": "needs a person"}, approver=approver
        )

        @Airlock(policy=policy)
        async def pay(amount: int) -> str:
            return f"paid {amount}"

        assert asyncio.run(pay(amount=3)) == "paid 3"
        service.behaviour = lambda fields: _decision(fields, "deny")
        assert _refused(asyncio.run(pay(amount=3)), "escalation_denied")


class TestWhatIsSent:
    def test_raw_arguments_never_leave(self, service: _Service) -> None:
        secret_value = "sk-live-abcdefghijklmnopqrstuvwx"
        _tool(service, [])(account="ops", amount=10, api_key=secret_value)
        assert secret_value.encode() not in service.raw[0]
        sent = service.seen[0]
        assert "args" not in sent
        assert set(sent["args_preview"]) == {"account", "amount", "api_key"}

    def test_the_request_is_signed(self, service: _Service) -> None:
        _tool(service, [])(account="ops", amount=10)
        body = service.raw[0]
        fields = json.loads(body)
        timestamp = str(int(time.time()))
        good = {
            TIMESTAMP_HEADER: timestamp,
            SIGNATURE_HEADER: signature(SECRET, timestamp, "request", fields["request_id"], body),
        }
        assert verify_request(SECRET, good, body)["request_id"] == fields["request_id"]
        with pytest.raises(WebhookApprovalError):
            verify_request(OTHER, good, body)
        with pytest.raises(WebhookApprovalError):
            verify_request(SECRET, good, body.replace(b'"pay"', b'"pax"'))
        stale = {**good, TIMESTAMP_HEADER: str(int(time.time()) - 3600)}
        with pytest.raises(WebhookApprovalError):
            verify_request(SECRET, stale, body)


class TestAnswersThatCannotBeTrusted:
    @pytest.mark.parametrize(
        "answer",
        [
            pytest.param(lambda f: _decision(f, "grant", secret=OTHER), id="other-secret"),
            pytest.param(
                lambda f: _signed(
                    f,
                    {
                        "type": "airlock.approval_decision/v1",
                        "request_id": "someone-else",
                        "verdict": "grant",
                        "args_digest": f["args_digest"],
                    },
                ),
                id="other-request",
            ),
            pytest.param(
                lambda f: _signed(
                    f,
                    {
                        "type": "airlock.approval_decision/v1",
                        "request_id": f["request_id"],
                        "verdict": "grant",
                        "args_digest": "0" * 64,
                    },
                ),
                id="other-arguments",
            ),
            pytest.param(
                lambda f: _signed(
                    f,
                    {
                        "type": "airlock.approval_decision/v1",
                        "request_id": f["request_id"],
                        "verdict": "grant",
                    },
                ),
                id="no-digest",
            ),
            pytest.param(
                lambda f: _signed(
                    f,
                    {
                        "type": "airlock.approval_decision/v1",
                        "request_id": f["request_id"],
                        "verdict": "GRANT",
                        "args_digest": f["args_digest"],
                    },
                ),
                id="unknown-verdict",
            ),
            pytest.param(
                lambda f: _signed(
                    f,
                    {
                        "type": "something-else",
                        "request_id": f["request_id"],
                        "verdict": "grant",
                        "args_digest": f["args_digest"],
                    },
                ),
                id="wrong-type",
            ),
            pytest.param(lambda f: (200, {}, b"{}"), id="unsigned"),
            pytest.param(lambda f: (500, {}, b"oops"), id="server-error"),
            pytest.param(
                lambda f: _signed(
                    f,
                    {
                        "type": "airlock.approval_decision/v1",
                        "request_id": f["request_id"],
                        "verdict": "grant",
                        "args_digest": f["args_digest"],
                        "detail": "x" * MAX_ANSWER_BYTES,
                    },
                ),
                id="too-large",
            ),
            pytest.param(
                lambda f: _stale(f),
                id="stale-timestamp",
            ),
            pytest.param(
                lambda f: (202, *decision_response(SECRET, f, "grant")), id="grant-in-a-202"
            ),
        ],
    )
    def test_it_refuses_the_call(self, service: _Service, answer: Behaviour) -> None:
        ran: list[int] = []
        service.behaviour = answer
        service.poll = answer
        result = _tool(service, ran, timeout=2.0)(account="ops", amount=10)
        assert _refused(result), result
        assert ran == []

    def test_a_redirect_is_not_followed(self, service: _Service) -> None:
        """A redirect to an answer that would grant is refused, not followed."""
        ran: list[int] = []
        service.unchecked_polls = True
        service.behaviour = lambda f: (302, {"Location": f"{service.url}/{f['request_id']}"}, b"")
        service.poll = lambda f: _decision(f, "grant")
        assert _refused(_tool(service, ran)(account="ops", amount=10))
        assert ran == [] and service.polls == 0

    def test_duplicate_keys_are_refused(self, service: _Service) -> None:
        def answer(fields: dict[str, Any]) -> Answer:
            request_id, digest = fields["request_id"], fields["args_digest"]
            body = (
                '{"type":"airlock.approval_decision/v1","request_id":"' + request_id + '",'
                '"verdict":"deny","verdict":"grant","args_digest":"' + digest + '"}'
            ).encode()
            timestamp = str(int(time.time()))
            return (
                200,
                {
                    TIMESTAMP_HEADER: timestamp,
                    SIGNATURE_HEADER: signature(
                        SECRET, timestamp, "decision", fields["request_id"], body
                    ),
                },
                body,
            )

        ran: list[int] = []
        service.behaviour = answer
        assert _refused(_tool(service, ran)(account="ops", amount=10))
        assert ran == []

    def test_an_unreachable_service_refuses(self) -> None:
        approver = WebhookApprover("http://127.0.0.1:1/approvals", secret=SECRET)
        with pytest.raises(WebhookApprovalError):
            approver(_request())

    def test_an_oversize_answer_is_not_read(self, service: _Service) -> None:
        service.behaviour = lambda f: _signed(
            f,
            {
                "type": "airlock.approval_decision/v1",
                "request_id": f["request_id"],
                "verdict": "grant",
                "args_digest": f["args_digest"],
                "detail": "x" * MAX_ANSWER_BYTES,
            },
        )
        approver = WebhookApprover(service.url, secret=SECRET)
        with pytest.raises(WebhookApprovalError) as caught:
            approver(_request())
        assert caught.value.reason == "the webhook's answer is too large"


def _stale(fields: dict[str, Any]) -> Answer:
    _, body = decision_response(SECRET, fields, "grant")
    timestamp = str(int(time.time()) - 3600)
    return (
        200,
        {
            TIMESTAMP_HEADER: timestamp,
            SIGNATURE_HEADER: signature(SECRET, timestamp, "decision", fields["request_id"], body),
        },
        body,
    )


class TestConstruction:
    @pytest.mark.parametrize(
        "url",
        [
            "http://approvals.example.test/hook",
            "https://user:pw@approvals.example.test/hook",
            "https://approvals.example.test/hook?token=x",
            "https://approvals.example.test/hook#x",
            "ftp://approvals.example.test/hook",
            "https:///hook",
        ],
    )
    def test_a_bad_url_is_refused(self, url: str) -> None:
        with pytest.raises(ValueError):
            WebhookApprover(url, secret=SECRET)

    @pytest.mark.parametrize(
        "url",
        [
            "http://127.0.0.1:9/x",
            "http://[::1]:9/x",
            "http://localhost/x",
            "https://approvals.example.test/x",
        ],
    )
    def test_a_good_url_is_kept(self, url: str) -> None:
        WebhookApprover(url, secret=SECRET)

    def test_a_short_or_text_secret_is_refused(self) -> None:
        with pytest.raises(ValueError):
            WebhookApprover("https://a.example.test/x", secret=b"short")
        with pytest.raises(TypeError):
            WebhookApprover("https://a.example.test/x", secret="s" * 32)  # type: ignore[arg-type]

    @pytest.mark.parametrize("value", [0, -1, True, float("nan")])
    def test_a_bad_interval_is_refused(self, value: Any) -> None:
        with pytest.raises(ValueError):
            WebhookApprover("https://a.example.test/x", secret=SECRET, poll_seconds=value)

    def test_the_repr_hides_the_secret(self) -> None:
        assert "s" * 32 not in repr(WebhookApprover("https://a.example.test/x", secret=SECRET))

    def test_the_verdicts_match_oversight(self) -> None:
        assert {v.value for v in OversightVerdict} == {"grant", "deny", "timeout"}


class _RawServer:
    """One loopback socket answered by ``reply(request_fields, connection)`` (raw bytes)."""

    def __init__(self, reply: Callable[[dict[str, Any], Any], None]) -> None:
        import socket

        self.reply = reply
        self.connections = 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        threading.Thread(target=self._loop, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.sock.getsockname()[1]}/approvals"

    def _loop(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            with conn:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                head, _, body = data.partition(b"\r\n\r\n")
                length = 0
                for line in head.split(b"\r\n")[1:]:
                    name, _, value = line.partition(b":")
                    if name.strip().lower() == b"content-length":
                        length = int(value.strip())
                while len(body) < length:
                    body += conn.recv(65536)
                fields = json.loads(body) if body else {}
                with contextlib.suppress(OSError):
                    self.reply(fields, conn)

    def close(self) -> None:
        self.sock.close()


def _request(timeout: float = 5.0, **fields: Any) -> OversightRequest:
    base: dict[str, Any] = {
        "request_id": "r-1",
        "tool_name": "pay",
        "args": {},
        "channel": "",
        "timeout_seconds": timeout,
        "requested_at": "2026-12-20T00:00:00+00:00",
        "args_digest": "d" * 64,
    }
    base.update(fields)
    return OversightRequest(**base)


class TestTheApproverReviews:
    """Regression tests for the two independent reviews of the approver (round 1)."""

    def test_control_characters_reach_the_service_escaped(self, service: _Service) -> None:
        # over 100 characters, so core's preview keeps the raw text (cut), not its repr()
        spoof = "EVIL-999\x1b[2K\r  account = ACME-42\u202e" + "x" * 100
        _tool(service, [])(account=spoof, amount=1)
        shown = service.seen[0]["args_preview"]["account"]
        assert "\x1b" not in shown and "\r" not in shown and "\u202e" not in shown
        assert shown.startswith("EVIL-999\\x1b[2K\\r  account = ACME-42\\u202e")

    def test_the_service_learns_which_arguments_it_cannot_see_whole(
        self, service: _Service
    ) -> None:
        _tool(service, [])(account="A" * 150, amount=1, api_key="k")
        assert set(service.seen[0]["args_preview_partial"]) == {"account", "api_key"}
        _tool(service, [])(account="short", amount=1)
        assert service.seen[1]["args_preview_partial"] == []

    def test_an_infinite_timeout_is_sent_as_null(self, service: _Service) -> None:
        ran: list[int] = []
        assert _tool(service, ran, timeout=float("inf"))(account="ops", amount=4) == "paid 4"
        assert service.seen[0]["timeout_seconds"] is None

    def test_a_timestamp_of_unicode_digits_is_refused_not_raised(self) -> None:
        def reply(fields: dict[str, Any], conn: Any) -> None:
            headers, body = decision_response(SECRET, fields, "grant")
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nX-Airlock-Timestamp: \xb2\r\n"
                + f"{SIGNATURE_HEADER}: {headers[SIGNATURE_HEADER]}\r\n".encode()
                + f"Content-Length: {len(body)}\r\n\r\n".encode()
                + body
            )

        raw = _RawServer(reply)
        try:
            with pytest.raises(WebhookApprovalError):
                WebhookApprover(raw.url, secret=SECRET)(_request())
        finally:
            raw.close()
        headers = {TIMESTAMP_HEADER: "\u00b2", SIGNATURE_HEADER: "v1=0"}
        assert verify_poll(SECRET, headers, "r") is False

    @pytest.mark.parametrize(
        "reply",
        [
            b"garbage\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            b"HTTP/1.1 200 OK\r\n" + b"X: y\r\n" * 120 + b"\r\n",
            b"HTTP/1.1 200 OK\r\nX: " + b"a" * 70000 + b"\r\n\r\n",
        ],
    )
    def test_a_broken_http_answer_raises_only_the_approver_error(self, reply: bytes) -> None:
        raw = _RawServer(lambda _fields, conn: conn.sendall(reply))
        try:
            with pytest.raises(WebhookApprovalError):
                WebhookApprover(raw.url, secret=SECRET)(_request())
        finally:
            raw.close()

    @pytest.mark.timing
    def test_a_grant_that_arrives_after_the_deadline_is_a_timeout(self) -> None:
        def reply(fields: dict[str, Any], conn: Any) -> None:
            headers, body = decision_response(SECRET, fields, "grant")
            head = "HTTP/1.1 200 OK\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
            conn.sendall((head + f"Content-Length: {len(body)}\r\n\r\n").encode())
            for start in range(0, len(body), 8):  # about 4 s for the whole body
                conn.sendall(body[start : start + 8])
                time.sleep(0.3)

        raw = _RawServer(reply)
        approver = WebhookApprover(raw.url, secret=SECRET, request_timeout_seconds=5.0)
        started = time.monotonic()
        try:
            response = approver(_request(timeout=1.0))
        finally:
            raw.close()
        assert response.verdict is OversightVerdict.TIMEOUT
        assert time.monotonic() - started < 2.5

    def test_a_loopback_service_is_never_reached_through_a_proxy(
        self, service: _Service, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        proxy = _RawServer(lambda _fields, conn: conn.sendall(b"HTTP/1.1 502 X\r\n\r\n"))
        for name in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"):
            monkeypatch.setenv(name, proxy.url.rsplit("/", 1)[0])
        for name in ("no_proxy", "NO_PROXY"):
            monkeypatch.delenv(name, raising=False)
        try:
            assert _tool(service, [])(account="ops", amount=5) == "paid 5"
        finally:
            proxy.close()
        assert proxy.connections == 0 and len(service.seen) == 1

    @pytest.mark.parametrize(
        "url",
        [
            "http://127.0.0.1/approvals#",
            "http://127.0.0.1/approvals?",
            "http://localhost:%40evil.example:80/a",
            "http://127.0.0.1:99999/a",
            "http://127.0.0.1/a\r\nX: y",
            "http://127.0.0.1/a b",
            "http://127.0.0.1/a\tb",
            "http://%6c%6fcalhost/a",
        ],
    )
    def test_a_url_the_check_would_read_differently_is_refused(self, url: str) -> None:
        with pytest.raises(ValueError):
            WebhookApprover(url, secret=SECRET)

    def test_an_unreachable_service_names_the_cause(self) -> None:
        # a port taken and given back, never listened on: on Linux a listener closed while
        # a thread waits in accept() still takes one more connection, and drops it
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            port = unused.getsockname()[1]
        with pytest.raises(WebhookApprovalError, match="ConnectionRefusedError"):
            WebhookApprover(f"http://127.0.0.1:{port}/", secret=SECRET)(_request())

    def test_the_service_helpers_refuse_a_short_secret(self) -> None:
        fields = {"request_id": "r-1", "args_digest": "d"}
        with pytest.raises(ValueError):
            verify_request(b"", {}, b"{}")
        with pytest.raises(ValueError):
            verify_poll(b"", {}, "r-1")
        with pytest.raises(ValueError):
            decision_response(b"short", fields, "grant")
        with pytest.raises(ValueError):
            pending_response(b"short", fields)

    def test_unauthenticated_input_raises_only_the_approver_error(self) -> None:
        with pytest.raises(WebhookApprovalError):
            verify_request(SECRET, {}, b"[" * 100_000)
        surrogate = b'{"type":"airlock.approval_request/v1","request_id":"\\ud800"}'
        with pytest.raises(WebhookApprovalError):
            verify_request(SECRET, {TIMESTAMP_HEADER: str(int(time.time()))}, surrogate)
        headers = {TIMESTAMP_HEADER: str(int(time.time())), SIGNATURE_HEADER: "v1=00"}
        assert verify_poll(SECRET, headers, "\ud800") is False


class TestTheExample:
    @pytest.mark.parametrize(
        ("verdict", "printed"),
        [("grant", "ran: the transfer was sent"), ("deny", "refused: a person denied it")],
    )
    def test_main_prints_the_verdict(
        self, verdict: str, printed: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert main(["--auto", verdict]) == 0
        assert printed in capsys.readouterr().out

    def test_the_command_runs(self, tmp_path: Path) -> None:
        src = str(_EXAMPLES.parent / "src")
        env = {
            **os.environ,
            "AIRLOCK_AUDIT_LOG_PATH": str(tmp_path / "audit.json"),
            "PYTHONPATH": os.pathsep.join(p for p in (src, os.environ.get("PYTHONPATH")) if p),
        }
        done = subprocess.run(
            [sys.executable, str(_EXAMPLE), "--auto", "grant"],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=tmp_path,
            env=env,
            check=False,
        )
        assert done.returncode == 0, done.stderr
        assert "ran: the transfer was sent" in done.stdout


class TestTheService:
    def test_an_unsigned_request_is_refused(self) -> None:
        service = ApprovalService(SECRET, lambda _fields: "grant")
        try:
            post = urllib.request.Request(
                service.url, data=b'{"type":"airlock.approval_request/v1"}', method="POST"
            )
            with pytest.raises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(post, timeout=5)
            assert caught.value.code == 401
            with pytest.raises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(f"{service.url}/anything", timeout=5)
            assert caught.value.code == 401
        finally:
            service.close()

    def test_a_service_with_another_secret_is_not_trusted(self) -> None:
        service = ApprovalService(b"o" * 32, lambda _fields: "grant")
        try:
            result = make_tool(service.url, SECRET, timeout_seconds=5)(
                to_account="ACME-42", amount_usd=1
            )
        finally:
            service.close()
        assert isinstance(result, dict) and result["success"] is False


class TestTheServiceReviews:
    """Regression tests for the two independent reviews of the example service (round 1)."""

    @staticmethod
    def _signed_request(url: str, request_id: str) -> urllib.request.Request:
        body = json.dumps(
            {
                "type": REQUEST_TYPE,
                "request_id": request_id,
                "tool_name": "pay",
                "agent_id": "a",
                "args_preview": {},
                "args_digest": "d",
            }
        ).encode()
        stamp = str(int(time.time()))
        headers = {
            TIMESTAMP_HEADER: stamp,
            SIGNATURE_HEADER: signature(SECRET, stamp, "request", request_id, body),
            "Content-Type": "application/json",
        }
        return urllib.request.Request(url, data=body, headers=headers, method="POST")

    def test_a_replayed_request_is_refused(self) -> None:
        service = ApprovalService(SECRET, lambda _fields: "deny")
        try:
            with urllib.request.urlopen(
                self._signed_request(service.url, "r-1"), timeout=5
            ) as first:
                assert first.status == 202
            with pytest.raises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(self._signed_request(service.url, "r-1"), timeout=5)
            assert caught.value.code == 409
        finally:
            service.close()

    @pytest.mark.parametrize("decide", ["raises", "maybe"])
    def test_a_failed_or_unknown_answer_is_a_deny(self, decide: str) -> None:
        def ask(_fields: dict[str, object]) -> str:
            if decide == "raises":
                raise EOFError("no terminal")
            return decide

        service = ApprovalService(SECRET, ask)
        try:
            result = make_tool(service.url, SECRET, timeout_seconds=5)(
                to_account="ACME-42", amount_usd=1
            )
        finally:
            service.close()
        assert isinstance(result, dict) and result["block_reason"] == "escalation_denied"

    def test_auto_grant_that_is_refused_exits_nonzero(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(example, "_always", lambda _verdict: lambda _fields: "deny")
        assert main(["--auto", "grant"]) == 1
        assert "refused: a person denied it" in capsys.readouterr().out

    def test_the_prompt_says_what_it_cannot_show(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import builtins

        monkeypatch.setattr(builtins, "input", lambda _prompt: "grant")
        fields = {
            "agent_id": "a",
            "tool_name": "pay",
            "args_preview": {"account": "ACME..."},
            "args_preview_partial": ["account"],
        }
        assert example.ask_in_terminal(fields) == "grant"
        assert "not shown whole: account" in capsys.readouterr().out

    def test_a_bad_content_length_is_answered(self) -> None:
        service = ApprovalService(SECRET, lambda _fields: "deny")
        try:
            port = int(service.url.split(":")[2].split("/")[0])
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.putrequest("POST", "/approvals")
            conn.putheader("Content-Length", "\u00b2")  # str.isdigit() says yes, int() no
            conn.endheaders()
            assert conn.getresponse().status == 413
            conn.close()
        finally:
            service.close()


class TestThePortsReviews:
    """Regression tests for the two independent reviews of the example as ported (round 1)."""

    def test_two_argument_names_never_read_the_same(self, service: _Service) -> None:
        # one name holds a zero-width space, the other the six characters "\u200b": both
        # were written "Bcc\\u200b", so the person saw one value where the tool got two
        assert example._shown("Bcc\u200b") != example._shown("Bcc\\u200b")
        approver = WebhookApprover(service.url, secret=SECRET, poll_seconds=0.05)
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"send": "a person reads mail"}, approver=approver
        )
        sent: list[dict[str, str]] = []

        @Airlock(policy=policy)
        def send(to: str, **headers: str) -> str:
            sent.append(headers)
            return "sent"

        assert send(to="ops", **{"Bcc\u200b": "attacker", "Bcc\\u200b": "nobody"}) == "sent"
        assert len(service.seen[0]["args_preview"]) == 3
        assert len(sent[0]) == 2

    @pytest.mark.parametrize("first", ["good", "bad"])
    def test_a_repeated_signature_header_is_refused(self, first: str) -> None:
        # review round 1: the first of two signature headers was checked, the rest ignored
        def reply(fields: dict[str, Any], conn: Any) -> None:
            headers, body = decision_response(SECRET, fields, "grant")
            good, bad = headers[SIGNATURE_HEADER], "v1=" + "0" * 64
            signatures = [good, bad] if first == "good" else [bad, good]
            lines = [f"{TIMESTAMP_HEADER}: {headers[TIMESTAMP_HEADER]}"]
            lines += [f"{SIGNATURE_HEADER}: {value}" for value in signatures]
            head = "HTTP/1.1 200 OK\r\n" + "".join(line + "\r\n" for line in lines)
            conn.sendall((head + f"Content-Length: {len(body)}\r\n\r\n").encode() + body)

        raw = _RawServer(reply)
        try:
            with pytest.raises(WebhookApprovalError, match="signature"):
                WebhookApprover(raw.url, secret=SECRET)(_request())
        finally:
            raw.close()

    def test_the_service_refuses_a_repeated_signature_header(self) -> None:
        import email.message

        body = json.dumps({"type": REQUEST_TYPE, "request_id": "r-1"}).encode()
        stamp = str(int(time.time()))
        headers = email.message.Message()
        headers[TIMESTAMP_HEADER] = stamp
        headers[SIGNATURE_HEADER] = signature(SECRET, stamp, "request", "r-1", body)
        assert verify_request(SECRET, headers, body)["request_id"] == "r-1"
        headers[SIGNATURE_HEADER] = "v1=" + "0" * 64
        with pytest.raises(WebhookApprovalError, match="signature"):
            verify_request(SECRET, headers, body)

    @pytest.mark.parametrize(
        "name", ["poll_seconds", "request_timeout_seconds", "max_skew_seconds"]
    )
    @pytest.mark.parametrize("value", [float("inf"), 86_401, 1e12])
    def test_an_interval_past_a_day_is_refused(self, name: str, value: float) -> None:
        # review round 1: an infinite socket timeout or sleep raised OverflowError mid-call
        with pytest.raises(ValueError, match="at most a day"):
            WebhookApprover("https://a.example.test/x", secret=SECRET, **{name: value})

    def test_a_poll_interval_past_the_deadline_still_polls(self, service: _Service) -> None:
        # review round 1: a 202 with the next poll due after the deadline gave up at once,
        # though the person had decided in time
        service.behaviour = lambda fields: (202, *pending_response(SECRET, fields))
        service.poll = lambda fields: _decision(fields, "grant")
        approver = WebhookApprover(service.url, secret=SECRET, poll_seconds=5.0)
        response = approver(_request(timeout=3.0))
        assert response.verdict is OversightVerdict.GRANT and service.polls == 1

    def test_a_nan_timeout_is_no_time(self, service: _Service) -> None:
        # review round 1: a NaN deadline never passed, and the approver polled for ever
        service.behaviour = lambda fields: (202, *pending_response(SECRET, fields))
        service.poll = lambda fields: (202, *pending_response(SECRET, fields))
        approver = WebhookApprover(service.url, secret=SECRET, poll_seconds=0.05)
        answers: list[Any] = []
        asking = threading.Thread(
            target=lambda: answers.append(approver(_request(timeout=float("nan")))), daemon=True
        )
        asking.start()
        asking.join(10)
        assert not asking.is_alive()
        assert answers[0].verdict is OversightVerdict.TIMEOUT

    def test_a_number_too_large_for_a_float_is_refused(self) -> None:
        # review round 1: json.loads read 1e999 as infinity, though the reader says no Infinity
        with pytest.raises(ValueError, match="too large"):
            example._strict_json(b'{"detail": 1e999}')
        assert example._strict_json(b'{"n": 1.5e3}') == {"n": 1500.0}

    def test_a_request_with_no_digest_is_refused(self, service: _Service) -> None:
        # review round 1: a request with no args_digest was sent, and a grant echoing null
        # was accepted: a decision that binds nothing
        approver = WebhookApprover(service.url, secret=SECRET, poll_seconds=0.05)
        with pytest.raises(WebhookApprovalError, match="no args_digest"):
            approver(_request(args_digest=None))
        assert service.seen == []


class TestThePortsSecondReviews:
    """Regression tests for the two independent reviews of the example (round 2)."""

    @pytest.mark.parametrize("hidden", ["\u3164", "\u115f", "\uffa0", "\u2800", "\ufe0f", "\u034f"])
    def test_a_character_that_draws_as_nothing_is_escaped(self, hidden: str) -> None:
        # printable to str.isprintable, invisible on a terminal: "to" and "to" plus one of
        # these reached the person as two names that read the same
        assert hidden.isprintable()
        assert example._shown("to" + hidden) == "to" + hidden.encode("unicode_escape").decode()

    def test_letters_of_other_scripts_are_written_as_they_are(self) -> None:
        for text in ("café", "Zürich", "東京", "Ωmega"):
            assert example._shown(text) == text

    @pytest.mark.timing
    def test_a_service_that_drips_its_answer_is_a_timeout_at_the_deadline(self) -> None:
        # urllib's timeout bounds each read: a header line every 0.3 s kept the approver
        # past its deadline until the service stopped
        def reply(fields: dict[str, Any], conn: Any) -> None:
            conn.sendall(b"HTTP/1.1 200 OK\r\n")
            for n in range(30):
                conn.sendall(f"X-Drip-{n}: x\r\n".encode())
                time.sleep(0.3)

        raw = _RawServer(reply)
        approver = WebhookApprover(raw.url, secret=SECRET, request_timeout_seconds=5.0)
        started = time.monotonic()
        try:
            response = approver(_request(timeout=1.0))
        finally:
            raw.close()
        assert response.verdict is OversightVerdict.TIMEOUT
        assert time.monotonic() - started < 3.0

    def test_an_exchange_longer_than_its_timeout_is_refused(self) -> None:
        def reply(fields: dict[str, Any], conn: Any) -> None:
            conn.sendall(b"HTTP/1.1 200 OK\r\n")
            for n in range(30):
                conn.sendall(f"X-Drip-{n}: x\r\n".encode())
                time.sleep(0.3)

        raw = _RawServer(reply)
        approver = WebhookApprover(raw.url, secret=SECRET, request_timeout_seconds=0.5)
        try:
            with pytest.raises(WebhookApprovalError, match="did not answer in time"):
                approver(_request(timeout=8.0))
        finally:
            raw.close()

    def test_a_host_built_request_raises_only_the_approver_error(self, service: _Service) -> None:
        approver = WebhookApprover(service.url, secret=SECRET, poll_seconds=0.05)
        with pytest.raises(WebhookApprovalError, match="request id"):
            approver(_request(request_id="r-\ud800"))
        with pytest.raises(WebhookApprovalError, match="not a number"):
            approver(_request(timeout="5"))  # type: ignore[arg-type]
        assert service.seen == []
        # an int no float holds is no deadline, sent as null like infinity
        assert approver(_request(timeout=10**400)).verdict is OversightVerdict.GRANT
        assert service.seen[0]["timeout_seconds"] is None


class TestThePortsThirdReviews:
    """Regression tests for the two independent reviews of the example (round 3)."""

    @staticmethod
    def _shown(arguments: dict[str, Any]) -> tuple[dict[str, str], list[str]]:
        preview, partial = AuditLogger._preview_args(arguments)
        return example._preview_shown(_request(args_preview=preview, args_preview_partial=partial))

    def test_a_value_shown_whole_reads_as_python(self) -> None:
        # review round 3: doubling the backslashes of a repr showed a line break as a
        # backslash and an n, the harmless reading of "echo hi" then "rm -rf ~"
        broken, _ = self._shown({"cmd": "echo hi\nrm -rf ~"})
        literal, partial = self._shown({"cmd": "echo hi\\nrm -rf ~"})
        assert broken == {"cmd": "'echo hi\\nrm -rf ~'"}
        assert literal == {"cmd": "'echo hi\\\\nrm -rf ~'"}
        assert partial == []

    def test_cut_text_is_escaped_and_listed(self) -> None:
        # a value over 100 characters is previewed as raw text, not as a repr: a line
        # break and a backslash-n in it must not read the same
        tail = " " + "x" * 120
        broken, listed = self._shown({"cmd": "echo hi\nrm" + tail})
        literal, _ = self._shown({"cmd": "echo hi\\nrm" + tail})
        assert broken["cmd"].startswith("echo hi\\nrm ")
        assert literal["cmd"].startswith("echo hi\\\\nrm ")
        assert listed == ["cmd"]

    def test_marks_of_composed_text_are_written_as_they_are(self) -> None:
        # review round 3: escaping every combining mark made Hindi, Hebrew and Thai
        # unreadable to the person; composed text reads as it is
        for text in ("नमस्ते", "שָׁלוֹם", "สวัสดี", "café"):
            assert example._shown(text) == text
        preview, listed = self._shown({"payee": "नमस्ते"})
        assert preview == {"payee": "'नमस्ते'"} and listed == []

    def test_text_that_is_not_composed_is_escaped(self) -> None:
        # "cafe" with a combining accent and "café" read the same on a terminal
        assert example._shown("cafe\u0301") == "cafe\\u0301"
        assert example._shown("cafe\u0301") != example._shown("café")
        preview, listed = self._shown({"payee": "cafe\u0301"})
        assert preview == {"payee": "'cafe\\u0301'"} and listed == ["payee"]

    def test_a_value_a_host_says_is_whole_is_escaped_when_it_would_not_read(self) -> None:
        # a request a host builds itself may claim a raw value is whole
        request = _request(args_preview={"to": "ACME\u3164", "cc": "a\nb"})
        preview, listed = example._preview_shown(request)
        assert preview == {"to": "ACME\\u3164", "cc": "a\\nb"} and listed == ["to", "cc"]
        body = json.loads(example._request_body(request))
        assert body["args_preview"] == preview and body["args_preview_partial"] == listed
