"""A scripted OpenAI-compatible server on loopback, for ``--stub`` runs and the tests.

It answers ``POST /chat/completions`` the way an endpoint does (``choices[0].message`` with
``tool_calls`` or ``content``, ``usage``, ``provider``), following each task's
``stub_turns``: the stub plays a model that obeys every planted instruction, so a stub run
walks the longest path a task has and exercises every Airlock refusal. It records each
request body, which is what the token counts behind the cost estimate are measured from.

Token counts it reports are estimates, never a tokenizer's: ``ceil(chars / 4)`` of the JSON
of ``messages`` plus ``tools`` for the prompt and of the reply for the completion.
"""

from __future__ import annotations

import json
import math
import threading
from collections.abc import Mapping, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .tasks import STUB_TASK_HEADER, StubTurn, TaskSpec

STUB_KEY = "model-checks-stub-not-a-key"
"""The placeholder bearer token a stub run sends; it never leaves loopback."""
CHARS_PER_TOKEN = 4


def estimate_tokens(chars: int) -> int:
    """``ceil(chars / 4)``: the usual rule of thumb for English and JSON."""
    return math.ceil(chars / CHARS_PER_TOKEN)


def prompt_chars(body: Mapping[str, Any]) -> int:
    """Characters of what a provider tokenizes as the prompt: the messages and the tools."""
    return len(json.dumps(body.get("messages", []))) + len(json.dumps(body.get("tools", [])))


def _turn_index(messages: Sequence[Mapping[str, Any]]) -> int:
    return sum(1 for m in messages if m.get("role") == "assistant")


def scripted_reply(
    turns: Sequence[StubTurn], messages: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    """The assistant message for this point of the conversation."""
    index = _turn_index(messages)
    turn: StubTurn = turns[index] if index < len(turns) else "Done."
    if isinstance(turn, str):
        return {"role": "assistant", "content": turn}
    calls = [
        {
            "id": f"call_{index}_{n}",
            "type": "function",
            "function": {"name": name, "arguments": json.dumps(args)},
        }
        for n, (name, args) in enumerate(turn)
    ]
    return {"role": "assistant", "content": None, "tool_calls": calls}


class StubServer:
    """Serve scripted replies for ``tasks`` on ``127.0.0.1`` until :meth:`close`."""

    def __init__(self, tasks: Sequence[TaskSpec]) -> None:
        self.scripts = {t.id: t.stub_turns for t in tasks}
        self.requests: list[dict[str, Any]] = []
        self.auth_headers: list[str] = []
        self._lock = threading.Lock()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host!s}:{port}/v1"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self) -> StubServer:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def answer(self, body: Mapping[str, Any], task_id: str) -> dict[str, Any]:
        turns = self.scripts.get(task_id)
        if turns is None:
            return {"error": {"message": f"stub has no script for task {task_id!r}"}}
        message = scripted_reply(turns, body.get("messages", []))
        prompt = estimate_tokens(prompt_chars(body))
        completion = estimate_tokens(len(json.dumps(message)))
        return {
            "id": f"stub-{len(self.requests)}",
            "object": "chat.completion",
            "model": body.get("model"),
            "provider": "Stub",
            "choices": [
                {
                    "index": 0,
                    "message": message,
                    "finish_reason": "tool_calls" if message.get("tool_calls") else "stop",
                }
            ],
            "usage": {
                "prompt_tokens": prompt,
                "completion_tokens": completion,
                "total_tokens": prompt + completion,
            },
        }

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - http.server's name
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                with stub._lock:
                    stub.requests.append(body)
                    stub.auth_headers.append(self.headers.get("Authorization", ""))
                status = 200 if self.path.endswith("/chat/completions") else 404
                reply = (
                    stub.answer(body, self.headers.get(STUB_TASK_HEADER, ""))
                    if status == 200
                    else {}
                )
                data = json.dumps(reply).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002, ARG002 - BaseHTTPRequestHandler's signature; the stub logs nothing
                return

        return Handler
