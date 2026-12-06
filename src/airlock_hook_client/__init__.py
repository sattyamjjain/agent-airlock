"""``airlock-hook``: send a coding agent's hook payload to ``airlock serve`` (0.14.0).

Standard library only, so a host pays for a socket round trip on each tool call, not for
importing ``agent_airlock``. It reads the hook payload on stdin, posts it to
``/v1/hooks/<host>`` and replays the server's answer (exit status, stdout, stderr). On any
failure (no server, no token, a non-200 answer, a malformed one, a timeout) it prints the
host's own refusal and exits 2, which every supported host reads as a block.

Configuration: ``--serve`` or ``$AIRLOCK_SERVE_URL`` (``http://127.0.0.1:8765`` by default,
or ``unix:/path/to/socket``), ``--token-file`` or ``$AIRLOCK_SERVE_TOKEN_FILE`` (by default
the ``serve.token`` that ``airlock serve`` created in the state directory; optional on a
socket), ``--timeout`` or ``$AIRLOCK_HOOK_TIMEOUT`` (seconds, default 10).
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import sys
from pathlib import Path
from urllib.parse import urlsplit

__all__ = [
    "HOSTS",
    "MAX_BYTES",
    "MAX_TIMEOUT",
    "forward",
    "main",
    "read_token",
    "refusal",
    "resolve_timeout",
    "resolve_token",
    "state_dir",
]

HOSTS = ("claude-code", "codex", "copilot", "cursor", "gemini", "docker-mcp")
DEFAULT_URL = "http://127.0.0.1:8765"
MAX_BYTES = 1_048_576
MAX_TIMEOUT = 25.0


class HookClientError(Exception):
    """The decision could not be fetched; the message says why."""


def refusal(host: str, text: str) -> tuple[int, str, str]:
    """``host``'s answer refusing a call: exit status, stdout, stderr."""
    if host == "copilot":
        body = {"permissionDecision": "deny", "permissionDecisionReason": text}
        return 2, json.dumps(body), text
    if host == "cursor":
        return (
            2,
            json.dumps({"permission": "deny", "user_message": text, "agent_message": text}),
            text,
        )
    if host == "docker-mcp":
        # The gateway returns any output as the call's result: an error result the model
        # reads, instead of running the tool (docker/mcp-gateway interceptors runExec).
        result = {"content": [{"type": "text", "text": text}], "isError": True}
        return 0, json.dumps(result), text
    return 2, "", text


def state_dir() -> Path:
    """The state directory ``airlock serve`` uses (``agent_airlock.doors.default_state_dir``)."""
    configured = os.environ.get("AIRLOCK_STATE_DIR")
    if configured:
        return Path(configured)
    xdg = os.environ.get("XDG_STATE_HOME")
    return (Path(xdg) if xdg else Path.home() / ".local" / "state") / "agent-airlock"


def read_token(path: Path) -> str:
    """The first token in a token file that is this user's and closed to others, or
    root's and writable by no one else (as ``airlock serve`` reads it)."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise HookClientError(f"cannot open the token file {path}") from exc
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        info = os.fstat(handle.fileno())
        mine = info.st_uid == os.getuid() and not info.st_mode & 0o077
        roots = info.st_uid == 0 and not info.st_mode & 0o022
        if not (mine or roots):
            raise HookClientError(f"the token file {path} must be yours and mode 0600")
        for line in handle.read().splitlines():
            words = line.split("#", 1)[0].split()
            if words:
                return words[0]
    raise HookClientError(f"the token file {path} holds no token")


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


def _connection(url: str, timeout: float) -> http.client.HTTPConnection:
    parts = urlsplit(url)
    if parts.scheme == "unix":
        return _UnixConnection(parts.path, timeout)
    if parts.scheme == "http" and parts.hostname:
        return http.client.HTTPConnection(parts.hostname, parts.port or 8765, timeout=timeout)
    if parts.scheme == "https" and parts.hostname:
        return http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout)
    raise HookClientError(f"the serve URL {url!r} is not http://, https:// or unix:")


def forward(
    host: str,
    body: bytes,
    url: str,
    token: str | None,
    timeout: float,
    cwd: str | None = None,
) -> tuple[int, str, str]:
    """Post ``body`` to ``url``'s ``/v1/hooks/<host>`` and return the answer it gives.
    ``cwd`` (sent as ``X-Airlock-Cwd``) is where relative paths are read from when the
    payload names no working directory.

    Raises:
        HookClientError: Anything but a well-formed 200 answer.
    """
    headers = {"Content-Type": "application/json", "Content-Length": str(len(body))}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if cwd:
        if not os.path.isabs(cwd) or any(ord(c) < 32 for c in cwd):
            raise HookClientError("--cwd must be an absolute path")
        headers["X-Airlock-Cwd"] = cwd
    connection = _connection(url, timeout)
    try:
        connection.request("POST", f"/v1/hooks/{host}", body=body, headers=headers)
        response = connection.getresponse()
        data = response.read(MAX_BYTES + 1)
    except (OSError, http.client.HTTPException) as exc:
        raise HookClientError(f"airlock serve did not answer ({type(exc).__name__})") from exc
    finally:
        connection.close()
    if response.status != 200:
        raise HookClientError(f"airlock serve answered HTTP {response.status}")
    try:
        answer = json.loads(data)
    except ValueError as exc:
        raise HookClientError("airlock serve's answer is not JSON") from exc
    if not isinstance(answer, dict):
        raise HookClientError("airlock serve's answer is not an object")
    code, out, err = answer.get("exit_code"), answer.get("stdout"), answer.get("stderr")
    if (
        code not in (0, 2)
        or type(code) is not int
        or not isinstance(out, str)
        or not isinstance(err, str)
    ):
        raise HookClientError("airlock serve's answer is malformed")
    return code, out, err


def resolve_token(url: str, configured: str | None) -> str | None:
    if configured:
        return read_token(Path(configured))
    default = state_dir() / "serve.token"
    if urlsplit(url).scheme == "unix" and not default.exists():
        return None
    return read_token(default)


def resolve_timeout(configured: str | None) -> float:
    try:
        value = float(configured if configured is not None else "10")
    except ValueError as exc:
        raise HookClientError(f"the timeout {configured!r} is not a number of seconds") from exc
    if not 0 < value <= MAX_TIMEOUT:
        # Every bundle gives the hook 30 seconds, and a host that times a hook out lets
        # the call run (Copilot; Cursor without failClosed): answer before it does.
        raise HookClientError(f"the timeout must be above 0 and at most {MAX_TIMEOUT} seconds")
    return value


def _decide(args: argparse.Namespace) -> tuple[int, str, str]:
    try:
        body = sys.stdin.buffer.read(MAX_BYTES + 1)
        if len(body) > MAX_BYTES:
            raise HookClientError(f"the hook payload is over {MAX_BYTES} bytes")
        token = resolve_token(args.serve, args.token_file)
        return forward(args.host, body, args.serve, token, resolve_timeout(args.timeout), args.cwd)
    except Exception as exc:  # noqa: BLE001 - any failure refuses the call
        text = f"AIRLOCK_BLOCK: Airlock could not check this call ({exc}), so it is refused."
        return refusal(args.host, text)


def main(argv: list[str] | None = None) -> int:
    """Run ``airlock-hook``: forward stdin, replay the answer, refuse on any failure.

    Never raises: a hook that crashes exits 1, which Claude Code, Codex and Gemini read as
    "carry on". A bad command line exits 2 through argparse, which they read as a block.
    """
    parser = argparse.ArgumentParser(
        prog="airlock-hook",
        description="Ask airlock serve whether a coding agent's tool call may run.",
    )
    parser.add_argument("--host", required=True, choices=HOSTS, help="the coding agent")
    parser.add_argument("--serve", default=os.environ.get("AIRLOCK_SERVE_URL", DEFAULT_URL))
    parser.add_argument("--token-file", default=os.environ.get("AIRLOCK_SERVE_TOKEN_FILE"))
    parser.add_argument("--timeout", default=os.environ.get("AIRLOCK_HOOK_TIMEOUT"))
    parser.add_argument(
        "--cwd",
        default=os.environ.get("AIRLOCK_HOOK_CWD"),
        help="where relative paths are read from when the payload names no working "
        "directory (an MCP gateway's server); default $AIRLOCK_HOOK_CWD",
    )
    args = parser.parse_args(argv)
    try:
        code, out, err = _decide(args)
    except BaseException:  # noqa: BLE001 - even an interrupt refuses, never exits 1
        code, out, err = refusal(args.host, "AIRLOCK_BLOCK: Airlock's hook was interrupted.")
    try:
        if out:
            sys.stdout.write(out)
            sys.stdout.flush()
        if err:
            sys.stderr.write(err)
            sys.stderr.flush()
    except OSError:
        return 2
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
