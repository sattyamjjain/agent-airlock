"""The server side of RFC 6455 that ``airlock graph serve`` needs to push snapshots (0.18.0).

Stdlib only. The graph server sends text frames and never reads a message from the
browser, so this module knows the handshake, how to write an unmasked frame and how to read
the control frames a client may send (close, ping, pong). Any data frame from the client,
an unmasked frame, a set RSV bit, an unknown opcode or a control frame over 125 bytes ends
the connection with the status code RFC 6455 section 7.4.1 names for it.

Primary source (read 2026-12-08): https://www.rfc-editor.org/rfc/rfc6455, sections 1.3
and 4.2.2 (the ``Sec-WebSocket-Accept`` value, the 101 response), 4.2.1 (what the client's
handshake must carry), 5.1 (a server closes on an unmasked frame and never masks its own),
5.2 (base framing), 5.5 (control frames: at most 125 bytes, never fragmented; a pong
carries the ping's data), 7.4.1 (status codes) and 10.2 (a server that serves only some
sites answers another ``Origin`` with 403).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import socket
import struct
from dataclasses import dataclass

__all__ = [
    "CLOSE_GOING_AWAY",
    "CLOSE_NORMAL",
    "CLOSE_PROTOCOL_ERROR",
    "CLOSE_UNSUPPORTED_DATA",
    "OP_BINARY",
    "OP_CLOSE",
    "OP_CONTINUATION",
    "OP_PING",
    "OP_PONG",
    "OP_TEXT",
    "WEBSOCKET_GUID",
    "WEBSOCKET_VERSION",
    "Frame",
    "FrameError",
    "accept_key",
    "close_payload",
    "encode_frame",
    "key_is_valid",
    "read_frame",
]

#: Concatenated with the client's key to make ``Sec-WebSocket-Accept`` (RFC 6455 4.2.2).
WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

#: The only ``Sec-WebSocket-Version`` RFC 6455 defines.
WEBSOCKET_VERSION = "13"

OP_CONTINUATION = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

CLOSE_NORMAL = 1000
CLOSE_GOING_AWAY = 1001
CLOSE_PROTOCOL_ERROR = 1002
CLOSE_UNSUPPORTED_DATA = 1003

#: A control frame's payload limit (RFC 6455 5.5).
_MAX_CONTROL_PAYLOAD = 125


class FrameError(Exception):
    """A frame the server refuses; ``code`` is the close status to answer with."""

    def __init__(self, code: int, reason: str) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


@dataclass(frozen=True)
class Frame:
    """One control frame read from the client (its payload unmasked)."""

    opcode: int
    payload: bytes


def accept_key(key: str) -> str:
    """The ``Sec-WebSocket-Accept`` value for a client's ``Sec-WebSocket-Key``."""
    digest = hashlib.sha1((key + WEBSOCKET_GUID).encode("ascii"), usedforsecurity=False)
    return base64.b64encode(digest.digest()).decode("ascii")


def key_is_valid(key: str | None) -> bool:
    """Whether ``key`` is base64 that decodes to 16 bytes, as RFC 6455 4.2.1 requires."""
    if not key or not key.isascii():
        return False
    try:
        return len(base64.b64decode(key.strip(), validate=True)) == 16
    except (binascii.Error, ValueError):
        return False


def encode_frame(opcode: int, payload: bytes) -> bytes:
    """One unmasked, final frame from the server (RFC 6455 5.1 and 5.2)."""
    first = 0x80 | opcode
    length = len(payload)
    if length <= 125:
        header = struct.pack("!BB", first, length)
    elif length <= 0xFFFF:
        header = struct.pack("!BBH", first, 126, length)
    else:
        header = struct.pack("!BBQ", first, 127, length)
    return header + payload


def close_payload(code: int, reason: str = "") -> bytes:
    """A close frame's body: the status code, then a UTF-8 reason cut to fit 125 bytes."""
    text = reason.encode("utf-8")[: _MAX_CONTROL_PAYLOAD - 2]
    return struct.pack("!H", code) + text


def _read_exact(sock: socket.socket, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("the client closed the connection")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_frame(sock: socket.socket) -> Frame:
    """Read one frame from the client and return it if it is a control frame.

    Raises:
        FrameError: The frame is refused; its ``code`` is the close status to send.
        ConnectionError: The client went away mid-frame.
        TimeoutError: The client stalled past the socket's timeout.
    """
    first, second = _read_exact(sock, 2)
    opcode = first & 0x0F
    if first & 0x70:
        raise FrameError(CLOSE_PROTOCOL_ERROR, "a reserved bit is set")
    if not second & 0x80:
        raise FrameError(CLOSE_PROTOCOL_ERROR, "a client frame must be masked")
    if opcode in (OP_CONTINUATION, OP_TEXT, OP_BINARY):
        # The payload is never read: the stream takes no messages, whatever their size.
        raise FrameError(CLOSE_UNSUPPORTED_DATA, "this stream takes no messages")
    if opcode not in (OP_CLOSE, OP_PING, OP_PONG):
        raise FrameError(CLOSE_PROTOCOL_ERROR, "unknown opcode")
    if not first & 0x80:
        raise FrameError(CLOSE_PROTOCOL_ERROR, "a control frame must not be fragmented")
    length = second & 0x7F
    if length > _MAX_CONTROL_PAYLOAD:
        raise FrameError(CLOSE_PROTOCOL_ERROR, "a control frame is at most 125 bytes")
    mask = _read_exact(sock, 4)
    masked = _read_exact(sock, length)
    payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(masked))
    return Frame(opcode=opcode, payload=payload)
