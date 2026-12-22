"""1.3.10: a buffer is metered as its bytes; a policy-file reload keeps what a call in flight
takes (a preset copy links to nothing), a door check reads one load, a file read while it
changes is not loaded, and an engine's config can be assigned; the SSRF guard reads a
SimpleNamespace's attributes and leaves other objects unread."""

from __future__ import annotations

import argparse
import array
import contextlib
import contextvars
import ctypes
import enum
import errno
import io
import json
import logging
import mmap
import os
import pickle
import sqlite3
import sys
import threading
import time
import types
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock.approvals import StandingGrant
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOSTS, decide_hook
from agent_airlock.egress_volume_guard import EgressVolumeGuard
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.guards import GuardBinding, GuardCall, GuardResult
from agent_airlock.identity import AgentIdentity
from agent_airlock.policy import PolicyViolation
from agent_airlock.policy_file import PolicyFile, PolicyFileError, load_policy_file
from agent_airlock.policy_presets import attach_presets, build_preset, ssrf_egress_guard_defaults
from agent_airlock.ssrf_egress_guard import SSRFEgressGuard, SSRFEgressVerdict

URL = "https://example.com/upload"
DATA = b"x" * 5_000
LINK = URL.encode()


def _call(**arguments: Any) -> GuardCall:
    return GuardCall(tool="send", arguments=arguments, session_id="run-1", metadata={})


def _mapped(data: bytes) -> mmap.mmap:
    region = mmap.mmap(-1, len(data))
    region.write(data)
    return region


@dataclass
class _Envelope:
    payload: Any


#: Each makes a buffer holding ``data``.
BUFFERS: dict[str, Callable[[bytes], Any]] = {
    "memoryview": memoryview,
    "memoryview of a bytearray": lambda data: memoryview(bytearray(data)),
    "memoryview cast": lambda data: memoryview(data).cast("I"),
    "memoryview slice": lambda data: memoryview(b"-" + data)[1:],
    "mmap": _mapped,
    "PickleBuffer": pickle.PickleBuffer,
    "ctypes array": lambda data: (ctypes.c_char * len(data)).from_buffer_copy(data),
    "array of doubles": lambda data: array.array("d", bytes(data)),
}

#: Each puts a buffer where an argument walk reaches it.
PLACES: dict[str, Callable[[Any], Any]] = {
    "top level": lambda buffer: buffer,
    "in a list": lambda buffer: [buffer],
    "in a dict": lambda buffer: {"part": buffer},
    "in a tuple in a dict": lambda buffer: {"parts": ("a", buffer)},
    "in a dataclass": _Envelope,
}


class TestTheEgressMeterCountsABuffersBytes:
    @pytest.mark.parametrize("make", list(BUFFERS.values()), ids=list(BUFFERS))
    def test_over_the_budget(self, make: Callable[[bytes], Any]) -> None:
        guard = EgressVolumeGuard(max_bytes_per_call=1_000)
        result = guard.check_call(_call(url=URL, body=make(DATA)))
        assert not result.allowed
        assert result.rule == "egress_call_bytes"

    @pytest.mark.parametrize("place", list(PLACES.values()), ids=list(PLACES))
    def test_where_the_walk_reads(self, place: Callable[[Any], Any]) -> None:
        guard = EgressVolumeGuard(max_bytes_per_call=1_000)
        result = guard.check_call(_call(url=URL, body=place(memoryview(DATA))))
        assert result.rule == "egress_call_bytes"

    def test_in_a_set_and_as_a_key(self) -> None:
        guard = EgressVolumeGuard(max_bytes_per_call=1_000)
        held = memoryview(DATA)  # read-only bytes: hashable
        assert guard.check_call(_call(url=URL, body={held})).rule == "egress_call_bytes"
        assert guard.check_call(_call(url=URL, body=frozenset({held}))).rule == "egress_call_bytes"
        # a key JSON cannot write: the size is unknown, refused as in 1.3.9
        assert not guard.check_call(_call(url=URL, body={held: 1})).allowed

    @pytest.mark.parametrize("make", list(BUFFERS.values()), ids=list(BUFFERS))
    def test_a_small_one_passes(self, make: Callable[[bytes], Any]) -> None:
        assert (
            EgressVolumeGuard(max_bytes_per_call=1_000)
            .check_call(_call(url=URL, body=make(b"12345678")))
            .allowed
        )

    def test_the_count_is_its_text_and_its_bytes(self) -> None:
        body = memoryview(DATA)
        text = len(json.dumps({"url": URL, "body": body}, default=str).encode())
        exact = EgressVolumeGuard(max_bytes_per_call=text + len(DATA))
        assert exact.check_call(_call(url=URL, body=body)).allowed
        under = EgressVolumeGuard(max_bytes_per_call=text + len(DATA) - 1)
        assert under.check_call(_call(url=URL, body=body)).rule == "egress_call_bytes"

    def test_its_bytes_not_its_items(self) -> None:
        """A view of 8-byte items counts its 800 bytes, not its 100 items."""
        body = memoryview(bytes(800)).cast("Q")
        assert (len(body), body.nbytes) == (100, 800)
        guard = EgressVolumeGuard(max_bytes_per_call=500)
        assert guard.check_call(_call(url=URL, body=body)).rule == "egress_call_bytes"

    def test_plain_bytes_count_as_before(self) -> None:
        """bytes and bytearray were metered by their text, which shows every byte."""
        for body in (DATA, bytearray(DATA)):
            text = len(json.dumps({"url": URL, "body": body}, default=str).encode())
            assert (
                EgressVolumeGuard(max_bytes_per_call=text)
                .check_call(_call(url=URL, body=body))
                .allowed
            )

    def test_the_window_counts_it_too(self) -> None:
        guard = EgressVolumeGuard(max_bytes_per_call=None, max_bytes_per_window=8_000)
        assert guard.check_call(_call(url=URL, body=memoryview(DATA))).allowed
        assert guard.check_call(_call(url=URL, body=memoryview(DATA))).rule == "egress_bytes"


class TestABufferIsReadForItsURL:
    @pytest.mark.parametrize(
        "make",
        [_mapped, pickle.PickleBuffer, lambda d: array.array("B", d), BUFFERS["ctypes array"]],
        ids=["mmap", "PickleBuffer", "array", "ctypes array"],
    )
    def test_its_host_is_metered(self, make: Callable[[bytes], Any]) -> None:
        guard = EgressVolumeGuard(max_bytes_per_call=1_000)
        result = guard.check_call(_call(to=make(LINK), body="y" * 5_000))
        assert result.rule == "egress_call_bytes"

    def test_by_a_url_role(self) -> None:
        guard = EgressVolumeGuard(max_bytes_per_call=1_000)
        call = GuardCall(
            tool="send",
            arguments={"target": _mapped(b"http:example.com/"), "body": "y" * 5_000},
            roles={"target": "url"},
        )
        assert not guard.check_call(call).allowed


class _AsksForFormat:
    """Exports its bytes to a plain request (``PyBUF_SIMPLE``, what ``file.write`` asks)
    but raises ``TypeError`` when asked for their format, as ``memoryview()`` asks."""

    def __init__(self, data: bytes) -> None:
        self._data = bytearray(data)

    def __buffer__(self, flags: int) -> memoryview:
        if flags & 0x0004:  # PyBUF_FORMAT
            raise TypeError("no format")
        return memoryview(self._data)


class _AlwaysTypeError:
    def __buffer__(self, flags: int) -> memoryview:
        raise TypeError("never")


class _ExportsBytes:
    def __buffer__(self, flags: int) -> Any:
        return DATA  # not a memoryview: memoryview() raises TypeError


class _SizedByFlags:
    """Exports 10 bytes when asked for format and shape (``memoryview()``) and 5 MB for a
    plain request (``file.write``)."""

    def __init__(self) -> None:
        self.big, self.small = bytearray(5_000_000), bytearray(10)

    def __buffer__(self, flags: int) -> memoryview:
        return memoryview(self.small if flags & 0x0004 else self.big)  # PyBUF_FORMAT


class _OneExport:
    """Exports the same bytes whatever it is asked."""

    def __init__(self, data: bytes) -> None:
        self._data = bytearray(data)
        self.released = 0

    def __buffer__(self, flags: int) -> memoryview:
        return memoryview(self._data)

    def __release_buffer__(self, view: memoryview) -> None:
        self.released += 1


@pytest.mark.skipif(sys.version_info < (3, 12), reason="a class defines __buffer__ from 3.12")
class TestAClassWhoseExportDependsOnTheRequest:
    """A class's own ``__buffer__`` that exports fewer bytes to ``memoryview()`` than to a
    plain request was counted at the smaller size (round 3)."""

    def test_is_refused(self) -> None:
        value = _SizedByFlags()
        sink = io.BytesIO()
        sink.write(value)  # type: ignore[arg-type]
        assert len(sink.getvalue()) == 5_000_000
        result = EgressVolumeGuard(max_bytes_per_call=1_000).check_call(_call(url=URL, body=value))
        assert result.rule == "egress_unreadable"

    def test_one_export_is_counted(self) -> None:
        value = _OneExport(DATA)
        result = EgressVolumeGuard(max_bytes_per_call=1_000).check_call(_call(url=URL, body=value))
        assert result.rule == "egress_call_bytes"
        small = EgressVolumeGuard(max_bytes_per_call=1_000_000).check_call(
            _call(url=URL, body=_OneExport(b"tiny"))
        )
        assert small.allowed


@pytest.mark.skipif(sys.version_info < (3, 12), reason="a class defines __buffer__ from 3.12")
class TestAClassWhoseExportFails:
    """A class defining ``__buffer__`` whose export to ``memoryview()`` fails with
    ``TypeError`` was read as no buffer at all, its bytes counted as 0 (round 2)."""

    @pytest.mark.parametrize(
        "value",
        [_AsksForFormat(DATA), _AlwaysTypeError(), _ExportsBytes()],
        ids=["flags-dependent", "always TypeError", "returns bytes"],
    )
    def test_is_refused(self, value: Any) -> None:
        result = EgressVolumeGuard(max_bytes_per_call=1_000).check_call(_call(url=URL, body=value))
        assert result.rule == "egress_unreadable"

    def test_its_bytes_reach_a_tool_that_asks_plainly(self) -> None:
        sink = io.BytesIO()
        sink.write(_AsksForFormat(DATA))  # type: ignore[arg-type]
        assert len(sink.getvalue()) == len(DATA)


class TestABufferItCannotReadIsRefused:
    def _released(self) -> memoryview:
        view = memoryview(DATA)
        view.release()
        return view

    def _closed(self) -> mmap.mmap:
        region = _mapped(DATA)
        region.close()
        return region

    @pytest.mark.parametrize("which", ["released view", "closed map"])
    def test_refused(self, which: str) -> None:
        body = self._released() if which == "released view" else self._closed()
        result = EgressVolumeGuard(max_bytes_per_call=1_000_000).check_call(
            _call(url=URL, body=body)
        )
        assert not result.allowed
        assert result.rule == "egress_unreadable"

    def test_deep_input_is_refused(self) -> None:
        from agent_airlock._arg_walk import ArgumentNestingError
        from agent_airlock.egress_volume_guard import _buffers

        nested: Any = memoryview(DATA)
        for _ in range(40):
            nested = _Envelope(nested)
        result = EgressVolumeGuard().check_call(_call(url=URL, body=nested))
        assert result.rule == "egress_unreadable"
        # the buffer walk holds its own limit, whatever reads the arguments first
        with pytest.raises(ArgumentNestingError):
            _buffers({"body": nested}, lambda *_: None)
        loop: list[Any] = [memoryview(DATA)]
        loop.append(loop)
        with pytest.raises(ArgumentNestingError):
            _buffers({"body": loop}, lambda *_: None)


class _Quiet:
    """Exports no bytes through ``__buffer__`` (Python 3.12+) and shows none in its text."""

    def __buffer__(self, flags: int) -> memoryview:
        return memoryview(b"")

    def __str__(self) -> str:
        return ""

    __repr__ = __str__


class _QuietBytes(_Quiet, bytes):
    pass


class _QuietBytearray(_Quiet, bytearray):
    pass


class _QuietMap(_Quiet, mmap.mmap):
    pass


class _QuietArray(_Quiet, array.array):
    pass


def _quiet_map(data: bytes) -> mmap.mmap:
    region = _QuietMap(-1, len(data))
    region.write(data)
    return region


#: Each holds ``data`` while its ``__buffer__`` exports nothing.
QUIET: dict[str, Callable[[bytes], Any]] = {
    "bytes": _QuietBytes,
    "bytearray": _QuietBytearray,
    "mmap": _quiet_map,
    "array": lambda data: _QuietArray("B", data),
}
if hasattr(bytearray, "__buffer__"):

    class _Borrowed(bytes):
        """Borrows another type's export, which cannot read it."""

        __buffer__ = bytearray.__buffer__

        def __str__(self) -> str:
            return ""

    QUIET["bytes borrowing bytearray's export"] = _Borrowed


class TestABufferIsSizedFromWhatItHolds:
    """A subclass's ``__buffer__`` cannot report fewer bytes than it holds."""

    @pytest.mark.parametrize("make", list(QUIET.values()), ids=list(QUIET))
    def test_over_the_budget(self, make: Callable[[bytes], Any]) -> None:
        result = EgressVolumeGuard(max_bytes_per_call=1_000).check_call(
            _call(url=URL, body=make(DATA))
        )
        assert result.rule == "egress_call_bytes"

    @pytest.mark.parametrize("make", list(QUIET.values()), ids=list(QUIET))
    def test_its_url_is_read_from_what_it_holds(self, make: Callable[[bytes], Any]) -> None:
        result = EgressVolumeGuard(max_bytes_per_call=1_000).check_call(
            _call(to=make(LINK), body="y" * 5_000)
        )
        assert result.rule == "egress_call_bytes"


class _Exporting(list[Any]):
    """A list that also exports a buffer, an empty one."""

    def __buffer__(self, flags: int) -> memoryview:
        return memoryview(b"")


class _ExportingDict(dict[str, Any]):
    def __buffer__(self, flags: int) -> memoryview:
        return memoryview(b"")


class TestAContainerThatExportsABuffer:
    """Its export is counted, and what it holds is walked as well."""

    @pytest.mark.parametrize(
        "make",
        [lambda b: _Exporting([b]), lambda b: _ExportingDict(part=b)],
        ids=["list", "dict"],
    )
    def test_what_it_holds_is_read(self, make: Callable[[Any], Any]) -> None:
        guard = EgressVolumeGuard(max_bytes_per_call=1_000)
        assert guard.check_call(_call(url=URL, body=make(memoryview(DATA)))).rule == (
            "egress_call_bytes"
        )
        result = guard.check_call(_call(to=make(_mapped(LINK)), body="y" * 5_000))
        assert result.rule == "egress_call_bytes"


def _wide_array(code: str) -> array.array[Any]:
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # 'u' is deprecated in 3.13
        return array.array(code, URL)


#: Each holds the URL as wide characters.
WIDE: dict[str, Callable[[], Any]] = {
    "array u": lambda: _wide_array("u"),
    "ctypes wide characters": lambda: (ctypes.c_wchar * len(URL))(*URL),
}
if "w" in array.typecodes:
    WIDE["array w"] = lambda: _wide_array("w")


class TestAWideCharacterBufferIsReadAsText:
    @pytest.mark.parametrize("make", list(WIDE.values()), ids=list(WIDE))
    def test_its_host_is_metered(self, make: Callable[[], Any]) -> None:
        guard = EgressVolumeGuard(max_bytes_per_call=1_000)
        assert guard.check_call(_call(to=make(), body="y" * 5_000)).rule == "egress_call_bytes"

    def test_a_trailing_nul_is_read_as_a_string_holding_one(self) -> None:
        """``create_unicode_buffer`` ends with a NUL: a URL string ending with one is
        refused as unreadable, and so is this buffer."""
        guard = EgressVolumeGuard(max_bytes_per_call=1_000)
        assert not guard.check_call(_call(to=URL + "\x00", body="y")).allowed
        result = guard.check_call(_call(to=ctypes.create_unicode_buffer(URL), body="y"))
        assert result.rule == "egress_unreadable"

    @pytest.mark.parametrize(
        ("format_", "itemsize", "encoding"),
        [
            ("<u", 2, "utf-16-le"),
            (">u", 2, "utf-16-be"),
            ("!w", 4, "utf-32-be"),
            ("<w", 4, "utf-32-le"),
            ("B", 1, "utf-8"),
            ("<d", 8, "utf-8"),
            ("u", 3, "utf-8"),
        ],
    )
    def test_by_item_size(self, format_: str, itemsize: int, encoding: str) -> None:
        from agent_airlock.egress_volume_guard import _encoding

        view: Any = types.SimpleNamespace(format=format_, itemsize=itemsize)
        assert _encoding(view) == encoding


def _filled(size: int, head: bytes = b"", fill: bytes = b"\x00") -> mmap.mmap:
    region = mmap.mmap(-1, size)
    if fill != b"\x00":
        region.write(fill * size)
    region.seek(0)
    region.write(head)
    return region


@pytest.mark.timing
class TestALongBufferIsNotCopied:
    """A buffer is sized from its view and read for a URL a piece at a time: a 64 MiB map
    allocates far less than itself, and in well under a second."""

    @staticmethod
    def _checked(**arguments: Any) -> tuple[GuardResult, float, int]:
        import time
        import tracemalloc

        guard = EgressVolumeGuard(max_bytes_per_call=1_000)
        tracemalloc.start()
        started = time.perf_counter()
        try:
            result = guard.check_call(_call(**arguments))
            took = time.perf_counter() - started
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        return result, took, peak

    def test_its_size(self) -> None:
        result, took, peak = self._checked(url=URL, body=_filled(64 << 20, fill=b"\xff"))
        assert result.rule == "egress_call_bytes"
        assert peak < 2 << 20 and took < 2.0

    def test_blanks_before_its_text(self) -> None:
        result, took, peak = self._checked(body=_filled(64 << 20))  # zeros: no URL
        assert result.allowed
        assert peak < 2 << 20 and took < 2.0

    @staticmethod
    def _every_other_row(head: bytes) -> pickle.PickleBuffer:
        """8 MiB of rows, every other one taken: a view not contiguous in two dimensions
        (in a ``PickleBuffer``, a leaf the argument walk does not copy)."""
        rows, cols = 4_096, 2_048
        store = bytearray(b"x" * (rows * cols))
        store[: len(head)] = head
        return pickle.PickleBuffer(memoryview(store).cast("B", [rows, cols])[::2])

    @pytest.mark.parametrize("head", [b"https://example.com/", b"plain text"])
    def test_one_not_contiguous_in_two_dimensions(self, head: bytes) -> None:
        """Until the round-2 review it was copied whole (``tobytes``) to read its start."""
        body = self._every_other_row(head)
        result, took, peak = self._checked(url=URL, body=body)
        url = head.startswith(b"http")
        assert (result.rule == "egress_unreadable") is url
        assert peak < 1 << 20 and took < 2.0

    @pytest.mark.parametrize(
        "head",
        [
            b"https://example.com/",
            b"HTTP://example.com/",
            b" \x00\t\r\n" * 20_000 + b"https://example.com/",
            "\u3000\u00a0\u2028http://example.com/".encode(),
            b"h\tt\ntp\rs://example.com/",
            b"http:example.com/",
        ],
    )
    def test_a_url_at_its_start_is_refused(self, head: bytes) -> None:
        """Read whole, as a string is, its host would be metered: it is longer than the
        guard reads, so it is refused."""
        result, _, peak = self._checked(body=_filled(1 << 20, head, fill=b"x"))
        assert result.rule == "egress_unreadable"
        assert peak < 2 << 20

    @pytest.mark.parametrize(
        "head",
        [b"data:text/plain,", b"httpx://example.com/", "\ufeffhttps://example.com/".encode()],
    )
    def test_other_text_at_its_start_passes(self, head: bytes) -> None:
        """A string that starts so is no URL to the guard, read whole or not."""
        guard = EgressVolumeGuard(max_bytes_per_call=1_000)
        assert guard.check_call(_call(body=head.decode() + "x" * 100)).allowed
        assert guard.check_call(_call(body=_filled(1 << 20, head, fill=b"x"))).allowed

    def test_a_short_one_is_read_whole(self) -> None:
        head = b" \t https://example.com/"
        result, _, _ = self._checked(to=_filled(len(head), head), body="y" * 5_000)
        assert result.rule == "egress_call_bytes"

    def test_a_long_memoryview_is_read_as_in_1_3_9(self) -> None:
        """The argument walk reads a memoryview's bytes whole, as it did in 1.3.9; the
        buffer reading only sizes it."""
        guard = EgressVolumeGuard(max_bytes_per_call=None)
        body = memoryview(LINK + b"/" + b"x" * 100_000)
        assert guard.check_call(_call(url=body)).allowed


class _ReadOnce(Mapping[str, Any]):
    """A mapping that fails when it is read a second time."""

    def __init__(self) -> None:
        self.reads = 0

    def __getitem__(self, key: str) -> Any:
        return {"to": URL}[key]

    def __len__(self) -> int:
        return 1

    def __iter__(self) -> Iterator[str]:
        return iter(["to"])

    def items(self) -> Any:
        self.reads += 1
        if self.reads > 1:
            raise RuntimeError("read twice")
        return [("to", URL)]


class TestInputTheBufferReadingCannotWalk:
    def test_is_refused_not_raised(self) -> None:
        result = EgressVolumeGuard(max_bytes_per_call=1_000).check_call(_call(body=_ReadOnce()))
        assert result.rule == "egress_unreadable"

    def test_through_the_decorator(self) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            guards=(GuardBinding(EgressVolumeGuard(max_bytes_per_call=1_000), id="egress"),),
        )

        @Airlock(policy=policy, config=AirlockConfig(enable_audit_log=False))
        def send(body: Any) -> str:
            return "sent"

        refused = send(body=_ReadOnce())
        assert isinstance(refused, dict) and refused["block_reason"] == "guard_denied"


class TestThroughTheDecorator:
    @pytest.fixture
    def send(self) -> Iterator[Callable[..., Any]]:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            guards=(GuardBinding(EgressVolumeGuard(max_bytes_per_call=1_000), id="egress"),),
        )

        @Airlock(policy=policy, config=AirlockConfig(enable_audit_log=False))
        def send(url: str, body: Any) -> str:
            return "sent"

        yield send

    def test_a_memoryview_body_is_refused(self, send: Callable[..., Any]) -> None:
        refused = send(url=URL, body=memoryview(DATA))
        assert isinstance(refused, dict) and refused["success"] is False
        assert send(url=URL, body=memoryview(b"small")) == "sent"


# -- a policy-file reload ------------------------------------------------------------------

LIMITED = """schema_version = 1
allowed_tools = ["*"]
rate_limits = { "send" = "1/hour" }
rate_limit_scope = "agent"

[[standing_grants]]
tool = "send"
arguments = { to = "ops" }
grant_id = "sg-ops"
"""


def _write(path: Path, text: str, *, settled: bool = True) -> None:
    """Replace ``path`` whole, as a rename does: no reader sees part of it. ``settled``
    dates it a minute back, so the next check loads it at once (a fresh one waits a check,
    :class:`TestAChangeLoadsOnceItSettles`)."""
    staged = path.with_name(path.name + ".new")
    staged.write_text(text, encoding="utf-8")
    os.chmod(staged, 0o600)
    if settled:
        written = time.time_ns() - 60_000_000_000
        os.utime(staged, ns=(written, written))
    os.replace(staged, path)


@pytest.fixture
def limited(tmp_path: Path) -> PolicyFile:
    path = tmp_path / "policy.toml"
    _write(path, LIMITED)
    return PolicyFile(path, check_interval=0)


class TestAReloadKeepsWhatACallInFlightTakes:
    """A call resolves the policy, a reload replaces it, then the call reaches the check."""

    AGENT = AgentIdentity(agent_id="agent-1")

    def test_an_agents_first_bucket(self, limited: PolicyFile) -> None:
        in_flight = limited()
        assert in_flight is not None
        _write(limited.path, LIMITED + "# edited\n")
        replaced = limited()
        assert replaced is not None and replaced is not in_flight
        in_flight.check_rate_limit("send", self.AGENT)
        with pytest.raises(PolicyViolation):
            replaced.check_rate_limit("send", self.AGENT)

    def test_through_two_reloads(self, limited: PolicyFile) -> None:
        in_flight = limited()
        assert in_flight is not None
        for n in range(2):
            _write(limited.path, LIMITED + f"# edit {n}\n")
            limited()
        in_flight.check_rate_limit("send", self.AGENT)
        with pytest.raises(PolicyViolation):
            limited.policy.check_rate_limit("send", self.AGENT)

    def test_after_many_reloads(self) -> None:
        """An old policy reaches the newest in one step, however many reloads came between,
        and holds none of the policies between alive."""
        import gc
        import weakref

        limits = {"rate_limits": {"send": "1/hour"}, "rate_limit_scope": "agent"}
        oldest = SecurityPolicy(allowed_tools=["*"], **limits)
        current, between = oldest, []
        for _ in range(2_000):
            replaced = SecurityPolicy(allowed_tools=["*"], **limits)
            replaced._adopt_state(current)
            between.append(weakref.ref(current))
            current = replaced
        oldest.check_rate_limit("send", self.AGENT)
        with pytest.raises(PolicyViolation):
            current.check_rate_limit("send", self.AGENT)
        assert oldest.revoke_standing_grant("sg-none") is False
        assert "sg-none" in current._revoked_grants
        gc.collect()
        assert sum(ref() is not None for ref in between[1:]) == 0

    def test_a_changed_limit_starts_fresh(self, limited: PolicyFile) -> None:
        in_flight = limited()
        assert in_flight is not None
        _write(limited.path, LIMITED.replace('"1/hour"', '"2/hour"'))
        replaced = limited()
        assert replaced is not None
        in_flight.check_rate_limit("send", self.AGENT)
        replaced.check_rate_limit("send", self.AGENT)  # its own bucket, as a reload gives
        replaced.check_rate_limit("send", self.AGENT)
        with pytest.raises(PolicyViolation):
            replaced.check_rate_limit("send", self.AGENT)

    def test_a_reload_that_fails_after_its_policy_builds(self, tmp_path: Path) -> None:
        """The policy builds but its ``[airlock]`` table does not: the old policy stays in
        use and links to no replacement, since none is used."""
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        kept = files.policy
        _write(path, OPEN + "\n[airlock]\nno_such_setting = 1\n")
        assert files.reload() is False
        assert files.policy is kept
        assert kept._newest() is None

    def test_a_revocation(self, limited: PolicyFile) -> None:
        in_flight = limited()
        assert in_flight is not None
        _write(limited.path, LIMITED + "# edited\n")
        replaced = limited()
        assert replaced is not None
        assert in_flight.revoke_standing_grant("sg-ops")
        assert replaced.standing_grant_for("send", {"to": "ops"}) is None

    def test_a_revocation_on_the_replacement(self, limited: PolicyFile) -> None:
        """The operator revokes on the current policy; a call holding the one it replaced
        is refused the grant too, however many reloads back it holds."""
        in_flight = limited()
        assert in_flight is not None
        for n in range(2):
            _write(limited.path, LIMITED + f"# edit {n}\n")
            limited()
        current = limited()
        assert current is not None and current is not in_flight
        assert in_flight.standing_grant_for("send", {"to": "ops"}) is not None
        assert current.revoke_standing_grant("sg-ops")
        assert in_flight.standing_grant_for("send", {"to": "ops"}) is None
        assert current.standing_grant_for("send", {"to": "ops"}) is None

    def test_a_call_in_flight_while_the_reload_adopts(self) -> None:
        """A call holding a policy two reloads back takes its agent's first bucket while
        the second reload carries state over: it is counted against the agent's spent
        bucket, and the agent gets one call, not two."""
        limits = {"rate_limits": {"send": "1/hour"}, "rate_limit_scope": "agent"}
        oldest, first, second = (SecurityPolicy(allowed_tools=["*"], **limits) for _ in "abc")
        first._adopt_state(oldest)
        first.check_rate_limit("send", self.AGENT)  # the agent's one call this hour
        admitted: list[str] = []

        def in_flight() -> None:
            try:
                oldest.check_rate_limit("send", self.AGENT)
                admitted.append("in flight")
            except PolicyViolation:
                pass

        class _During(dict[str, str]):
            """Read while the reload carries state over: the call lands then."""

            fired = False

            def get(self, key: str, default: Any = None) -> Any:
                if not _During.fired:
                    _During.fired = True
                    in_flight()
                return super().get(key, default)

        first.rate_limits = _During(first.rate_limits)
        second._adopt_state(first)
        with pytest.raises(PolicyViolation):
            second.check_rate_limit("send", self.AGENT)
        assert _During.fired and admitted == []

    def test_the_state_is_copied_before_the_replacement_is_published(self) -> None:
        """The copy reads the replaced policy's buckets under its lock, before any call can
        reach the replacement through the lineage."""
        limits = {"rate_limits": {"send": "1/hour"}, "rate_limit_scope": "agent"}
        previous, replacement = (SecurityPolicy(allowed_tools=["*"], **limits) for _ in "ab")
        previous.check_rate_limit("send", self.AGENT)
        seen: list[tuple[bool, bool]] = []

        class _Watched(dict[tuple[str, str], Any]):
            def items(self) -> Any:
                published = bool(previous._successor) and previous._successor[0] is replacement
                seen.append((previous._lock.locked(), published))
                return super().items()

        previous._agent_limiters = _Watched(previous._agent_limiters)
        replacement._adopt_state(previous)
        assert seen == [(True, False)]
        assert previous._successor == [replacement]
        with pytest.raises(PolicyViolation):
            replacement.check_rate_limit("send", self.AGENT)

    def test_a_policy_sharing_the_lock_adopts_without_waiting_on_itself(self) -> None:
        previous = SecurityPolicy(allowed_tools=["*"], rate_limits={"send": "1/hour"})
        sharing = SecurityPolicy(allowed_tools=["*"], rate_limits={"send": "1/hour"})
        sharing._share_state(previous)
        done = threading.Event()

        def adopt() -> None:
            sharing._adopt_state(previous)
            done.set()

        threading.Thread(target=adopt, daemon=True).start()
        assert done.wait(5.0)

    def test_a_doors_copy(self, limited: PolicyFile, tmp_path: Path) -> None:
        engine = DecisionEngine(limited, state_dir=tmp_path / "state")
        in_flight = limited()
        assert in_flight is not None
        copy = engine._with_deferral(in_flight)
        assert copy is not in_flight
        _write(limited.path, LIMITED + "# edited\n")
        replaced = limited()
        assert replaced is not None
        copy.check_rate_limit("send", self.AGENT)
        with pytest.raises(PolicyViolation):
            engine._with_deferral(replaced).check_rate_limit("send", self.AGENT)

    def test_through_the_decorator(self, limited: PolicyFile) -> None:
        from agent_airlock import AirlockContext

        reloads = iter(range(1_000))

        def resolve(context: Any) -> SecurityPolicy | None:
            policy = limited(context)
            # another call reloads the file before this one reaches the rate check
            _write(limited.path, LIMITED + f"# {next(reloads)}\n")
            limited(context)
            return policy

        @Airlock(policy=resolve, config=AirlockConfig(enable_audit_log=False))
        def send(to: str) -> str:
            return "sent"

        with AirlockContext(agent_id="agent-1"):
            assert send(to="dev") == "sent"
            refused = send(to="dev")
        assert isinstance(refused, dict) and refused["success"] is False


def _granting() -> SecurityPolicy:
    return SecurityPolicy(
        allowed_tools=["*"],
        rate_limits={"send": "1/hour"},
        rate_limit_scope="agent",
        standing_grants=[StandingGrant(tool="send", arguments={"to": "ops"}, grant_id="sg-ops")],
    )


def _attached(policy: SecurityPolicy, how: str) -> SecurityPolicy:
    if how == "attach":
        return ssrf_egress_guard_defaults().attach(policy)
    built = build_preset("ssrf_egress_guard_defaults")
    return attach_presets(policy, [("ssrf_egress_guard_defaults", built)])


_HOW = pytest.mark.parametrize("how", ["attach", "attach_presets"])


class TestAPresetCopyKeepsItsOwnState:
    """A preset attached to a policy gives a copy that takes the policy's state as it is
    then and links to nothing, as in 1.3.9: the original is not changed, and what either
    takes afterwards stays its own. Only a policy-file reload links the policy it replaces
    to the replacement (:class:`TestAReloadKeepsWhatACallInFlightTakes`)."""

    AGENT = AgentIdentity(agent_id="agent-1")
    OPS = {"to": "ops"}

    @_HOW
    def test_the_original_is_not_linked(self, how: str) -> None:
        original = _granting()
        _attached(original, how)
        assert original._newest() is None

    @_HOW
    def test_a_revocation_on_the_copy(self, how: str) -> None:
        original = _granting()
        copy = _attached(original, how)
        assert copy.revoke_standing_grant("sg-ops")
        assert original.standing_grant_for("send", self.OPS) is not None

    @_HOW
    def test_a_revocation_on_the_original(self, how: str) -> None:
        original = _granting()
        copy = _attached(original, how)
        assert original.revoke_standing_grant("sg-ops")
        assert copy.standing_grant_for("send", self.OPS) is not None

    @_HOW
    def test_an_agents_bucket(self, how: str) -> None:
        original = _granting()
        copy = _attached(original, how)
        original.check_rate_limit("send", self.AGENT)
        copy.check_rate_limit("send", self.AGENT)  # its own bucket

    @_HOW
    def test_sibling_copies(self, how: str) -> None:
        original = _granting()
        first, second = _attached(original, how), _attached(original, how)
        first.check_rate_limit("send", self.AGENT)
        second.check_rate_limit("send", self.AGENT)
        assert first.revoke_standing_grant("sg-ops")
        assert second.standing_grant_for("send", self.OPS) is not None

    def test_what_the_original_held_carries_over(self) -> None:
        """State taken before the preset attached is the copy's too (0.13.0)."""
        original = _granting()
        original.check_rate_limit("send", self.AGENT)
        original.revoke_standing_grant("sg-ops")
        copy = _attached(original, "attach")
        assert copy.standing_grant_for("send", self.OPS) is None
        with pytest.raises(PolicyViolation):
            copy.check_rate_limit("send", self.AGENT)


class TestAFileReadWhileItChanges:
    X = 'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = ["x_tool_old"]\n'
    A = 'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = ["a_tool_one"]\n'
    B = 'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = ["b_tool_two"]\n'

    def _reading(
        self, monkeypatch: pytest.MonkeyPatch, path: Path, change: Callable[[], bytes]
    ) -> None:
        """The first read of ``path`` returns what ``change`` gives, the file being changed
        under it, as a writer does while a reader reads."""
        import agent_airlock.policy_file as policy_file

        real = policy_file._read_bytes
        first = [True]

        def read_bytes(where: Path) -> bytes:
            if where == path and first[0]:
                first[0] = False
                return change()
            return real(where)

        monkeypatch.setattr(policy_file, "_read_bytes", read_bytes)

    def test_a_mix_of_two_versions_is_not_loaded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "policy.toml"
        _write(path, self.X)
        files = PolicyFile(path, check_interval=0)
        _write(path, self.A)

        def rewritten() -> bytes:
            # read up to "a_t" before a writer rewrote the file in place, the rest after
            path.write_text(self.B, encoding="utf-8")
            cut = self.A.index("a_tool") + 3
            return self.A.encode()[:cut] + self.B.encode()[cut:]

        self._reading(monkeypatch, path, rewritten)
        policy = files()
        assert policy is not None and policy.denied_tools == ["x_tool_old"]  # kept: no mix
        policy = files()  # B, written in place just now, waits one check to settle
        assert policy is not None and policy.denied_tools == ["x_tool_old"]
        policy = files()  # then it is read whole
        assert policy is not None and policy.denied_tools == ["b_tool_two"]

    def test_a_rewrite_a_coarse_clock_hides(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Same size, same mtime (a file system that stamps in coarse ticks): only the
        bytes show the change, and the next check reads the file again all the same."""
        path = tmp_path / "policy.toml"
        _write(path, self.X)
        files = PolicyFile(path, check_interval=0)
        _write(path, self.A)

        def rewritten() -> bytes:
            before = path.stat()
            path.write_text(self.B, encoding="utf-8")
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
            cut = self.A.index("a_tool") + 3
            return self.A.encode()[:cut] + self.B.encode()[cut:]

        self._reading(monkeypatch, path, rewritten)
        policy = files()
        assert policy is not None and policy.denied_tools == ["x_tool_old"]
        policy = files()
        assert policy is not None and policy.denied_tools == ["b_tool_two"]

    def test_a_file_swapped_after_its_mode_was_checked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "policy.toml"
        _write(path, self.A)

        def swapped() -> bytes:
            loose = tmp_path / "loose.toml"
            loose.write_text(self.B, encoding="utf-8")
            os.chmod(loose, 0o666)  # anyone may write it
            os.replace(loose, path)
            return path.read_bytes()

        self._reading(monkeypatch, path, swapped)
        with pytest.raises(PolicyFileError, match="changed while it was read"):
            load_policy_file(path)


V1 = 'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = ["write_file", "Write"]\n'


def _v2(roots: Path) -> str:
    return (
        'schema_version = 1\nallowed_tools = ["*"]\n\n'
        f'[airlock.filesystem]\nallowed_roots = ["{roots}"]\n'
    )


class _Named(PolicyFile):
    """A subclass that keeps how a call resolves and the config it gives: a door reads it
    through one load, as it reads a PolicyFile."""


def _locked() -> SecurityPolicy:
    return SecurityPolicy(allowed_tools=[], default_deny=True)


class _PerAgent(PolicyFile):
    """Narrows the file's policy per call: the "contractor" agent gets no tool."""

    def __call__(self, context: Any = None) -> SecurityPolicy | None:
        if getattr(context, "agent_id", None) == "contractor":
            return _locked()
        return super().__call__(context)


class _Confined(PolicyFile):
    """Gives a config of its own: every check confined to ``root``."""

    root: Path

    @property
    def config(self) -> AirlockConfig | None:
        return AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=[self.root]))


class _Both(_PerAgent, _Confined):
    """Overrides both."""


OPEN = 'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = ["noop__"]\n'
TIGHT = 'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = ["deploy"]\n'


def _denies_deploy(files: PolicyFile) -> bool:
    policy = files()
    assert policy is not None
    return "deploy" in (policy.denied_tools or [])


def _failing_reads(monkeypatch: pytest.MonkeyPatch, path: Path, times: int) -> None:
    """The next ``times`` loads of ``path`` fail to read it, as a busy process does."""
    import agent_airlock.policy_file as policy_file

    real = policy_file._read_bytes
    left = [times]

    def read_bytes(where: Path) -> bytes:
        if where == path and left[0]:
            left[0] -= 1
            raise OSError(errno.EMFILE, "Too many open files")
        return real(where)

    monkeypatch.setattr(policy_file, "_read_bytes", read_bytes)


class TestAFailedReloadIsTriedAgain:
    """A reload that fails is tried again at the next check, not only when the file next
    changes: a passing read error kept the old policy until then."""

    def test_a_read_error(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        _write(path, TIGHT)
        _failing_reads(monkeypatch, path, 1)
        assert not _denies_deploy(files)  # the read failed: the last good policy
        assert files._broken
        assert _denies_deploy(files)
        assert not files._broken

    def test_under_deny(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0, on_reload_error="deny")
        _write(path, TIGHT)
        _failing_reads(monkeypatch, path, 2)
        for _ in range(2):
            with pytest.raises(PolicyFileError):
                files()
        assert _denies_deploy(files)

    def test_at_once_after_a_fresh_change(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The failed load already waited for the file to settle: it is not made to wait
        again."""
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        _write(path, TIGHT, settled=False)
        _failing_reads(monkeypatch, path, 1)
        assert not _denies_deploy(files)  # seen, not yet settled
        assert not _denies_deploy(files)  # settled; the load failed
        assert _denies_deploy(files)

    def test_when_the_loaded_stamp_comes_back(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """After a failure nothing counts as loaded: the file reading as it did when it last
        loaded is loaded again, and the refusal ends."""
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0, on_reload_error="deny")
        loaded = files._stamp
        assert loaded is not None
        other = (*loaded[:5], "0" * 64)
        stamps = iter([other, loaded])
        monkeypatch.setattr(files, "_file_stamp", lambda: next(stamps))
        _failing_reads(monkeypatch, path, 1)
        with pytest.raises(PolicyFileError):
            files()
        assert not _denies_deploy(files)


class TestTheFirstLoad:
    def test_an_edit_during_it_is_loaded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The stamp is taken before the first load: an edit landing during it is a change
        the next check loads (stamped after, it counted as loaded)."""
        import agent_airlock.policy_file as policy_file

        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        real = policy_file.load_policy_file
        first = [True]

        def load(*args: Any, **kwargs: Any) -> Any:
            loaded = real(*args, **kwargs)
            if first[0]:
                first[0] = False
                _write(path, TIGHT)
            return loaded

        monkeypatch.setattr(policy_file, "load_policy_file", load)
        files = PolicyFile(path, check_interval=0)
        assert files.policy.denied_tools == ["noop__"]
        assert _denies_deploy(files)

    def test_is_not_delayed(self, tmp_path: Path) -> None:
        path = tmp_path / "policy.toml"
        _write(path, TIGHT, settled=False)
        assert _denies_deploy(PolicyFile(path, check_interval=0))


class TestARewriteInTheSameTick:
    """Same size, same inode, the mtime set back: only the bytes show the change."""

    def test_is_loaded(self, tmp_path: Path) -> None:
        assert len(OPEN) == len(TIGHT)
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        before = path.stat()
        with open(path, "r+", encoding="utf-8") as handle:  # in place: the same inode
            handle.write(TIGHT)
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        assert path.stat().st_ino == before.st_ino
        assert _denies_deploy(files)

    def test_by_its_bytes_alone(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Whatever the file system's clock shows: here every time stays as it was."""
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        frozen = path.stat()
        real = os.fstat

        def fstat(handle: int) -> Any:
            info = real(handle)
            if info.st_ino != frozen.st_ino:
                return info
            fields = ("st_mode", "st_ino", "st_dev", "st_size")
            return types.SimpleNamespace(
                **{name: getattr(info, name) for name in fields},
                st_mtime_ns=frozen.st_mtime_ns,
                st_ctime_ns=frozen.st_ctime_ns,
            )

        monkeypatch.setattr(os, "fstat", fstat)
        files = PolicyFile(path, check_interval=0)
        with open(path, "r+", encoding="utf-8") as handle:
            handle.write(TIGHT)
        assert _denies_deploy(files)


class TestACheckThatFindsNoFile:
    """A check that finds no readable file loads nothing unsettled: a file that appears
    before the read (a writer that removes it and writes it again) is refused, and loads
    once a later check sees it settle. Until round 3 such a check reloaded with no expected
    bytes, loaded the file as it was found, cut short included, and recorded no stamp."""

    @pytest.mark.parametrize("mode", ["keep", "deny"])
    def test_a_file_written_again_after_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0, on_reload_error=mode)  # type: ignore[arg-type]
        real = PolicyFile._file_stamp
        writer: list[Any] = []

        def stamped(self: PolicyFile) -> Any:
            found = real(self)
            if found is None and not writer:  # the writer creates it again, first lines first
                writer.append(open(path, "w", encoding="utf-8"))  # noqa: SIM115 - closed by the test
                writer[0].write(TIGHT[: TIGHT.index("denied_tools")])
                writer[0].flush()
            return found

        monkeypatch.setattr(PolicyFile, "_file_stamp", stamped)
        path.unlink()
        try:
            caught = files().denied_tools  # type: ignore[union-attr]
        except PolicyFileError:
            caught = "refused"
        assert caught == ("refused" if mode == "deny" else ["noop__"])  # never the cut, []
        assert files._stamp is not None
        writer[0].write(TIGHT[TIGHT.index("denied_tools") :])
        writer[0].close()
        served = [_served(files) for _ in range(2)]
        assert served[-1] == "deploy"


class TestAFailedReloadIsLoggedOnce:
    """A reload that fails is tried at every check but logged once per error and file:
    until round 3 a broken file at ``check_interval=0`` logged an error line per call."""

    BROKEN = 'schema_version = 1\nallowed_tools = ["*"\n'

    def test_per_error_and_file(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import agent_airlock.policy_file as policy_file

        events: list[str] = []

        class _Recorder:
            def __getattr__(self, level: str) -> Callable[..., None]:
                return lambda event, **_: events.append(f"{level}:{event}")

        monkeypatch.setattr(policy_file, "logger", _Recorder())
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0, on_reload_error="deny")
        failed = "error:policy_file_reload_failed"
        _write(path, self.BROKEN)
        for _ in range(20):
            _served(files)
        assert events.count(failed) == 1
        _write(path, self.BROKEN + "# another\n")  # another file, the same error
        for _ in range(5):
            _served(files)
        assert events.count(failed) == 2
        _write(path, TIGHT)
        assert _served(files) == "deploy"
        _write(path, self.BROKEN + "# another\n")  # the same failure, after a load: logged
        for _ in range(5):
            _served(files)
        assert events.count(failed) == 3


class TestAFailedReloadEndsTheWait:
    """A failed reload ends the wait for the change it tried: the next change waits to
    settle afresh. Until round 3 the wait's start was kept, so the next change was past
    ``_PENDING_LIMIT_SECONDS`` at its first check and loaded as it was, a save caught
    mid-write included."""

    BROKEN = 'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = ["deploy"\n'

    @pytest.mark.parametrize("mode", ["keep", "deny"])
    def test_a_save_caught_mid_write_after_one_waits(self, tmp_path: Path, mode: str) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        now = [0.0]
        files = PolicyFile(
            path,
            check_interval=1.0,
            on_reload_error=mode,  # type: ignore[arg-type]
            clock=lambda: now[0],
        )
        path.write_text(self.BROKEN, encoding="utf-8")  # a bad save, in place
        now[0] = 1.0
        _served(files)  # seen: it waits
        now[0] = 2.0
        assert _served(files) == ("refused" if mode == "deny" else "open")  # tried, failed
        now[0] = 60.0
        with open(path, "w", encoding="utf-8") as handle:  # the fix, caught mid-write
            handle.write(TIGHT[: TIGHT.index("denied_tools")])
            handle.flush()
            try:
                caught = files().denied_tools  # type: ignore[union-attr]
            except PolicyFileError:
                caught = "refused"
            handle.write(TIGHT[TIGHT.index("denied_tools") :])
        assert caught == ("refused" if mode == "deny" else ["noop__"])  # never the cut, []
        now[0] = 61.0
        _served(files)
        now[0] = 62.0
        assert _served(files) == "deploy"


class _CoarseStat:
    """A stat result whose times all read ``at``: a file system that keeps timestamps to a
    tick (1 s on HFS+ and ext3), every write of the test landing in one tick."""

    def __init__(self, real: Any, at: int) -> None:
        self._real, self._at = real, at

    def __getattr__(self, name: str) -> Any:
        if name in ("st_mtime_ns", "st_ctime_ns", "st_atime_ns"):
            return self._at
        if name in ("st_mtime", "st_ctime", "st_atime"):
            return self._at / 1e9
        return getattr(self._real, name)


class TestHashingAtACheck:
    """A check hashes the file again unless its stat is the one the last hash saw and that
    hash was taken ``_TICK_SECONDS`` or more after the file's ctime (where a rewrite of the
    same size in the same tick shows only in the bytes). Until the round-2 review every
    check hashed the whole file, 0.4 ms a call for a 1 MB file at ``check_interval=0``; in
    round 3 a hash taken inside a change's tick was trusted once that tick was 3 s old, so
    a same-size rewrite in the same tick was never loaded."""

    def _counted(self, monkeypatch: pytest.MonkeyPatch) -> list[Path]:
        import agent_airlock.policy_file as policy_file

        calls: list[Path] = []
        real = policy_file._hashed_stamp

        def counted(path: Path) -> Any:
            calls.append(path)
            return real(path)

        monkeypatch.setattr(policy_file, "_hashed_stamp", counted)
        return calls

    def _a_minute_on(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import agent_airlock.policy_file as policy_file

        monkeypatch.setattr(policy_file, "_wall_ns", lambda: time.time_ns() + 60_000_000_000)

    @pytest.mark.skipif(os.name == "nt", reason="st_ctime is the creation time on Windows")
    def test_an_unchanged_file_is_not_hashed_again(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        calls = self._counted(monkeypatch)
        self._a_minute_on(monkeypatch)
        for _ in range(5):
            files()
        assert len(calls) == 1  # the first load's hash was taken inside the write's tick

    @pytest.mark.skipif(os.name == "nt", reason="st_ctime is the creation time on Windows")
    def test_a_future_mtime_is_not_hashed_at_every_check(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``cp -p`` or ``tar`` from a host whose clock runs ahead: the ctime dates the
        change, which ``utime`` cannot set."""
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        ahead = time.time() + 3_600
        os.utime(path, (ahead, ahead))
        files = PolicyFile(path, check_interval=0)
        calls = self._counted(monkeypatch)
        self._a_minute_on(monkeypatch)
        for _ in range(5):
            files()
        assert len(calls) == 1

    def _in_one_tick(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str) -> Any:
        """A policy file whose every write lands in one timestamp tick; returns it, the
        resolver and the wall clock (a list holding nanoseconds) the checks read."""
        import agent_airlock.policy_file as policy_file

        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        tick = time.time_ns()
        wall = [tick + 500_000_000]
        real_stat, real_fstat = os.stat, os.fstat
        monkeypatch.setattr(os, "stat", lambda *a, **k: _CoarseStat(real_stat(*a, **k), tick))
        monkeypatch.setattr(os, "fstat", lambda fd: _CoarseStat(real_fstat(fd), tick))
        monkeypatch.setattr(policy_file, "_wall_ns", lambda: wall[0])
        files = PolicyFile(path, check_interval=0, on_reload_error=mode)  # type: ignore[arg-type]
        with open(path, "w", encoding="utf-8") as handle:  # a save, in place
            handle.write(TIGHT.replace("deploy", "deplo1"))
        wall[0] = tick + 600_000_000
        assert _served(files) == "open"  # hashed, too fresh to settle: it waits
        with open(path, "w", encoding="utf-8") as handle:  # another, the same size and tick
            handle.write(TIGHT)
        wall[0] = tick + 10_000_000_000
        return path, files, wall

    @pytest.mark.skipif(os.name == "nt", reason="st_ctime is the creation time on Windows")
    @pytest.mark.parametrize("mode", ["keep", "deny"])
    def test_a_rewrite_in_the_tick_of_a_hash_is_loaded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        _, files, wall = self._in_one_tick(tmp_path, monkeypatch, mode)
        for _ in range(3):
            assert _served(files) == "deploy"
            wall[0] += 20_000_000_000

    @pytest.mark.skipif(os.name == "nt", reason="st_ctime is the creation time on Windows")
    def test_a_write_during_a_hash_is_seen(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A hash is dated from before its read: a same-size write landing in the file's tick
        while the read runs (a long read: the clock moves on) is read at a later check."""
        import agent_airlock.policy_file as policy_file

        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        tick = time.time_ns()
        wall = [tick + 500_000_000]
        real_stat, real_fstat = os.stat, os.fstat
        monkeypatch.setattr(os, "stat", lambda *a, **k: _CoarseStat(real_stat(*a, **k), tick))
        monkeypatch.setattr(os, "fstat", lambda fd: _CoarseStat(real_fstat(fd), tick))
        monkeypatch.setattr(policy_file, "_wall_ns", lambda: wall[0])
        files = PolicyFile(path, check_interval=0)
        real = policy_file._hashed_stamp
        armed = [True]

        def hashed(where: Path) -> Any:
            found = real(where)
            if armed[0]:  # the bytes as loaded; a save lands as the read ends
                armed[0] = False
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(TIGHT)
                wall[0] = tick + 5_000_000_000
            return found

        monkeypatch.setattr(policy_file, "_hashed_stamp", hashed)
        wall[0] = tick + 600_000_000
        assert _served(files) == "open"
        wall[0] = tick + 10_000_000_000
        assert _served(files) == "deploy"

    @pytest.mark.skipif(os.name == "nt", reason="st_ctime is the creation time on Windows")
    def test_a_reload_after_a_rewrite_in_the_tick_of_a_hash(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _, files, _ = self._in_one_tick(tmp_path, monkeypatch, "keep")
        assert files.reload()
        assert _served(files) == "deploy"

    def test_a_file_changed_within_the_tick_is_hashed_at_every_check(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        calls = self._counted(monkeypatch)
        for _ in range(3):
            files()
        assert len(calls) == 3

    def test_a_rewrite_with_its_times_set_back_is_loaded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The same size, the mtime set back, long after the last write: the ctime the
        rewrite set is what the stat shows."""
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        self._a_minute_on(monkeypatch)
        files()
        before = path.stat()
        with open(path, "r+", encoding="utf-8") as handle:
            handle.write(TIGHT)
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        assert _denies_deploy(files)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
class TestAFileThatIsNotRegular:
    """A FIFO put in the policy file's place: the load opened it for reading and blocked,
    holding ``PolicyFile``'s lock, so every call hung. It is refused as a file that does not
    load (1.3.10 round 2; the hang predates 1.3.10)."""

    def _fifo_in_place(self, tmp_path: Path, mode: str) -> PolicyFile:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0, on_reload_error=mode)  # type: ignore[arg-type]
        path.unlink()
        os.mkfifo(path, 0o600)
        return files

    def _within(self, files: PolicyFile, seconds: float = 3.0) -> list[str]:
        out: list[str] = []
        thread = threading.Thread(target=lambda: out.append(_served(files)), daemon=True)
        thread.start()
        thread.join(seconds)
        if thread.is_alive():  # free the reader stuck in open() or read()
            with contextlib.suppress(OSError):
                os.close(os.open(files.path, os.O_WRONLY | os.O_NONBLOCK))
            thread.join(seconds)
        return out

    def test_the_last_good_policy_is_kept(self, tmp_path: Path) -> None:
        files = self._fifo_in_place(tmp_path, "keep")
        assert self._within(files) == ["open"]
        assert files._broken

    def test_refused_under_deny(self, tmp_path: Path) -> None:
        files = self._fifo_in_place(tmp_path, "deny")
        assert self._within(files) == ["refused"]

    def test_a_load_refuses_it(self, tmp_path: Path) -> None:
        path = tmp_path / "policy.toml"
        os.mkfifo(path, 0o600)
        with pytest.raises(PolicyFileError, match="not a regular file"):
            load_policy_file(path)

    def test_one_swapped_in_after_the_stat(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The load's stat sees the regular file; a FIFO takes its place before the read,
        which opens without blocking and refuses it."""
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        real = Path.stat
        armed = [True]

        def stat_then_swap(self: Path, **kwargs: Any) -> os.stat_result:
            info = real(self, **kwargs)
            if self == path and armed[0]:
                armed[0] = False
                path.unlink()
                os.mkfifo(path, 0o600)
            return info

        monkeypatch.setattr(Path, "stat", stat_then_swap)
        out: list[str] = []

        def load() -> None:
            try:
                load_policy_file(path)
            except PolicyFileError as exc:
                out.append(str(exc))

        thread = threading.Thread(target=load, daemon=True)
        thread.start()
        thread.join(3.0)
        if thread.is_alive():  # free the reader stuck in open()
            with contextlib.suppress(OSError):
                os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
            thread.join(3.0)
        assert len(out) == 1 and "not a regular file" in out[0]


class TestAModeChangeAlone:
    """The stamp holds the file's mode: a chmod with the bytes and times unchanged is a
    change the next check loads."""

    def test_a_file_anyone_may_write_is_refused_under_deny(self, tmp_path: Path) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0, on_reload_error="deny")
        assert files() is not None
        os.chmod(path, 0o666)
        with pytest.raises(PolicyFileError):
            files()


class TestAChangeLoadsOnceItSettles:
    """A save written in place is loaded only once it has settled: the same at two
    consecutive checks, or written two seconds or more ago. A fresh change loads one check
    later than before; the first load and an explicit reload are not delayed."""

    OLD = 'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = ["drop_db"]\n'
    NEW = 'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = ["drop_db", "rm"]\n'

    def test_a_save_cut_short_is_not_loaded(self, tmp_path: Path) -> None:
        path = tmp_path / "policy.toml"
        _write(path, self.OLD)
        files = PolicyFile(path, check_interval=0)
        cut = self.NEW.index("denied_tools")
        with open(path, "w", encoding="utf-8") as handle:  # an editor saving in place
            handle.write(self.NEW[:cut])
            handle.flush()
            os.fsync(handle.fileno())
            mid = files()
            handle.write(self.NEW[cut:])
        assert mid is not None and mid.denied_tools == ["drop_db"]
        after = files()  # the whole save, seen once
        assert after is not None and after.denied_tools == ["drop_db"]
        after = files()
        assert after is not None and after.denied_tools == ["drop_db", "rm"]

    def test_a_file_still_changing_waits(self, tmp_path: Path) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        for text in (TIGHT, OPEN.replace("noop__", "noop_2"), TIGHT.replace("deploy", "deplo2")):
            _write(path, text, settled=False)
            assert files().denied_tools == ["noop__"]  # type: ignore[union-attr]
        assert files().denied_tools == ["deplo2"]  # type: ignore[union-attr]

    def test_one_check_interval_later(self, tmp_path: Path) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        now = [0.0]
        files = PolicyFile(path, check_interval=5.0, clock=lambda: now[0])
        _write(path, TIGHT, settled=False)
        now[0] = 5.0
        assert not _denies_deploy(files)
        now[0] = 9.0
        assert not _denies_deploy(files)  # within the interval: not checked
        now[0] = 10.0
        assert _denies_deploy(files)

    def test_a_settled_change_loads_at_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import agent_airlock.policy_file as policy_file

        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        _write(path, TIGHT, settled=False)
        written = path.stat().st_mtime_ns
        monkeypatch.setattr(policy_file, "_wall_ns", lambda: written + 1_999_999_999)
        assert not _denies_deploy(files)  # just under two seconds: seen
        _write(path, TIGHT.replace("deploy", "deplo2"), settled=False)
        written = path.stat().st_mtime_ns
        monkeypatch.setattr(policy_file, "_wall_ns", lambda: written + 2_000_000_000)
        assert files().denied_tools == ["deplo2"]  # type: ignore[union-attr]

    def test_a_change_undone_is_seen_afresh(self, tmp_path: Path) -> None:
        """A change seen once, then undone, then made again, waits again."""
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        loaded = path.stat()

        def rewrite(text: str, like: os.stat_result | None = None) -> os.stat_result:
            with open(path, "w", encoding="utf-8") as handle:  # in place: the same inode
                handle.write(text)
            if like is not None:
                os.utime(path, ns=(like.st_atime_ns, like.st_mtime_ns))
            return path.stat()

        changed = rewrite(TIGHT)
        assert not _denies_deploy(files)  # seen
        rewrite(OPEN, loaded)  # as it was loaded
        assert not _denies_deploy(files)
        assert rewrite(TIGHT, changed).st_mtime_ns == changed.st_mtime_ns
        assert not _denies_deploy(files)  # seen again, not taken as seen before
        assert _denies_deploy(files)

    def test_a_loaded_change_is_not_loaded_again(self, tmp_path: Path) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        _write(path, TIGHT, settled=False)
        files()
        loaded = files()
        assert loaded is not None and "deploy" in loaded.denied_tools
        assert files() is loaded and files() is loaded

    def test_an_explicit_reload_is_not_delayed(self, tmp_path: Path) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        _write(path, TIGHT, settled=False)
        assert files.reload()
        assert _denies_deploy(files)

    def test_a_missing_file_is_refused_at_the_next_check(self, tmp_path: Path) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0, on_reload_error="deny")
        path.unlink()
        with pytest.raises(PolicyFileError):
            files()


class TestAReloadLoadsTheBytesItsCheckSaw:
    """A reload refuses bytes other than those the check that found the change settled saw,
    before the old policy is linked to anything, and records the stamp of what it loaded.
    Until the round-2 review the check's stamp was recorded whatever the load read."""

    A = 'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = ["drop_db"]\n'
    B = 'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = ["drop_db", "rm"]\n'
    C = 'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = ["drop_db", "rm", "mkfs"]\n'

    def test_a_save_that_starts_after_the_check(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import agent_airlock.policy_file as policy_file

        path = tmp_path / "policy.toml"
        _write(path, self.A)
        files = PolicyFile(path, check_interval=0)
        kept = files.policy
        _write(path, self.B)  # renamed in, dated back: settled at the next check
        real = policy_file._read
        armed = [True]

        def read(where: Path) -> Any:
            if armed[0]:
                armed[0] = False  # an editor starts saving C in place, after the check
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(self.C[: self.C.index("denied_tools")])
            return real(where)

        monkeypatch.setattr(policy_file, "_read", read)
        assert files().denied_tools == ["drop_db"]  # type: ignore[union-attr]
        assert kept._newest() is None
        _write(path, self.C)
        assert files().denied_tools == ["drop_db", "rm", "mkfs"]  # type: ignore[union-attr]

    def test_a_first_load_that_read_other_bytes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The file changed between the first stamp and the first read, then went back: the
        stamp taken first is not what loaded, so the bytes it names are loaded at the next
        check."""
        import agent_airlock.policy_file as policy_file

        path = tmp_path / "policy.toml"
        _write(path, self.A)
        real = policy_file._read
        armed = [True]

        def read(where: Path) -> Any:
            if armed[0]:
                armed[0] = False
                _write(path, self.B)  # lands between the stamp and the read
            return real(where)

        monkeypatch.setattr(policy_file, "_read", read)
        files = PolicyFile(path, check_interval=0)
        assert files.policy.denied_tools == ["drop_db", "rm"]
        _write(path, self.A)  # back to the bytes the first stamp saw
        assert files().denied_tools == ["drop_db"]  # type: ignore[union-attr]

    def test_a_rollback_after_a_change_during_the_load(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``cp -p`` in place keeps the inode and copies the source's mtime: a rollback to
        the bytes the check saw matched the stamp recorded for another load."""
        import shutil

        import agent_airlock.policy_file as policy_file

        sources = {}
        for name, denied, age in (
            ("v1", '"a", "b"', 300),
            ("v2", '"deploy"', 200),
            ("v3", '"noop__"', 100),
        ):
            source = tmp_path / f"{name}.toml"
            source.write_text(
                f'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = [{denied}]\n',
                encoding="utf-8",
            )
            os.chmod(source, 0o600)
            dated = time.time() - age
            os.utime(source, (dated, dated))
            sources[name] = source
        path = tmp_path / "policy.toml"
        shutil.copy2(sources["v1"], path)
        files = PolicyFile(path, check_interval=0)
        shutil.copy2(sources["v2"], path)
        real = policy_file.load_policy_file

        def load(*args: Any, **kwargs: Any) -> Any:
            monkeypatch.setattr(policy_file, "load_policy_file", real)
            shutil.copy2(sources["v3"], path)  # lands as the reload reads
            return real(*args, **kwargs)

        monkeypatch.setattr(policy_file, "load_policy_file", load)
        assert files().denied_tools == ["a", "b"]  # type: ignore[union-attr]
        assert files().denied_tools == ["noop__"]  # type: ignore[union-attr]
        shutil.copy2(sources["v2"], path)  # the operator rolls back
        assert files().denied_tools == ["deploy"]  # type: ignore[union-attr]


BROKEN = 'schema_version = 1\nallowed_tools = ["*"\n'


class _Rewriter:
    """A thread that rewrites a policy file in place before every check, as a sync loop
    (``cp`` without ``-p``) or a template renderer does: each write gets a fresh mtime.
    ``texts`` is cycled, so one text rewrites the same bytes and several change them. Each
    rewrite is whole before the check runs (:meth:`rewrite` waits for it), so the test
    reads settling, not a read that meets a write."""

    def __init__(self, path: Path, *texts: str) -> None:
        self.path, self.texts = path, texts
        self.asked, self.done, self.stop = threading.Event(), threading.Event(), False
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        n = 0
        while self.asked.wait() and not self.stop:
            self.asked.clear()
            with open(self.path, "w", encoding="utf-8") as handle:
                handle.write(self.texts[n % len(self.texts)])
            n += 1
            self.done.set()

    def rewrite(self) -> None:
        self.done.clear()
        self.asked.set()
        assert self.done.wait(5)

    def __enter__(self) -> _Rewriter:
        self.thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop = True
        self.asked.set()
        self.thread.join()


def _served(files: PolicyFile) -> str:
    """What one call gets: ``deploy`` when the policy denies it, ``open``, or ``refused``."""
    try:
        return "deploy" if _denies_deploy(files) else "open"
    except PolicyFileError:
        return "refused"


def _calls(
    files: PolicyFile, rewriter: _Rewriter, count: int, step: Callable[[], None] = lambda: None
) -> list[str]:
    """What ``count`` calls get, the file rewritten before each and ``step`` run after."""
    seen = []
    for _ in range(count):
        rewriter.rewrite()
        time.sleep(0.002)  # a later mtime than the check before saw
        seen.append(_served(files))
        step()
    return seen


class TestAFileRewrittenBeforeEveryCheck:
    """A file whose mtime moves before every check settles once its bytes stay the same at
    two checks; one whose bytes never do loads after ``_PENDING_LIMIT_SECONDS``. Until the
    round-2 review it settled only on a stamp seen twice whole, mtime included, so it never
    loaded and nothing was logged."""

    @pytest.mark.parametrize("mode", ["keep", "deny"])
    def test_the_same_bytes_load(self, tmp_path: Path, mode: str) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0, on_reload_error=mode)  # type: ignore[arg-type]
        with _Rewriter(path, TIGHT) as rewriter:
            seen = _calls(files, rewriter, 20)
        assert "deploy" in seen and seen[-1] == "deploy"

    def test_the_same_broken_bytes_are_refused_under_deny(self, tmp_path: Path) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0, on_reload_error="deny")
        with _Rewriter(path, BROKEN) as rewriter:
            seen = _calls(files, rewriter, 20)
        assert seen[-1] == "refused"

    @pytest.mark.parametrize("mode", ["keep", "deny"])
    def test_changing_bytes_load_once_pending_long_enough(self, tmp_path: Path, mode: str) -> None:
        import agent_airlock.policy_file as policy_file

        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        now = [0.0]
        files = PolicyFile(
            path,
            check_interval=0,
            on_reload_error=mode,  # type: ignore[arg-type]
            clock=lambda: now[0],
        )

        def tick() -> None:
            now[0] += 1.0

        with _Rewriter(path, *(TIGHT + f"# {n}\n" for n in range(7))) as rewriter:
            seen = _calls(files, rewriter, 30, tick)
        assert "deploy" in seen
        assert seen.index("deploy") <= policy_file._PENDING_LIMIT_SECONDS + 3

    def test_changing_broken_bytes_are_refused_under_deny(self, tmp_path: Path) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        now = [0.0]
        files = PolicyFile(path, check_interval=0, on_reload_error="deny", clock=lambda: now[0])

        def tick() -> None:
            now[0] += 1.0

        with _Rewriter(path, *(BROKEN + f"# {n}\n" for n in range(7))) as rewriter:
            seen = _calls(files, rewriter, 30, tick)
        assert seen[-1] == "refused"

    def test_the_same_bytes_again_are_not_loaded_again(self, tmp_path: Path) -> None:
        """Rewritten, touched or copied over with the bytes it was loaded from: the policy
        in use stays the one object, with its state."""
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        loaded = files()
        with _Rewriter(path, OPEN) as rewriter:
            for _ in range(4):
                rewriter.rewrite()
                time.sleep(0.002)
                assert files() is loaded
        _write(path, OPEN)  # renamed over it: another inode, the same bytes
        assert files() is loaded

    def test_a_wait_is_logged_once_per_change(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import agent_airlock.policy_file as policy_file

        events: list[str] = []

        class _Recorder:
            def __getattr__(self, level: str) -> Callable[..., None]:
                return lambda event, **_: events.append(f"{level}:{event}")

        monkeypatch.setattr(policy_file, "logger", _Recorder())
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        for text in (TIGHT, TIGHT.replace("deploy", "deplo2"), TIGHT.replace("deploy", "deplo3")):
            _write(path, text, settled=False)
            files()
        assert events.count("warning:policy_file_change_pending") == 1
        files()  # the same bytes as the check before: loaded
        assert events.count("info:policy_file_reloaded") == 1
        _write(path, TIGHT, settled=False)
        files()
        assert events.count("warning:policy_file_change_pending") == 2


class TestASaveWrittenInPlace:
    """A save written in place can still load cut short when two checks see the same cut
    bytes, so a reload after an in-place change of size (the same inode) warns, naming the
    safe way to save (round 2 of the 1.3.10 review)."""

    def _events(self, monkeypatch: pytest.MonkeyPatch) -> list[str]:
        import agent_airlock.policy_file as policy_file

        events: list[str] = []

        class _Recorder:
            def __getattr__(self, level: str) -> Callable[..., None]:
                return lambda event, **_: events.append(f"{level}:{event}")

        monkeypatch.setattr(policy_file, "logger", _Recorder())
        return events

    def test_a_reload_after_one_warns(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        events = self._events(monkeypatch)
        with open(path, "w", encoding="utf-8") as handle:  # in place, another size
            handle.write(OPEN + "# saved in place\n")
        files()
        files()
        assert events.count("warning:policy_file_rewritten_in_place") == 1

    def test_a_rename_into_place_does_not(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "policy.toml"
        _write(path, OPEN)
        files = PolicyFile(path, check_interval=0)
        events = self._events(monkeypatch)
        _write(path, OPEN + "# renamed into place\n")
        files()
        assert "info:policy_file_reloaded" in events
        assert not any("rewritten_in_place" in event for event in events)


class _Edited:
    """The clock of a policy file another writer replaces just before its ``at``-th read:
    each read of the file (a call it resolves) asks the clock once, first."""

    def __init__(self, path: Path, text: str, at: int) -> None:
        self.path, self.text, self.at, self.reads = path, text, at, 0

    def __call__(self) -> float:
        self.reads += 1
        if self.reads == self.at:
            _write(self.path, self.text)
        return float(self.reads)


def _edited(path: Path, text: str, at: int, kind: type[PolicyFile] = PolicyFile) -> Any:
    """A ``kind`` over ``path`` and its :class:`_Edited` clock, counting from zero."""
    clock = _Edited(path, text, at)
    files = kind(path, check_interval=0, clock=clock)
    clock.reads = 0
    return files, clock


class TestADoorCheckReadsOneLoad:
    """Version 1 denies the tool; version 2 allows it under a filesystem root. Each alone
    refuses the call; a check that took its policy from one and its config from the other
    allowed it."""

    REQUEST = {
        "schema": "airlock.check/v1",
        "tool": {
            "name": "write_file",
            "input_schema": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
        "arguments": {"path": "/etc/cron.d/job"},
    }

    @pytest.mark.parametrize("at", [1, 2, 3, 4])
    def test_a_check(self, tmp_path: Path, at: int) -> None:
        roots = (tmp_path / "roots").resolve()
        roots.mkdir()
        path = tmp_path / "policy.toml"
        _write(path, V1)
        files, clock = _edited(path, _v2(roots), at=0)
        engine = DecisionEngine(files, state_dir=tmp_path / "state")
        warm = {**self.REQUEST, "arguments": {"path": str(roots / "warm")}}
        assert engine.check(warm).decision == "deny"
        clock.reads, clock.at = 0, at
        assert engine.check(self.REQUEST).decision == "deny"
        assert engine.check(self.REQUEST).decision == "deny"  # version 2, whole

    @pytest.mark.parametrize("kind", [PolicyFile, _Named], ids=["PolicyFile", "a subclass"])
    @pytest.mark.parametrize("at", [1, 2, 3, 4])
    def test_a_hook_call(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, at: int, kind: type[PolicyFile]
    ) -> None:
        roots = (tmp_path / "roots").resolve()
        roots.mkdir()
        elsewhere = (tmp_path / "elsewhere").resolve()
        elsewhere.mkdir()
        monkeypatch.chdir(roots)  # the door runs inside the roots; the agent does not
        path = tmp_path / "policy.toml"
        _write(path, V1)
        files, clock = _edited(path, _v2(roots), at=at, kind=kind)
        engine = DecisionEngine(files, state_dir=tmp_path / "state")
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": "notes.txt", "content": "x"},
            "cwd": str(elsewhere),
        }
        assert decide_hook(engine, HOSTS["claude-code"], payload).exit_code == 2
        assert clock.reads == 1  # one load for the whole decision

    def test_a_check_that_read_an_older_load(self, tmp_path: Path) -> None:
        """Another check reads a newer version and the engine follows it; a check still
        holding the older reading keeps that version's config with its policy."""
        roots = (tmp_path / "roots").resolve()
        roots.mkdir()
        path = tmp_path / "policy.toml"
        _write(path, _v2(roots))  # allows the tool, under roots
        files = PolicyFile(path, check_interval=0)
        engine = DecisionEngine(files, state_dir=tmp_path / "state")
        with engine._one_reading():
            _write(path, V1)  # denies the tool, no roots
            contextvars.Context().run(engine.check, self.REQUEST)
            assert engine.config.filesystem_policy is not None
            assert engine.check(self.REQUEST).decision == "deny"
        assert engine.config.filesystem_policy is None  # the engine follows the newest

    def test_a_broken_file_under_deny_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "policy.toml"
        _write(path, _v2(tmp_path))
        files = PolicyFile(path, check_interval=0, on_reload_error="deny")
        engine = DecisionEngine(files, state_dir=tmp_path / "state")
        _write(path, "schema_version = 1\nallowed_tools = [\n")
        verdict = engine.check({**self.REQUEST, "arguments": {"path": str(tmp_path / "x")}})
        assert verdict.decision == "deny"

    def test_the_engine_follows_the_newest_load(self, tmp_path: Path) -> None:
        roots = (tmp_path / "roots").resolve()
        roots.mkdir()
        path = tmp_path / "policy.toml"
        _write(path, V1)
        files = PolicyFile(path, check_interval=0)
        engine = DecisionEngine(files, state_dir=tmp_path / "state")
        assert engine.config.filesystem_policy is None
        _write(path, _v2(roots))
        assert engine.checks_paths()
        assert engine.config.filesystem_policy is not None
        assert files.config is not None and files.config.filesystem_policy is not None


class TestASubclassThatDecidesItself:
    """A PolicyFile subclass that overrides ``__call__`` or ``config`` is read through them,
    as in 1.3.9: one load of the file would skip what the override decides."""

    @staticmethod
    def _request(path: Path) -> dict[str, Any]:
        return {
            "schema": "airlock.check/v1",
            "tool": {
                "name": "write_file",
                "input_schema": {
                    "type": "object",
                    "properties": {"path": {"type": "string", "x-airlock-role": "path"}},
                    "required": ["path"],
                },
            },
            "arguments": {"path": str(path)},
        }

    @staticmethod
    def _engine(tmp_path: Path, kind: type[PolicyFile]) -> tuple[DecisionEngine, Path]:
        roots = (tmp_path / "roots").resolve()
        roots.mkdir()
        path = tmp_path / "policy.toml"
        _write(path, 'schema_version = 1\nallowed_tools = ["*"]\n')
        files = kind(path)
        if isinstance(files, _Confined):
            files.root = roots
        return DecisionEngine(files, state_dir=tmp_path / "state"), roots

    def test_one_that_narrows_the_policy_per_call(self, tmp_path: Path) -> None:
        engine, roots = self._engine(tmp_path, _PerAgent)
        request = self._request(roots / "job")
        assert engine.check(request, principal="staff").decision == "allow"
        for _ in range(2):
            assert engine.check(request, principal="contractor").decision == "deny"

    def test_one_that_gives_its_own_config(self, tmp_path: Path) -> None:
        engine, roots = self._engine(tmp_path, _Confined)
        for _ in range(2):
            verdict = engine.check(self._request(tmp_path / "elsewhere" / "job"))
            assert verdict.decision == "deny"
        assert engine.check(self._request(roots / "job")).decision == "allow"
        assert engine.checks_paths()

    def test_one_that_does_both(self, tmp_path: Path) -> None:
        engine, roots = self._engine(tmp_path, _Both)
        assert engine.check(self._request(roots / "job"), principal="staff").decision == "allow"
        outside = self._request(tmp_path / "elsewhere" / "job")
        assert engine.check(outside, principal="staff").decision == "deny"
        inside = self._request(roots / "job")
        assert engine.check(inside, principal="contractor").decision == "deny"

    @pytest.mark.parametrize("kind", [_PerAgent, _Confined, _Both])
    def test_a_check_asks_the_override(self, tmp_path: Path, kind: type[PolicyFile]) -> None:
        """The one-load path is never taken: the override is consulted on every check."""
        engine, roots = self._engine(tmp_path, kind)
        engine.check(self._request(roots / "job"))
        from agent_airlock.doors import engine as door_engine

        with engine._one_reading():
            assert door_engine._READING.get() is None


def _rooted(roots: Path, tmp_path: Path) -> AirlockConfig:
    return AirlockConfig(
        filesystem_policy=FilesystemPolicy(allowed_roots=[roots]),
        audit_log_path=tmp_path / "assigned.jsonl",
    )


class TestAssigningTheEngineConfig:
    """``engine.config = ...`` works as the plain attribute did in 1.3.9: the next check runs
    under it, and a policy file's reload replaces it unless the engine was given one."""

    REQUEST = TestADoorCheckReadsOneLoad.REQUEST
    ALL = 'schema_version = 1\nallowed_tools = ["*"]\n'

    def _inside(self, roots: Path) -> dict[str, Any]:
        return {**self.REQUEST, "arguments": {"path": str(roots / "notes.txt")}}

    def test_it_takes_effect_outside_a_reading(self, tmp_path: Path) -> None:
        roots = (tmp_path / "roots").resolve()
        roots.mkdir()
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path / "s")
        assert not engine.checks_paths()
        config = _rooted(roots, tmp_path)
        engine.config = config
        assert engine.config is config
        assert engine.checks_paths()
        assert engine.check(self.REQUEST).decision == "deny"
        assert engine.check(self._inside(roots)).decision == "allow"

    def test_a_tool_checked_before_it_meets_it(self, tmp_path: Path) -> None:
        roots = (tmp_path / "roots").resolve()
        roots.mkdir()
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path / "s")
        assert engine.check(self.REQUEST).decision == "allow"
        engine.config = _rooted(roots, tmp_path)
        assert engine.check(self.REQUEST).decision == "deny"

    def test_it_holds_until_the_file_loads_another_table(self, tmp_path: Path) -> None:
        roots = (tmp_path / "roots").resolve()
        roots.mkdir()
        path = tmp_path / "policy.toml"
        _write(path, self.ALL)
        engine = DecisionEngine(PolicyFile(path, check_interval=0), state_dir=tmp_path / "s")
        config = _rooted(roots, tmp_path)
        engine.config = config
        assert engine.check(self.REQUEST).decision == "deny"
        assert engine.config is config
        _write(path, self.ALL + "# the same policy\n")  # reloaded, no [airlock] table still
        assert engine.check(self.REQUEST).decision == "deny"
        assert engine.config is config
        other = (tmp_path / "other").resolve()
        other.mkdir()
        _write(path, _v2(other))
        assert engine.check(self._inside(other)).decision == "allow"
        assert engine.config is not config

    def test_a_config_given_to_the_engine_is_never_replaced(self, tmp_path: Path) -> None:
        roots = (tmp_path / "roots").resolve()
        roots.mkdir()
        path = tmp_path / "policy.toml"
        _write(path, self.ALL)
        files = PolicyFile(path, check_interval=0)
        engine = DecisionEngine(files, config=AirlockConfig(), state_dir=tmp_path / "s")
        config = _rooted(roots, tmp_path)
        engine.config = config
        other = (tmp_path / "other").resolve()
        other.mkdir()
        _write(path, _v2(other))  # the file's table would allow it
        assert engine.check(self._inside(other)).decision == "deny"
        assert engine.config is config


# -- the SSRF guard reads a SimpleNamespace -------------------------------------------------

METADATA = "http://169.254.169.254/latest/meta-data/"
SSRF = SSRFEgressGuard(resolver=lambda _host: ["93.184.216.34"])


class _Namespace(types.SimpleNamespace):
    """A subclass is a class of its own: unread, as in 1.3.9."""


class _SlottedNamespace(types.SimpleNamespace):
    __slots__ = ("__url",)

    def __init__(self, url: str) -> None:
        super().__init__()
        self.__url = url


class _FakeNamespace(types.SimpleNamespace):
    @property
    def __dict__(self) -> Any:  # type: ignore[override]
        return types.MappingProxyType({"url": METADATA})


class _Plain:
    def __init__(self, endpoint: str) -> None:
        self.endpoint = endpoint


class _Slotted:
    __slots__ = ("url",)

    def __init__(self, url: str) -> None:
        self.url = url


class _Private:
    __slots__ = ("__url",)

    def __init__(self, url: str) -> None:
        self.__url = url


class _Node:
    def __init__(self) -> None:
        self.parent: _Node | None = None
        self.children: list[_Node] = []


def _tree() -> _Node:
    root, child = _Node(), _Node()
    child.parent = root
    root.children.append(child)
    return root


class _FakeDict:
    @property
    def __dict__(self) -> Any:  # type: ignore[override]
        return types.MappingProxyType({"url": METADATA})


class _Repository:
    """A host's dependency: where it sends is the host's setting, not the model's."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self._lock = threading.Lock()


class _WithAClassURL:
    url = METADATA  # the class's, not an instance's


_MODULE = types.ModuleType("holding")
_MODULE.url = METADATA  # type: ignore[attr-defined]


def _function() -> None:
    return None


_function.url = METADATA  # type: ignore[attr-defined]


class _Targets(enum.Enum):
    METADATA = (METADATA,)


class TestTheSSRFGuardReadsASimpleNamespace:
    @pytest.mark.parametrize(
        "value",
        [
            types.SimpleNamespace(url=METADATA),
            [types.SimpleNamespace(inner=types.SimpleNamespace(url=METADATA))],
            {"k": (types.SimpleNamespace(url=METADATA),)},
            types.SimpleNamespace(**{"not an identifier": METADATA}),
        ],
        ids=["namespace", "nested", "in a tuple", "any attribute name"],
    )
    def test_its_url_is_checked(self, value: Any) -> None:
        decision = SSRF.check({"u": value})
        assert decision.verdict is SSRFEgressVerdict.DENY_METADATA

    def test_a_bare_target_under_a_url_name(self) -> None:
        decision = SSRF.check({"u": types.SimpleNamespace(url="169.254.169.254/latest/")})
        assert not decision.allowed

    def test_one_holding_itself_is_refused(self) -> None:
        root = types.SimpleNamespace(children=[])
        root.children.append(types.SimpleNamespace(parent=root))
        assert SSRF.check({"u": root}).verdict is SSRFEgressVerdict.DENY_UNINSPECTABLE

    def test_an_empty_one_passes(self) -> None:
        assert SSRF.check({"u": types.SimpleNamespace()}).allowed


class TestTheSSRFGuardLeavesOtherObjectsAsBefore:
    """Any other object is a host's, unread as in 1.3.9: a class, a module, a function and
    an ``Enum`` member are not data a call sends, and neither is a logger, a connection or
    a client a host hands the tool, wherever it points."""

    @pytest.mark.parametrize(
        "value",
        [
            _Plain(METADATA),
            _Slotted(METADATA),
            _Private(METADATA),
            [types.SimpleNamespace(inner=_Plain(METADATA))],
            _tree(),
            _FakeDict(),
            _Namespace(url=METADATA),
            _SlottedNamespace(METADATA),
            _FakeNamespace(),
            _Repository("http://10.0.0.5:8080/api"),
            _Repository("http://127.0.0.1:9000"),
            logging.getLogger("tests.readings_1_3_10"),
            logging.getLogger(),
            threading.Event(),
            io.StringIO(METADATA),
            argparse.Namespace(out=METADATA),
        ],
        ids=[
            "attribute",
            "slot",
            "private slot",
            "inside a namespace",
            "parent link",
            "a dict not its own",
            "namespace subclass",
            "namespace subclass slot",
            "namespace subclass dict property",
            "internal client",
            "loopback client",
            "named logger",
            "root logger",
            "event",
            "text stream",
            "argparse namespace",
        ],
    )
    def test_a_host_object_is_not_read(self, value: Any) -> None:
        assert SSRF.check({"url": URL, "dep": value}).allowed

    def test_a_connection_and_an_http_client(self) -> None:
        import httpx  # [dev]

        with (
            contextlib.closing(sqlite3.connect(":memory:")) as connection,
            httpx.Client(base_url="http://127.0.0.1:9000") as local,
            httpx.Client(base_url="https://api.example.com") as remote,
        ):
            for value in (connection, local, remote):
                assert SSRF.check({"url": URL, "dep": value}).allowed

    @pytest.mark.parametrize(
        "value",
        [
            types.SimpleNamespace(url="https://example.com/x"),
            _WithAClassURL,
            _MODULE,
            len,
            _function,
            _Targets.METADATA,
            1.5,
            None,
        ],
        ids=["public", "class", "module", "builtin", "function", "enum", "float", "none"],
    )
    def test_what_holds_no_target_passes(self, value: Any) -> None:
        assert SSRF.check({"u": value}).allowed
