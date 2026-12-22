"""What every host adapter shares: the parsed call, the answer, and the decision (0.14.0).

An adapter turns its host's pre-tool-use hook payload into a :class:`HookCall`, and a
:class:`~agent_airlock.doors.schema.Verdict` into the :class:`HookAnswer` its host reads
(exit status, stdout, stderr). :func:`decide_hook` runs the shared middle: the tool's
schema (the host snapshot, else a trust-on-first-use pin), the engine, which reads the
call's relative paths under the hook's ``cwd`` (its base directory, 1.3.10) while every
argument reaches it as the host sent it, and any failure turned into the host's own
refusal, since a hook that crashes is, on most hosts, a call that runs.
"""

from __future__ import annotations

import functools
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from importlib import resources
from typing import Any, ClassVar

from ..._arg_walk import ArgumentValue
from ..._base_dir import (
    UnreadableFileURI,
    file_uri_paths,
    names_a_local_entry,
    path_texts,
    reading_under,
    supposing_entries,
    usable_directory,
)
from ..._base_dir import trimmed as _trimmed
from ..._log import structlog
from ...core import _filesystem_path, _looks_like_path
from ...exceptions import AirlockError
from ...filesystem import PathValidationError, validate_path
from ...honeypot import should_soft_block
from ..contract import _own_parameter, schema_roles
from ..engine import DecisionEngine
from ..pins import PinStore
from ..schema import CheckRequest, Verdict
from ..wire import DoorInputError, read_json

__all__ = [
    "HOST_SNAPSHOT",
    "HookAnswer",
    "HookCall",
    "HookInputError",
    "HostAdapter",
    "decide_hook",
    "hook_verdict",
    "host_schemas",
    "model_text",
]

logger = structlog.get_logger("agent-airlock.doors.hosts._base")

#: The dated snapshot of the hosts' built-in tool inputs.
HOST_SNAPSHOT = "host_tool_schemas_2026_12_06.json"

_REASON_LIMIT = 4000


class HookInputError(AirlockError):
    """A hook payload this adapter will not read; the message says why."""


@dataclass(frozen=True)
class HookCall:
    """One tool call, as a host's hook described it.

    Attributes:
        tool: The tool's name as the policy sees it (an MCP tool as ``mcp__server__tool``
            where the host names the server separately).
        arguments: The tool's arguments, as the host will run them.
        session_id: The host's session, for the run's rate limits and history.
        tool_call_id: The host's id for this call.
        cwd: The directory relative paths are read from.
        derived: Arguments the adapter added for the check only (never sent back).
        cwd_assumed: (1.3.11) The door chose ``cwd`` itself because the host names none
            (``airlock permission-prompt`` reads under its own directory), so where the
            tool opens a relative path is not known. Set by the door's code, never read
            from the payload. A string led by a scheme that is no known URL scheme is then
            refused wherever the path check would read it as a path, unless its first part
            names an entry under ``cwd`` (``door_unknown_scheme``).
    """

    tool: str
    arguments: dict[str, Any]
    session_id: str | None = None
    tool_call_id: str | None = None
    cwd: str | None = None
    derived: dict[str, Any] = field(default_factory=dict)
    cwd_assumed: bool = False


@dataclass(frozen=True)
class HookAnswer:
    """What the hook process returns to its host."""

    exit_code: int
    stdout: str = ""
    stderr: str = ""

    def as_dict(self) -> dict[str, Any]:
        """The answer as ``POST /v1/hooks/<host>`` returns it."""
        return {"exit_code": self.exit_code, "stdout": self.stdout, "stderr": self.stderr}


def model_text(verdict: Verdict) -> str:
    """The refusal as the model reads it: the reason and the hints, never the rule id."""
    text = verdict.reason or "AIRLOCK_BLOCK: the call was refused"
    hints = [hint.strip() for hint in verdict.fix_hints if hint.strip()]
    if hints:
        sentences = [hint if hint[-1] in ".!?" else hint + "." for hint in hints]
        text += "\nTo proceed: " + " ".join(sentences)
    return text[:_REASON_LIMIT]


class HostAdapter:
    """A host's hook contract. Subclasses set :attr:`name`, :attr:`snapshot` and
    :attr:`supports_ask`, and implement :meth:`parse`, :meth:`allow` and :meth:`deny`."""

    name: ClassVar[str] = ""
    #: The snapshot table its built-in tools are read from (None: pins only).
    snapshot: ClassVar[str | None] = None
    #: Whether the host can ask the person (and apply changed arguments while asking).
    supports_ask: ClassVar[bool] = False

    def parse(self, payload: Any) -> HookCall:
        """The call a hook payload describes.

        Raises:
            HookInputError: The payload is not this host's pre-tool-use event.
        """
        raise NotImplementedError

    def allow(self, verdict: Verdict, call: HookCall) -> HookAnswer:  # noqa: ARG002 - the host interface; a subclass may read them
        """The answer that lets the call go on to the host's own permission checks."""
        return HookAnswer(0)

    def deny(self, text: str) -> HookAnswer:
        """The answer that refuses the call, with ``text`` for the model."""
        raise NotImplementedError

    def ask(self, verdict: Verdict, call: HookCall) -> HookAnswer:
        """The answer that asks the person (only where :attr:`supports_ask`)."""
        raise NotImplementedError

    def render(self, verdict: Verdict, call: HookCall) -> HookAnswer:
        """A verdict as this host's answer: what the host cannot do is a refusal."""
        if verdict.decision == "deny":
            return self.deny(model_text(verdict))
        changed = verdict.updated_arguments is not None
        if self.supports_ask and (verdict.decision == "ask" or changed):
            return self.ask(verdict, call)
        if verdict.decision == "ask":
            return self.deny(
                f"AIRLOCK_BLOCK: '{call.tool}' needs a person's approval, which a {self.name} "
                "hook cannot ask for, so the call is refused.\nTo proceed: ask the user to "
                "run it, or the operator can allow it in the policy."
            )
        if changed:
            return self.deny(
                "AIRLOCK_BLOCK: this call may run only with changed arguments (a secret "
                f"masked or a path resolved), which a {self.name} hook cannot apply, so it "
                "is refused.\nTo proceed: send the call without the secret, or with the "
                "absolute path."
            )
        return self.allow(verdict, call)


def object_argument(value: Any, what: str) -> dict[str, Any]:
    """A tool input given as an object or as a JSON-encoded object; None reads as no
    arguments. The 0.14.0 hosts read their input this way: none of their documentation says
    the key is always sent, so a payload without it stays a call with no arguments there.
    A host whose payload must carry its arguments uses :func:`required_object_argument`."""
    if isinstance(value, str):
        try:
            value = read_json(value)
        except DoorInputError as exc:
            raise HookInputError(f"{what} is a string that does not read as JSON: {exc}") from exc
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise HookInputError(f"{what} is not an object")
    return value


def required_object_argument(payload: Mapping[str, Any], key: str) -> dict[str, Any]:
    """The tool input under ``key``, which must be there and be an object (or a JSON-encoded
    one) (0.18.0).

    Read as no arguments, a payload that carried its arguments under another key
    (``toolInput`` for ``tool_input``) was checked as a call with none and allowed, while the
    host ran the arguments it held. No 0.18.0 host's documentation says it sends the key
    null or leaves it out, so both are refused.

    Raises:
        HookInputError: ``key`` is missing, null, or not an object.
    """
    if key not in payload:
        raise HookInputError(f"{key} is missing, so the call's arguments cannot be read")
    value = payload[key]
    if isinstance(value, str):
        try:
            value = read_json(value)
        except DoorInputError as exc:
            raise HookInputError(f"{key} is a string that does not read as JSON: {exc}") from exc
    if value is None:
        raise HookInputError(f"{key} is null, so the call's arguments cannot be read")
    if not isinstance(value, dict):
        raise HookInputError(f"{key} is not an object")
    return value


def text_field(payload: Mapping[str, Any], *names: str) -> str | None:
    """The first of ``names`` present in ``payload``, which must then be text."""
    for name in names:
        if name in payload and payload[name] is not None:
            value = payload[name]
            if not isinstance(value, str):
                raise HookInputError(f"{name} is not a string")
            return value
    return None


@functools.cache
def host_schemas() -> dict[str, dict[str, Any]]:
    """The snapshot's tool schemas, by host table and tool name."""
    text = resources.files("agent_airlock.data").joinpath(HOST_SNAPSHOT).read_text("utf-8")
    hosts = json.loads(text)["hosts"]
    return {str(host): dict(tools) for host, tools in hosts.items()}


def _relative(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value) and not os.path.isabs(value) and not value.startswith("~")
    if isinstance(value, list):
        return any(_relative(item) for item in value)
    return False


def _relative_path_argument(key: str, value: Any, role: Any) -> bool:
    """Whether a top-level argument holds a relative path: one the schema calls a path, or,
    with no role at all, one shaped like a path (as step 3 reads it), alone or in a list.
    ``free_text``, ``command``, ``url``, ``secret_ok`` and ``path_segment`` arguments are not
    paths. With no absolute ``cwd`` to read it under, such a call is refused before the
    engine (``door_relative_path``), as in 1.3.8."""
    if role == "path":
        return _relative(value)
    if role is not None:
        return False
    if isinstance(value, list):
        return any(_relative(item) and _looks_like_path(key, item) for item in value)
    return _relative(value) and _looks_like_path(key, value)


# (1.3.9) The walker stops here: the value gates refuse input nested deeper than 32.
_MAX_ANCHOR_DEPTH = 33

#: (1.3.11) A first part shaped like a URL scheme and its colon (RFC 3986 ``scheme ":"``).
_SCHEME_FIRST_PART = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:")

#: (1.3.11) URL schemes a door that chose its directory itself (``HookCall.cwd_assumed``)
#: reads a ``<scheme>://`` value under as 1.3.10 did. Read only to keep such a value from
#: the ``door_unknown_scheme`` refusal, never to decide that a value is a path or a URL:
#: that is still ``_base_dir.names_a_local_entry``'s. Compared case-folded.
_KNOWN_URL_SCHEMES = frozenset(
    {
        # the web and file transfer
        "http", "https", "ws", "wss", "ftp", "ftps", "sftp", "tftp", "file", "gopher",
        "gophers", "dav", "davs", "webdav", "webdavs",
        # remote shells and version control
        "ssh", "scp", "rsync", "telnet", "git", "git+ssh", "git+https", "git+http",
        "git+file", "ssh+git", "svn", "svn+ssh", "hg",
        # mail, news, chat and directories
        "smtp", "smtps", "imap", "imaps", "pop", "pop3", "pop3s", "nntp", "irc", "ircs",
        "ldap", "ldaps",
        # streaming, messaging and transport
        "rtsp", "rtsps", "rtmp", "rtmps", "coap", "coaps", "mqtt", "mqtts", "amqp", "amqps",
        "stomp", "stomps", "nats", "kafka", "grpc", "grpcs", "tcp", "udp", "tls", "unix",
        "http+unix",
        # shares and object stores
        "smb", "cifs", "nfs", "afp", "hdfs", "webhdfs", "swebhdfs", "s3", "s3a", "s3n",
        "gs", "gcs", "az", "abfs", "abfss", "wasb", "wasbs", "adl", "oss", "cos", "obs",
        "dbfs",
        # databases
        "postgres", "postgresql", "mysql", "mariadb", "mssql", "sqlserver", "oracle",
        "sqlite", "mongodb", "mongodb+srv", "redis", "rediss", "memcached", "cassandra",
        "clickhouse", "cockroachdb", "couchdb", "couchbase", "couchbases", "neo4j",
        "neo4j+s", "neo4j+ssc", "bolt", "bolt+s", "snowflake", "elasticsearch",
        # containers and content addressing
        "docker", "oci", "ipfs", "ipns",
    }
)  # fmt: skip


def _unknown_scheme(form: str) -> bool:
    """(1.3.11) Whether ``form`` holds ``://`` after a first part (up to its first ``/``)
    shaped like a URL scheme and its colon that is no known URL scheme
    (:data:`_KNOWN_URL_SCHEMES`), while no first part of it names an entry under the call's
    base directory (``_base_dir.names_a_local_entry``): beside such an entry the 1.3.10
    reading applies."""
    if "://" not in form:
        return False
    first = form.split("/", 1)[0]
    if _SCHEME_FIRST_PART.fullmatch(first) is None:
        return False
    if first[:-1].lower() in _KNOWN_URL_SCHEMES:
        return False
    return names_a_local_entry(form) is not True


class _Unanchorable(Exception):
    """A path the check cannot read where the host opens it."""

    def __init__(self, rule_id: str) -> None:
        super().__init__(rule_id)
        self.rule_id = rule_id


def _path_reading(
    text: str, *, argument: str, key: str, depth: int, is_key: bool, role: Any, legacy: bool,
    in_object: bool = False,
) -> tuple[str, ...]:  # fmt: skip
    """The paths step 3 reads in one string of the call's arguments, if any.

    A ``path`` role makes the argument's string a path as written, and (1.3.10) each
    string item of it reached through arrays alone, as step 3 reads them, and the paths a
    ``file:`` URI form of it names; a key, and a string under an object's property
    (``in_object``), is read as step 3 reads it there, by the nested rule as under a
    path-named key. ``free_text`` and ``command`` make nothing one, and every other role is
    read as step 3 reads it (1.3.9; until then only None and ``path`` were). Elsewhere a
    ``file:`` URI is read as each path it names (``_base_dir.file_uri_paths``), and a string
    is a path when step 3 reads one there (``core._filesystem_path``) or, at a ``legacy``
    place (a top-level string or an item of a top-level list), when the door's own wider
    test says so, as it did before 1.3.9.

    Raises:
        UnreadableFileURI: A ``file:`` URI that names no single absolute path.
    """
    if role in ("free_text", "command"):
        return ()
    uris = file_uri_paths(text)
    if role == "path" and not is_key and not in_object:
        return (text, *(uris or ()))
    if uris is not None:
        return uris
    if legacy and (role == "path" or _looks_like_path(key, text)):
        return (text,)
    item = ArgumentValue(
        key=key, path=key, value=text, depth=depth, is_key=is_key, argument=argument,
        in_object=in_object,
    )  # fmt: skip
    return (text,) if _filesystem_path(item, role) is not None else ()


@dataclass
class _Anchoring:
    """(1.3.9) Every path among a call's arguments, read where the host opens it.

    The engine gets every argument as the host sent it and reads its relative paths under
    ``cwd`` itself (1.3.10, the call's base directory). The door reads, besides, each path
    a wider reading finds (``own_reads``): a relative one at any depth, a mapping key and an
    argument's own name, under every role step 3 reads, against ``cwd``, and the items of a
    top-level list by the door's own wider test; one led or ended by whitespace or U+FEFF
    also as a host that trims it opens it (:func:`_trimmed`); a ``file:`` URI as the path it
    names and as written; and a ``~`` path, which is also kept in ``homes`` to be read under
    ``cwd``. A relative ``file:`` URI is refused: the check cannot say which of its readings
    the tool opens. A path string step 3 itself reads as written under ``cwd``
    (``step3_roles``) is left to it (1.3.10). Where the door chose ``cwd`` itself
    (``assumed``, 1.3.11), a text led by a scheme that is no known URL scheme, whose first
    part names nothing under ``cwd``, is refused wherever it would be read as a path if
    that first part were there (``door_unknown_scheme``). The door's refusals
    (``refusals``, ``own_reads``, ``homes``) apply only to a call the engine admits
    (:func:`hook_verdict`).
    """

    cwd: str
    usable: bool
    homes: list[str] = field(default_factory=list)
    own_reads: list[str] = field(default_factory=list)
    refusals: list[str] = field(default_factory=list)
    #: (1.3.10) The engine's roles of the declared arguments whose path strings step 3
    #: reads under ``cwd`` as the door would, which the door then leaves to it; None: none.
    step3_roles: Mapping[str, str | None] | None = None
    #: (1.3.11) ``HookCall.cwd_assumed``: ``cwd`` is the door's own choice, not the host's.
    assumed: bool = False

    def text(
        self, text: str, *, argument: str, key: str, depth: int, is_key: bool, role: Any,
        legacy: bool, sent: str, in_object: bool = False,
    ) -> None:  # fmt: skip
        """Read one string, ``sent`` being what the engine reads in its place: the string
        as the host sent it (for a trimmed reading, the untrimmed one). ``in_object``
        (1.3.10): an object's property, or a value in one, sits between it and its argument.

        Raises:
            _Unanchorable: A string the door cannot read as a path (``file://[x``, which
                no URL parser reads, or a relative ``file:`` URI), or (1.3.11) one led by a
                scheme that is no known URL scheme where the door cannot place it.
        """
        for form in path_texts(text):
            # (1.3.10) each text a host reads it as, read as one of its own: trimmed, and
            # as a WHATWG URL parser prepares it (``\x01file:///etc/passwd``)
            if self.assumed and _unknown_scheme(form):
                there = self._read_if_there(
                    form, argument=argument, key=key, depth=depth, is_key=is_key, role=role,
                    legacy=legacy, in_object=in_object,
                )  # fmt: skip
                if there:
                    raise _Unanchorable("door_unknown_scheme")
            try:
                readings = _path_reading(
                    form, argument=argument, key=key, depth=depth, is_key=is_key, role=role,
                    legacy=legacy, in_object=in_object,
                )  # fmt: skip
            except UnreadableFileURI as exc:
                rule = "door_relative_uri" if exc.relative else "door_path_unreadable"
                raise _Unanchorable(rule) from None
            except ValueError:
                raise _Unanchorable("door_path_unreadable") from None
            for reading in readings:
                self._reading(reading, form, is_key=is_key, role=role, sent=sent,
                              argument=argument, key=key, depth=depth,
                              in_object=in_object)  # fmt: skip

    @staticmethod
    def _read_if_there(
        form: str, *, argument: str, key: str, depth: int, is_key: bool, role: Any,
        legacy: bool, in_object: bool,
    ) -> bool:  # fmt: skip
        """(1.3.11) Whether the door would read ``form`` as a path at this place if its first
        part named an entry where the tool opens it (``_base_dir.supposing_entries``): under
        a ``path`` role, a path-named key, at the top level, or nested with a file
        extension, as step 3 and the door's own readings read it."""
        with supposing_entries():
            try:
                readings = _path_reading(
                    form, argument=argument, key=key, depth=depth, is_key=is_key, role=role,
                    legacy=legacy, in_object=in_object,
                )  # fmt: skip
            except ValueError:  # a file: URI the reading below refuses
                return False
        return bool(readings)

    def _reading(
        self, reading: str, text: str, *, is_key: bool, role: Any, sent: str, argument: str,
        key: str, depth: int, in_object: bool = False,
    ) -> None:  # fmt: skip
        """Read one path ``reading`` found in ``text`` (see :meth:`text`)."""
        if not reading:
            return
        self._literal_too(reading, text, role, sent)
        if _trimmed(reading).startswith("~"):
            self.homes.append(reading)
            home = _trimmed(reading)
            if home != reading or sent != text or reading != text:
                # step 3 expands only the ``~`` path it gets, and reads it untrimmed
                self.own_reads.append(home)
            return
        form = self._absolute(reading, text)
        if form == sent or (sent == text and os.path.isabs(reading)):
            return  # step 3 reads this very path
        if (
            not is_key
            and reading == text == sent
            and self._step3_reads(text, argument, key, depth, in_object)
        ):
            return  # (1.3.10) and this very string, under the same base directory
        self.own_reads.append(form)

    def _step3_reads(
        self, text: str, argument: str, key: str, depth: int, in_object: bool = False
    ) -> bool:
        """(1.3.10) Whether step 3 reads ``text``, a value of the declared argument
        ``argument`` at ``depth`` under ``key``, as a path, as written: it then reads it
        under ``cwd``, the call's base directory, against the same policy, and refuses
        what reading it here would."""
        roles = self.step3_roles
        if roles is None or argument not in roles:
            return False
        item = ArgumentValue(
            key=key, path=key, value=text, depth=depth, is_key=False, argument=argument,
            in_object=in_object,
        )  # fmt: skip
        try:
            return _filesystem_path(item, roles[argument]) == text
        except ValueError:  # a URI it cannot read: the door reads, and refuses, it itself
            return False

    def name(self, key: str, role: Any) -> None:
        """Read a top-level argument name step 3 reads as a path (step 3 reads it from the
        directory the door runs in) where the host opens it."""
        self.text(
            key, argument=key, key=key, depth=0, is_key=True, role=role, legacy=False, sent=key
        )

    def _literal_too(self, reading: str, text: str, role: Any, sent: str) -> None:
        """A ``file:`` URI read as the path it names is also read as written, as a relative
        path under ``cwd`` (1.3.9): a tool that opens its argument as a path opens
        ``file:/x`` there, and 1.3.8 read it so. A ``url`` role declares a URL, so only the
        URI is read there. With no usable ``cwd`` the reading is refused, as any relative
        path is (``door_relative_path``)."""
        if reading == text or role == "url":
            return  # a reading other than the text itself is a path its file: URI names
        literal = self._absolute(text, text)
        if literal != sent:
            self.own_reads.append(literal)

    def _absolute(self, reading: str, text: str) -> str:
        """``reading`` made absolute against ``cwd``. One led or ended by whitespace is
        also kept in ``own_reads`` trimmed (a relative one only against a usable ``cwd``:
        with none, the reading as written is refused too).

        Raises:
            _Unanchorable: A relative ``file:`` URI, or a relative path with no usable
                ``cwd``.
        """
        trimmed = _trimmed(reading)
        if trimmed and trimmed != reading:
            if os.path.isabs(trimmed):
                self.own_reads.append(trimmed)
            elif self.usable:
                self.own_reads.append(os.path.join(self.cwd, trimmed))
        if os.path.isabs(reading):
            return reading
        if reading != text:
            raise _Unanchorable("door_relative_uri")
        if not self.usable:
            raise _Unanchorable("door_relative_path")
        return os.path.join(self.cwd, text)

    def value(
        self, value: Any, *, argument: str, key: str, depth: int, role: Any, legacy: bool,
        sent: Any, in_object: bool = False,
    ) -> None:  # fmt: skip
        """Read every string in ``value``; ``sent`` is what the engine reads in its place,
        which since 1.3.10 is ``value`` itself, as the host sent it. ``in_object``
        (1.3.10): ``value`` is an object's property, or sits in one."""
        if isinstance(value, str):
            self.text(
                value, argument=argument, key=key, depth=depth, is_key=False, role=role,
                legacy=legacy, sent=sent if isinstance(sent, str) else value,
                in_object=in_object,
            )  # fmt: skip
            return
        if depth >= _MAX_ANCHOR_DEPTH:
            return
        if isinstance(value, list):
            sents = sent if isinstance(sent, list) and len(sent) == len(value) else value
            for item, item_sent in zip(value, sents, strict=True):
                self.value(
                    item, argument=argument, key=key, depth=depth + 1, role=role,
                    legacy=depth == 0, sent=item_sent, in_object=in_object,
                )  # fmt: skip
            return
        if isinstance(value, dict):
            for name, item in value.items():
                if isinstance(name, str):
                    self.text(
                        name, argument=argument, key=key, depth=depth + 1, is_key=True,
                        role=role, legacy=False, sent=name, in_object=True,
                    )  # fmt: skip
                self.value(
                    item, argument=argument, key=name if isinstance(name, str) else key,
                    depth=depth + 1, role=role, legacy=False, sent=item, in_object=True,
                )  # fmt: skip


def _home_path_refusal(call: HookCall, problem: PathValidationError) -> Verdict:
    return Verdict(
        request_id=call.tool_call_id or "home-path",
        decision="deny",
        reason=f"AIRLOCK_BLOCK: '{call.tool}' was given a path that starts with ~, and read "
        "as written under the working directory it is refused "
        f"({problem.violation_type})",
        fix_hints=["Call the tool with an absolute path."],
        block_reason="path_violation",
        rule_id="door_home_path",
        policy_layer="contract",
        retryable=True,
        input_digest="-",
    )


def _checked_arguments(
    call: HookCall,
    schema: Mapping[str, Any],
    *,
    anchor: bool = True,
    step3_roles: Mapping[str, str | None] | None = None,
) -> tuple[dict[str, Any], _Anchoring] | str:
    """The arguments to check and the anchoring that read their paths (its ``~`` paths
    and the further paths the door checks itself); or the rule a refusal names.

    Derived arguments are added; every argument goes to the engine as the host sent it
    (1.3.10). The engine reads a relative path under ``cwd``, the call's base directory
    (:func:`hook_verdict`), so a gate that reads a value as text (a command line, a URL, an
    option, a payload) reads what the host runs. A top-level relative path with no
    absolute ``cwd`` to read it under is refused here (``door_relative_path``), as in
    1.3.8, since the check would read the wrong directory; what the door's own readings
    refuse (a relative ``file:`` URI, ``door_relative_uri``, among them) is kept in the
    anchoring for :func:`hook_verdict`. With ``anchor`` False (no filesystem policy, so no
    path is checked at step 3) the door reads no path itself. ``step3_roles`` (1.3.10,
    :func:`_step3_roles`) are the arguments whose path strings step 3 reads as the door
    would, which the door leaves to it."""
    arguments = {**call.arguments, **call.derived}
    # (1.3.10) usable as the engine's base directory is (``_base_dir.usable_directory``)
    usable = bool(usable_directory(call.cwd))
    anchoring = _Anchoring(
        cwd=call.cwd or "", usable=usable, step3_roles=step3_roles, assumed=call.cwd_assumed
    )
    if not anchor:
        return arguments, anchoring
    properties = schema.get("properties") or {}
    for key, value in arguments.items():
        sub = properties.get(key)
        role = sub.get("x-airlock-role") if isinstance(sub, Mapping) else None
        if key in call.derived:
            role = "path"  # an adapter derives an argument only to have it path-checked
        if not usable and _relative_path_argument(key, value, role):
            return "door_relative_path"
        try:
            if key not in call.derived and not _own_parameter(key):
                anchoring.name(key, role)
            anchoring.value(value, argument=key, key=key, depth=0, role=role, legacy=True,
                            sent=value)  # fmt: skip
        except _Unanchorable as exc:
            anchoring.refusals.append(exc.rule_id)  # refused if the engine admits the call
    return arguments, anchoring


def _step3_roles(
    engine: DecisionEngine, call: HookCall, schema: Mapping[str, Any]
) -> dict[str, str | None] | None:
    """(1.3.10) The engine's role of each argument the schema declares, when step 3 reads
    the call's relative paths as the door's own readings would: under the hook's ``cwd``
    (usable), enforcing every refusal (no soft-blocking honeypot). Derived arguments are
    left out. None when that cannot be said; the door then reads every path itself."""
    if not usable_directory(call.cwd) or should_soft_block(engine.config.honeypot_config):
        return None
    properties = schema.get("properties")
    if not isinstance(properties, Mapping):
        return None
    try:
        roles = schema_roles(call.tool, schema)
    except Exception:  # noqa: BLE001 - roles the engine cannot read: the door reads all
        return None
    return {
        str(name): roles.get(str(name))
        for name in properties
        if isinstance(name, str) and name not in call.derived
    }


def _relative_refusal(call: HookCall) -> Verdict:
    return Verdict(
        request_id=call.tool_call_id or "relative-path",
        decision="deny",
        reason=f"AIRLOCK_BLOCK: '{call.tool}' was given a relative path and the hook names no "
        "absolute working directory to read it from, so the call is refused",
        fix_hints=["Call the tool with an absolute path."],
        block_reason="path_violation",
        rule_id="door_relative_path",
        policy_layer="contract",
        retryable=True,
        input_digest="-",
    )


def _uri_refusal(call: HookCall) -> Verdict:
    return Verdict(
        request_id=call.tool_call_id or "relative-uri",
        decision="deny",
        reason=f"AIRLOCK_BLOCK: '{call.tool}' was given a relative file: URI, which a tool may "
        "open in more than one place, so the call is refused",
        fix_hints=["Call the tool with an absolute path."],
        block_reason="path_violation",
        rule_id="door_relative_uri",
        policy_layer="contract",
        retryable=True,
        input_digest="-",
    )


def _door_read_refusal(call: HookCall, problem: PathValidationError) -> Verdict:
    return Verdict(
        request_id=call.tool_call_id or "door-read",
        decision="deny",
        reason=f"AIRLOCK_BLOCK: '{call.tool}' was given a path that, read where the tool "
        f"opens it, is refused ({problem.violation_type})",
        fix_hints=["Call the tool with a plain absolute path."],
        block_reason="path_violation",
        rule_id="door_path_reading",
        policy_layer="contract",
        retryable=True,
        input_digest="-",
    )


def _unreadable_refusal(call: HookCall) -> Verdict:
    return Verdict(
        request_id=call.tool_call_id or "unreadable-path",
        decision="deny",
        reason=f"AIRLOCK_BLOCK: '{call.tool}' was given a file: URI that cannot be read as "
        "a path, so the call is refused",
        fix_hints=["Call the tool with a plain absolute path."],
        block_reason="path_violation",
        rule_id="door_path_unreadable",
        policy_layer="contract",
        retryable=True,
        input_digest="-",
    )


def _scheme_refusal(call: HookCall) -> Verdict:
    """(1.3.11) A text led by a scheme that is no known URL scheme, where the door chose its
    directory itself (``HookCall.cwd_assumed``). The reason names neither the value nor the
    scheme."""
    return Verdict(
        request_id=call.tool_call_id or "unknown-scheme",
        decision="deny",
        reason=f"AIRLOCK_BLOCK: '{call.tool}' was given a value led by a scheme that is no "
        "known URL scheme, which a tool opens as a relative path where a directory of that "
        "name sits beside it, and the request names no working directory to look in, so "
        "the call is refused",
        fix_hints=["Call the tool with an absolute path."],
        block_reason="path_violation",
        rule_id="door_unknown_scheme",
        policy_layer="contract",
        retryable=True,
        input_digest="-",
    )


_ANCHOR_REFUSALS = {
    "door_relative_path": _relative_refusal,
    "door_relative_uri": _uri_refusal,
    "door_path_unreadable": _unreadable_refusal,
    "door_unknown_scheme": _scheme_refusal,
}


def _door_refusal(text: str, rule_id: str) -> Verdict:
    return Verdict(
        request_id="door",
        decision="deny",
        reason=text,
        block_reason="policy_indeterminate",
        rule_id=rule_id,
        policy_layer="contract",
        retryable=False,
        input_digest="-",
    )


def _pin_refusal(call: HookCall, host: str) -> Verdict:
    return Verdict(
        request_id=call.tool_call_id or "unpinned",
        decision="deny",
        reason=f"AIRLOCK_BLOCK: '{call.tool}' was called with arguments its pinned shape does "
        "not have, so the call is refused until the operator approves the new shape",
        fix_hints=[
            "Call the tool with the arguments it took before.",
            f"Operator: airlock hook pins approve --host {host} '{call.tool}'",
        ],
        block_reason="ghost_arguments",
        rule_id="door_pin_mismatch",
        policy_layer="contract",
        retryable=True,
        input_digest="-",
    )


def _door_reading_refusal(
    engine: DecisionEngine, call: HookCall, anchoring: _Anchoring, clash: list[str]
) -> Verdict | None:
    """(1.3.9) What the door's own readings refuse in a call the engine admitted, or None.

    An argument the adapter derives for the check (Codex's ``files``, read from a patch)
    must never stand in for one the call carries under that name: the host runs the
    call's own. Then the readings :class:`_Anchoring` could not make, the paths it reads
    itself where the host opens them, and the ``~`` paths as written under ``cwd``."""
    if clash:
        return _door_refusal(
            f"AIRLOCK_BLOCK: '{call.tool}' carries an argument named {clash[0]!r}, which the "
            "door derives for the check from the call; it cannot check both, so the call is refused",
            "door_derived_argument",
        )
    if anchoring.refusals:
        return _ANCHOR_REFUSALS[anchoring.refusals[0]](call)
    policy = engine.config.filesystem_policy
    if policy is not None:
        # (1.3.10) a ``~`` path's literal form under ``cwd`` too, never where the door runs;
        # with no usable ``cwd`` a ``~`` path is refused below
        base = anchoring.cwd if anchoring.usable else None
        for form in dict.fromkeys(anchoring.own_reads):
            try:
                validate_path(form, policy, base=base)
            except PathValidationError as problem:
                return _door_read_refusal(call, problem)
    for home in anchoring.homes:
        if not anchoring.usable:
            return _relative_refusal(call)
        if policy is not None:
            # as written and as a host that trims it opens it
            for form in dict.fromkeys((home, _trimmed(home))):
                try:
                    validate_path(os.path.join(anchoring.cwd, form), policy)
                except PathValidationError as problem:
                    return _home_path_refusal(call, problem)
    return None


def hook_verdict(
    engine: DecisionEngine,
    adapter: HostAdapter,
    call: HookCall,
    principal: str | None = None,
) -> Verdict:
    """The verdict on one hook call: its schema (the host snapshot, else a pin), the
    engine, the door's own path readings, and derived arguments dropped from
    ``updated_arguments``.

    The engine gets every argument as the host sent it, with ``cwd`` as the call's base
    directory (1.3.10): each reader of a path argument reads a relative one under it, and
    refuses it when the hook names no absolute ``cwd``. A refusal the engine makes reaches
    its alerts, budgets, sequence history and decision log. The door's own readings
    (1.3.9) refuse only a call the engine admits.

    The whole decision reads the policy source once (``DecisionEngine._one_reading``,
    1.3.10): whether paths are anchored, the check and the door's own path readings use one
    load of a policy file.

    Raises:
        PinError: The pin store cannot be read or written.
    """
    with engine._one_reading():
        return _hook_verdict(engine, adapter, call, principal)


def _hook_verdict(
    engine: DecisionEngine, adapter: HostAdapter, call: HookCall, principal: str | None
) -> Verdict:
    clash = sorted(set(call.derived) & set(call.arguments))
    schema = host_schemas().get(adapter.snapshot or "", {}).get(call.tool)
    if schema is None:
        key = f"{adapter.name}:{call.tool}"
        schema, _ = PinStore(engine.state_dir).admit(key, call.arguments)
        if schema is None:
            refused = _pin_refusal(call, adapter.name)
            _refused(engine, adapter.name, call, refused, principal)
            logger.warning("door_hook_decided", host=adapter.name, tool=call.tool,
                           decision="deny", rule_id=refused.rule_id)  # fmt: skip
            return refused
    derived = set(call.derived)
    anchor = engine.checks_paths()
    step3 = _step3_roles(engine, call, schema) if anchor else None
    # (1.3.10) the door reads under the hook's cwd too: whether a string holding ``://``
    # names an entry there (``_base_dir.names_a_local_entry``) never reads its own directory
    with reading_under(call.cwd or ""):
        checked = _checked_arguments(call, schema, anchor=anchor, step3_roles=step3)
    if isinstance(checked, str):
        refused = _ANCHOR_REFUSALS[checked](call)
        _refused(engine, adapter.name, call, refused, principal)
        logger.warning("door_hook_decided", host=adapter.name, tool=call.tool,
                       decision="deny", rule_id=refused.rule_id)  # fmt: skip
        return refused
    arguments, anchoring = checked
    request = CheckRequest.model_validate(
        {
            "schema": "airlock.check/v1",
            "host": adapter.name,
            "request_id": call.tool_call_id,
            "tool": {"name": call.tool, "input_schema": schema},
            "arguments": arguments,
            "context": {
                "session_id": call.session_id,
                "tool_call_id": call.tool_call_id,
                "metadata": _hook_metadata(adapter.name, call),
            },
        }
    )
    # The host's name is not a fallback identity: under airlock serve the request chooses
    # it through the route. The in-process CLI gives the engine the host name it was run for.
    # The base directory is set around the call, not passed in, so an engine subclass that
    # overrides check() reads relative paths under it too, whatever it passes on.
    with reading_under(call.cwd or ""):
        verdict = engine.check(request, principal=principal or engine.agent_id)
    if verdict.decision != "deny":
        door = _door_reading_refusal(engine, call, anchoring, clash)
        if door is not None:
            if verdict.decision == "allow":
                engine.withdraw_admission(
                    call.tool_call_id,
                    principal=principal or engine.agent_id,
                    session_id=call.session_id,
                )
            _refused(engine, adapter.name, call, door, principal)
            logger.warning("door_hook_decided", host=adapter.name, tool=call.tool,
                           decision="deny", rule_id=door.rule_id)  # fmt: skip
            return door
    if verdict.updated_arguments is not None:
        kept = {k: v for k, v in verdict.updated_arguments.items() if k not in derived}
        verdict = verdict.model_copy(
            update={"updated_arguments": kept if kept != call.arguments else None}
        )
    logger.info(
        "door_hook_decided",
        host=adapter.name,
        tool=call.tool,
        decision=verdict.decision,
        rule_id=verdict.rule_id,
    )
    return verdict


#: The door's own refusals whose record says ``policy_indeterminate`` (as 1.3.9 wrote it)
#: but which decide the call: the run is halted with the block reason they stand for, so
#: the default ``halt_on`` (answers nobody could read) does not halt on them, while
#: ``irreversible_tools`` still does. A call carrying an argument the door derives cannot be
#: checked as sent, as one whose arguments its schema refuses.
_HALTS_AS = {"door_derived_argument": "validation_error"}


def _hook_metadata(door: str, call: HookCall) -> dict[str, Any]:
    """The metadata a hook door's call is decided with, and its own refusals halted under."""
    return {"door": door, "cwd": call.cwd}


def _refused(
    engine: DecisionEngine, door: str, call: HookCall, refused: Verdict, principal: str | None
) -> None:
    """Audit a refusal the door made itself and halt the call's run when the policy's
    ``RunGuard`` says so, as the engine does for its own (``halt_on_refusal``), asking the
    resolver with the metadata ``check()`` reads."""
    engine.audit_refusal(call.tool, refused, principal=principal)
    halts_as = _HALTS_AS.get(refused.rule_id or "", refused.block_reason)
    engine.halt_on_refusal(
        call.tool,
        halts_as,
        principal=principal,
        session_id=call.session_id,
        metadata=_hook_metadata(door, call),
    )


def decide_hook(
    engine: DecisionEngine,
    adapter: HostAdapter,
    payload: Any,
    principal: str | None = None,
    *,
    cwd: str | None = None,
) -> HookAnswer:
    """Decide one hook payload and answer in the host's shape. Never raises: anything
    that goes wrong is the host's refusal.

    ``cwd`` is the directory relative paths are read from when the payload names none (an
    MCP gateway sends no working directory; the operator knows the server's). A payload's
    own ``cwd`` wins, and a relative ``cwd`` is ignored, so such a path is still refused."""
    try:
        call = adapter.parse(payload)
    except HookInputError as exc:
        logger.error("door_hook_unreadable", host=adapter.name, error=str(exc))
        text = f"AIRLOCK_BLOCK: Airlock could not read this hook call ({exc})."
        engine.audit_refusal("<unreadable>", _door_refusal(text, "door_hook_unreadable"),
                             principal=principal)  # fmt: skip
        return adapter.deny(text)
    if call.cwd is None and cwd and os.path.isabs(cwd):
        call = replace(call, cwd=cwd)
    try:
        return adapter.render(hook_verdict(engine, adapter, call, principal), call)
    except Exception as exc:  # noqa: BLE001 - every failure must refuse
        logger.error(
            "door_hook_failed", host=adapter.name, error_type=type(exc).__name__, error=str(exc)
        )
        text = "AIRLOCK_BLOCK: Airlock could not check this call, so it is refused."
        _refused(engine, adapter.name, call, _door_refusal(text, "door_hook_failed"), principal)
        return adapter.deny(text)
