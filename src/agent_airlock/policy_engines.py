"""Cedar, Rego (OPA) and CEL policies over facts Airlock has checked (0.17.0).

An organisation that already writes authorization in Cedar, Rego or CEL can decide tool calls
with it. What makes this more than a pass-through is what the policy is handed: not the
model's raw argument strings, which a policy would have to parse (and could parse
differently from the tool), but **checked facts**, normalised by Airlock first:

- ``paths``: every path value (in an argument with ``x-airlock-role: path``, or under a name
  like one, nested values, lists and ``os.PathLike`` objects included; since 1.3.10 also
  each string step 3 reads as a path nested anywhere in an argument it reads as a path's,
  ``{"files": [{"name": "lnk/creds"}]}``, and, under any key, each value that names a place
  whatever the key: a ``file:`` URI, an ``os.PathLike``, and an absolute, home-relative or
  traversing shape in any text a host reads it as, read with the http(s) and ws(s) URLs in
  it left out) expanded and resolved (``~``, ``..`` and symlinks), so
  ``/srv/data/../../etc/passwd`` arrives as ``/etc/passwd``. Under a ``path`` role the fact
  reads the argument as step 3 does (1.3.10): its value and each item reached through lists
  whatever their shape, and a mapping key and an object's property by the nested rule as
  under a path-named key, so ``{"doc": {"path": "/srv/a.txt", "mode": "r"}}`` gives one
  fact. Bytes are no fact (an ``os.PathLike`` excepted), though step 3 reads them under a
  path name or role. A relative path resolves under the call's base directory, the directory
  a door's host opens it in (``_base_dir``, 1.3.10). The call is refused when the host named
  none (rule ``relative_path``): a value under a ``path`` role or a name step 3 reads as a
  path's (``core.PATH_PARAM_NAMES``), or of a shape that names a place under any key. A
  plain word (letters, digits, ``_`` and ``-``) is then no fact under a key none of whose
  words names a path: a word that is or ends with a path word does (``keyfile``,
  ``workdir``), bar ``profile``, ``direction``, ``xpath`` and their like, and a key that
  ``url`` or ``uri`` ends (``file_url``) names a URL unless an ``or`` offers a path beside
  it (``path_or_url``). A URL under a ``path`` role or a name step 3 reads as a path's is
  read as step 3 reads it, a relative path: a policy sees ``<base>/https:/x.io/a`` for
  ``{"path": "https://x.io/a"}``. Under any other key a string holding ``://`` is a fact
  when its first part names a directory or link where the tool opens it, or, for a scheme
  other than http(s) and ws(s), by an absolute or traversing shape outside its query and
  fragment (``zz://../../etc``); ``{"url": "https://example.com/a/../b"}`` and ``see
  https://x/a/../b`` are none. Under a base directory that is there but that this process
  cannot search or resolve (EACCES, EPERM, ELOOP, or ENAMETOOLONG for one too deep to look
  up) a relative fact is refused as unevaluable, as step 3 refuses it; one missing here
  (``airlock serve`` in a container that does not mount the host's directory) is read as
  written, its links unread: Airlock reads links only in a file system it can see. With no
  base directory set (``@Airlock`` in process) a relative path resolves against this
  process's working directory, and a string holding ``://`` whose first part this process
  cannot look up there is a URL. Since 1.3.10 each value is a fact in every form a tool may
  open it in: as written; trimmed of the whitespace and U+FEFF a host that trims it drops;
  the path a ``file:`` URI names (a relative one is refused: a tool may open it in more than
  one place), the URI's scheme being a fact too; and a ``~`` path both expanded and, under a
  base directory, as written there;
- ``hosts``: the lower-cased host of every http(s) URL anywhere in the arguments (URL
  objects too), read as every common parser reads it (``_url_host``), so a policy compares
  hosts, not URL strings. Since 1.3.8 a host clients read as another name than it is
  written is refused, not passed on: a percent-escape (``l%6fcalhost``), a fullwidth,
  ideographic or ignorable character (``ｌｏｃａｌｈｏｓｔ``, ``127.0.0.1。``), a non-ASCII
  (IDN) name, an IPv4 address in any form but dotted decimal (``2130706433``, ``127.1``,
  ``0x7f000001``), an IPv6 address in any form but Python's compressed one, or one that
  carries an IPv4 address (``::ffff:7f00:1``): a deny-list policy compared the written
  text and missed the host the client connects to, and folding it could widen an
  allow-list policy;
- ``schemes``: the scheme of every URL-shaped value (``file``, ``gopher``, ``https``), so a
  policy can refuse what is not web;
- ``tool``, ``agent_id``, ``session_id``, ``roles`` (argument name to role), and
  ``arguments`` (JSON-safe; anything else as its ``str``).

A value Airlock cannot normalise (a URL whose host parsers read differently, input nested
too deep) makes the facts unbuildable, and the call is refused: a rule such as
``paths.all(p, p.startsWith("/srv/"))`` is true of an empty list, so a fact dropped would
be a fact allowed.

:class:`ExternalPolicyGuard` runs one evaluator at step 2.78 and refuses unless it allows.
An evaluator that raises, returns something other than an allow, or cannot reach its
engine refuses the call: a policy that cannot decide never allows.

- :class:`CelEvaluator` (``[cel]`` extra, ``cel-python``): an expression over the facts'
  names, true to allow.
- :class:`CedarEvaluator` (``[cedar]`` extra, ``cedarpy``): principal ``Agent::"<agent_id>"``,
  action ``Action::"call"``, resource ``Tool::"<tool>"``, the facts as ``context``.
- :class:`OpaEvaluator` (no extra): POSTs ``{"input": facts}`` to an OPA server's
  ``/v1/data/<path>``; a result of ``true`` or ``{"allow": true}`` allows.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from ._arg_walk import ArgumentValue, iter_argument_values, path_text, url_text
from ._base_dir import (
    RELATIVE_PATH_HINT,
    NoBaseDirectory,
    UnreadableFileURI,
    current_base,
    file_uri_paths,
    file_uri_prose,
    names_a_local_entry,
    path_texts,
    remembering_entries,
    resolved_under_base,
)
from ._url_host import (
    UnreadableURL,
    host_spellings,
    http_host,
    scheme_of,
    unreadable_spellings,
    web_url_host,
    whatwg_ipv4,
    whatwg_trimmed,
)
from .guards import GuardCall, GuardResult

__all__ = [
    "CedarEvaluator",
    "CelEvaluator",
    "ExternalPolicyGuard",
    "OpaEvaluator",
    "PolicyEvaluator",
    "checked_facts",
]

_PATH_NAME = re.compile(r"(path|file|dir|folder|filename)", re.I)


def _plain(value: Any, depth: int = 0) -> Any:
    if depth > 32:
        return str(value)
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, Mapping):
        return {str(k): _plain(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [_plain(v, depth + 1) for v in value]
    return str(value)


#: The schemes whose hosts are facts: http(s), and (1.3.8) ``ws`` and ``wss``, whose hosts
#: a policy deciding on ``hosts`` never saw.
_HOST_SCHEMES = ("http", "https", "ws", "wss")


def _fact_host(url: str) -> str | None:
    """The host of ``url`` as a fact (see the module docstring), or None when ``url`` is
    not a URL of :data:`_HOST_SCHEMES`.

    Raises:
        UnreadableURL: The host cannot be read, or (1.3.8) clients read it as another name
            than it is written.
    """
    host = http_host(url, schemes=_HOST_SCHEMES)
    if host is None:
        return None
    if host.startswith("[") or ":" in host:
        address = host.strip("[]")
        try:
            parsed = ipaddress.IPv6Address(address)
        except ValueError as exc:
            raise UnreadableURL("an IPv6 host that is no address") from exc
        if str(parsed) != address or any(
            embedded is not None
            for embedded in (parsed.ipv4_mapped, parsed.sixtofour, parsed.teredo)
        ):
            raise UnreadableURL("an IPv6 address not written in its one form")
        return host
    spellings = host_spellings(host)
    if unreadable_spellings(spellings):
        raise UnreadableURL("a host no client can read")
    if spellings != {host}:
        raise UnreadableURL("a host clients read as another name than it is written")
    number = whatwg_ipv4(host)
    if number is not None and str(ipaddress.IPv4Address(number)) != host:
        raise UnreadableURL("an IPv4 address not written in dotted decimal")
    return host


def _path_facts(text: str) -> list[str]:
    """(1.3.10) Every place a tool may open the path ``text``, resolved: as written; as each
    text a host reads it as (``_base_dir.path_texts``: trimmed, prepared as a WHATWG URL
    parser prepares one); each path a ``file:`` URI among them names to Python's and a
    WHATWG reader (``_base_dir.file_uri_paths``), and the URI as written; a ``~`` path
    expanded and, when the call has a base directory, as written under it. A relative one
    is read under the call's base directory (``_base_dir.resolved_under_base``).

    Raises:
        UnreadableURL: A ``file:`` URI that names no single absolute path (a relative one,
            which a tool may open in more than one place, among them).
        NoBaseDirectory: A relative reading, and the call's host named no directory.
        UnsearchableBase: A relative reading under a base directory this process cannot
            search, so that its links cannot be read.
    """
    try:
        uris = file_uri_paths(text) or ()
    except UnreadableFileURI as exc:
        detail = "a relative file: URI, which a tool may open in more than one place"
        raise UnreadableURL(detail if exc.relative else str(exc)) from None
    facts = [os.path.realpath(uri) for uri in uris]
    for form in path_texts(text):
        if not form:
            continue
        expanded = os.path.expanduser(form)
        facts.append(os.path.realpath(resolved_under_base(expanded)))
        if expanded != form and current_base() is not None:
            # a tool that does not expand ~
            facts.append(os.path.realpath(resolved_under_base(form)))
    return facts


def _names_a_place(value: Any, role: str | None) -> bool:
    """(1.3.10) Whether step 3 reads ``value`` as a path under any key, by what the value
    is rather than the key it sits under: a ``file:`` URI (in any text a host reads it as,
    a URL object's included, one no reader can read too), an ``os.PathLike``, or a string
    whose shape is absolute, home-relative or traversing in some ``_base_dir.path_texts``
    form (``core._is_absolute_or_escaping``), ``://`` in it or not, as step 3 tests that
    shape before any other (a string holding ``://`` is then a fact only as
    :func:`_url_read_as_a_path` says). The shape is read with each http(s) and ws(s) URL
    in the text left out (:func:`_escaping_outside_web_urls`), unless the string's first
    part names an entry where the tool opens it: ``see https://x/a/../b`` names none. A
    relative value shaped like a path only by a separator or an extension (``owner/name``)
    is a fact only under a path role or a path-named key, as before, and so is text with
    whitespace right after ``file:``, which is prose here (``_base_dir.file_uri_prose``);
    ``free_text`` and ``command`` arguments name none."""
    if role in ("free_text", "command"):
        return False
    if path_text(value) is not None:
        return True
    text = str.__str__(value) if isinstance(value, str) else url_text(value)
    if not isinstance(text, str):
        return False
    if _is_file_url_text(text):
        # (1.3.10) whitespace right after ``file:`` under a key that names no path: prose
        return not (isinstance(value, str) and file_uri_prose(text))
    if not isinstance(value, str):
        return False
    if _escaping_outside_web_urls(text):
        return True
    # (1.3.10) a web URL's own ``..`` names a place only where its first part names an
    # entry where the tool opens it, which makes the whole string a path
    from .core import _is_absolute_or_escaping

    return _is_absolute_or_escaping(text) and _local_entry(text) is True


#: (1.3.10) An http(s) or ws(s) URL in text, up to the next whitespace.
_WEB_URL_TOKEN = re.compile(r"(?<![A-Za-z0-9+.\-])(?:https?|wss?)://\S*", re.IGNORECASE)


def _escaping_outside_web_urls(text: str) -> bool:
    """(1.3.10) Whether ``text`` is absolute, home-relative or traversing by its shape in
    some ``_base_dir.path_texts`` form, read with every http(s) and ws(s) URL in it left
    out: ``see https://x/a/../b for details`` is not, ``see ../../etc/passwd`` and
    ``zz://../../outside`` are."""
    from .core import _absolute_or_escaping_text

    return any(
        _absolute_or_escaping_text(_WEB_URL_TOKEN.sub(" ", form).strip())
        for form in path_texts(text)
    )


def _read_by_step_3(leaf: ArgumentValue, role: str | None) -> bool:
    """(1.3.10) Whether step 3 reads ``leaf`` as a path (``core._filesystem_path``)."""
    from .core import _filesystem_path

    return _filesystem_path(leaf, role) is not None


#: (1.3.10) Where a URL's query or fragment starts.
_QUERY_OR_FRAGMENT = re.compile(r"[?#]")


def _url_read_as_a_path(leaf: ArgumentValue, url: str, scheme: str, role: str | None) -> bool:
    """(1.3.10) Whether ``url``, a string holding ``://`` whose first part names no entry
    where the tool opens it, is a fact as step 3 reads it. Under a ``path`` role or a key
    step 3 reads as a path's (``core.PATH_PARAM_NAMES``, the key nearest the value; a
    list's items keep the list's name) it is read as step 3 reads it, a relative path: a
    policy sees ``<base>/https:/x.io/a`` for ``{"path": "https://x.io/a"}``, and
    ``{"path": "https://x.io/../../../etc"}`` resolves out of the base. Under any other key
    a web URL (``http(s)``, ``ws(s)``) is no place by its ``..``, and no URL is by its query
    or fragment: ``{"url": "https://example.com/a/../b"}`` and ``?next=../dashboard`` name
    none, while ``zz://../../outside`` does."""
    from .core import PATH_PARAM_NAMES

    if not _read_by_step_3(leaf, role):
        return False
    if role == "path" or leaf.key.lower() in PATH_PARAM_NAMES:
        return True
    if scheme in _HOST_SCHEMES:
        return False
    return _escaping_outside_web_urls(_QUERY_OR_FRAGMENT.split(url, maxsplit=1)[0])


def _unplaced_place(leaf: ArgumentValue, role: str | None) -> bool:
    """(1.3.11) Whether ``leaf`` is a string holding ``://`` that a door which cannot see
    where the tool opens it reads as a path (``core._unplaced_reading``): a fact, which
    ``_base_dir.under_base`` then refuses as relative (NoBaseDirectory)."""
    from .core import _unplaced_reading

    value = leaf.value
    return isinstance(value, str) and _unplaced_reading(leaf, role, str.__str__(value))


def _read_in_a_path(leaf: ArgumentValue, role: str | None) -> bool:
    """(1.3.10) Whether step 3 reads ``leaf``, a value nested in an argument step 3 reads
    as a path's (``core.PATH_PARAM_NAMES``) under whatever key, as a path:
    ``{"files": [{"name": "lnk/creds"}]}``. Elsewhere a value shaped like a path only by a
    separator or an extension is a fact only under a path role or a path-named key."""
    from .core import PATH_PARAM_NAMES

    if leaf.depth == 0 or leaf.argument.lower() not in PATH_PARAM_NAMES:
        return False
    return _read_by_step_3(leaf, role)


def _local_entry(url: str) -> bool | None:
    """(1.3.10) Whether ``url``, a string holding ``://``, names an entry where the tool
    opens it in any text a host reads it as (``_base_dir.path_texts``): True when one form
    does, None when the call's host named no directory to look in, else False."""
    found = {names_a_local_entry(form) for form in path_texts(url)}
    return True if True in found else (None if None in found else False)


def _local_path(leaf: ArgumentValue, value: Any, url: str, role: str | None) -> bool:
    """(1.3.10) Whether a string holding ``://`` in a path argument names a path: its first
    part names an entry where the tool opens it, in any text a host reads it as. Where the
    call's host named no directory to look in, it does under a ``path`` role or a key
    step 3 reads as a path's (``core.PATH_PARAM_NAMES``), and is refused as relative
    (NoBaseDirectory); under any other key it is a URL, as step 3 reads it. In process,
    where this process may not search its working directory, it is a URL whatever the key
    (step 3 reads it so where it reads by the shape)."""
    from .core import PATH_PARAM_NAMES

    if not isinstance(value, str):
        return False
    local = _local_entry(url)
    if local is not None:
        return local
    if current_base() is None:
        return False
    return role == "path" or leaf.key.lower() in PATH_PARAM_NAMES


#: (1.3.10) A word of a key names a path when it is, or ends with, one of these
#: (``keyfile``, ``workdir``, ``fpath``, ``pathname``).
_PATH_WORD = re.compile(
    r"(?:files?|dirs?|paths?|folders?|filenames?|director(?:y|ies)|pathnames?|dirnames?)\Z"
)
#: (1.3.10) Words that end like a path word and name none.
_NOT_PATH_WORDS = frozenset(
    {
        "profile",
        "profiles",
        "direction",
        "directions",
        "directive",
        "directives",
        "redirect",
        "redirects",
        "xpath",
        "jsonpath",
    }
)
#: (1.3.10) The words that make a key name a URL when they end it (``file_url``,
#: ``redirect_uri``, ``fileURL``).
_URL_WORDS = frozenset({"url", "urls", "uri", "uris"})
#: (1.3.10) A word in a key: split on ``_``, ``-`` and any other mark, and where the case
#: changes (``keyFile``, ``SSHDir``).
_KEY_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
#: (1.3.10) A plain word: letters, digits, ``_`` and ``-``, so no dot, ``~`` or separator.
_PLAIN_WORD = re.compile(r"[A-Za-z0-9_-]+")


def _key_names_a_path(key: str) -> bool:
    """(1.3.10) Whether a word of ``key`` names a path (:data:`_PATH_WORD`, bar
    :data:`_NOT_PATH_WORDS`) and the key does not name a URL: a URL word
    (:data:`_URL_WORDS`) ends it, and no ``or`` among its words offers a path as an
    alternative (``path_or_url``)."""
    words = [word.lower() for word in _KEY_WORD.findall(key)]
    if not any(_PATH_WORD.search(word) and word not in _NOT_PATH_WORDS for word in words):
        return False
    return not (words[-1] in _URL_WORDS and "or" not in words)


def _unread_without_a_base(leaf: ArgumentValue, role: str | None, text: str) -> bool:
    """(1.3.10) Whether ``text`` is no ``paths`` fact although the fact reads its key as a
    path's (``_PATH_NAME``): a door's host named no directory to read relative paths under,
    the argument has no ``path`` role, the key is no ``core.PATH_PARAM_NAMES`` name and
    none of its words names a path (:func:`_key_names_a_path`), and ``text`` is a plain
    word (:data:`_PLAIN_WORD`). ``{"direction": "north"}``, ``{"profile": "dev"}`` and
    ``{"file_url": "report"}`` are then no fact, where they were refused as relative;
    ``{"key_file": "id_rsa"}``, ``{"keyfile": "id_rsa"}``, ``{"workdir": "tmp"}`` and
    ``{"url_file": "list"}`` are still read, and refused."""
    from .core import PATH_PARAM_NAMES

    base = current_base()
    if base is None or base.path:
        return False
    if role == "path" or leaf.key.lower() in PATH_PARAM_NAMES:
        return False
    if _key_names_a_path(leaf.key):
        return False
    return _PLAIN_WORD.fullmatch(text) is not None


def _is_file_url_text(url: str) -> bool:
    """Whether ``url`` (a URL object's text) is a ``file:`` URI, readable or not."""
    try:
        return file_uri_paths(url) is not None
    except UnreadableFileURI:
        return True


def checked_facts(call: GuardCall) -> dict[str, Any]:
    """What a policy decides on: the call's tool, caller and arguments, with paths resolved
    and URL hosts parsed (see the module docstring).

    Raises:
        UnreadableURL: A URL whose host cannot be read the way a client would read it, or
            (1.3.10) a relative ``file:`` URI in a path argument.
        NoBaseDirectory: (1.3.10) A relative path, and the call's host named no directory
            to read it under (``_base_dir``).
        UnsearchableBase: (1.3.10) A relative path under a base directory this process
            cannot search, so that its links cannot be read.
        ArgumentNestingError: Input nested too deep, or holding itself.
    """
    with remembering_entries():  # (1.3.10) each first part looked up once
        return _checked_facts(call)


def _checked_facts(call: GuardCall) -> dict[str, Any]:
    arguments = {str(getattr(k, "key", k)): v for k, v in call.arguments.items()}
    roles = {str(k): str(v) for k, v in call.roles.items()}
    paths: list[str] = []
    hosts: list[str] = []
    schemes: list[str] = []
    for leaf in iter_argument_values(call.arguments):
        value = leaf.value
        role = roles.get(leaf.argument)
        if role == "path":
            # (1.3.10) as step 3 reads the role: the argument's value and its items whatever
            # their shape, a mapping key and an object's property by the nested rule
            whole = not leaf.is_key and not leaf.in_object
            is_path = whole or _read_by_step_3(leaf, role)
        else:
            is_path = role is None and _PATH_NAME.search(leaf.key) is not None
        is_path = (
            is_path
            or _names_a_place(value, role)
            or _read_in_a_path(leaf, role)
            or _unplaced_place(leaf, role)
        )
        url = url_text(value) if not isinstance(value, str) else str.__str__(value)
        if url is None and isinstance(value, bytes | bytearray):
            # (1.3.8) a URL in bytes (a memoryview is walked as its bytes) is a URL fact too:
            # EgressVolumeGuard read it, and hosts and schemes came back empty
            # (1.3.8) an undecodable byte is kept as a lone surrogate, which no host reads:
            # "replace" made `127.0.0.1\xff` the host `127.0.0.1\ufffd`
            url = bytes(value).decode("utf-8", "surrogateescape")
        if isinstance(url, str) and url:
            scheme = scheme_of(url) if "://" in url or url_text(value) is not None else None
            if scheme is not None:
                schemes.append(scheme)
                host = _fact_host(url)
                if host is not None:
                    hosts.append(host)
                # (1.3.10) in a path argument a file: URI names a path, a fact too, and so
                # does a string whose first part names an entry where the tool opens it
                # (:func:`_local_entry`), and one step 3 reads as a path, as
                # :func:`_url_read_as_a_path` says
                if not is_path or not (
                    scheme == "file"
                    or _local_path(leaf, value, url, role)
                    or _url_read_as_a_path(leaf, url, scheme, role)
                    or _unplaced_place(leaf, role)
                ):
                    continue
            # (1.3.8) a URL a WHATWG client reads that the reading above does not: one
            # after a leading control character or space (`\x01http://...`), or a web scheme
            # with no `//` (`http:169.254.169.254/`, `ws:127.0.0.1/`). Its scheme is a fact,
            # and an http(s) or ws(s) one's host too, or the URL is unreadable (http_host
            # raises for one with no `//`), so `hosts` is never silently empty. It is still read as a
            # path below, as it was.
            trimmed = whatwg_trimmed(url)
            if "://" in trimmed or web_url_host(url) is not None:
                scheme = scheme_of(trimmed)
                if scheme is not None:
                    schemes.append(scheme)
                    host = _fact_host(trimmed)
                    if host is not None:
                        hosts.append(host)
        path = value if isinstance(value, str) else path_text(value)
        if path is None and isinstance(url, str) and _is_file_url_text(url):
            path = url  # a file: URL object
        if not path:
            continue
        if is_path:
            if _unread_without_a_base(leaf, role, path) and not _names_a_place(value, role):
                continue
            paths.extend(_path_facts(path))
        elif role == "url":
            raise UnreadableURL(f"{leaf.path} is declared a URL but is not one Airlock can read")
    return {
        "tool": call.tool,
        "agent_id": call.agent_id,
        "session_id": call.session_id,
        "roles": roles,
        "arguments": _plain(arguments),
        "paths": sorted(set(paths)),
        "hosts": sorted(set(hosts)),
        "schemes": sorted(set(schemes)),
    }


class PolicyEvaluator(Protocol):
    """Decides on checked facts: ``(allowed, reason)``; raising refuses the call."""

    def decide(self, facts: Mapping[str, Any]) -> tuple[bool, str]: ...


@dataclass
class CelEvaluator:
    """A CEL expression over the facts' names (``tool``, ``paths``, ...); true allows."""

    expression: str
    _program: Any = field(init=False, repr=False)

    def __post_init__(self) -> None:
        try:
            import celpy
        except ImportError as exc:  # pragma: no cover - exercised without the extra
            raise ImportError("CelEvaluator needs the [cel] extra (cel-python)") from exc
        environment = celpy.Environment()
        self._program = environment.program(environment.compile(self.expression))

    def decide(self, facts: Mapping[str, Any]) -> tuple[bool, str]:
        from celpy.adapter import json_to_cel

        result = self._program.evaluate(json_to_cel(dict(facts)))
        if result is True or (type(result).__name__ == "BoolType" and bool(result)):
            return True, ""
        return False, "the CEL policy did not allow the call"


@dataclass
class CedarEvaluator:
    """Cedar policies; the call is ``Agent`` -> ``Action::"call"`` -> ``Tool`` with the
    facts as context. ``policies`` is policy text; ``policies_file`` reads it from a file."""

    policies: str = ""
    policies_file: str | None = None
    entities: Sequence[Mapping[str, Any]] = ()
    _text: str = field(init=False, repr=False, default="")

    def __post_init__(self) -> None:
        try:
            import cedarpy  # noqa: F401 - probes the [cedar] extra
        except ImportError as exc:  # pragma: no cover - exercised without the extra
            raise ImportError("CedarEvaluator needs the [cedar] extra (cedarpy)") from exc
        if bool(self.policies) == bool(self.policies_file):
            raise ValueError("CedarEvaluator takes policies or policies_file, exactly one")
        self._text = self.policies or Path(self.policies_file or "").read_text(encoding="utf-8")

    def decide(self, facts: Mapping[str, Any]) -> tuple[bool, str]:
        import cedarpy

        context = {k: v for k, v in _cedar_safe(dict(facts)).items() if v is not None}
        request = {
            "principal": f'Agent::"{_cedar_id(facts.get("agent_id") or "anonymous")}"',
            "action": 'Action::"call"',
            "resource": f'Tool::"{_cedar_id(facts["tool"])}"',
            "context": context,
        }
        result = cedarpy.is_authorized(request, self._text, [dict(e) for e in self.entities])
        errors = getattr(result.diagnostics, "errors", None)
        if errors:
            raise ValueError(f"the Cedar policy could not be evaluated: {errors}")
        if result.allowed:
            return True, ""
        return False, "the Cedar policy did not permit the call"


def _cedar_id(text: str) -> str:
    return str(text).replace("\\", "\\\\").replace('"', '\\"')


def _cedar_safe(value: Any) -> Any:
    """Cedar has no floats: a float becomes its string."""
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, Mapping):
        return {k: _cedar_safe(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_cedar_safe(v) for v in value]
    return value


@dataclass(frozen=True)
class OpaEvaluator:
    """An OPA server's decision: POST ``{"input": facts}`` to ``<url>/v1/data/<path>``."""

    url: str
    path: str
    timeout: float = 2.0
    token: str | None = None

    def __post_init__(self) -> None:
        if not self.url.startswith(("http://", "https://")) or not self.path.strip("/"):
            raise ValueError("OpaEvaluator needs an http(s) url and a data path")

    def decide(self, facts: Mapping[str, Any]) -> tuple[bool, str]:
        target = f"{self.url.rstrip('/')}/v1/data/{self.path.strip('/')}"
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        body = json.dumps({"input": dict(facts)}).encode("utf-8")
        request = urllib.request.Request(target, data=body, headers=headers, method="POST")  # noqa: S310 - http(s) checked in __post_init__
        with urllib.request.urlopen(request, timeout=self.timeout) as response:  # nosec B310 - http(s) checked
            document = json.loads(response.read())
        result = document.get("result") if isinstance(document, Mapping) else None
        if result is True:
            return True, ""
        if isinstance(result, Mapping) and result.get("allow") is True:
            return True, ""
        reason = result.get("reason") if isinstance(result, Mapping) else None
        return False, str(reason) if reason else "the OPA policy did not allow the call"


@dataclass
class ExternalPolicyGuard:
    """Runs a Cedar, Rego (OPA) or CEL policy on the call's checked facts (step 2.78)."""

    evaluator: PolicyEvaluator
    name: str = "external_policy"

    def check_call(self, call: GuardCall) -> GuardResult:
        try:
            allowed, reason = self.evaluator.decide(checked_facts(call))
        except NoBaseDirectory as exc:
            # (1.3.10) a relative path its host named no directory for: the model can retry
            # with an absolute one; refused under a shadow-mode policy too (unreadable input)
            return GuardResult.deny(
                "relative_path",
                "A path in this call is relative, and the call names no working directory "
                "to read it from, so it is refused.",
                detail=f"{self.name}: {exc}",
                fix_hints=(RELATIVE_PATH_HINT,),
                retryable=True,
            )
        except Exception as exc:  # noqa: BLE001 - a policy that cannot decide never allows
            return GuardResult.deny(
                "policy_unevaluable",
                "The organisation's policy could not decide this call, so it is refused.",
                detail=f"{self.name}: {type(exc).__name__}: {str(exc)[:200]}",
                retryable=False,
            )
        if allowed is True:
            return GuardResult.allow()
        return GuardResult.deny(
            "policy_denied",
            "The organisation's policy does not allow this call.",
            detail=f"{self.name}: {reason}",
            retryable=False,
        )
