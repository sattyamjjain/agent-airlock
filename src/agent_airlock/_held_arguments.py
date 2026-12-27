"""Whether a call's arguments changed while it waited between its last gate and its tool (1.3.14).

The gates read a call's live arguments: a dict, a list or an object the caller may still
hold. Where the call then waits (the decision log's write, a stream its caller has yet to
read), another task can change one, and the tool would run with values no gate read.
:class:`HeldArguments` keeps what the arguments held before the wait, and tells after it
whether they still do.

A reading that proves nothing refuses nothing. An argument the host or its framework fills
is left out, since the host may change its own state; so is the run wrapper, and so is a
framework's object no gate read and no approval was matched on. Where no gate read the values and no approval was matched on them, only
JSON is compared: calls of one batch may share an object their tools update. A value that
reads differently each time (a mapping that computes its items) and one that already
raised when first read are not compared. An object no gate reads counts as the same
whatever it holds.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ._arg_walk import (
    MAX_DEPTH,
    ArgumentNestingError,
    argument_walks,
    is_framework_object,
    path_text,
    url_text,
)
from .approvals import (
    _canonical,
    _dumps,
    _has_marker,
    _kept_places,
    _read_state,
    _state_nodes,
)
from .exceptions import AirlockError

#: The rule a call is refused under when its arguments changed while it waited. It halts no run.
ARGUMENTS_CHANGED = "arguments_changed"


class ArgumentsChangedError(AirlockError):
    """A tool whose body runs as its result is read would run with arguments that are not
    the ones its call was checked with.

    Attributes:
        function: The tool's name.
    """

    def __init__(self, function: str) -> None:
        self.function = function
        super().__init__(f"the arguments of '{function}' changed after they were checked")


def set_apart(value: Any, _made: dict[int, Any] | None = None, _depth: int = 0) -> Any:
    """``value`` with each plain dict, list and tuple in it copied, for a check that waits or
    runs in another thread. Every other object is shared, and so is what lies deeper than
    any gate reads."""
    made = {} if _made is None else _made
    kind = type(value)
    if id(value) in made:
        return made[id(value)]
    if _depth > 2 * MAX_DEPTH or kind not in (dict, list, tuple):
        return value
    if kind is tuple:
        return tuple([set_apart(item, made, _depth + 1) for item in value])
    copied: Any = kind()
    made[id(value)] = copied
    if kind is dict:
        for key, item in list(value.items()):
            copied[key] = set_apart(item, made, _depth + 1)
    else:
        copied.extend([set_apart(item, made, _depth + 1) for item in list(value)])
    return copied


#: What a value that raised when read stands as.
_UNREAD = object()


class HeldArguments:
    """What a call's arguments held when this was made.

    Args:
        arguments: The arguments by name. ``not_compared`` and ``model_written`` are read
            from a ``BoundArguments``.
        walked: Whether a gate that walks values reads the call. Then an object the
            approval digest marks by its type alone is read as those gates read it too.
        bound: Whether an approval or a grant was matched on the arguments. Then the
            attributes it binds to beside the digest are compared too.
    """

    def __init__(self, arguments: Mapping[str, Any], *, walked: bool, bound: bool = False) -> None:
        self._walked = walked
        self._bound = bound
        self._kept: dict[str, frozenset[str]] = {}
        self._before = self._read(arguments)

    def changed(self, arguments: Mapping[str, Any]) -> bool:
        """Whether ``arguments`` hold anything else than they did."""
        after = self._read(arguments)
        if _same(self._before, after):
            return False
        return _differs(self._before, after, self._read(arguments))

    def _read(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        host: frozenset[str] = getattr(arguments, "not_compared", frozenset())
        written: frozenset[str] = getattr(arguments, "model_written", frozenset())
        return {
            str(name): self._read_one(name, value)
            for name, value in arguments.items()
            if name not in host
            and (self._bound or name in written or not is_framework_object(value))
        }

    def _read_one(self, name: str, value: Any) -> Any:
        try:
            if not (self._walked or self._bound):
                return _json_part(value)
            node = _canonical(value, 0, frozenset())
            if self._bound:
                state = _read_state(name, value)
                kept = self._kept.setdefault(name, _kept_places(state))
                node = [node, _state_nodes(state, kept)]
            if not (self._walked and _has_marker(node)):
                return node
            walks = argument_walks({name: value})
            return [node, *(_leaf(leaf.value) for _, leaves in walks for leaf in leaves)]
        except (ValueError, ArgumentNestingError) as error:
            return type(error).__name__  # nested too deep, or inside itself
        except Exception:  # noqa: BLE001 - the host's object: nothing is known of it
            return _UNREAD


def _json_part(value: Any, within: frozenset[int] = frozenset()) -> Any:
    """``value`` as far as JSON gives it: dicts, lists, tuples and scalars. Every other
    object stands as its class.

    Raises:
        ValueError: It nests too deep, or inside itself.
    """
    if value is None or isinstance(value, str | int | float):
        return _canonical(value, 0, frozenset())
    if type(value) not in (dict, list, tuple):
        return {"object": type(value).__qualname__}
    if len(within) > MAX_DEPTH or id(value) in within:
        raise ValueError("the arguments nest too deep or contain themselves")
    within = within | {id(value)}
    if type(value) is dict:
        return {
            _dumps(_json_part(key, within)): _json_part(item, within) for key, item in value.items()
        }
    return [_json_part(item, within) for item in value]


def _leaf(value: Any) -> Any:
    """A walked value as a gate reads it: a URL or path object by its text."""
    text = url_text(value) or path_text(value)
    return text if text is not None else _canonical(value, 0, frozenset())


def _same(one: Any, other: Any) -> bool:
    """Whether two readings are alike, type by type (``1`` is not ``True``)."""
    if one is other:
        return True
    if type(one) is not type(other):
        return False
    if isinstance(one, dict):
        return one.keys() == other.keys() and all(_same(one[key], other[key]) for key in one)
    if isinstance(one, list):
        return len(one) == len(other) and all(map(_same, one, other))
    return bool(one == other)


def _differs(before: Any, after: Any, again: Any) -> bool:
    """Whether ``after`` holds a change from ``before`` that a second reading, ``again``,
    confirms: what changes with every reading is no change of the call's."""
    if before is _UNREAD or _same(before, after):
        return False
    if after is _UNREAD or again is _UNREAD:  # it was read before the wait
        return not _same(before, again)
    kinds = {type(before), type(after), type(again)}
    if kinds == {dict} and before.keys() == after.keys() == again.keys():
        return any(_differs(before[key], after[key], again[key]) for key in before)
    if kinds == {list} and len(before) == len(after) == len(again):
        return any(map(_differs, before, after, again))
    return bool(_shape(after) == _shape(again))


def _shape(node: Any) -> Any:
    """What a second reading must repeat: the names or the length of a container."""
    if isinstance(node, dict):
        return dict, frozenset(node)
    return (list, len(node)) if isinstance(node, list) else (type(node), node)
