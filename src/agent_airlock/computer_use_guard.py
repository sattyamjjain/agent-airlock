"""A call guard for computer-use actions: what an agent types, presses and clicks (0.17.0).

A computer-use agent acts through one tool per screen action. Its arguments carry the text it
types and the keys it presses into whatever window has focus, so an injected instruction can
reach a terminal or a browser's address bar through them. :class:`ComputerUseGuard` checks
each action before the host performs it (step 2.78, ``SecurityPolicy.guards``):

- **Shapes it reads.** Anthropic's ``computer`` tool (``{"action": "type", "text": ...}``),
  the newer computer toolset where each action is its own tool (the tool's name is the
  action), and OpenAI's computer-use action object (``{"type": "keypress", "keys": [...]}``).
- **Unknown actions are refused**, as is any action in ``denied_actions``.
- **Typed text** is refused when it carries a live-looking secret (the argument secret
  guard's detectors) or a dangerous shell shape (download and run, decode and run, a
  reverse shell, persistence, destroying data), the patterns ``airlock scan-skills`` uses.
- **Key combinations** in ``denied_keys`` are refused (by default the shortcuts that open a
  run dialog or a terminal: ``super+r``, ``ctrl+alt+t``), modifiers in any order, in any
  step of a space-separated sequence (``"super+r Return"``), with extra keys held
  (``ctrl+shift+alt+t``), and under any common name (``Super_L``, ``cmd``, ``Control_R``).
- **Coordinates** outside ``region`` (``(x0, y0, x1, y1)``), when one is set, are refused,
  and so is a coordinate the guard cannot read (a string, a dict without numbers): with a
  region it cannot check, the action is refused rather than allowed.
- ``hold_key`` longer than ``max_hold_seconds`` is refused.

What it cannot see: what is on the screen, and anything across actions. Clicking "Delete"
is a click at a coordinate, and a command typed a few letters per ``type`` action passes
each check alone; a policy that must stop those needs a person (escalate the tool), a
narrower ``region``, or ``denied_actions={"type"}``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from ._risky_text import SCRIPT_FAIL
from ._text_fold import _visible
from .guards import GuardCall, GuardResult

__all__ = ["ANTHROPIC_ACTIONS", "OPENAI_ACTIONS", "ComputerUseGuard"]

#: Anthropic's computer-use actions (the ``computer`` tool's ``action`` and the toolset's
#: tool names), as documented in December 2026.
ANTHROPIC_ACTIONS = frozenset(
    {
        "screenshot",
        "zoom",
        "left_click",
        "right_click",
        "middle_click",
        "double_click",
        "triple_click",
        "left_click_drag",
        "mouse_move",
        "left_mouse_down",
        "left_mouse_up",
        "cursor_position",
        "scroll",
        "type",
        "key",
        "hold_key",
        "wait",
    }
)
#: OpenAI's computer-use action types.
OPENAI_ACTIONS = frozenset(
    {"click", "double_click", "drag", "keypress", "move", "screenshot", "scroll", "type", "wait"}
)
_DEFAULT_DENIED_KEYS = ("super+r", "ctrl+alt+t", "ctrl+alt+delete")
_MODIFIER_NAMES = {
    "control": "ctrl",
    "command": "super",
    "cmd": "super",
    "win": "super",
    "windows": "super",
    "meta": "super",
    "os": "super",
    "option": "alt",
    "opt": "alt",
    "return": "enter",
    "esc": "escape",
    "del": "delete",
}


def _key(name: str) -> str:
    key = name.strip().lower()
    for suffix in ("_l", "_r", "left", "right"):
        if key.endswith(suffix) and len(key) > len(suffix):
            key = key[: -len(suffix)].rstrip("_")
            break
    return _MODIFIER_NAMES.get(key, key)


def _combo(text: str) -> frozenset[str]:
    """One chord of ``+``-joined keys (``ctrl+alt+t``); a trailing ``++`` is the plus key."""
    if text == "+":
        return frozenset({"+"})
    parts = [k for k in text.split("+") if k.strip()]
    if text.endswith("++"):
        parts.append("+")
    return frozenset(_key(k) if k != "+" else k for k in parts)


def _combos(text: str) -> tuple[frozenset[str], ...]:
    """Every chord of a key sequence: xdotool's ``"super+r Return"`` is two."""
    return tuple(_combo(step) for step in text.split() if step)


class _Unreadable(ValueError):
    pass


def _number(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise _Unreadable("a coordinate that is not a number")
    return float(value)


def _point(value: Any) -> tuple[float, float]:
    if isinstance(value, Mapping) and {"x", "y"} <= set(value):
        return _number(value["x"]), _number(value["y"])
    if isinstance(value, Sequence) and not isinstance(value, str | bytes) and len(value) == 2:
        return _number(value[0]), _number(value[1])
    raise _Unreadable("a coordinate that is not an (x, y) pair")


@dataclass(frozen=True)
class _Action:
    name: str
    text: str | None
    keys: tuple[frozenset[str], ...]
    points: tuple[tuple[float, float], ...] | None
    hold_seconds: float | None


def _points(arguments: Mapping[str, Any]) -> tuple[tuple[float, float], ...] | None:
    """Every point the action touches; None when one is there but cannot be read."""
    found: list[tuple[float, float]] = []
    try:
        for key in ("coordinate", "start_coordinate"):
            if arguments.get(key) is not None:
                found.append(_point(arguments[key]))
        if arguments.get("x") is not None or arguments.get("y") is not None:
            found.append((_number(arguments.get("x")), _number(arguments.get("y"))))
        path = arguments.get("path")
        if path is not None:
            if not isinstance(path, Sequence) or isinstance(path, str | bytes):
                raise _Unreadable("a path that is not a list of points")
            found.extend(_point(point) for point in path)
        region = arguments.get("region")
        if region is not None:
            if not isinstance(region, Sequence) or isinstance(region, str) or len(region) != 4:
                raise _Unreadable("a region that is not (x0, y0, x1, y1)")
            found += [_point(region[:2]), _point(region[2:])]
    except _Unreadable:
        return None
    return tuple(found)


def _read(call: GuardCall) -> _Action:
    """The action in any of the three shapes; raises ValueError when there is none."""
    arguments: Mapping[str, Any] = call.arguments
    nested = arguments.get("action")
    if isinstance(nested, Mapping):  # an OpenAI action object passed whole
        arguments = nested
    if isinstance(arguments.get("action"), str):
        name = arguments["action"]
    elif isinstance(arguments.get("type"), str):
        name = arguments["type"]
    elif call.tool.rsplit(".", 1)[-1] in ANTHROPIC_ACTIONS:
        name = call.tool.rsplit(".", 1)[-1]
    else:
        raise ValueError("no action")
    text = arguments.get("text")
    keys: list[frozenset[str]] = []
    if name in ("key", "hold_key") and isinstance(text, str):
        keys.extend(_combos(text))
    listed = arguments.get("keys")
    if isinstance(listed, str):
        keys.extend(_combos(listed))
    elif isinstance(listed, Sequence):
        keys.append(frozenset(_key(str(k)) for k in listed))
    duration = arguments.get("duration")
    hold = float(duration) if name == "hold_key" and isinstance(duration, int | float) else None
    typed = text if name == "type" and isinstance(text, str) else None
    return _Action(name, typed, tuple(keys), _points(arguments), hold)


@dataclass(frozen=True)
class ComputerUseGuard:
    """Checks one computer-use action (see the module docstring).

    Attributes:
        denied_actions: Actions refused outright (``"type"`` keeps an agent from typing).
        denied_keys: Key combinations refused, ``+``-joined, modifiers in any order.
        region: ``(x0, y0, x1, y1)`` every coordinate must fall inside; None for anywhere.
        max_hold_seconds: The longest ``hold_key`` allowed.
        check_secrets: Refuse typed text that carries a live-looking secret.
        check_shell: Refuse typed text with a dangerous shell shape.
    """

    denied_actions: frozenset[str] = frozenset()
    denied_keys: tuple[str, ...] = _DEFAULT_DENIED_KEYS
    region: tuple[float, float, float, float] | None = None
    max_hold_seconds: float = 10.0
    check_secrets: bool = True
    check_shell: bool = True
    _denied_combos: frozenset[frozenset[str]] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "denied_actions", frozenset(self.denied_actions))
        object.__setattr__(self, "_denied_combos", frozenset(_combo(k) for k in self.denied_keys))
        if self.region is not None:
            x0, y0, x1, y1 = self.region
            if x0 > x1 or y0 > y1:
                raise ValueError("region must be (x0, y0, x1, y1) with x0 <= x1 and y0 <= y1")

    def check_call(self, call: GuardCall) -> GuardResult:
        try:
            action = _read(call)
        except (ValueError, TypeError):
            return GuardResult.deny(
                "computer_action_unknown",
                "This computer-use call names no action Airlock can read.",
                fix_hints=("Send one of the computer-use actions (type, key, left_click, ...).",),
            )
        if action.name not in ANTHROPIC_ACTIONS | OPENAI_ACTIONS:
            return GuardResult.deny(
                "computer_action_unknown",
                f"'{action.name}' is not a computer-use action Airlock knows, so it is refused.",
            )
        if action.name in self.denied_actions:
            return GuardResult.deny(
                "computer_action_denied", f"The '{action.name}' action is not allowed."
            )
        return (
            self._keys(action) or self._points(action) or self._typed(action) or GuardResult.allow()
        )

    def _keys(self, action: _Action) -> GuardResult | None:
        for combo in action.keys:
            if any(denied <= combo for denied in self._denied_combos):
                return GuardResult.deny(
                    "computer_key_denied",
                    "That key combination opens a run dialog or a terminal; it is not allowed.",
                    detail=f"keys={sorted(combo)}",
                )
        if action.hold_seconds is not None and action.hold_seconds > self.max_hold_seconds:
            return GuardResult.deny(
                "computer_hold_too_long",
                f"Hold a key for at most {self.max_hold_seconds:g} seconds.",
            )
        return None

    def _points(self, action: _Action) -> GuardResult | None:
        if self.region is None:
            return None
        if action.points is None:
            return GuardResult.deny(
                "computer_point_unreadable",
                "Airlock could not read where this action points, so it is refused.",
                fix_hints=("Send coordinates as [x, y] numbers.",),
            )
        x0, y0, x1, y1 = self.region
        for x, y in action.points:
            if not (x0 <= x <= x1 and y0 <= y <= y1):
                return GuardResult.deny(
                    "computer_outside_region",
                    "That point is outside the screen region this agent may act in.",
                    detail=f"point=({x:g}, {y:g}) region={self.region}",
                )
        return None

    def _typed(self, action: _Action) -> GuardResult | None:
        if action.text is None:
            return None
        visible = _visible(action.text)
        if self.check_shell and any(p.search(visible) for _, p in SCRIPT_FAIL):
            return GuardResult.deny(
                "computer_shell_typed",
                "That text is a dangerous shell command; Airlock does not let an agent type it.",
            )
        if self.check_secrets and _has_secret(action.text):
            return GuardResult.deny(
                "computer_secret_typed",
                "That text carries what looks like a credential; Airlock does not let an agent "
                "type it into the screen.",
            )
        return None


def _has_secret(text: str, types: Iterable[Any] | None = None) -> bool:
    from .argument_secret_guard import DEFAULT_ARGUMENT_SECRET_TYPES
    from .sanitizer import detect_sensitive_data

    wanted = list(types) if types is not None else list(DEFAULT_ARGUMENT_SECRET_TYPES)
    return bool(detect_sensitive_data(text, types=wanted))
