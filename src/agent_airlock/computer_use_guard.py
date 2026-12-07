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
  run dialog or a terminal: ``super+r``, ``ctrl+alt+t``), modifiers in any order.
- **Coordinates** outside ``region`` (``(x0, y0, x1, y1)``), when one is set, are refused.
- ``hold_key`` longer than ``max_hold_seconds`` is refused.

What it cannot see: what is on the screen. Clicking "Delete" is a click at a coordinate;
a policy that must stop that needs a person (escalate the tool) or a narrower ``region``.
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
    "meta": "super",
    "option": "alt",
    "return": "enter",
}


def _combo(text: str) -> frozenset[str]:
    keys = [k.strip().lower() for k in text.replace(" ", "+").split("+") if k.strip()]
    return frozenset(_MODIFIER_NAMES.get(k, k) for k in keys)


@dataclass(frozen=True)
class _Action:
    name: str
    text: str | None
    keys: tuple[frozenset[str], ...]
    points: tuple[tuple[float, float], ...]
    hold_seconds: float | None


def _points(arguments: Mapping[str, Any]) -> tuple[tuple[float, float], ...]:
    found: list[tuple[float, float]] = []
    for key in ("coordinate", "start_coordinate"):
        value = arguments.get(key)
        if isinstance(value, Sequence) and not isinstance(value, str) and len(value) == 2:
            found.append((float(value[0]), float(value[1])))
    if isinstance(arguments.get("x"), int | float) and isinstance(arguments.get("y"), int | float):
        found.append((float(arguments["x"]), float(arguments["y"])))
    for point in arguments.get("path") or ():
        if isinstance(point, Mapping) and {"x", "y"} <= set(point):
            found.append((float(point["x"]), float(point["y"])))
    region = arguments.get("region")
    if isinstance(region, Sequence) and not isinstance(region, str) and len(region) == 4:
        found += [(float(region[0]), float(region[1])), (float(region[2]), float(region[3]))]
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
        keys.append(_combo(text))
    if isinstance(arguments.get("keys"), list):
        keys.append(frozenset(_combo("+".join(str(k) for k in arguments["keys"]))))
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
            if combo in self._denied_combos:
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
