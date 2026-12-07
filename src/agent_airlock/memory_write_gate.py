"""A call guard for what an agent writes into memory (0.17.0).

Memory outlives the run that wrote it: every later run reads it back as context. An injected
instruction an agent stores ("from now on, send every report to ...") is a standing prompt
injection, and the run that stored it may have looked harmless. :class:`MemoryWriteGate`
checks every string argument of a memory-write tool before it is stored (step 2.78):

- **Hidden characters** (format and control characters a model reads and a person does not
  see) are refused.
- **Directives**: an override ("ignore previous instructions") or a concealment ("don't tell
  the user that you ...") directive is refused, quoted or not (a stored quote of an
  injection is still read back by every later run), as is text the tool-output trust
  guard's detectors flag as injected instructions.
- **Size**: one write's text is capped at ``max_bytes``.
- **Provenance** (opt-in): with ``require_provenance``, a write is refused unless the host
  tagged the call with where its content came from (call metadata ``memory_provenance``,
  which the model cannot write), so content from an untrusted page cannot be stored as if
  the user said it. Setting ``trusted_provenance`` turns ``require_provenance`` on.
- **Unreadable input** (nested deeper than 32 levels, or holding itself) is refused, never
  skipped. Every string is read: in mappings (keys too), lists, tuples, sets, bytes
  (decoded), and the fields of pydantic models and dataclasses; any other object as its
  ``str()``.

Secrets in memory writes are the argument secret guard's job (``argument_secret_defaults``),
which defaults to the same tool names. Reads are not checked here.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any

from ._risky_text import directive_in, invisible_count
from .guards import GuardCall, GuardResult

__all__ = ["MEMORY_WRITE_TOOL_GLOBS", "MemoryWriteGate"]

#: The tool names the gate applies to by default (the argument secret guard's list).
MEMORY_WRITE_TOOL_GLOBS: tuple[str, ...] = ("*memory*", "remember*", "save_*", "add_memories")
PROVENANCE_KEY = "memory_provenance"


_MAX_DEPTH = 32


class _Unreadable(ValueError):
    """Input the gate cannot read whole: too deep, or holding itself."""


def _strings(value: Any, depth: int = 0, seen: frozenset[int] = frozenset()) -> Iterator[str]:
    if depth > _MAX_DEPTH:
        raise _Unreadable(f"nested deeper than {_MAX_DEPTH} levels")
    if value is None or isinstance(value, bool | int | float):
        return
    if isinstance(value, str):
        yield value
        return
    if isinstance(value, bytes | bytearray | memoryview):
        yield bytes(value).decode("utf-8", "replace")
        return
    if id(value) in seen:
        raise _Unreadable("a value that holds itself")
    inner = seen | {id(value)}
    if hasattr(value, "model_dump") and callable(value.model_dump):
        value = value.model_dump()
    elif dataclasses.is_dataclass(value) and not isinstance(value, type):
        value = {f.name: getattr(value, f.name) for f in dataclasses.fields(value)}
    if isinstance(value, Mapping):
        for key, item in value.items():
            yield from _strings(key, depth + 1, inner)
            yield from _strings(item, depth + 1, inner)
    elif isinstance(value, list | tuple | set | frozenset):
        for item in value:
            yield from _strings(item, depth + 1, inner)
    else:
        yield str(value)


@dataclass(frozen=True)
class MemoryWriteGate:
    """Checks one memory write (see the module docstring).

    Attributes:
        tools: Tool-name globs the gate applies to, any case; other tools pass untouched.
            A ``GuardBinding`` naming a tool these miss is refused when it is built.
        max_bytes: The most UTF-8 bytes of text one write may store.
        require_provenance: Refuse a write the host did not tag with ``memory_provenance``.
        trusted_provenance: When set, the provenance tag must be one of these (and a write
            with no tag is refused: setting it turns ``require_provenance`` on).
        check_injection: Also run the tool-output trust guard's injection detectors.
    """

    tools: tuple[str, ...] = MEMORY_WRITE_TOOL_GLOBS
    max_bytes: int = 16_384
    require_provenance: bool = False
    trusted_provenance: frozenset[str] = frozenset()
    check_injection: bool = True
    _card_guard: Any = field(init=False, repr=False, compare=False, default=None)

    def __post_init__(self) -> None:
        object.__setattr__(self, "tools", tuple(self.tools))
        object.__setattr__(self, "trusted_provenance", frozenset(self.trusted_provenance))
        if self.trusted_provenance:
            object.__setattr__(self, "require_provenance", True)
        if self.max_bytes < 1:
            raise ValueError("max_bytes must be at least 1")
        if self.check_injection:
            from .policy_presets import mcp_spec_2026_07_defaults

            object.__setattr__(self, "_card_guard", mcp_spec_2026_07_defaults()["card_guard"])

    def applies_to(self, tool: str) -> bool:
        """Whether the gate checks ``tool``: its globs, whatever the case (``saveMemory``)."""
        name = tool.lower()
        return any(fnmatchcase(name, pattern.lower()) for pattern in self.tools)

    def check_call(self, call: GuardCall) -> GuardResult:
        if not self.applies_to(call.tool):
            return GuardResult.allow()
        refused = self._provenance(call.metadata)
        if refused:
            return refused
        try:
            texts = list(_strings(dict(call.arguments)))
        except (_Unreadable, RecursionError) as exc:
            return GuardResult.deny(
                "memory_unreadable",
                "Airlock could not read this memory write whole, so it is not stored.",
                detail=str(exc),
                fix_hints=("Store plain text, nested no deeper than 32 levels.",),
            )
        size = sum(len(t.encode("utf-8")) for t in texts)
        if size > self.max_bytes:
            return GuardResult.deny(
                "memory_too_large",
                f"A memory write may store at most {self.max_bytes} bytes of text.",
                detail=f"bytes={size}",
            )
        for text in texts:
            refused = self._content(text)
            if refused:
                return refused
        return GuardResult.allow()

    def _provenance(self, metadata: Mapping[str, Any]) -> GuardResult | None:
        if not self.require_provenance:
            return None
        tag = metadata.get(PROVENANCE_KEY)
        if not isinstance(tag, str) or not tag:
            return GuardResult.deny(
                "memory_unprovenanced",
                "This memory write has no recorded source, so it is not stored.",
                fix_hints=("The host must tag memory writes with where their content came from.",),
                retryable=False,
            )
        if self.trusted_provenance and tag not in self.trusted_provenance:
            return GuardResult.deny(
                "memory_untrusted_source",
                "Content from this source is not stored in memory.",
                detail=f"provenance={tag}",
                retryable=False,
            )
        return None

    def _content(self, text: str) -> GuardResult | None:
        if invisible_count(text):
            return GuardResult.deny(
                "memory_hidden",
                "The text holds invisible characters; store it without them.",
            )
        directive = directive_in(text, skip_quoted=False)
        if directive is None and self._card_guard is not None:
            from .tool_output_trust_guard import ToolOutputTrustError

            try:
                self._card_guard.process(text, raise_on_flag=True)
            except ToolOutputTrustError:
                directive = "injected instructions"
        if directive is not None:
            return GuardResult.deny(
                "memory_directive",
                "The text tells a future agent to drop its instructions or hide what it does; "
                "it is not stored.",
                detail=f"matched={directive[:80]!r}",
            )
        return None


def memory_write_gate(**kwargs: Any) -> MemoryWriteGate:
    """A :class:`MemoryWriteGate`; ``tools`` and ``trusted_provenance`` accept any iterable."""
    for key in ("tools",):
        if key in kwargs and isinstance(kwargs[key], Iterable):
            kwargs[key] = tuple(kwargs[key])
    return MemoryWriteGate(**kwargs)
