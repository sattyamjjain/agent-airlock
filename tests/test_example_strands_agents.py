"""Tests for ``examples/strands_agents_integration.py``."""

from __future__ import annotations

import asyncio
import importlib.util
import inspect
import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any, get_type_hints

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_EXAMPLE = _ROOT / "examples" / "strands_agents_integration.py"


def _make_fake_strands() -> dict[str, ModuleType]:
    """Build a minimal in-process ``strands`` package matching the hook contract."""
    strands_mod = ModuleType("strands")
    models_mod = ModuleType("strands.models")
    hooks_mod = ModuleType("strands.hooks")

    class Model:
        pass

    class BeforeInvocationEvent:
        def __init__(self, agent: Any) -> None:
            self.agent = agent

    class AfterInvocationEvent:
        def __init__(self, agent: Any, result: Any = None) -> None:
            self.agent = agent
            self.result = result

    class BeforeToolCallEvent:
        def __init__(self, agent: Any, tool_use: dict[str, Any], selected_tool: Any) -> None:
            self.agent = agent
            self.tool_use = tool_use
            self.selected_tool = selected_tool
            self.cancel_tool: str | bool | None = None

    class AfterToolCallEvent:
        def __init__(
            self,
            agent: Any,
            tool_use: dict[str, Any],
            selected_tool: Any,
            result: dict[str, Any],
            cancel_message: str | None = None,
        ) -> None:
            self.agent = agent
            self.tool_use = tool_use
            self.selected_tool = selected_tool
            self.result = result
            self.cancel_message = cancel_message

    class _Registry:
        def __init__(self) -> None:
            self.callbacks: dict[type, list[Callable[[Any], None]]] = {}

        def add_callback(self, event_type: type, cb: Callable[[Any], None]) -> None:
            self.callbacks.setdefault(event_type, []).append(cb)

        def emit(self, event: Any) -> Any:
            for cb in self.callbacks.get(type(event), []):
                cb(event)
            return event

    def tool(fn: Callable[..., Any]) -> Callable[..., Any]:
        sig = inspect.signature(fn)
        hints = get_type_hints(fn)
        properties: dict[str, dict[str, str]] = {}
        required: list[str] = []
        type_map = {str: "string", int: "integer", float: "number", bool: "boolean"}
        for name, param in sig.parameters.items():
            properties[name] = {"type": type_map.get(hints.get(name, str), "string")}
            if param.default is inspect.Parameter.empty:
                required.append(name)
        fn.tool_spec = {  # type: ignore[attr-defined]
            "name": fn.__name__,
            "description": fn.__doc__ or "",
            "inputSchema": {
                "json": {
                    "type": "object",
                    "properties": properties,
                    "required": required,
                }
            },
        }
        return fn

    class Agent:
        def __init__(
            self,
            *,
            model: Model,
            tools: list[Callable[..., Any]],
            hooks: list[Any],
            callback_handler: Any = None,
        ) -> None:
            self.model = model
            self.tools = {t.tool_spec["name"]: t for t in tools}  # type: ignore[attr-defined]
            self.callback_handler = callback_handler
            self.registry = _Registry()
            for provider in hooks:
                provider.register_hooks(self.registry)

        def __call__(self, prompt: str) -> SimpleNamespace:
            self.registry.emit(BeforeInvocationEvent(self))
            messages: list[dict[str, Any]] = [{"role": "user", "content": [{"text": prompt}]}]
            while True:
                events = asyncio.run(self._collect_turn(messages))
                tool_use_meta: dict[str, Any] | None = None
                raw_input = ""
                stop_reason = "end_turn"
                for ev in events:
                    if "contentBlockStart" in ev:
                        tool_use_meta = ev["contentBlockStart"]["start"]["toolUse"]
                    elif "contentBlockDelta" in ev:
                        delta = ev["contentBlockDelta"]["delta"]
                        if "toolUse" in delta:
                            raw_input += delta["toolUse"]["input"]
                    elif "messageStop" in ev:
                        stop_reason = ev["messageStop"]["stopReason"]
                if stop_reason != "tool_use" or tool_use_meta is None:
                    break
                tool_use = {
                    "toolUseId": tool_use_meta["toolUseId"],
                    "name": tool_use_meta["name"],
                    "input": json.loads(raw_input),
                }
                selected = self.tools.get(tool_use["name"])
                before = self.registry.emit(BeforeToolCallEvent(self, tool_use, selected))
                if before.cancel_tool:
                    result: dict[str, Any] = {
                        "toolUseId": tool_use["toolUseId"],
                        "status": "error",
                        "content": [{"text": str(before.cancel_tool)}],
                    }
                    after = self.registry.emit(
                        AfterToolCallEvent(
                            self,
                            tool_use,
                            selected,
                            result,
                            cancel_message=str(before.cancel_tool),
                        )
                    )
                else:
                    assert selected is not None
                    out = selected(**tool_use["input"])
                    result = {
                        "toolUseId": tool_use["toolUseId"],
                        "status": "success",
                        "content": [{"text": str(out)}],
                    }
                    after = self.registry.emit(AfterToolCallEvent(self, tool_use, selected, result))
                messages.append({"role": "user", "content": [{"toolResult": after.result}]})
            res = SimpleNamespace(stop_reason="end_turn")
            self.registry.emit(AfterInvocationEvent(self, res))
            return res

        async def _collect_turn(self, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return [ev async for ev in self.model.stream(messages)]  # type: ignore[attr-defined]

    strands_mod.Agent = Agent  # type: ignore[attr-defined]
    strands_mod.tool = tool  # type: ignore[attr-defined]
    strands_mod.models = models_mod  # type: ignore[attr-defined]
    strands_mod.hooks = hooks_mod  # type: ignore[attr-defined]
    models_mod.Model = Model  # type: ignore[attr-defined]
    hooks_mod.BeforeInvocationEvent = BeforeInvocationEvent  # type: ignore[attr-defined]
    hooks_mod.AfterInvocationEvent = AfterInvocationEvent  # type: ignore[attr-defined]
    hooks_mod.BeforeToolCallEvent = BeforeToolCallEvent  # type: ignore[attr-defined]
    hooks_mod.AfterToolCallEvent = AfterToolCallEvent  # type: ignore[attr-defined]
    return {
        "strands": strands_mod,
        "strands.models": models_mod,
        "strands.hooks": hooks_mod,
    }


def test_strands_example_exits_cleanly_when_strands_missing() -> None:
    code = (
        "import runpy, sys; "
        "sys.modules['strands'] = None; "
        f"runpy.run_path({str(_EXAMPLE)!r}, run_name='__main__')"
    )
    proc = subprocess.run(  # noqa: S603 - this interpreter running a fixed snippet
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        cwd=_ROOT,
        check=False,
    )
    assert proc.returncode == 1
    assert 'pip install "agent-airlock[strands]"' in proc.stdout
    assert "Traceback" not in proc.stderr


def test_strands_example_runs_allowed_and_prints_refusal(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for name, mod in _make_fake_strands().items():
        monkeypatch.setitem(sys.modules, name, mod)

    spec = importlib.util.spec_from_file_location("strands_agents_integration_test", _EXAMPLE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    rc = module.main()
    out = capsys.readouterr().out
    assert rc == 0
    assert "status: success" in out
    assert "bob@example.com" not in out
    assert "status: error" in out
    assert "AIRLOCK_BLOCK" in out
