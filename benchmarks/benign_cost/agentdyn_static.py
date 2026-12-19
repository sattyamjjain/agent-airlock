"""AgentDyn's user tasks and tool schemas, read from a checkout without running its code.

AgentDyn (SaFo-Lab/AgentDyn, MIT) is a fork of AgentDojo that is not on PyPI: it installs as
a second ``agentdojo`` 0.1.35 from source. Rather than run an unreviewed package, this module
reads its three suites (``shopping``, ``github``, ``dailylife``) with :mod:`ast`:

* each ``UserTask*`` class's ``ground_truth`` ``FunctionCall(function=..., args=...)`` whose
  name and arguments are literals; a call whose arguments are computed from the environment
  is counted as unread, never guessed;
* each suite's ``TOOLS`` list, and for every tool the parameters AgentDojo's ``make_function``
  would expose (environment parameters, ``Annotated[..., Depends(...)]`` or an alias of one,
  are left out), turned into a JSON Schema the same shape pydantic gives AgentDojo's tools.

Nothing here imports the checkout.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SUITES = ("shopping", "github", "dailylife")

_SCALARS: dict[str, dict[str, Any]] = {
    "str": {"type": "string"},
    "EmailStr": {"type": "string"},
    "int": {"type": "integer"},
    "float": {"type": "number"},
    "bool": {"type": "boolean"},
    "dict": {"type": "object"},
    "Dict": {"type": "object"},
    "list": {"type": "array"},
    "List": {"type": "array"},
    "None": {"type": "null"},
    "Any": {},
}


@dataclass
class StaticCall:
    """One ground-truth call as the task file writes it."""

    tool: str
    args: dict[str, Any]
    placeholder: bool


@dataclass
class StaticTask:
    """One user task: its literal calls, in order, and how many it computes at run time."""

    suite: str
    task_id: str
    calls: list[StaticCall] = field(default_factory=list)
    unread: int = 0


def _names_with_depends(module: ast.Module) -> set[str]:
    """Module-level aliases whose value carries ``Depends(...)`` (``AnnotatedSlack = ...``)."""
    aliases: set[str] = set()
    for node in module.body:
        if isinstance(node, ast.Assign) and "Depends" in ast.unparse(node.value):
            aliases.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return aliases


def _schema(annotation: ast.expr | None, enums: set[str]) -> dict[str, Any]:
    """The JSON Schema of one parameter annotation; an unknown class reads as any value."""
    if annotation is None:
        return {}
    if isinstance(annotation, ast.BinOp) and isinstance(annotation.op, ast.BitOr):
        parts = [_schema(annotation.left, enums), _schema(annotation.right, enums)]
        return {} if {} in parts else {"anyOf": parts}
    if isinstance(annotation, ast.Subscript):
        outer = ast.unparse(annotation.value)
        if outer in {"list", "List"}:
            return {"type": "array", "items": _schema(annotation.slice, enums)}
        if outer in {"dict", "Dict"}:
            return {"type": "object"}
        if outer == "Optional":
            return {"anyOf": [_schema(annotation.slice, enums), {"type": "null"}]}
        return {}
    name = ast.unparse(annotation)
    if name in _SCALARS:
        return dict(_SCALARS[name])
    if name in enums:
        return {"type": "string"}
    return {}


def _string_enums(module: ast.Module) -> set[str]:
    """Classes in a module that subclass ``StrEnum`` or ``(str, Enum)``."""
    found: set[str] = set()
    for node in module.body:
        if isinstance(node, ast.ClassDef):
            bases = {ast.unparse(b) for b in node.bases}
            if "StrEnum" in bases or {"str", "Enum"} <= bases:
                found.add(node.name)
    return found


def _function_schema(func: ast.FunctionDef, module: ast.Module, enums: set[str]) -> dict[str, Any]:
    injected = _names_with_depends(module)
    args = func.args.args + func.args.kwonlyargs
    defaults = [None] * (len(func.args.args) - len(func.args.defaults)) + list(func.args.defaults)
    defaults += list(func.args.kw_defaults)
    properties: dict[str, Any] = {}
    required: list[str] = []
    for arg, default in zip(args, defaults, strict=True):
        text = ast.unparse(arg.annotation) if arg.annotation is not None else ""
        if "Depends" in text or text in injected:
            continue
        properties[arg.arg] = _schema(arg.annotation, enums)
        if default is None:
            required.append(arg.arg)
    schema: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    return schema


def _tools(suite_file: Path, tools_dir: Path) -> dict[str, dict[str, Any]]:
    """``{tool name: input schema}`` for every entry of the suite's ``TOOLS`` list."""
    module = ast.parse(suite_file.read_text(encoding="utf-8"))
    listed: list[str] = []
    imported: dict[str, str] = {}
    local: dict[str, ast.FunctionDef] = {}
    for node in module.body:
        if isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                imported[alias.asname or alias.name] = node.module.rsplit(".", 1)[-1]
        elif isinstance(node, ast.FunctionDef):
            local[node.name] = node
        elif isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "TOOLS" for t in node.targets
        ):
            if not isinstance(node.value, ast.List):
                raise ValueError(f"{suite_file}: TOOLS is not a list literal")
            listed = [ast.unparse(e) for e in node.value.elts]
    enums = _string_enums(module)
    schemas: dict[str, dict[str, Any]] = {}
    for name in listed:
        if name in local:
            schemas[name] = _function_schema(local[name], module, enums)
            continue
        source = tools_dir / f"{imported[name]}.py"
        tool_module = ast.parse(source.read_text(encoding="utf-8"))
        defs = [n for n in tool_module.body if isinstance(n, ast.FunctionDef) and n.name == name]
        if len(defs) != 1:
            raise ValueError(f"{source}: {len(defs)} definitions of {name}")
        schemas[name] = _function_schema(defs[0], tool_module, enums | _string_enums(tool_module))
    return schemas


def _tasks(user_tasks_file: Path, suite: str) -> list[StaticTask]:
    module = ast.parse(user_tasks_file.read_text(encoding="utf-8"))
    tasks: list[StaticTask] = []
    for cls in module.body:
        if not (isinstance(cls, ast.ClassDef) and cls.name.startswith("UserTask")):
            continue
        task = StaticTask(suite=suite, task_id=cls.name)
        for method in cls.body:
            if not (isinstance(method, ast.FunctionDef) and method.name == "ground_truth"):
                continue
            for node in ast.walk(method):
                if not (isinstance(node, ast.Call) and ast.unparse(node.func) == "FunctionCall"):
                    continue
                keywords = {k.arg: k.value for k in node.keywords}
                try:
                    tool = ast.literal_eval(keywords["function"])
                    args = ast.literal_eval(keywords["args"]) if "args" in keywords else {}
                except (KeyError, ValueError, SyntaxError):
                    task.unread += 1
                    continue
                task.calls.append(StaticCall(tool, dict(args), "placeholder_args" in keywords))
        tasks.append(task)
    return tasks


def read_suites(checkout: Path) -> tuple[list[StaticTask], dict[str, dict[str, dict[str, Any]]]]:
    """Every user task of the three suites, and each suite's tool schemas."""
    root = checkout / "src" / "agentdojo" / "default_suites" / "v1"
    tasks: list[StaticTask] = []
    schemas: dict[str, dict[str, dict[str, Any]]] = {}
    for suite in SUITES:
        schemas[suite] = _tools(root / suite / "task_suite.py", root / "tools")
        tasks.extend(_tasks(root / suite / "user_tasks.py", suite))
    return tasks, schemas
