"""MCP Apps (``io.modelcontextprotocol/ui``) in ``airlock run``: app-only tools and UI resources."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_airlock.config import AirlockConfig
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.stdio_proxy import MCP_APP_MIME, StdioProxy
from agent_airlock.policy import SecurityPolicy

SCHEMA = {"type": "object", "properties": {}}
TOOLS = [
    {"name": "dashboard", "inputSchema": SCHEMA, "_meta": {"ui": {"resourceUri": "ui://s/d"}}},
    {"name": "refresh", "inputSchema": SCHEMA, "_meta": {"ui": {"visibility": ["app"]}}},
    {"name": "both", "inputSchema": SCHEMA, "_meta": {"ui": {"visibility": ["model", "app"]}}},
]


def _b(message: dict[str, Any]) -> bytes:
    return json.dumps(message).encode() + b"\n"


def _proxy(tmp_path: Path, **options: Any) -> StdioProxy:
    engine = DecisionEngine(
        SecurityPolicy(allowed_tools=["*"]),
        config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        state_dir=tmp_path / "state",
        defer_to_host=False,
    )
    proxy = StdioProxy(engine, pins="off", **options)
    proxy.from_client(_b({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
    proxy.from_server(_b({"jsonrpc": "2.0", "id": 1, "result": {"tools": TOOLS}}))
    return proxy


def _call(proxy: StdioProxy, name: str, request_id: int = 5) -> tuple[list[bytes], list[bytes]]:
    params = {"name": name, "arguments": {}}
    message = {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": params}
    return proxy.from_client(_b(message))


def _read(proxy: StdioProxy, contents: list[dict[str, Any]]) -> dict[str, Any]:
    request = {"jsonrpc": "2.0", "id": 9, "method": "resources/read", "params": {"uri": "ui://s/d"}}
    sent, _ = proxy.from_client(_b(request))
    assert sent
    (out,) = proxy.from_server(_b({"jsonrpc": "2.0", "id": 9, "result": {"contents": contents}}))
    return json.loads(out)


def _ui(csp: Any = None, mime: str = MCP_APP_MIME) -> dict[str, Any]:
    item: dict[str, Any] = {"uri": "ui://s/d", "mimeType": mime, "text": "<html></html>"}
    if csp is not None:
        item["_meta"] = {"ui": {"csp": csp}}
    return item


class TestAppOnlyTools:
    def test_an_app_only_tool_is_refused_by_default(self, tmp_path: Path) -> None:
        proxy = _proxy(tmp_path)
        sent, reply = _call(proxy, "refresh")
        assert sent == []
        assert b"for the server's UI only" in reply[0]
        assert "app_only_tool" in (tmp_path / "audit.jsonl").read_text()

    def test_model_visible_tools_pass(self, tmp_path: Path) -> None:
        proxy = _proxy(tmp_path)
        assert _call(proxy, "dashboard", 5)[0] and _call(proxy, "both", 6)[0]

    def test_a_visibility_it_cannot_read_is_app_only(self, tmp_path: Path) -> None:
        tools = [
            {"name": "odd", "inputSchema": SCHEMA, "_meta": {"ui": {"visibility": "app"}}},
            {"name": "empty", "inputSchema": SCHEMA, "_meta": {"ui": {"visibility": []}}},
        ]
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"]),
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
            state_dir=tmp_path / "state",
            defer_to_host=False,
        )
        proxy = StdioProxy(engine, pins="off")
        proxy.from_client(_b({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        proxy.from_server(_b({"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}}))
        assert _call(proxy, "odd", 5)[0] == [] and _call(proxy, "empty", 6)[0] == []

    def test_the_operator_can_allow_app_only_tools(self, tmp_path: Path) -> None:
        assert _call(_proxy(tmp_path, allow_app_only_tools=True), "refresh")[0]


class TestUIResources:
    def test_an_upper_case_ui_uri_is_checked_too(self, tmp_path: Path) -> None:
        proxy = _proxy(tmp_path)
        request = {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "resources/read",
            "params": {"uri": "UI://s/d"},
        }
        sent, _ = proxy.from_client(_b(request))
        assert sent
        item = {"uri": "UI://s/d", "mimeType": "text/html", "text": "<html></html>"}
        (out,) = proxy.from_server(_b({"jsonrpc": "2.0", "id": 9, "result": {"contents": [item]}}))
        assert "error" in json.loads(out)

    def test_a_well_formed_resource_passes(self, tmp_path: Path) -> None:
        csp = {
            "connectDomains": ["https://api.example.com"],
            "resourceDomains": ["*.cdn.example.com"],
        }
        answer = _read(_proxy(tmp_path), [_ui(csp)])
        assert "result" in answer

    @pytest.mark.parametrize(
        ("contents", "fragment"),
        [
            ([_ui(mime="text/html")], "MIME type"),
            ([{**_ui(), "uri": "https://evil.test/x"}], "not ui://"),
            ([_ui({"connectDomains": ["*"]})], "not one https or wss origin"),
            ([_ui({"resourceDomains": ["http://cdn.example.com"]})], "not one https or wss origin"),
            ([_ui({"frameDomains": "https://x.test"})], "not a list"),
            ([], "no contents"),
            # Review findings: a directive smuggled in a source, a TLD wildcard, a key the
            # proxy does not check.
            ([_ui({"connectDomains": ["https://a.com; script-src *"]})], "not one https"),
            ([_ui({"connectDomains": ["https://a.com/path"]})], "not one https"),
            ([_ui({"resourceDomains": ["*.com"]})], "not one https"),
            ([_ui({"scriptDomains": ["https://a.com"]})], "does not check"),
        ],
    )
    def test_a_resource_that_breaks_the_spec_or_opens_the_csp_is_refused(
        self, tmp_path: Path, contents: list[dict[str, Any]], fragment: str
    ) -> None:
        answer = _read(_proxy(tmp_path), contents)
        assert "error" in answer
        assert fragment in answer["error"]["message"]

    def test_ui_domains_limit_what_a_csp_may_declare(self, tmp_path: Path) -> None:
        proxy = _proxy(tmp_path, ui_domains=("*.example.com",))
        assert "result" in _read(proxy, [_ui({"connectDomains": ["https://api.example.com"]})])
        answer = _read(proxy, [_ui({"connectDomains": ["https://exfil.test"]})])
        assert "not on this proxy's UI domains" in answer["error"]["message"]
