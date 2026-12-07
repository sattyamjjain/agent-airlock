"""Cedar, Rego (OPA) and CEL policies over checked facts."""

from __future__ import annotations

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.guards import GuardCall
from agent_airlock.policy_engines import (
    CedarEvaluator,
    CelEvaluator,
    ExternalPolicyGuard,
    OpaEvaluator,
    checked_facts,
)
from agent_airlock.policy_file import load_policy_file

#: cel-python has no CPython 3.15 build yet (google-re2), so [cel] installs nothing there.
needs_cel = pytest.mark.skipif(
    sys.version_info >= (3, 15), reason="cel-python has no CPython 3.15 build yet (google-re2)"
)


def _call(tool: str = "read_file", agent: str | None = "bot", **arguments: Any) -> GuardCall:
    return GuardCall(tool=tool, arguments=arguments, agent_id=agent, session_id="s1")


class TestCheckedFacts:
    def test_paths_are_resolved_and_hosts_parsed(self, tmp_path: Path) -> None:
        target = tmp_path / "data" / ".." / "secret.txt"
        facts = checked_facts(_call(path=str(target), url="HTTPS://API.Example.com./v1?x=1"))
        assert facts["paths"] == [os.path.realpath(tmp_path / "secret.txt")]
        assert facts["hosts"] == ["api.example.com"]

    def test_roles_override_names_and_values_stay_json(self) -> None:
        call = GuardCall(
            tool="t",
            arguments={"target": "https://a.test/", "path": "note text", "n": object()},
            roles={"target": "url", "path": "free_text"},
        )
        facts = checked_facts(call)
        assert facts["hosts"] == ["a.test"] and facts["paths"] == []
        assert isinstance(facts["arguments"]["n"], str)
        json.dumps(facts)


class TestFactsFromEveryValue:
    """Review findings: only top-level strings were read, so a path in a list, a dict or a
    Path object gave ``paths == []``, which ``paths.all(...)`` accepts."""

    def test_nested_values_and_path_objects(self) -> None:
        from urllib.parse import urlsplit

        facts = checked_facts(
            _call(
                path=Path("/etc/passwd"),
                files=["/etc/hosts"],
                opts={"file": "/etc/shells"},
                url=["http://169.254.169.254/latest/"],
                link=urlsplit("gopher://127.0.0.1:6379/_x"),
            )
        )
        assert {os.path.realpath(p) for p in ("/etc/passwd", "/etc/hosts", "/etc/shells")} <= set(
            facts["paths"]
        )
        assert facts["hosts"] == ["169.254.169.254"]
        assert facts["schemes"] == ["gopher", "http"]

    @needs_cel
    @pytest.mark.parametrize(
        "url", ["https://evil.test\\@api.example.com/", "https://u:p@api.example.com/"]
    )
    def test_a_url_parsers_read_differently_refuses_the_call(self, url: str) -> None:
        from agent_airlock.policy_engines import CelEvaluator

        guard = ExternalPolicyGuard(CelEvaluator('hosts.all(h, h == "api.example.com")'))
        assert guard.check_call(_call(url=url)).rule == "policy_unevaluable"

    def test_a_declared_url_that_is_not_one_refuses(self) -> None:
        call = GuardCall(tool="t", arguments={"target": "api.example.com"}, roles={"target": "url"})
        with pytest.raises(ValueError):
            checked_facts(call)


@needs_cel
class TestCel:
    @property
    def guard(self) -> ExternalPolicyGuard:
        return ExternalPolicyGuard(
            CelEvaluator('tool == "read_file" && paths.all(p, p.startsWith("/srv/"))')
        )

    def test_allow_and_deny(self) -> None:
        assert self.guard.check_call(_call(path="/srv/a.txt")).allowed
        refused = self.guard.check_call(_call(path="/srv/../etc/passwd"))
        assert refused.rule == "policy_denied"

    def test_an_expression_that_errors_refuses(self) -> None:
        guard = ExternalPolicyGuard(CelEvaluator("arguments.missing.deeper == 1"))
        assert guard.check_call(_call(path="/x")).rule == "policy_unevaluable"


class TestCedar:
    POLICY = (
        'permit(principal == Agent::"bot", action == Action::"call", resource == Tool::"fetch") '
        'when { context.hosts.containsAll(["api.example.com"]) };'
    )

    def test_allow_and_deny(self) -> None:
        guard = ExternalPolicyGuard(CedarEvaluator(policies=self.POLICY))
        assert guard.check_call(_call("fetch", url="https://api.example.com/x")).allowed
        assert guard.check_call(_call("fetch", url="https://evil.test/x")).rule == "policy_denied"
        assert (
            guard.check_call(_call("fetch", agent="other", url="https://api.example.com/")).rule
            == "policy_denied"
        )

    def test_floats_and_policies_file(self, tmp_path: Path) -> None:
        path = tmp_path / "p.cedar"
        path.write_text(self.POLICY)
        guard = ExternalPolicyGuard(CedarEvaluator(policies_file=str(path)))
        assert guard.check_call(_call("fetch", url="https://api.example.com/", ratio=0.5)).allowed
        with pytest.raises(ValueError):
            CedarEvaluator()


class TestOpa:
    def _server(self, answer: Any, seen: list[Any]) -> HTTPServer:
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - the name http.server calls
                seen.append(
                    (self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                )
                body = json.dumps(answer).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: Any) -> None:
                return

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    @pytest.mark.parametrize(
        ("answer", "allowed"),
        [
            ({"result": True}, True),
            ({"result": {"allow": True}}, True),
            ({"result": False}, False),
            ({}, False),
        ],
    )
    def test_results(self, answer: Any, allowed: bool) -> None:
        seen: list[Any] = []
        server = self._server(answer, seen)
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}"
            guard = ExternalPolicyGuard(OpaEvaluator(url=url, path="airlock/allow"))
            assert guard.check_call(_call(path="/srv/x")).allowed is allowed
        finally:
            server.shutdown()
        assert seen[0][0] == "/v1/data/airlock/allow" and seen[0][1]["input"]["tool"] == "read_file"

    def test_an_unreachable_server_refuses(self) -> None:
        guard = ExternalPolicyGuard(OpaEvaluator(url="http://127.0.0.1:9", path="a", timeout=0.5))
        assert guard.check_call(_call()).rule == "policy_unevaluable"


@needs_cel
def test_a_policy_file_attaches_a_cel_policy(tmp_path: Path) -> None:
    path = tmp_path / "policy.toml"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
    os.write(
        fd,
        b'schema_version = 1\n[[guards]]\npreset = "cel_policy_defaults"\nargs = { expression = "tool != \\"rm\\"" }\n',
    )
    os.close(fd)
    engine = DecisionEngine(load_policy_file(path).policy, state_dir=tmp_path / "s")
    schema = {"type": "object", "properties": {}}
    allowed = engine.check(
        {
            "schema": "airlock.check/v1",
            "tool": {"name": "ls", "input_schema": schema},
            "arguments": {},
        }
    )
    refused = engine.check(
        {
            "schema": "airlock.check/v1",
            "tool": {"name": "rm", "input_schema": schema},
            "arguments": {},
        }
    )
    assert allowed.decision == "allow" and refused.rule_id == "cel_policy:policy_denied"
