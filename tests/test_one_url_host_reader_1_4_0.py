"""Which code may split a URL itself, and what the guards do with one they cannot split.

``urlsplit`` and a WHATWG client read some authorities as different hosts, so a check that
reads a host with it alone can judge one host while the client connects to another.
``_url_host.py`` holds the readings that account for this. A new ``urlsplit`` or
``urlparse`` anywhere else fails here until its function is listed with the reason it may.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path

import pytest

from agent_airlock.integrations.claude_managed_agents import ManagedAgentToolGate
from agent_airlock.mcp_spec.mcp_origin_host_guard import McpOriginHostGuard, McpOriginHostVerdict
from agent_airlock.mcp_spec.schema_ref_guard import SchemaRefGuard, SchemaRefVerdict
from agent_airlock.mcp_spec.transport import MCPTransportError, validate_streamable_http_request
from agent_airlock.network import EndpointPolicy

SRC = Path(__file__).resolve().parents[1] / "src"
READER = "agent_airlock/_url_host.py"
SPLITTERS = frozenset({"urlsplit", "urlparse"})

_SAME_CLIENT = "the code that connects reads the same split"
_NO_HOST = "reads no host"

#: ``module::function`` that may split a URL itself, and why.
ALLOWED: dict[str, str] = {
    "agent_airlock/_base_dir.py::_python_path": "a file: URL's path; any host but localhost refuses",
    "agent_airlock/mcp/cimd.py::CIMDGuard._check_origin": "the client_id its fetcher is given",
    "agent_airlock/mcp/cimd.py::_origin_of": "compares the origins of a redirect chain",
    "agent_airlock/mcp_spec/mcp_origin_host_guard.py::_origin_host": (
        "a browser writes the Origin header, as scheme://host:port and nothing else"
    ),
    "agent_airlock/mcp_spec/oauth.py::_resource_key": "looks for userinfo, to refuse it",
    "agent_airlock/mcp_spec/oauth.py::_resource_parts": "RFC 8707 canonical form, compared whole",
    "agent_airlock/mcp_spec/oauth.py::_screen_metadata_url": (
        "after its own refusal of every character a URL must encode, a backslash included"
    ),
    "agent_airlock/mcp_spec/oauth.py::issuer_from_discovery_url": (
        "after _screen_issuer_url; userinfo refuses"
    ),
    "agent_airlock/mcp_spec/oauth.py::validate_redirect_uri": (
        "any https host passes; the host is read only to ask loopback of plain http"
    ),
    "agent_airlock/mcp_spec/oidc_publish_window_guard.py::"
    "OIDCPublishWindowGuard._inspect_tarball_url": "reads a backslash as '/' first, as Node does",
    "agent_airlock/mcp_spec/oidc_publish_window_guard.py::_registry_tarball": (
        "reads a backslash as '/' first, as Node does"
    ),
    "agent_airlock/mcp_spec/oidc_publish_window_guard.py::_url_host": (
        "refuses an authority with a backslash, whitespace or a control character first"
    ),
    "agent_airlock/mcp_spec/schema_ref_guard.py::SchemaRefGuard.check_ref": _NO_HOST,
    "agent_airlock/mcp_spec/supply_chain.py::_bridge_host": (
        "SSRFEgressGuard.check_url then judges the whole URL"
    ),
    "agent_airlock/mcp_spec/transport.py::validate_streamable_http_request": _NO_HOST,
    "agent_airlock/network.py::_check_url_prefix": _NO_HOST,
    "agent_airlock/network.py::_endpoint_hostname": "refuses a parser-differential authority next",
    "agent_airlock/network.py::_url_scheme_host_port": "runs after _endpoint_hostname",
    "agent_airlock/safe_types.py::SafeURLValidator.__call__": (
        "refuses a parser-differential authority next"
    ),
    "agent_airlock/safe_types.py::SafeURLValidator.resolve_and_pin": "a URL __call__ has admitted",
    "agent_airlock/ssrf_egress_guard.py::SSRFEgressGuard._parse_target": (
        "check_url refuses a parser-differential authority"
    ),
    "airlock_hook_client/__init__.py::_connection": _SAME_CLIENT,
    "airlock_hook_client/__init__.py::resolve_token": _NO_HOST,
}


def _splits(tree: ast.AST, inside: str = "") -> Iterator[tuple[str, int]]:
    """``(enclosing function, line)`` of every use of a splitter, by name, attribute or an
    import under another name (which would hide its later uses)."""
    for node in ast.iter_child_nodes(tree):
        name = inside
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            name = f"{inside}.{node.name}".lstrip(".")
        used = (isinstance(node, ast.Name) and node.id in SPLITTERS) or (
            isinstance(node, ast.Attribute) and node.attr in SPLITTERS
        )
        renamed = isinstance(node, ast.ImportFrom) and any(
            alias.name in SPLITTERS and alias.asname not in (None, alias.name)
            for alias in node.names
        )
        if used or renamed:
            yield name, getattr(node, "lineno", 0)
        yield from _splits(node, name)


def _found() -> dict[str, list[int]]:
    found: dict[str, list[int]] = {}
    for path in sorted(SRC.rglob("*.py")):
        module = path.relative_to(SRC).as_posix()
        if module == READER:
            continue
        for function, line in _splits(ast.parse(path.read_text(encoding="utf-8"))):
            found.setdefault(f"{module}::{function}", []).append(line)
    return found


class TestOneUrlHostReader:
    def test_every_other_split_is_listed(self) -> None:
        new = {site: lines for site, lines in _found().items() if site not in ALLOWED}
        assert not new, (
            f"these split a URL themselves: {new}. Read a host with _url_host.http_host, or "
            "list the function in ALLOWED with why its reading cannot differ from the client's"
        )

    def test_no_entry_is_stale(self) -> None:
        assert not set(ALLOWED) - set(_found())

    @pytest.mark.parametrize(
        "source",
        [
            "from urllib.parse import urlsplit\ndef f(u):\n    return urlsplit(u).hostname",
            "import urllib.parse\ndef f(u):\n    return urllib.parse.urlparse(u)",
            "import urllib.parse as p\ndef f(u):\n    return p.urlsplit(u)",
            "def f(u):\n    from urllib.parse import urlsplit as read\n    return read(u)",
            "from urllib.parse import urlsplit\ndef f(us):\n    return map(urlsplit, us)",
        ],
    )
    def test_each_way_of_reaching_a_splitter_is_seen(self, source: str) -> None:
        assert [name for name, _ in _splits(ast.parse(source))] == ["f"]


UNPARSEABLE = ("https://[x/", "https://a]b/", "https://ex\u2100.com/")


class TestAUrlThatCannotBeSplitIsRefused:
    """Each raised ``urlsplit``'s bare ``ValueError`` until 1.4.0."""

    @pytest.mark.parametrize("url", [*UNPARSEABLE, "https://\ud800.com/"])
    def test_an_origin(self, url: str) -> None:
        decision = McpOriginHostGuard().check_headers({"Origin": url, "Host": "localhost"})
        assert decision.verdict is McpOriginHostVerdict.DENY_FORBIDDEN_ORIGIN

    @pytest.mark.parametrize("url", UNPARSEABLE)
    def test_a_schema_reference(self, url: str) -> None:
        (decision,) = SchemaRefGuard().scan_schema({"$ref": url})
        assert decision.verdict is SchemaRefVerdict.DENY_UNINSPECTABLE

    def test_a_schema_reference_with_a_lone_surrogate(self) -> None:
        decision = SchemaRefGuard().check_ref("https://\ud800.com/")
        assert decision.verdict is SchemaRefVerdict.DENY_EXTERNAL_HTTP

    @pytest.mark.parametrize("url", UNPARSEABLE)
    def test_a_transport_url(self, url: str) -> None:
        with pytest.raises(MCPTransportError, match="cannot be parsed"):
            validate_streamable_http_request(
                method="GET",
                url=url,
                headers={"MCP-Protocol-Version": "2025-11-25"},
                require_auth=False,
            )

    @pytest.mark.parametrize("url", UNPARSEABLE)
    def test_a_managed_agent_fetch(self, url: str) -> None:
        policy = EndpointPolicy(allowed_endpoints=["example.com"], resolve_hostnames=False)
        gate = ManagedAgentToolGate(["web_fetch"], endpoint_policy=policy)
        refusal = gate._check_web_fetch({"url": url})
        assert refusal is not None and refusal["success"] is False
        assert gate._check_web_fetch({"url": "https://example.com/a"}) is None
