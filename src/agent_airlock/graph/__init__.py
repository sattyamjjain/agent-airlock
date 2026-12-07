"""Live agent-call-graph, each edge drawn with its verdict (v0.5.9+).

Builds a live picture of the agent → tool → MCP-server topology
recorded in airlock's audit log and serves it locally so an operator
can hand a CISO a 30-second visual of what their agents are doing.

The implementation is pure stdlib (``http.server`` + vanilla HTML /
JS / CSS) so it adds zero runtime deps. Since 0.18.0 the page gets each
new snapshot pushed over a WebSocket (``server.py``, ``websocket.py``)
as the audit log changes, and polls every 5 seconds while the stream is
down; before that the poll was all there was.

Reference
---------
* Docs page: docs/cli/graph-serve.md.
"""

from __future__ import annotations

from .builder import GraphEdge, GraphNode, GraphSnapshot, build_snapshot

__all__ = [
    "GraphEdge",
    "GraphNode",
    "GraphSnapshot",
    "build_snapshot",
]
