# `airlock run` example

This example starts a small FastMCP stdio server with two tools:

- `add(left, right)` returns the sum.
- `greet(name)` returns a greeting.

Install the MCP extra and run the server through Agent-Airlock:

```bash
python -m pip install "agent-airlock[mcp]"
cd examples/airlock_run
airlock run --policy policy.toml -- python server.py
```

The policy uses `default_deny = false` so the example stays runnable while Airlock still applies the built-in stdio checks.
