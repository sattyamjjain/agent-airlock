# `airlock run` example

`airlock run` starts a stdio MCP server and checks every `tools/call` to it before the server
sees it ([`docs/cli/run.md`](../../docs/cli/run.md)). This example puts it in front of a small
FastMCP server with two tools:

- `add(left, right)` returns the sum.
- `greet(name)` returns a greeting.

[`policy.toml`](policy.toml) allows both and lets `greet` run once an hour.

## Run it

```bash
pip install "agent-airlock[mcp]"
cd examples/airlock_run
airlock policy check policy.toml
python client.py
```

[`client.py`](client.py) starts `airlock run --policy policy.toml -- python server.py`, lists
the tools and makes three calls. No API key or network is needed:

```text
add({'left': 2, 'right': 3}): ran: 5
greet({'name': 'Ada'}): ran: Hello, Ada!
greet({'name': 'Bob'}): refused: AIRLOCK_BLOCK: Rate limit exceeded for 'greet'.
Fix hints:
- Rate limit is 1/hour
- Wait 3600 seconds before retrying
```

It exits non-zero if any call goes another way.

## What to know when you run your own server this way

- List the tools before calling one: `airlock run` refuses a call to a tool no `tools/list`
  showed it.
- Start the server by a command name (`python server.py`): `airlock run` refuses an absolute
  interpreter path outside its allowed prefixes.
- `airlock run` pins the first tool listing it sees and refuses a tool whose definition
  changes later. `client.py` keeps the pins in a temporary file (`--pin-file`) so each run
  starts fresh; without `--pin-file` they are kept in `airlock run`'s state directory.
