# agent-airlock skill

This plugin holds one skill, `airlock`. It shows Claude how to guard the tools you write for
AI agents with the [agent-airlock](https://github.com/sattyamjjain/agent-airlock) Python
library: wrap a tool, choose a policy, and read an `AIRLOCK_BLOCK` refusal.

## What it does and does not do

- It is written guidance only. It has no hook, script, command or MCP server.
- It installs nothing, sends no data anywhere and changes no settings.
- It does not check Claude's own tool calls. The library checks calls to the tools you wrap.

## What you need

The skill's examples use the agent-airlock library, which is open source under Apache-2.0
and published on PyPI as `agent-airlock`. Add it to your own project when you want to use
them. The skill tells Claude to leave that step to you.

Documentation: https://sattyamjjain.github.io/agent-airlock/
