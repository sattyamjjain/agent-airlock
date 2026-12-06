# agent-airlock plugin for Claude Code

This plugin gives Claude Code the `airlock` skill: how to guard AI agent tool calls with
[agent-airlock](https://github.com/sattyamjjain/agent-airlock), choose a policy, and read
an `AIRLOCK_BLOCK` refusal. It ships no hooks or MCP servers yet.

Install it from this repository's marketplace (Claude Code 2.1.275 or later):

```
/plugin install agent-airlock --marketplace sattyamjjain/agent-airlock
```

or in two steps on any version:

```
/plugin marketplace add sattyamjjain/agent-airlock
/plugin install agent-airlock@agent-airlock
```

The skill is a guide; the library itself installs with `pip install agent-airlock`.
