# agent-airlock plugin for Claude Code

This plugin gives Claude Code two things:

- a `PreToolUse` hook that checks every tool call against an
  [agent-airlock](https://github.com/sattyamjjain/agent-airlock) policy before it runs, and
  refuses it when the policy does not admit it (or when the hook cannot decide);
- the `airlock` skill: how to guard your own tools with agent-airlock, choose a policy, and
  read an `AIRLOCK_BLOCK` refusal.

The hook needs `pip install agent-airlock` where Claude Code runs. Set the plugin's
`serve_url` option to a running `airlock serve` (recommended), or its `policy_file` option
to decide in the hook's own process. Without either it refuses every call and says why.
Setup and what the hook can and cannot see:
https://sattyamjjain.github.io/agent-airlock/doors/hooks/

Install it from this repository's marketplace (Claude Code 2.1.275 or later):

```
/plugin install agent-airlock --marketplace sattyamjjain/agent-airlock
```

or in two steps on any version:

```
/plugin marketplace add sattyamjjain/agent-airlock
/plugin install agent-airlock@agent-airlock
```

The skill is a guide, and the hook calls the library: both need `pip install agent-airlock`.
