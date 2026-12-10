# agent-airlock skill (Claude plugin directory edition)

This folder is the edition of the agent-airlock plugin listed in the Claude plugin
directory. It holds one thing: the `airlock` skill, which shows Claude how to guard your
own tools with the [agent-airlock](https://github.com/sattyamjjain/agent-airlock) library,
choose a policy and read an `AIRLOCK_BLOCK` refusal. The skill is a guide; the library it
describes needs `pip install agent-airlock`.

It has no hook. The directory accepts command hooks only from Verified organizations, so
the `PreToolUse` hook that checks Claude Code's own tool calls against an Airlock policy
ships in the full plugin, `plugins/agent-airlock`, which installs from this repository's
marketplace:

```
/plugin marketplace add sattyamjjain/agent-airlock
/plugin install agent-airlock@agent-airlock
```

Install one or the other: the full plugin already carries this skill.
`tests/test_claude_directory_edition.py` keeps `skills/airlock/SKILL.md` byte-identical to
the full plugin's copy.
