# RBI model risk guidance: suspension drill

The Reserve Bank of India's
[Guidance on Regulatory Principles for Model Risk Management, 2026](https://rbi.org.in/scripts/Bs_viewcontent.aspx?Id=5240)
(3 December 2026) asks entities that use AI models for override, suspension or deactivation
mechanisms, kill-switch arrangements included (para 56(ii)). Para 50(ii) asks for structured
challenge, such as red-teaming, that includes "testing the effectiveness of override,
suspension, or deactivation mechanisms".

For tool calls that go through Airlock,
[`tests/doors/test_suspension_drill.py`](https://github.com/sattyamjjain/agent-airlock/blob/main/tests/doors/test_suspension_drill.py)
is a test of that kind. It uses what already ships: the [quarantine](../cli/quarantine.md) for
one agent, run or tool, and the [kill switch](../cli/kill-switch.md) for every agent in a
process. CI runs it on every pull request.

## What the test shows

Through `@Airlock`, the decision engine behind `airlock check` and `airlock serve`,
`airlock check` itself and the Claude Code hook:

1. An agent's tool call is allowed.
2. An operator suspends the agent with `airlock quarantine add`.
3. The agent's next call is refused. The audit log records the refusal with `block_reason`
   `guard_denied`, rule `quarantine:quarantined`, the agent id, the time and the message the
   agent saw, which tells it to stop and not retry. Under `@Airlock` the hash-chained
   decision log records the same refusal, and the chain verifies.
4. After `airlock quarantine release` the agent's calls are allowed again.

Nothing restarts between the steps: the guard reads the quarantine store on every call.

The test also shows that suspending one session through the hook refuses that session's
calls and not the next session's. For the kill switch, one operator's signed trigger refuses
every call, and the audit record carries the operator's reason. One operator key cannot reset
it; a second, distinct key can (the default quorum is 2 of 3).

## Before go-live and after a policy change

The drill runs against the policy file a deployment goes live with, and against the same
file changed to trial new rules in shadow mode, where a quarantine is still enforced. A
policy that reloads while an agent is suspended keeps the agent suspended. When a change
drops the quarantine guard, the drill fails: the suspended agent's call runs.

Neither paragraph says when to test. Running the drill before go-live and after every policy
change is our suggestion. With the guard in your policy file (as
[`airlock quarantine`](../cli/quarantine.md) shows) and `refund.json` holding an
`airlock.check/v1` request ([decision API](../doors/decision-api.md)), the drill is five
commands:

```console
$ airlock check --policy policy.toml --agent-id billing-bot --input refund.json   # exit 0: allow
$ airlock quarantine add --store /var/lib/airlock/q.sqlite --agent billing-bot --reason "suspension drill"
$ airlock check --policy policy.toml --agent-id billing-bot --input refund.json   # exit 1: deny, quarantine:quarantined
$ airlock quarantine release --store /var/lib/airlock/q.sqlite --agent billing-bot
$ airlock check --policy policy.toml --agent-id billing-bot --input refund.json   # exit 0: allow
```

## What it does not show

- `airlock quarantine add` and `release` write no audit record of their own. The store keeps
  the reason and the time while a quarantine is active and deletes the row on release, so
  keep your own record of who suspended an agent, when and why.
- A quarantine refusal's audit record names the rule, not the operator's reason. The reason
  goes to the structured log line (`airlock_guard_block`) and to `on_blocked`.
- `airlock serve` and `airlock hook` install no kill-switch listener. For coding-agent
  hooks, suspension means the quarantine store.
- Calls that do not go through Airlock are not suspended.
- Whether an entity's model risk management meets the guidance is for the entity and its
  reviewers. This page and the test make no claim about that.
