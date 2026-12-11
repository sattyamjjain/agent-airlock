# RBI model risk guidance: suspension drill

The Reserve Bank of India's
[Guidance on Regulatory Principles for Model Risk Management, 2026](https://rbi.org.in/scripts/Bs_viewcontent.aspx?Id=5240)
(3 December 2026) asks entities that use AI models for override, suspension or deactivation
mechanisms, kill-switch arrangements included (para 56(ii)). Para 50(ii) asks for structured
challenge, such as red-teaming, that includes "testing the effectiveness of override,
suspension, or deactivation mechanisms".

For tool calls that go through Airlock,
[`tests/doors/test_suspension_drill.py`](https://github.com/sattyamjjain/agent-airlock/blob/main/tests/doors/test_suspension_drill.py)
is a test of that kind. It uses the [quarantine](../cli/quarantine.md) for one agent, run or
tool, and the [kill switch](../cli/kill-switch.md) for every agent in a process. CI runs it
on every pull request. For para 54(ii)'s periodic access review, see
[access review](rbi-mrm-access-review.md).

## What the test shows

Through `@Airlock`, the decision engine behind `airlock check` and `airlock serve`,
`airlock check` itself and the Claude Code hook:

1. An agent's tool call is allowed.
2. An operator suspends the agent with `airlock quarantine add`. The command writes its own
   record to the same audit log: action `add`, the agent id, the reason, the operator's name
   and the time.
3. The agent's next call is refused. The audit log records the refusal with `block_reason`
   `guard_denied`, rule `quarantine:quarantined`, the agent id, the time and the message the
   agent saw, which tells it to stop and not retry. The same record's `guard_note` gives the
   operator's reason and name and when the suspension began, so one record says the call
   was refused because the agent was suspended, by whom and why. The agent's message
   carries neither. Under `@Airlock` the hash-chained decision log records the same
   refusal with the same note, and the chain verifies.
4. The operator lifts the suspension with `airlock quarantine release`, which writes a
   record of its own (action `release`, the operator's name and reason), and the agent's
   calls are allowed again. The quarantine store keeps the suspension and its release in
   its history (`airlock quarantine history`).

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
$ airlock quarantine add --store /var/lib/airlock/q.sqlite --agent billing-bot --reason "suspension drill" --audit-log audit.jsonl
$ airlock check --policy policy.toml --agent-id billing-bot --input refund.json   # exit 1: deny, quarantine:quarantined
$ airlock quarantine release --store /var/lib/airlock/q.sqlite --agent billing-bot --reason "drill over" --audit-log audit.jsonl
$ airlock check --policy policy.toml --agent-id billing-bot --input refund.json   # exit 0: allow
```

Point `--audit-log` at the file the policy's `[airlock] audit_log_path` names, and the five
records of the drill land in one log, in order.

## What it does not show

- The operator's name is the one given with `--by`, or the login name of the account that
  ran the command. Airlock records it and does not authenticate it.
- An `add` or `release` run with no audit log (no `--audit-log`, no
  `AIRLOCK_AUDIT_LOG_PATH`) is recorded in the store's history only, and the command says
  so on stderr. A quarantine that ends because its ttl ran out has no `release` record.
- `airlock serve` and `airlock hook` install no kill-switch listener. For coding-agent
  hooks, suspension means the quarantine store.
- Calls that do not go through Airlock are not suspended.
- Whether an entity's model risk management meets the guidance is for the entity and its
  reviewers. This page and the test make no claim about that.
