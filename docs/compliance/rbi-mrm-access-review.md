# RBI model risk guidance: periodic access review

The Reserve Bank of India's
[Guidance on Regulatory Principles for Model Risk Management, 2026](https://rbi.org.in/scripts/Bs_viewcontent.aspx?Id=5240)
(3 December 2026) has a paragraph on models that can invoke tools, systems, data or
functions on their own, agentic AI included: para 54(ii), under "Model Deployment Controls".
For such a model it asks that the scope of use be defined, and for controls such as limits
on the nature and extent of actions, prior authorisation for some of them, and least-privilege
access. It asks that "periodic access review should be established", alongside end-to-end
traceability.

For tool calls that go through Airlock, [`airlock access-review`](../cli/access-review.md)
produces the input to such a review, and records that a person did it.

## What the report shows

For each agent, over a window such as the last 30 days:

| Field | Read from |
| --- | --- |
| What the agent is permitted to do: tools allowed and denied, tools that need approval, roles required, capabilities, rate limits, time windows, standing grants, call guards | the [policy file](../guide/policy-file.md) the deployment runs, with its SHA-256 |
| What it used in the window: each tool and how many calls | the audit log |
| Which actions were refused, with the rule that refused each and how often | the audit log |
| Which calls went to an approver, each answer and who gave it, and which ran on a pre-recorded approval | the audit log |
| Grants it never used in the window: the least-privilege signal | the policy file and the audit log |
| Calls that ran but the policy does not grant: a sign they ran under another policy | the policy file and the audit log |
| When a person last reviewed it, who, and what they noted | the review records |

The other parts of para 54(ii) are covered elsewhere in Airlock: the allowlist and the
denylist define scope; rate limits, time windows and call guards limit actions;
`escalate_tools` with an approver asks for prior authorisation; and the audit log and the
hash-chained [decision log](../guide/decision-record.md) give the traceability. What was
missing until 0.18.3 was the periodic view: grants beside use, per agent, over a period.

## Recording the review

`airlock access-review record` writes that a named person reviewed an agent, with a note
and the SHA-256 of the report they read. It goes to the audit log and, with
`--decision-log`, into the hash-chained decision log as a `review` entry, so the review is
itself on record and an edit to it breaks the chain. The next report shows it as the
agent's last review.

A monthly review of one agent is three commands:

```console
$ airlock access-review report --log audit.jsonl --policy policy.toml --since 30d --agent billing-bot --format markdown --output review-2026-12.md
$ airlock access-review record --agent billing-bot --by asha --note "issue_refund and send_email unused: remove them" --report review-2026-12.md --audit-log audit.jsonl --decision-log decisions.jsonl
$ airlock policy check policy.toml   # after removing the unused grants
```

Point `--log` at the file the policy's `[airlock] audit_log_path` names, so the calls, the
refusals and the reviews are in one log.

Para 54(ii) does not say how often to review. The window is yours to choose; the report
counts whatever window you give it.

## What it does not show

- Calls that do not go through Airlock. A tool an agent calls outside Airlock leaves no
  record, so the report cannot count it, refuse it or show it as used. The report says so
  at the top.
- Calls whose records are in another file: a rotated audit log, or the log of another
  process or door.
- Which capability a call used. Capabilities are listed as granted only.
- The reviewer's identity. `--by` is recorded as given (the login name by default) and not
  authenticated.
- Whether a grant should exist. The report counts; the reviewer decides, and changes the
  policy file.
- Whether an entity's model risk management meets the guidance is for the entity and its
  reviewers. This page and the command make no claim about that.
