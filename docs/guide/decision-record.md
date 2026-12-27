# Decision records

Since 0.10.29 `@Airlock` can write each call's decision to a hash-chained log before the
tool runs, and the call's outcome after it, naming the decision by its hash. Until then the
`DecisionLog` was fed only after the fact (`append_audit_record`, or the
`airlock-conformance record` CLI), and the JSON-lines audit record, written once the call
had run, carried no policy, rule or argument digest.

```python
from agent_airlock import Airlock, AirlockConfig
from agent_airlock.conformance.decision_log import DecisionLog

log = DecisionLog("decisions.jsonl")


@Airlock(config=AirlockConfig(decision_log=log))
def pay(to: str, amount: int) -> str:
    ...
```

In a [door](../doors/index.md), each tool's check runs through an `@Airlock` proxy built
under the engine's config, so a `DecisionEngine` given
`config=AirlockConfig(decision_log=log)` writes the decision entry of every call its gates
decide, refused ones included, under the caller the door names. The door commands
(`airlock serve`, `check`, `hook` and the rest) have no setting for it: a policy file's
`[airlock]` table has no `decision_log` key.

## What a call writes

| Entry | Written | `stage` | `decision` |
| --- | --- | --- | --- |
| `decision` | after every pre-execution gate, before the tool can run; a refused call writes one too | `policy` | `allow` or `block` |
| `outcome` | after the tool returns, raises, or has its result refused | `execute` | `allow` when it returned, `block` when its result or its network access was refused or its arguments changed before it ran, `error` when it raised |

Since 0.18.3 [`airlock access-review record`](../cli/access-review.md) writes one more
kind of entry, which no call writes: a person's review of an agent's access, with `stage`
`policy`, `decision` `review`, `tool_name` `airlock access-review` and `details` holding
`entry: access_review`, the reviewer, the note and the SHA-256 of the report reviewed. The
[Art. 12 bundle](../cli/conformance-export.md) counts it under `policy` / `review`.

A refused call writes its decision and no outcome. Both entries carry the tool, the agent
and the session, and both writes finish before the call goes on: on the async path they run
in a worker thread (`asyncio.to_thread`) and are awaited, never fired and forgotten.

If the decision of an admitted call cannot be written, the call is refused as
`policy_indeterminate` and the tool does not run. If the outcome cannot be written, the
call has already run: the failure is logged as `decision_log_write_failed` and the result
is returned.

Since 1.3.14 the arguments of an admitted call are compared once its decision is written with
what they held before. When something changed them meanwhile (another task that holds the same
dict, say), the tool does not run: the call is refused as `policy_indeterminate`, its rate
token and `tool_call_id` are free again, and its outcome entry says `arguments_changed`. The
refusal's audit record has `arguments_changed` as its `rule_id`, and it halts no run.

What is compared depends on what read the arguments:

- When a value gate reads the call, or an approval or a grant was matched on it, every value is
  compared, objects included.
- Otherwise only JSON is: strings, numbers, and the dicts, lists and tuples that hold them. The
  attributes of an object are not, so parallel calls may share a session object their tools
  update.
- An argument the framework or the host fills, the run wrapper the call's context came from,
  and a value that reads differently each time are never compared. Nor is a framework's own
  object under a parameter that does not name its class (`Any`), unless an approval or a grant
  was matched on it.

A dict that parallel calls share and update is still compared, and so is a shared object where
a value gate is on. Keep such state on the run's context, or on the object whose method the tool
is, instead of passing it as an argument.

## What a decision entry holds

The entry's `details`, all hashed into its `record_hash`:

| Field | What it is |
| --- | --- |
| `policy_digest` | the digest of the policy the call was judged by |
| `args_digest` | sha256 of the bound arguments in canonical JSON (`agent_airlock.approvals.args_digest`, the digest approvals bind to, beside what it leaves out: [Approvals bound to arguments](bound-approvals.md)) |
| `unserializable_args` | the arguments the digest could only mark by type: a host object JSON cannot encode, or a value nested too deep to read |
| `stripped_args` | the ghost arguments step 1 stripped, by name |
| `caller_digest` | over what the caller supplied: the tool, `args_digest` and `stripped_args` |
| `authority_digest` | over the state the call was judged by: agent, roles, session, workspace, user, a digest of the call's metadata, and `policy_digest` |
| `decision_context_digest` | over the two above |
| `verdict` | `allow` or `block` |
| `rule_id` | the rule that refused: the policy check's violation type (`tool_denied`, `rate_limited`, `role_required`) or else the block reason (`ghost_arguments`, `path_violation`) |
| `layer` | the call-path step that refused, as `core.py` numbers it: `1:ghost_arguments`, `2:policy`, `2.5:sequence_guard`, `3:filesystem_paths` |
| `approvals` | since 0.12.0, only when the call has one: its approval facts, the same entries as the audit record's (an approver's answer with its verdict, approver, request id and the digest it was shown; a ledger claim; a standing grant) |
| `tool_origin` | since 0.12.0, only when known: where the tool came from (the host's `tool_origin` on context metadata, else `mcp:<server name>`) |
| `tool_definition_digest` | since 0.12.0, only when known: the definition the tool was pinned at (the host's declaration, else `v<pin version>:<digest>` from the FastMCP server's `pin_guard`) |
| `delegation_chain` | since 0.12.0, only on a call in a delegated run: the agent ids it came through, root to leaf |

Splitting the context digest means two calls with the same arguments from different agents
share a `caller_digest` and differ in `authority_digest`, and the same agent sending other
arguments keeps its `authority_digest`.

An absent value is named, never left out:

| Value | Where | Means |
| --- | --- | --- |
| `no_policy` | `policy_digest` | the decorator has no policy |
| `not_evaluated` | `policy_digest` | the call was refused before a policy was resolved: by a gate ahead of step 2, or a resolver that returned none |
| `no_refusal` | `rule_id`, `layer` | nothing refused the call |
| `unreadable` | `args_digest` | the arguments nest deeper than 32 levels or contain themselves |

The entry stores digests and argument names, never argument values or results, as the log
always has. The four 0.12.0 keys are left out when the call has none of them, so such a
call's entry, and its hash, are as before. `airlock audit summarize --decision-log` verifies
the chain beside a summary of the audit log ([`airlock audit summarize`](../cli/audit-summarize.md)).

An outcome entry's `details` are `decision_hash` (the decision's `record_hash`), `outcome`
(`returned`, `raised`, `refused_after_run`, `network_blocked` or, for a call that did not run,
`arguments_changed`) and, when the call raised,
`error_type`.

## Checking the log

`DecisionLog.verify()` re-reads the file and checks every hash. An edited, reordered or
deleted record fails at its sequence number, and loading a log that does not verify raises
`DecisionLogError`:

```bash
airlock-conformance verify --log decisions.jsonl
```

## Checkpoints and pruning

A log grows with every call. To prune it, record a checkpoint of the chain head and remove
the records it covers:

```python
import os

key = os.environ["AIRLOCK_CHECKPOINT_KEY"].encode()
log = DecisionLog("decisions.jsonl", checkpoint_key=key)
checkpoint = log.checkpoint()  # appended to decisions.jsonl.checkpoints
log.prune(checkpoint)          # the log now starts at checkpoint.seq + 1
```

With a `checkpoint_key`, each checkpoint carries an HMAC-SHA256 of its sequence number,
head hash and time. Since 0.11.0 the key must be at least 32 bytes: a shorter one raises
`DecisionLogError`, and the CLI exits 2. The pruned log still verifies, from the checkpoint whose head is the
record just before its first. `verify()` also checks:

- every checkpoint the remaining records cover matches the record at its sequence number,
  so a chain rebuilt with fresh hashes fails at the first checkpoint it passes;
- a checkpoint past the last record means records were removed from the end;
- with a key, an unsigned or edited checkpoint fails; without one, a pruned log whose
  checkpoint is signed cannot be verified.

`prune()` refuses a log that does not verify, since pruning it would drop the evidence that
it broke. After a restart, a log pruned through its head goes on from its last checkpoint
rather than starting again at sequence 0.

A log or checkpoint file the process creates is owner-only: mode 0600, or less when the
umask takes more away. A file that already exists keeps its mode, and the pruned log takes
the mode and group the log had. Where the account that prunes it may not give it that group,
the group's bits are dropped (0640 becomes 0600) and the process logs
`owner_only_group_not_kept` naming the log.

The CLI reads the key from an environment variable, so it stays out of the command line
and shell history:

```bash
airlock-conformance verify --log decisions.jsonl --checkpoint-key-env AIRLOCK_CHECKPOINT_KEY
```

## The audit record and the OTel hash

The JSON-lines audit record of a call that stripped ghost arguments now names them
(`stripped_args`) and keeps the arguments as the caller sent them, masked like
`args_preview`, in `requested_args_preview`. `args_preview` still shows what the tool got.
A call that stripped nothing writes the same record as before.

The OTel audit record's `args_hash` is now the canonical `args_digest`, 64 hex characters.
Until 0.10.29 it was `json.dumps(default=str)` cut to 16 characters, under which an object
read as whatever its `str()` said.
