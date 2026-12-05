# `airlock conformance export`

Writes an evidence bundle from Airlock's own records, offline. Two profiles:

| Profile | Reads | Bundle |
|---|---|---|
| `art12` (default) | the decision log (`--log`) | EU AI Act Art. 12 record-keeping evidence: chain verification, head hash, per-stage decision counts, the Art. 12 expectations each field speaks to, what is out of scope, and the high-risk application dates (2 Dec 2027 for Annex III systems, 2 Aug 2028 for Annex I, under Regulation (EU) 2026/1744) |
| `aiuc-1` (0.12.0) | the decision log (`--log`), the audit log (`--audit-log`), or both | AIUC-1 evidence keyed by control: every control activity the [AIUC-1 map](../compliance/aiuc-1.md) lists, its status and evidence type, where Airlock produces it, what the logs show, and every requirement out of scope with the reason |

Neither bundle makes a system compliant or certified. AIUC-1 certifies an organisation's
deployed agent, not a library, and agent-airlock is not affiliated with AIUC. The bundle is
input for an auditor, alongside the organisation's own documents and third-party testing.

## Usage

```bash
# EU AI Act Art. 12 (the default, unchanged)
airlock conformance export --log decisions.jsonl --output art12.json

# AIUC-1, from both logs, counting audit records from the last 90 days
airlock conformance export --profile aiuc-1 \
    --log decisions.jsonl --audit-log airlock_audit.json --since 90d --output aiuc1.json
```

| Flag | Meaning |
|---|---|
| `--profile {art12,aiuc-1}` | Which bundle to write. Default `art12`. |
| `--log PATH` | The hash-chained decision log (`AirlockConfig(decision_log=DecisionLog(path))`). Required for `art12`. |
| `--audit-log PATH` | The audit JSON Lines file (`AirlockConfig(audit_log_path=...)`, on by default). `aiuc-1` only. |
| `--since WHEN` | Count audit records from this time: `<N>d`, `<N>h`, an ISO date or datetime. `aiuc-1` only. |
| `--output FILE` | Write the JSON bundle here instead of stdout. |
| `--quiet` | Do not print the human-readable summary to stderr. |
| `--checkpoint-key-env VAR` | The environment variable holding the key a pruned, signed decision log's checkpoints are signed with. |

With `--profile aiuc-1`, at least one of `--log` and `--audit-log` is needed.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Bundle written; the decision log's chain verified (or no decision log was given). |
| 1 | Bundle written, but the decision log's chain does not verify. |
| 2 | Bad arguments, an unreadable decision log or audit log, or `--audit-log` / `--since` with `--profile art12`. |

## The AIUC-1 bundle

```json
{
  "schema": "aiuc-1-evidence",
  "schema_version": 1,
  "aiuc1_version": "Q4-2026",
  "airlock_version": "0.12.0",
  "sources": {"decision_log": {"chain_verified": true, "record_count": 8}, "audit_log": {"records": 4}},
  "partly_covered": ["A003", "B006", "D003", "E015"],
  "controls": [
    {
      "control": "D003.4",
      "requirement": "D003",
      "status": "Covered",
      "evidence_type": "Logs",
      "artifacts": ["audit_log", "decision_log"],
      "observed": {"approvals": {"by_approver": {"alice": 1, "bob": 1}, "by_verdict": {"deny": 1, "grant": 1}}}
    }
  ],
  "out_of_scope": [{"requirement": "A009", "title": "...", "why": "..."}],
  "disclaimer": "..."
}
```

(Shortened: the real bundle lists every control and every out-of-scope requirement.)

`observed` is filled only where a count reads directly off Airlock's records: refusals for
D003.1, rate-limit refusals for D003.2, calls carrying a tool origin and delegated calls for
D003.3, approvals by verdict and approver for D003.4, and the decision log's chain for
E015. Every other control's evidence is configuration or documentation, so its `observed`
is `null`. The approver names come from the approvers' own answers (`OversightResponse.approver`);
Airlock never fills one in.

From Python:

```python
from agent_airlock.conformance.aiuc1 import export_aiuc1_bundle
from agent_airlock.conformance.decision_log import DecisionLog

bundle = export_aiuc1_bundle(
    decision_log=DecisionLog("decisions.jsonl", verify_on_load=False),
    audit_log="airlock_audit.json",
)
```

See also: [`airlock audit summarize`](audit-summarize.md), which produces the audit-log
counts the bundle embeds, and the [AIUC-1 map](../compliance/aiuc-1.md).
