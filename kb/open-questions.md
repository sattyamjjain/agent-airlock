# Open questions

Questions nobody has answered yet, each with who must answer it. When one is
answered, record the answer as a decision and delete the question here.

## Needs Sattyam

- **Who will be the second maintainer, and who will be the first three public adopters?**
  Discussions #635 and #636 are open; `ADOPTERS.md` lists nobody. Since 2026-12-13 neither
  holds back 1.0 ([why](decisions/2026-12-13-1-0-ships-after-0-21-2.md)). Ask: Sattyam Jain.
  Raised 2026-12-06 by Sattyam Jain.
- **Should Airlock ship its argument contract as a plug-in for Microsoft's Agent Governance
  Toolkit, as well as standing alone?** The 2026-12-19 run (`benchmarks/vs_agt/RESULTS.md`,
  toolkit core 5.0.0) found a tie on the toolkit's ground, 11 of 11 scenarios on both
  (identity, signed identity, delegation, Cedar, approval; Rego run on neither). Under each
  project's strictest documented setting Airlock refused 12/12 malformed calls and 106/106
  block-rate attacks against the toolkit's 2/12 and 100/106, and neither refused a benign
  call. The toolkit documents an extension point: `agent_os.policies.PolicyEvaluator.
  add_backend()` (its tutorial 08 at v5.0.0), consulted only when no YAML rule matches.
  `examples/agt_policy_backend.py` (120 lines) runs Airlock's contract there and made 6/6
  decisions as expected. `govern()`, the toolkit's quick-start API, takes an `advisory=`
  check that runs only after a policy allows, which its tutorial 36 calls non-deterministic
  defense in depth; the example does not use it. On 2026-12-19 GitHub showed 6,674 stars for the toolkit and 25 for Airlock.
  Ask: Sattyam Jain. Raised 2026-12-19 by Sattyam Jain.
- **Should `airlock run` mask a server's own requests and notifications?** Since 1.3.6 it
  masks every answer and a server's log messages (`notifications/message`). A server's
  requests (`sampling/createMessage`, `elicitation/create`, `roots/list`) and its other
  notifications (progress, list changes) pass as sent, so a secret a server writes there
  reaches the client. Masking them changes what the client shows a person and what a
  sampling request hands the model. Ask: Sattyam Jain. Raised 2026-12-19 by the 1.3.6
  release.
- **Should the `# noqa`s for rules ruff does not select go, with RUF100 turned on in CI?**
  323 carry a reason (`BLE001` on 163 broad `except`s, `S603`, `ARG001` where a per-file
  ignore covers it, `N802`, `N803`, `S310` and others) and suppress nothing under the
  repository's ruff selection; they are kept as markers of intent, and seven of them mark a
  line their own rule would not flag either. Stripping them (keeping each reason as a plain
  comment) and adding `RUF100` would stop a dead suppression from coming back
  ([decision](decisions/2026-12-20-suppressions-carry-a-reason.md)). Ask: Sattyam Jain.
  Raised 2026-12-20 by the suppression-reasons change.

## Waiting on others

- **Will GitHub assign CVE IDs to GHSA-52hc-jp32-qrr3, GHSA-x5gw-p3qx-957x,
  GHSA-frh2-wmph-r344, GHSA-4v4f-rrh9-85cq, GHSA-8r5h-h286-w7hq, GHSA-rqr7-c9mm-mjmq,
  GHSA-w7qh-w6q2-hcr8, GHSA-5rvj-qjm9-6f48 and GHSA-27rw-4v7q-3q4w?** The first three were
  requested 2026-11-01 and again through the advisory API on 2026-12-12; the fourth on
  2026-12-12, the next two on 2026-12-13, the seventh on 2026-12-15 and the last two on
  2026-12-16, each when it was published. Ask: GitHub's advisory review. Raised
  2026-11-01 by Sattyam Jain.
- **Will the OpenTelemetry GenAI conventions adopt names for guard decisions on the
  tool-call span?** Airlock's proposal is a comment on
  open-telemetry/semantic-conventions-genai#239; Airlock adds no new GenAI attributes until
  they do ([decision](decisions/2026-12-12-otel-attributes-wait-for-semconv.md)). Ask: the
  OpenTelemetry GenAI working group. Raised 2026-12-08 by Sattyam Jain.
