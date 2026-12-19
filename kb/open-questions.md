# Open questions

Questions nobody has answered yet, each with who must answer it. When one is
answered, record the answer as a decision and delete the question here.

## Needs Sattyam

- **Who will be the second maintainer, and who will be the first three public adopters?**
  Discussions #635 and #636 are open; `ADOPTERS.md` lists nobody. Since 2026-12-13 neither
  holds back 1.0 ([why](decisions/2026-12-13-1-0-ships-after-0-21-2.md)). Ask: Sattyam Jain.
  Raised 2026-12-06 by Sattyam Jain.
- **Should `airlock run` mask a server's own requests and notifications?** Since 1.3.6 it
  masks every answer and a server's log messages (`notifications/message`). A server's
  requests (`sampling/createMessage`, `elicitation/create`, `roots/list`) and its other
  notifications (progress, list changes) pass as sent, so a secret a server writes there
  reaches the client. Masking them changes what the client shows a person and what a
  sampling request hands the model. Ask: Sattyam Jain. Raised 2026-12-19 by the 1.3.6
  release.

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
