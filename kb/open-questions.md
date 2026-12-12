# Open questions

Questions nobody has answered yet, each with who must answer it. When one is
answered, record the answer as a decision and delete the question here.

## Needs Sattyam

- **Who will be the second maintainer, and which three public adopters will 1.0 cite?**
  Discussions #635 and #636 are open; `ADOPTERS.md` lists nobody
  ([finish line](decisions/2026-12-10-finish-line-is-1-0.md)). Ask: Sattyam Jain.
  Raised 2026-12-06 by Sattyam Jain.
- **Do the remaining adaptive red-team seeds run: the bridge guard's seeds 7 to 9, and the
  SQL guard's seeds 1 to 9?** A safety stop ended SQL seed 1, and a stopped lane is not
  retried ([decision](decisions/2026-12-12-safety-stop-lane-not-run.md)); bridge seed 7 was
  stopped by hand so the rest would run against the fixed code, which shipped in 0.19.3.
  Campaigns start only on his word. Ask: Sattyam Jain. Raised 2026-12-12 by Sattyam Jain.
- **Should `[all]` include the strands, agent-framework, agno, dspy, llama-index and haystack
  extras?** None has a recorded reason to stay out, and on 2026-12-12 each resolved alongside
  `[all]` with no downgrade (pydantic-ai 2.81.0, mcp 2.3.0, pydantic 2.14.4 either way), so
  the only cost is install size. crewai and semantic-kernel stay out for their recorded pins.
  Changing what `[all]` installs is his call. Ask: Sattyam Jain. Raised 2026-12-12 by
  Sattyam Jain.

## Waiting on others

- **Will GitHub assign CVE IDs to GHSA-52hc-jp32-qrr3, GHSA-x5gw-p3qx-957x and
  GHSA-frh2-wmph-r344?** First requested 2026-11-01; requested again through the advisory
  API on 2026-12-12. Ask: GitHub's advisory review. Raised 2026-11-01 by Sattyam Jain.
- **Will the OpenTelemetry GenAI conventions adopt names for guard decisions on the
  tool-call span?** Airlock's proposal is a comment on
  open-telemetry/semantic-conventions-genai#239; Airlock adds no new GenAI attributes until
  they do ([decision](decisions/2026-12-12-otel-attributes-wait-for-semconv.md)). Ask: the
  OpenTelemetry GenAI working group. Raised 2026-12-08 by Sattyam Jain.
