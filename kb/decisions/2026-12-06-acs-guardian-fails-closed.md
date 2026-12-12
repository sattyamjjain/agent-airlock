---
date: 2026-12-06
decided_by: Claude session, under Sattyam Jain's standing approval (following OWASP ACS decision D-036)
recorded_by: Sattyam Jain
area: doors
status: accepted
source: session 2026-12-06 (0.16.0); ACS review comments posted upstream as #832 on 2026-12-08
---
The OWASP ACS guardian on `airlock serve` (`POST /v1/acs`) sends `on_decision_failure:
deny` in its ServerHello and evaluates only `steps/toolCallRequest`. An escalation is
answered with deny, since ACS cannot ask a person on Airlock's behalf.

Why: ACS's own design decision D-036 says deny, but the published v0.1.0 text still
defaults to proceed, and anyone reading only the text would ship fail-open. Sattyam
approved raising the mismatch upstream for v0.2.0.
