---
date: 2026-12-13
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: fail-open review of feat/0.20.0, 2026-12-13 (0.20.0 work order, "do all the best recommended")
---
Known-secret masking in audit records and log lines follows four rules. A deferred result re-enters the secrets of the call that returned it for every step, report and streamed value. The masked forms include the ways a preview shows a value (`repr`, `ascii`, a JSON string body, `unicode_escape`, `repr` of its UTF-8 bytes) and the value with surrounding whitespace stripped, when that leaves 8 characters or more. An argument's name is masked as its value is. Preparing the forms never raises: an undecodable environment value is encoded with `surrogateescape`, any other lone surrogate with `surrogatepass`.

Why: the review found each gap with a probe against 0.20.0: a generator refused mid-stream wrote the secret in its refusal record, `repr` escaped a secret with a backslash or newline out of the exact form, a ghost argument named by the secret reached `stripped_args`, a file-mounted secret's trailing newline hid the bare value, and an undecodable `known_secret_env` value made every guarded call raise.
