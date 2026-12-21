---
date: 2026-12-20
decided_by: Sattyam Jain
recorded_by: Claude session
area: argument-value-gates
status: accepted
source: session 2026-12-20 ("do 1 doc is fine"), on a finding of the 1.3.8 fail-open review
---
An object the host's own code passes as an argument is read through its own methods, and that
is documented as a limit rather than fixed. The value gates walk a `list` or `dict` subclass
with its own `__iter__` and `items()`, and step 5 and a bound `SSRFEgressGuard` read a `bytes`
subclass through its `__bytes__`, so a subclass that leaves out or replaces a value is read as
it says. A `str` subclass is read as the characters it holds by the URL checks and the dispatch
check.

Why: tool arguments a model writes arrive as JSON, which gives plain `str`, `list` and `dict`.
Only host code can build such an object, and host code is inside the trust boundary. Reading
every container through its base type's iterators in every gate is a change across the walk,
with two reviews and a differential, for a case no model output can reach.

The limit is stated in `docs/security/limits.md` and in "What the call-path checks cannot see"
in `docs/getting-started/configuration.md`. Reopen it if an agent framework is found to hand a
tool a subclass built from model output.
