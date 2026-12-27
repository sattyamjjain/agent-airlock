---
date: 2026-12-22
decided_by: Sattyam Jain
recorded_by: Claude session
area: call-path
status: accepted
source: AskUserQuestion in session, 2026-12-22 about 00:00 IST ("Hold for 1.4.0")
---
Under `SecurityPolicy(enforcement="shadow")` with an approver, a shell command the policy's
`shell_command_policy` refuses at step 2.77 is asked about, as a command its rules answer
`ask` is, instead of being recorded and run. The approver's denial, timeout or failure
refuses the call as an enforced refusal (no shadow record entry, no `shadow` mark on its
`on_blocked` call); its grant runs the call, whose shadow record names what step 2.77 found.
With no approver, and in enforce mode, nothing changes. It ships in the 1.4.0 minor
release, not a 1.3.x patch.

Only an approver the policy itself names is asked. A door (`airlock serve`, `check`, `hook`)
installs a stand-in approver when the policy names none, which hands an escalation to the host
(an "ask", which every host but Claude Code reads as deny); that one installed object is
recorded (`core._stand_in`, by identity) and never asked here, so a door keeps 1.3.10's
verdict, allow with a shadow record. A mark on the class was inherited by subclasses and
metaclasses (first review round), so the same class, or a subclass, given as the policy's own
approver is asked. This is the behaviour the ruling approved ("with no approver, nothing
changes"), so it needed no new ruling.

Why: an `ask` verdict reaches the approver, whose denial shadow mode never waives, but a
deny was waived without reaching anyone, so a reading that turned an ask into a deny let the
call run unasked. Step 2 already asks about a tool it would escalate rather than waive its
denial. What shadow mode may waive changes only in a minor release with the maintainer's
say-so (`kb/areas/call-path.md`), so the fix was held for 1.4.0.
