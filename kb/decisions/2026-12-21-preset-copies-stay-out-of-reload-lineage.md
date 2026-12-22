---
date: 2026-12-21
decided_by: Claude session (the 1.3.10 lead)
recorded_by: Claude session
area: policies-and-presets
status: accepted
source: session 2026-12-21, the round-1 wrap-up of the 1.3.10 door branch
---
Only a policy-file reload links a policy to the one that replaces it. `load_policy_file`
calls `SecurityPolicy._adopt_state(previous)` with `replaces=True` (the default), and the
replacement becomes the newest of the old policy's lineage. `policy_presets._policy_with`,
behind `PresetBundle.attach()` and `attach_presets`, passes `replaces=False`: the copy takes
the state the policy holds when the preset attaches and links to nothing, as in 1.3.9.

Why: the link exists for a call that resolved a policy before a reload and reaches the rate
check or a revocation after it. A preset copy replaces nothing; the policy it was made from
stays in use beside it. Linked, the two shared revocations both ways and a new agent's
per-agent bucket, and so did two copies of one policy, while `attach()` says the policy it
extends is not changed. Every effect was stricter, but a host running two copies with their
own limits got one.

`tests/test_readings_1_3_10.py::TestAPresetCopyKeepsItsOwnState` holds it.
