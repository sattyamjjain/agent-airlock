---
date: 2026-09-26
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: call-path
status: accepted
source: maintainer session 2026-09-26; 0.10.14 (CHANGELOG)
---
The budget gates read the model tier, input-token count and model id only from the host's context metadata (`_call_metadata`), never from tool arguments. `_airlock_tier` and `_airlock_input_tokens` in a call's keyword arguments are now ordinary arguments, stripped or refused as ghosts.

Why: the model writes the keyword arguments. Until 0.10.14 those two were popped before the ghost check and outranked the host's tags, so a model could lower its own budget estimate or pick its tier, and not even `unknown_args="block"` stopped it. The same rule later covered token claims, the transport declaration and the call id.
