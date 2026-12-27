---
date: 2026-12-26
decided_by: Sattyam Jain
recorded_by: Claude session
area: policies-and-presets
status: accepted
source: 'session 2026-12-26: two rulings on the RunGuard, passed on by the lead session'
---
1. Arguments that fail strict validation halt a run only when `validation_error` is in the
   `RunGuard`'s `halt_on`, for a tool in `irreversible_tools` too. Otherwise the call is
   refused and can be retried.
2. Through the engine (the doors and `ToolCallGate`), a kill-switch refusal and the refusal
   of a policy no door can apply latch no halt. Each call is refused while the cause lasts,
   and the session goes on once it is lifted. Every other refusal before the policy step
   halts as the guard says. `@Airlock` itself still halts on a kill-switch refusal.

Why: a wrong argument type is the model's to correct, so ending the run over it costs more
than it protects. A freeze and a policy a door cannot apply are the operator's: every call is
already refused while they last, and a door's session stays halted for a day, so a latched
halt would refuse sessions long after the operator had put things right.
