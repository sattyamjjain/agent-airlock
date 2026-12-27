---
date: 2026-12-26
decided_by: Sattyam Jain
recorded_by: Claude session
area: argument-value-gates
status: accepted
source: 'session 2026-12-26: two questions on what a program word may be'
---
1. A brace word where a program stands is read as each of its expansions, and a glob there as
   any program it may name. The line is refused if any reading is.
2. A value set after `&&` or `||` counts as one the line may give, beside the value before it. It
   is refused when that value meets a deny rule; `[ -d x ] && X=ls; $X m` stays allowed.

Why: the shell decides which reading happens, and the policy cannot tell. A reading only adds
refusals and never satisfies an allow rule.
