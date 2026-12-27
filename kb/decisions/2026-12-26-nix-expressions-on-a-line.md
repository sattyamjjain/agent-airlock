---
date: 2026-12-26
decided_by: Sattyam Jain
recorded_by: Claude session
area: argument-value-gates
status: accepted
source: 'session 2026-12-26: two questions on Nix'
---
1. A Nix expression written on the line (`-E`, `--expr`) is refused for every Nix program, `nix
   eval --expr '1 + 1'` included, and so is an expression a URL names. A local expression file
   stays allowed and is not read.
2. A `-p` operand may be a plain attribute path or exactly one of two shapes:
   `NAME.withPackages(ps: with ps; [ NAME ... ])` and `NAME.withPackages(ps: [ ps.NAME ... ])`.

Why: a Nix expression is a program that can run commands while it is evaluated, and the policy
does not read the language. The two shapes are what people write to get a Python with packages.
