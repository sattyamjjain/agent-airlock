---
date: 2026-11-28
decided_by: Sattyam Jain (maintainer), work order
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-11-28; PR #552 (0.10.37)
---
A shell given a script file (`sh FILE`, `/bin/sh FILE`, `bash -x FILE`) is asked about when the policy has an ask rule, else denied, and the detail says the file was not read. An allow rule naming that exact path, with no glob, still allows it. Interpreters (`python script.py`) are still judged as the interpreter. Listed as a behaviour change: the docs had said the shell itself was judged.

Why: the shell runs text the policy never reads, and until 0.10.37 `allow=("sh *",)` admitted any file.
