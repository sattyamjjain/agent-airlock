---
date: 2026-10-02
decided_by: Sattyam Jain (maintainer), who approved the 0.10.21 release that set the rule
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: 0.10.21 release, 2026-10-02 (memory notes); extended in 0.10.24, 0.10.26 and 0.10.28; restated in src/agent_airlock/mcp_spec/CLAUDE.md
---
A guard reads every shape an input field can take, or refuses it. A field it reads as a
string it also reads as a sequence (a mapping for `env`). Any other shape, a non-string item,
input deeper than 32 levels or containing itself, and any exception raised inside the guard
end in a refusal, never a skip or a crash.

Why: until 0.10.21 a list `command` walked past both spawn guards. Later audits found six
more guards skipping shapes (0.10.24) and five crashing on top-level shapes (0.10.26). Each
skip was a working bypass of a security check, and a crash is not a verdict.
