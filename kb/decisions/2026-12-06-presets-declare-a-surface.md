---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer), approving completeness plan item 1.4
recorded_by: Sattyam Jain
area: policies-and-presets
status: accepted
source: completeness plan item 1.4; PR #593 (0.13.0)
---
Every registered preset declares what it checks (`surface`: call, output, manifest, spawn, transport, config or policy). A `call` preset returns a `PresetBundle` that attaches to a policy (`to_guards()`, `attach(policy)`). Any other preset says where it plugs in (`use_instead`) and raises `PresetNotAttachable` when attached. The YAML loader, packs and policy files reach a factory only through `build_preset`: registered names only, arguments bound to the factory's signature, errors raised rather than swallowed. A ratchet test fails on an unclassified preset.

Why: at 0.12.0 about 20 of 84 presets did anything when handed to `@Airlock`. Most returned a dict of check callables nothing called, and the YAML loader and policy packs composed those dicts without applying them: a `claude-code-ci` pack gave objects, not protection.
