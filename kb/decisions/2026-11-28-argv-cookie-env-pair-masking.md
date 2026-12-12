---
date: 2026-11-28
decided_by: Sattyam Jain (maintainer), work order
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: session 2026-11-28; PR #552 (0.10.37)
---
Output masking reads three more shapes. A flag named by a secret label (`--token`, `--password`, `--api-key`, `--client-secret`; `-p` is not a label), then whitespace or a list separator and a value of 8+ characters: the value is masked. Every `Cookie:` value is masked with its name kept, harmless ones such as `theme=dark` included; `Set-Cookie:` has its first pair's value masked. A JSON object whose `name` or `key` is a secret name has its `value` masked; other names (LOG_LEVEL) are kept.

Why: secrets in these shapes passed unmasked, because no label the patterns read sat next to the value.
