---
date: 2026-11-26
decided_by: Claude Code session
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-11-26; PR #546 (0.10.37); CVE-2026-134492
---
IPv6 site-local `fec0::/10` is refused by `SafeURL` (as a literal and after resolution), the LAN guard, `network._is_private_ip` and the SSRF guard's `_blocked_reason`. `network.is_blocked_ipv6_range("fec0::1")` stays False.

Why: Python marks `fec0::/10` site-local but neither private nor reserved, so it passed every check. `is_blocked_ipv6_range` is pinned by the signed CVE-2026-41361 fixture, which counts its eight ranges and names `fec0::` as just outside them. A signed fixture is not edited to make room, so each caller refuses site-local itself.
