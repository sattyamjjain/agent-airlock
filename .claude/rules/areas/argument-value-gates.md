---
paths:
  - "src/agent_airlock/shell_command_policy.py"
  - "src/agent_airlock/_git_remotes.py"
  - "src/agent_airlock/_filter_scripts.py"
  - "src/agent_airlock/tool_arg_sink_guard.py"
  - "src/agent_airlock/argument_secret_guard.py"
  - "src/agent_airlock/ssrf_egress_guard.py"
  - "src/agent_airlock/network.py"
  - "src/agent_airlock/filesystem.py"
  - "src/agent_airlock/safe_types.py"
  - "src/agent_airlock/pinned_dns.py"
  - "src/agent_airlock/_url_paths.py"
  - "src/agent_airlock/_url_host.py"
  - "src/agent_airlock/computer_use_guard.py"
  - "src/agent_airlock/memory_write_gate.py"
  - "src/agent_airlock/egress_volume_guard.py"
  - "src/agent_airlock/ap2_mandate_guard.py"
  - "src/agent_airlock/_risky_text.py"
---
# Argument value gates: read before changing
- Unreadable input (too deep, self-containing, an unexpected shape) is refused, never skipped. What a gate cannot follow it asks about or denies, never allows.
- A refusal names the argument and the kind of problem, never the whole value or the deny rule.
- Every existing shell test stays green unchanged; if one breaks, the change is wrong. Check each option spelling against the man page on the box first.
- Changing `ShellCommandPolicy.canonical()` or the default `redirect_deny` moves every shell policy digest: a listed behaviour change.
- A new private or metadata range goes into all four predicates (`network._is_private_ip`, `ssrf_egress_guard._blocked_reason`, `safe_types._resolved_ip_is_internal`, the LAN guard's `_is_lan_bound`), never into `is_blocked_ipv6_range`, which a signed CVE fixture pins.
- The SSRF guard admits http, https, ws and wss by default; a caller connects only to `checked_ips` or inside `pinned_resolution`.
- Step 3 reads only `FilesystemPolicy.deny_patterns`; `DEFAULT_PATH_DENY_PATTERNS` guards `SafePath` arguments only.
- `TOOL_ARG_SINK_CVES` stays the nine October CVEs; name newer ones in docstrings.
Full context: kb/areas/argument-value-gates.md
