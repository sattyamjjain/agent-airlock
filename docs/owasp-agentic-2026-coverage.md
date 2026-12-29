<!-- @generated from src/agent_airlock/owasp_agentic_coverage/agentic_coverage.yaml — do not edit by hand; regenerated and byte-diffed in tests/owasp_agentic_coverage/test_coverage_completeness.py -->

# OWASP Agentic 2026 coverage

Spec: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
Last verified (global): 2026-12-20

| Risk ID | Risk | Guard module | Preset | Test | Last verified | Measured block-rate | Advisory |
|---------|------|--------------|--------|------|---------------|---------------------|----------|
| ASI01 | Agent Goal Hijack (Partial) | `agent_airlock.validator` | `owasp_mcp_top_10_2026_policy` | `tests/test_validator.py` | 2026-12-20 | 100.0% (n=20) | [link](https://genai.owasp.org/agentic-applications-2026/asi01-agent-goal-hijack/) |
| ASI02 | Tool Misuse and Exploitation (Partial) | `agent_airlock.safe_types` | `flowise_cve_2025_59528_defaults` | `tests/test_safe_types.py` | 2026-12-20 | 100.0% (n=22) | [link](https://labs.cloudsecurityalliance.org/research/csa-research-note-flowise-mcp-rce-exploitation-20260409-csa/) |
| ASI03 | Identity and Privilege Abuse (Partial) | `agent_airlock.mcp_spec.step_up_scope_guard` | `mcp_step_up_scope_2026_07_defaults` | `tests/test_mcp_step_up_scope_preset.py` | 2026-12-20 | 100.0% (n=21) | [link](https://modelcontextprotocol.io/specification/2026-07-28) |
| ASI04 | Agentic Supply Chain Vulnerabilities (Partial) | `agent_airlock.mcp_spec.stdio_command_injection_guard` | `stdio_guard_ox_defaults` | `tests/mcp_spec/test_stdio_command_injection_guard.py` | 2026-12-20 | 100.0% (n=23) | [link](https://genai.owasp.org/agentic-applications-2026/asi04-agentic-supply-chain-vulnerabilities/) |
| ASI05 | Unexpected Code Execution / RCE (Partial) | `agent_airlock.capabilities` | `flowise_cve_2025_59528_defaults` | `tests/test_capabilities.py` | 2026-12-20 | 100.0% (n=5) | [link](https://labs.cloudsecurityalliance.org/research/csa-research-note-flowise-mcp-rce-exploitation-20260409-csa/) |
| ASI06 | Memory and Context Poisoning (Partial) | `agent_airlock.memory_write_gate` | `memory_write_defaults` | `tests/test_controls_0_17_0.py` | 2026-12-20 | 100.0% (n=20) | [link](https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/) |
| ASI07 | Insecure Inter-Agent Communication (Partial) | `agent_airlock.a2a` | `owasp_mcp_top_10_2026_policy` | `tests/test_a2a.py` | 2026-12-20 | not measured (n=0) | [link](https://genai.owasp.org/agentic-applications-2026/asi07-insecure-inter-agent-communication/) |
| ASI08 | Cascading Failures (Partial) | `agent_airlock.run_guard` | `owasp_mcp_top_10_2026_policy` | `tests/test_run_guard_0_10_29.py` | 2026-12-20 | not measured (n=0) | [link](https://genai.owasp.org/agentic-applications-2026/asi08-cascading-failures/) |
| ASI09 | Human-Agent Trust Exploitation (Partial) | `agent_airlock.honeypot` | `owasp_mcp_top_10_2026_policy` | `tests/test_honeypot.py` | 2026-12-20 | not measured (n=0) | [link](https://genai.owasp.org/agentic-applications-2026/asi09-human-agent-trust-exploitation/) |
| ASI10 | Rogue Agents (Partial) | `agent_airlock.quarantine` | `quarantine_defaults` | `tests/test_quarantine_0_17_0.py` | 2026-12-20 | not measured (n=0) | [link](https://genai.owasp.org/agentic-applications-2026/asi10-rogue-agents/) |

## What a Partial row leaves out

ASI02 Tool Misuse and Exploitation:

- Misuse that stays within policy: when every call is allowed on its own, only the flows, budgets and limits a policy names are checked
- Path, URL, shell and capability checks the host has not configured: strict types and ghost-argument stripping are on by default, the rest is opt-in
- A tool called without Airlock in front of it

ASI03 Identity and Privilege Abuse:

- Clearing an agent's memory and cached credentials between tasks or users: the host keeps them (MemoryWriteGate checks writes only)
- Token intent beyond audience and time: step 0.6 reads aud, exp and nbf, not the token's subject or purpose
- Device-code phishing that binds a tenant to an attacker's scopes across agents
- Issuing, rotating and revoking the keys SecurityPolicy.identity_keys trusts: an identity platform's job
- Permissions an agent gains outside a DelegationLease, and requests between agents that reach no guarded tool

ASI05 Unexpected Code Execution / RCE:

- Code that runs outside a guarded tool, such as a file written now and run later
- Process isolation by default: sandbox=True is opt-in and runs on E2B
- Shell and code-argument checks a policy has not set
