<!-- @generated from src/agent_airlock/frameworks_coverage/frameworks_coverage.yaml: do not edit by hand; regenerate with python3 scripts/gen_frameworks_coverage.py --write. Byte-diffed in tests/frameworks_coverage/test_frameworks_coverage.py -->

# CSA AI Controls Matrix map

- Source: CSA AI Controls Matrix (AICM), Cloud Security Alliance, version 1.1.1, released 2026-08-04 (https://cloudsecurityalliance.org/artifacts/ai-controls-matrix-v1-1)
- Read from https://cloudsecurityalliance.org/download/artifacts/aicm-machine-readable-bundle-json-yaml-oscal (SHA-256 `9fcc04ffdd0e88077331c3c650d1b7d5441370690d6b1a3f3f39c516a50741d2`)
- Rows last verified 2026-12-07, and re-verified at least every 183 days: this map's test fails after that until every row has been checked against the current release

AICM v1.1 was released on 2026-06-22. The rows follow CSA's machine-readable bundle, published 2026-08-04 (AICM 1.1.1 with AI-CAIQ 1.1.0, generated 2026-07-22): 247 controls in 18 domains.

Each AICM control, and what agent-airlock maps to in it. AICM controls ask an organisation to define, implement and evaluate processes, procedures and technical measures; a library supplies at most part of a technical measure and produces evidence for the rest, so most controls here are Partly or Out of scope. Control IDs and short paraphrases only: the control text is CSA's, in the AICM. A row whose ID lists several controls stands for all of them.

agent-airlock is not affiliated with or endorsed by the Cloud Security Alliance, and nothing on this page makes a system compliant with, or certified under, the AICM, the AI-CAIQ or CSA STAR.

Each row says what the item maps to in agent-airlock and what Airlock produces evidence for; no row says the item is met. **Covered**: the item's technical measure, as it applies to the tool calls an agent makes, runs on the `@Airlock` call path and a test pins it; the adopter still turns it on, writes the policy and keeps the records. **Partly**: Airlock implements part of it, or a helper the host calls; the rest belongs to another layer, named in the row. **Not covered**: the item fits a tool-call layer and Airlock has no code for it. **Out of scope**: another layer owns the item, named first in the row.

## Summary

| Status | Items |
|--------|-------|
| Covered | 1 |
| Partly | 35 |
| Not covered | 0 |
| Out of scope | 211 |

## A&A: Audit & Assurance

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| A&A-01, A&A-02, A&A-03, A&A-04, A&A-05, A&A-06 | Audit and assurance programme | Out of scope | Org policy: audit policies, independent assessments, audit planning and remediation are run by the organisation and its auditors. Airlock's logs are evidence they can collect. | none |

## AIS: Application & Interface Security

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| AIS-08 | Secure the APIs the service exposes and calls | Partly | For the tool calls an agent makes, each call is authorised, its arguments validated and its token audience checked, and MCP request headers can be checked against the body. API key management, the service's own endpoints and their annual review are the organisation's. | `allowlist`, `identity-roles`, `token-audience`, `strict-validation`, `header-integrity`, `red-team`, `audit-review` |
| AIS-09 | Validate, filter or block input against adversarial and failure patterns | Partly | Tool-call arguments are validated in strict mode and screened for invented fields, shell syntax, unsafe commands, secrets, serialized payloads, paths and URLs. User prompts and other inputs to the model are another layer's. | `strict-validation`, `ghost-args`, `arg-sink`, `shell-policy`, `arg-secrets`, `deserialization`, `paths`, `endpoints` |
| AIS-10 | Validate, filter or block output against adversarial and failure patterns | Partly | Tool results are masked for secrets and personal data, screened for injected instructions, held to size and type, and cut to a length. The model's own responses to users are another layer's. | `output-masking`, `known-secrets`, `output-trust`, `output-policy`, `output-truncation` |
| AIS-11 | Set security boundaries for agents | Partly | At the tool boundary Airlock is that boundary: allowlists, capabilities, path and URL scopes, delegation ceilings, the network airgap and sandboxing. Boundaries in the network, identity and data layers are drawn there. | `allowlist`, `capabilities`, `paths`, `endpoints`, `delegation`, `airgap`, `sandbox` |
| AIS-13 | Run AI tools and plugins in isolated sandboxes | Partly | A tool decorated for the sandbox runs in an E2B Firecracker microVM and is refused when the sandbox fails; every guarded tool can run inside the network airgap. Tools not decorated for the sandbox run in the host process. | `sandbox`, `airgap` |
| AIS-14 | Protect caches in GenAI systems | Out of scope | Infrastructure: prompt, embedding and response caches live in the serving stack and its stores, which Airlock does not run. | none |
| AIS-15 | Let the model tell instructions apart from data | Partly | Flagged tool output can be enveloped as untrusted data before the model reads it. Separating system instructions from user input in the prompt is the host's. | `output-trust` |
| AIS-01, AIS-02, AIS-03, AIS-04, AIS-05, AIS-06, AIS-07, AIS-12 | Application security policy, baselines, metrics, lifecycle, testing, deployment, remediation and source code | Out of scope | Org policy: application security policies, baselines, metrics, the secure development lifecycle, testing strategy, deployment, vulnerability remediation and source code management are the organisation's programme. | none |

## BCR: Business Continuity Management and Operational Resilience

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| BCR-01, BCR-02, BCR-03, BCR-04, BCR-05, BCR-06, BCR-07, BCR-08, BCR-09, BCR-10, BCR-11 | Business continuity and operational resilience | Out of scope | Org policy: continuity strategy, plans, exercises, backups, disaster response and equipment redundancy belong to the organisation and its infrastructure. | none |

## CCC: Change Control and Configuration Management

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| CCC-04 | Authorise changes to the assets the service uses | Partly | For MCP tools and servers, a changed tool definition is refused until re-pinned, and a server launch or tool admission needs a signed manifest or clearance, where the host wires them. The change procedure for other assets is the organisation's. | `tool-pins`, `signed-manifest`, `attested-admission` |
| CCC-07 | Detect and report drift from the configuration baseline | Partly | Drift from three baselines is detected: a tool definition that no longer matches its pin is refused, an unrecognised interpreter startup hook is warned about or refused, and a frozen policy changed in process refuses every call. Baselines of the rest of the system, and notifying people of drift, are the operator's. | `tool-pins`, `startup-hooks`, `frozen-policy` |
| CCC-01, CCC-02, CCC-03, CCC-05, CCC-06, CCC-08, CCC-09 | Change management policy, testing, technology, agreements, baselines, exceptions and rollback | Out of scope | Org policy: change management policies, quality testing, change agreements, baselines, exception handling and rollback are the organisation's change process. | none |

## CEK: Cryptography, Encryption & Key Management

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| CEK-01, CEK-02, CEK-03, CEK-04, CEK-05, CEK-06, CEK-07, CEK-08, CEK-09, CEK-10, CEK-11, CEK-12, CEK-13, CEK-14, CEK-15, CEK-16, CEK-17, CEK-18, CEK-19, CEK-20, CEK-21 | Cryptography, encryption and key management | Out of scope | Org policy: the encryption and key management programme covers the organisation's keys and data. Airlock's receipt keyring rotates and revokes only the keys that sign its own receipts. | none |

## DCS: Datacenter Security

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| DCS-01, DCS-02, DCS-03, DCS-04, DCS-05, DCS-06, DCS-07, DCS-08, DCS-09, DCS-10, DCS-11, DCS-12, DCS-13, DCS-14, DCS-15, DCS-16, DCS-17, DCS-18 | Datacenter and physical security | Out of scope | Physical: datacenter sites, equipment, physical access, media handling and environmental systems are physical controls. | none |

## DSP: Data Security and Privacy Lifecycle Management

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| DSP-07 | Build security in by design and by default | Partly | Airlock's own defaults lean secure: tool output and audit previews are masked unless turned off, default deny makes an empty allowlist refuse everything, and a guard that cannot decide refuses. The rest of the system's design is the organisation's. | `output-masking`, `audit-masking`, `allowlist`, `guard-errors` |
| DSP-08 | Build privacy in by design, with private settings by default | Partly | Personal data is masked in tool results and in audit previews by default, and a logging filter can mask the host's own logs. Privacy settings elsewhere in the system are the organisation's. | `output-masking`, `audit-masking`, `log-redaction` |
| DSP-10 | Protect personal and sensitive data in transfer and keep its use in scope | Partly | Secrets and personal data in tool arguments can be refused or masked, URLs are held to allowed endpoints, the volume sent to each destination is metered, and tainted data can be kept from sinks. Transport encryption and legal scope are other layers'. | `arg-secrets`, `endpoints`, `egress-volume`, `data-flow` |
| DSP-17 | Protect sensitive data through its lifecycle | Partly | Where sensitive data crosses a tool call, it is masked in results and logs, refused or masked in arguments, and withheld when it carries an operator's confidentiality marker. Its storage and the rest of its lifecycle are the data layer's. | `output-masking`, `known-secrets`, `arg-secrets`, `audit-masking`, `output-policy` |
| DSP-01, DSP-02, DSP-03, DSP-04, DSP-05, DSP-06, DSP-09, DSP-11, DSP-12, DSP-13, DSP-14, DSP-15, DSP-16, DSP-18, DSP-19, DSP-20, DSP-21, DSP-22, DSP-23, DSP-24 | Data governance, data subject rights and training-data controls | Out of scope | Org policy: data policies, disposal, inventory, classification, flow documentation, stewardship, impact assessments, data subject rights, sub-processing, retention, location and provenance are the organisation's data programme, and poisoning, privacy techniques, integrity and relevance of training data are the model pipeline's. | none |

## GRC: Governance, Risk and Compliance

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| GRC-15 | Keep the AI system under human oversight and control | Partly | People can hold chosen calls for approval, stop a fleet with the kill switch, quarantine an agent, run or tool, and halt a run. The oversight process, and meeting regulatory requirements, are the organisation's. | `approvals`, `irreversible-approval`, `kill-switch`, `halt-latch`, `quarantine` |
| GRC-01, GRC-02, GRC-03, GRC-04, GRC-05, GRC-06, GRC-07, GRC-08, GRC-09, GRC-10, GRC-11, GRC-12, GRC-13, GRC-14 | Governance, risk management, policy and AI ethics programme | Out of scope | Org policy: governance and risk programmes, policy reviews, exceptions, the security programme, regulatory mapping, acceptable use, impact, bias and explainability assessments and the ethics committee are the organisation's. | none |

## HRS: Human Resources

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| HRS-01, HRS-02, HRS-03, HRS-04, HRS-05, HRS-06, HRS-07, HRS-08, HRS-09, HRS-10, HRS-11, HRS-12, HRS-13, HRS-14, HRS-15 | Human resources and staff training | Out of scope | People: screening, employment terms, acceptable use, awareness and AI competency training concern staff, not software. | none |

## IAM: Identity & Access Management

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| IAM-04 | Separate duties in system access | Partly | A tool can require roles the caller must hold, and an escalated call is decided by an approver other than the agent. Separation of duties across the organisation's systems is set in its access process. | `identity-roles`, `approvals` |
| IAM-05 | Grant least privilege | Partly | For an agent's tool calls, allowlists, capability grants, path and URL scopes and lease targets enforce the least privilege the operator sets. Privileges outside tool calls are granted elsewhere. | `allowlist`, `capabilities`, `paths`, `endpoints`, `leases` |
| IAM-07 | Remove or change access promptly | Partly | An agent, run or tool can be quarantined at once, across processes when the store is a file, and a standing grant can be revoked. De-provisioning identities is the identity provider's. | `quarantine`, `approvals` |
| IAM-10 | Time-limit privileged access and stop it accumulating | Partly | Time windows can limit when a tool may be called, leases meter each use, standing grants can be revoked, and a delegated run can only narrow its parent's policy, so privileges do not accumulate down a chain. Privileged roles in the identity provider are managed there. | `rate-limits`, `leases`, `approvals`, `delegation` |
| IAM-12 | Tie every identity's activity to a unique id | Partly | A policy can refuse calls with no agent id, and every audit record names the agent and session ids and the delegation chain. Issuing unique ids is the identity provider's. | `identity-roles`, `audit-log`, `audit-attribution` |
| IAM-13 | Authenticate access strongly; give system identities certificates or equivalent | Partly | Agent identities can be Ed25519-signed, and each call can be held to the audience of a token the host verified. Multifactor authentication and the authentication itself are the identity provider's. | `signed-identity`, `token-audience` |
| IAM-14 | Manage authentication credentials securely | Partly | Airlock keeps credentials out of what it passes on: known secret values are masked in tool output, secrets in arguments can be refused, and an MCP proxy can limit which credentials a tool uses. Storing and rotating credentials is the vault's. | `known-secrets`, `arg-secrets`, `credential-scope` |
| IAM-15 | Check that access to data and functions is authorised | Partly | Every guarded call is authorised before it runs: the tool, the caller's identity and roles, the tenant's policy, and the paths, URLs and lease targets in its arguments, with external policy engines where configured. Access by people and by other systems is authorised elsewhere. | `allowlist`, `identity-roles`, `tenant-resolver`, `paths`, `endpoints`, `leases`, `policy-engines` |
| IAM-18 | Restrict an agent to the tools and plugins its use case needs | Covered | Tools outside the allowlist are refused on the call path, an empty allowlist refuses every tool under default deny, capabilities and roles narrow it further, and for a stdio MCP server airlock run refuses tools no listing showed. The operator decides which tools a use case needs. | `allowlist`, `capabilities`, `identity-roles`, `stdio-proxy` |
| IAM-01, IAM-02, IAM-03, IAM-06, IAM-08, IAM-09, IAM-11, IAM-16, IAM-17 | Identity policies, inventory, provisioning, reviews, privileged roles, need-to-know and output editing | Out of scope | Identity provider: identity and credential policies, the identity inventory, provisioning, access reviews, segregation of privileged roles, customer approval of privileged access, need-to-know policy and roles for editing model output belong to the identity provider and the access process. | none |

## IPY: Interoperability & Portability

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| IPY-01, IPY-02, IPY-03, IPY-04 | Interoperability and portability | Out of scope | Org policy: interoperability policy, interface availability and data portability terms are commitments the service provider makes to its customers. | none |

## I&S: Infrastructure Security

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| I&S-03 | Restrict communication to authenticated, authorised connections | Partly | Tool calls can only reach allowed endpoints, a tool's own connections are checked by the airgap, token audience is checked and a post-quantum key exchange can be required. Encrypting and monitoring traffic between services is the network's. | `endpoints`, `airgap`, `token-audience`, `pq-transport` |
| I&S-06 | Segment and segregate tenants | Partly | Each call can get its tenant's policy from the workspace id the host sets, never from an argument the model writes. Segregating tenants' data and infrastructure is the platform's. | `tenant-resolver`, `identity-roles` |
| I&S-01, I&S-02, I&S-04, I&S-05, I&S-07, I&S-08, I&S-09 | Infrastructure policy, capacity, hardening, environments, migration, architecture and network defence | Out of scope | Infrastructure: infrastructure and virtualisation policy, capacity planning, OS hardening, environment separation, migration, network architecture and network defence belong to the platform. | none |

## LOG: Logging and Monitoring

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| LOG-02 | Secure and retain audit logs | Partly | The decision log is hash-chained with signed checkpoints, so tampering is detectable, and the audit log rotates and deletes rotated files past a retention age. Access control and storage of the logs are the platform's. | `decision-log`, `audit-retention` |
| LOG-03 | Monitor security events and alert the people responsible | Partly | Every refusal is a security event in the audit log, spans can be traced, and alert rules send a log or webhook alert at a threshold. Events in the infrastructure, and who gets the alert, are the operator's. | `audit-log`, `alerts`, `telemetry` |
| LOG-05 | Correlate audit logs to find anomalies, and act on them | Partly | Audit summaries, SIEM exports, an anomaly detector the host feeds and threshold alerts support detection. Correlation across systems and the response process are the SIEM's and the operator's. | `audit-review`, `siem-export`, `anomaly`, `alerts` |
| LOG-07 | Decide and document which events are logged | Partly | Airlock logs a fixed, documented record for every guarded call, refused calls included. Deciding the logging scope for the whole system, and reviewing it, is the organisation's. | `audit-log`, `audit-attribution` |
| LOG-08 | Detect and scrub sensitive data in logs | Partly | Audit previews are masked for personal data and secrets whatever the output setting, and a logging filter masks the host's own records where installed. Logs Airlock neither writes nor filters are scrubbed elsewhere. | `audit-masking`, `log-redaction` |
| LOG-09 | Write audit records with the relevant security information | Partly | Each guarded call is a record with time, tool, verdict, identity, rule, layer, approvals, delegation chain and masked previews, and a decision log can add digests. Records for the rest of the system come from it. | `audit-log`, `audit-attribution`, `decision-log` |
| LOG-10 | Protect audit records from access, change and deletion | Partly | The decision log's hash chain and signed checkpoints make a changed or removed entry detectable. Preventing access and deletion is the storage's. | `decision-log` |
| LOG-14 | Report failures and anomalies of the monitoring system | Partly | When the decision log cannot be written, an admitted call is refused as policy_indeterminate, its error naming the decision log, rather than run unrecorded. Notifying the accountable party is the operator's. | `decision-log` |
| LOG-15 | Log and monitor input events | Partly | The input of every guarded tool call is logged as a masked preview with its metadata. Prompts and other inputs to the model are logged elsewhere. | `audit-log`, `audit-masking` |
| LOG-16 | Log and monitor output events | Partly | The output of every guarded tool call is logged as a masked preview with its metadata, and spans can be traced. The model's responses are logged elsewhere. | `audit-log`, `audit-masking`, `telemetry` |
| LOG-01, LOG-04, LOG-06, LOG-11, LOG-12, LOG-13 | Logging policy, log access, clock sync, cryptographic and key logging, physical access logs | Out of scope | Infrastructure: logging policy, access to the logs, a reliable time source, monitoring of cryptographic operations and key lifecycles, and physical access logs belong to the organisation and the platform that stores the logs. | none |

## MDS: Model Security

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| MDS-01, MDS-02, MDS-03, MDS-04, MDS-05, MDS-06, MDS-07, MDS-08, MDS-09, MDS-10, MDS-11, MDS-12, MDS-13 | Model security | Out of scope | Model: training pipeline security, artifact scanning, model documentation, adversarial analysis and hardening, integrity checks, signing, monitoring, failure handling, open-model risk and model formats concern the model, which Airlock never handles. | none |

## SEF: Security Incident Management, E-Discovery, & Cloud Forensics

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| SEF-07 | Respond to security incidents in time, by category and severity | Partly | Responders get containment tools: a signed fleet-wide freeze, quarantine of an agent, run or tool, run halts, and alert rules. The response process, its categories and its testing are the organisation's. | `kill-switch`, `quarantine`, `halt-latch`, `alerts` |
| SEF-01, SEF-02, SEF-03, SEF-04, SEF-05, SEF-06, SEF-08, SEF-09, SEF-10 | Incident management policy, plans, testing, metrics, triage, notification, records and contacts | Out of scope | Incident response: incident policies, plans, exercises, metrics, triage, breach notification, records and contacts are the organisation's incident process. | none |

## STA: Supply Chain Management, Transparency, and Accountability

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| STA-01, STA-02, STA-03, STA-04, STA-05, STA-06, STA-07, STA-08, STA-09, STA-10, STA-11, STA-12, STA-13, STA-14, STA-15, STA-16 | Supply chain management, transparency and accountability | Out of scope | Supply chain: supply chain policy, the shared responsibility model, inventories, bills of material, agreements and assessments are commitments between organisations. | none |

## TVM: Threat & Vulnerability Management

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| TVM-13 | Apply guardrails to the AI system and keep evaluating them | Partly | Airlock is a set of guardrails on tool calls: allowlists, strict validation, argument and shell checks, output screening and approvals, which can be tried in shadow mode and tested with the red-team command. Guardrails on prompts and responses, and the ongoing evaluation, are the organisation's. | `allowlist`, `strict-validation`, `arg-sink`, `shell-policy`, `output-trust`, `approvals`, `shadow`, `red-team` |
| TVM-01, TVM-02, TVM-03, TVM-04, TVM-05, TVM-06, TVM-07, TVM-08, TVM-09, TVM-10, TVM-11, TVM-12 | Threat and vulnerability management programme | Out of scope | Org policy: vulnerability and malware policies, scanning, threat modelling, detection updates, library updates, penetration testing, remediation, prioritisation and reporting are the organisation's programme. | none |

## UEM: Universal Endpoint Management

| ID | Control (paraphrase) | Status | Why | Mechanisms |
|---|---|---|---|---|
| UEM-01, UEM-02, UEM-03, UEM-04, UEM-05, UEM-06, UEM-07, UEM-08, UEM-09, UEM-10, UEM-11, UEM-12, UEM-13, UEM-14 | Endpoint management | Out of scope | Endpoint: endpoint devices, their inventory, operating systems, encryption, anti-malware, firewalls and remote wipe are managed on the devices. | none |

## Mechanisms

Runs: an `@Airlock` step (the `# Step N` comments in `core.py`), `@Airlock` execute, post-execution or wrapper, all on the call path; or host-called, a helper the host calls itself, which the `@Airlock` wrapper never calls.

| Mechanism | Runs | How | Module | Test |
|-----------|------|-----|--------|------|
| `airgap` | `@Airlock` execute | with `AirlockConfig(network_policy=...)` the tool runs inside a network airgap that checks connect, sendto and DNS lookups against the `NetworkPolicy`; threads and subprocesses the tool starts itself are outside it | `agent_airlock.network` | `tests/test_network.py` |
| `alerts` | `@Airlock` wrapper | `AirlockConfig(on_blocked=...)` is called with the details of every refusal, and `AlertRouter` counts refusals per rule, tool or agent in a window and sends an alert to a log or webhook sink at a threshold, optionally quarantining the agent | `agent_airlock.config`, `agent_airlock.alerts` | `tests/test_error_hooks.py`, `tests/test_alerts_0_17_0.py` |
| `allowlist` | `@Airlock` step 2 | `allowed_tools` and `denied_tools` admit or refuse a tool by name pattern, and with `default_deny` an empty allowlist refuses every tool | `agent_airlock.policy` | `tests/test_policy.py`, `tests/test_empty_allowlist_0_10_29.py` |
| `anomaly` | host-called | `AnomalyDetector` flags call-rate spikes, endpoint diversity, error rates and runs of refused calls in what the host feeds it; `@Airlock` runs no anomaly detection itself | `agent_airlock.anomaly` | `tests/test_anomaly.py` |
| `approvals` | `@Airlock` step 2 | a call matching `escalate_tools` waits for the policy's `approver` and is refused on a denial, a timeout or no approver; the approval binds to the argument digest, a call whose arguments changed while the approver decided is refused, the audit record keeps the approver's verdict, and a standing grant is withdrawn with `SecurityPolicy.revoke_standing_grant()` | `agent_airlock.policy`, `agent_airlock.oversight`, `agent_airlock.approvals` | `tests/test_escalate_verdict.py`, `tests/test_bound_approvals_0_10_29.py`, `tests/test_audit_attribution_0_12_0.py` |
| `arg-secrets` | `@Airlock` step 2.76 | `ArgumentSecretGuard` refuses or masks secrets and personal data in tool arguments, nested values and mapping keys included, when the policy sets `argument_secret_guard` | `agent_airlock.argument_secret_guard` | `tests/test_argument_secret_guard_0_10_29.py` |
| `arg-sink` | `@Airlock` step 2.75 | shell syntax, option-shaped values, package specs and dispatch names in string arguments are refused, when the policy sets `tool_arg_sink_guard` | `agent_airlock.tool_arg_sink_guard` | `tests/test_tool_arg_sink_guard.py` |
| `attested-admission` | host-called | `admit_server_tool()` admits an MCP server's tool only with a valid signed clearance from a configured trust root, within a maximum age | `agent_airlock.mcp_spec.attested_admission` | `tests/test_attested_admission.py` |
| `audit-attribution` | `@Airlock` wrapper | the audit record names each approval fact (the approver's verdict, the name it gave and the argument digest it saw), the delegation chain of agent ids, and the tool's origin and pinned definition digest when the host or the FastMCP integration supplies them | `agent_airlock.audit`, `agent_airlock.mcp` | `tests/test_audit_attribution_0_12_0.py` |
| `audit-log` | `@Airlock` wrapper | one JSON Lines record per guarded call, refused calls included, with timestamp, tool, verdict, agent and session ids, masked argument and result previews, rule and layer; `enable_audit_log` is on by default | `agent_airlock.audit` | `tests/test_audit.py`, `tests/test_refusal_leaks_0_10_29.py` |
| `audit-masking` | `@Airlock` wrapper | the audit record's argument and result previews are masked for personal data and secrets whatever `sanitize_output` says | `agent_airlock.audit` | `tests/test_audit.py`, `tests/test_structured_output_masking.py` |
| `audit-retention` | `@Airlock` wrapper | `audit_max_bytes` rotates the audit log and `audit_retention_days` deletes rotated files past that age | `agent_airlock.audit` | `tests/test_audit_retention_0_17_0.py` |
| `audit-review` | host-called | `airlock audit summarize` counts the audit log over a window by tool, agent, refusal reason, rule, layer and approver and verifies the decision log's chain, and `airlock explain` lists tools granted but never used | `agent_airlock.audit_summary`, `agent_airlock.cli.explain` | `tests/test_audit_summarize_0_12_0.py`, `tests/cli/test_explain.py` |
| `capabilities` | `@Airlock` step 4 | the policy's `CapabilityPolicy` refuses a tool whose `@requires` names a capability it does not grant | `agent_airlock.capabilities` | `tests/test_capabilities.py`, `tests/test_capabilities_async_0_10_25.py` |
| `credential-scope` | host-called | a `CredentialScope` limits which credentials a tool may use, checked by `MCPProxyGuard.validate_tool_credentials()` in an MCP proxy, and `MCPProxyGuard.validate_request()` rejects passthrough credential headers and a token for another audience | `agent_airlock.mcp_proxy_guard` | `tests/test_credential_scope.py`, `tests/test_mcp_proxy_guard.py` |
| `data-flow` | `@Airlock` step 2.4 | a sink call in a run that an untrusted source call tainted is refused or escalated, when the policy sets `data_flow_policy` | `agent_airlock.data_flow` | `tests/test_source_sink_gate_0_10_29.py` |
| `decision-log` | `@Airlock` wrapper | with `AirlockConfig(decision_log=...)`, a hash-chained decision entry is written before the tool runs and an outcome entry after, each with policy, argument and context digests; `DecisionLog.verify()` checks the chain, a checkpoint key signs checkpoints, and an admitted call whose entry cannot be written is refused | `agent_airlock.conformance.decision_log` | `tests/test_conformance_decision_log.py`, `tests/test_decision_record_0_10_29.py` |
| `delegation` | `@Airlock` step 2.1 | a run started from a `DelegationLease` is held to every policy on its delegation chain, so a child run cannot widen what its parent was granted, and the audit record names the chain of agent ids | `agent_airlock.delegation` | `tests/test_delegation_0_10_29.py`, `tests/test_audit_attribution_0_12_0.py` |
| `deserialization` | `@Airlock` step 2.7 | `UnsafeDeserializationGuard` refuses pickle bytes, base64-encoded pickle and deserialization sink tokens in tool arguments without deserializing anything, when the policy sets `deserialization_guard` | `agent_airlock.safe_types` | `tests/test_argument_gates_0_10_24.py`, `tests/test_guards_0_13_0.py` |
| `egress-volume` | `@Airlock` step 2.78 | `EgressVolumeGuard` meters what a run sends to each destination host and refuses a call past the per-call size, the run's bytes or calls per window for that host, or its number of distinct hosts | `agent_airlock.egress_volume_guard` | `tests/test_controls_0_17_0.py` |
| `endpoints` | `@Airlock` step 5 | an `EndpointPolicy` refuses a URL argument whose scheme, host or address it does not allow (private, metadata and unresolvable names included) and with `allowed_url_prefixes` holds it to a path prefix, when `AirlockConfig(endpoint_policies=...)` sets one | `agent_airlock.network` | `tests/test_endpoint_policy_0_10_29.py`, `tests/test_endpoint_path_scope.py` |
| `frozen-policy` | `@Airlock` step 2 | a policy frozen with `SecurityPolicy.freeze()` that changed after freezing refuses every call as `policy_indeterminate`, so code in the agent's process cannot widen it unnoticed | `agent_airlock.policy` | `tests/test_fail_closed_verdicts_0_10_29.py` |
| `ghost-args` | `@Airlock` step 1 | arguments the model invented are stripped and logged by default, or refused with `UnknownArgsMode.BLOCK` | `agent_airlock.unknown_args` | `tests/test_core.py`, `tests/test_unknown_args.py` |
| `guard-errors` | `@Airlock` step 2.78 | a call guard that raises or returns no result refuses the call as `policy_indeterminate` when its binding enforces, rather than letting it through | `agent_airlock.guards` | `tests/test_guards_0_13_0.py` |
| `halt-latch` | `@Airlock` step 0.7 | a run that a `RunGuard` halted refuses every later call, whatever its policy | `agent_airlock.run_guard` | `tests/test_run_guard_0_10_29.py` |
| `header-integrity` | host-called | `validate_header_body_integrity()` refuses an MCP Streamable HTTP request whose method or name routing header disagrees with its JSON-RPC body | `agent_airlock.mcp_spec.header_integrity` | `tests/test_mcp_header_integrity_preset.py` |
| `identity-roles` | `@Airlock` step 2 | a call with no agent identity is refused when the policy sets `require_agent_id`, and a caller holding none of the policy's `allowed_roles` is refused; the identity is read from the `AirlockContext` the host sets, never from a tool argument | `agent_airlock.policy`, `agent_airlock.context` | `tests/test_policy_identity.py`, `tests/test_call_path_0_10_28.py` |
| `irreversible-approval` | `@Airlock` step 2 | an `EffectGuard` with `require_approval_for_irreversible` sends a tool tagged irreversible, or carrying no reversibility tag, to the approver, when the policy sets `effect_guard` | `agent_airlock.effect_guard` | `tests/test_effect_guard_0_10_29.py` |
| `kill-switch` | `@Airlock` step 0 | once the host installs a `KillSwitchListener`, one signed broadcast freezes every guarded call in the fleet before any other gate, and a reset needs an M-of-N quorum of signer keys | `agent_airlock.kill_switch.broadcast`, `agent_airlock.kill_switch.registry` | `tests/kill_switch/test_kill_switch_wiring.py`, `tests/test_kill_switch_reset_quorum_0_10_24.py` |
| `known-secrets` | `@Airlock` post-execution | values listed in `known_secrets` or held in `known_secret_env` variables are masked in tool output wherever they appear, URL- or base64-encoded included | `agent_airlock.sanitizer` | `tests/test_known_secrets_0_10_38.py` |
| `leases` | `@Airlock` step 4.5 | an argument named in `@lease_scoped` must match the target of a lease the caller holds, and each use is metered | `agent_airlock.lease_scope` | `tests/test_delegation_0_10_29.py` |
| `log-redaction` | host-called | a stdlib logging filter masks the same detectors in the host's own log records, where the host installs it | `agent_airlock.integrations.log_redaction` | `tests/integrations/test_log_redaction.py` |
| `output-masking` | `@Airlock` post-execution | emails, phone numbers, SSNs, card numbers, IP addresses and the secrets the detectors find are masked in tool results before the model reads them; `mask_pii`, `mask_secrets` and `sanitize_output` are on by default | `agent_airlock.sanitizer` | `tests/test_sanitizer.py`, `tests/test_result_masking_0_10_29.py` |
| `output-policy` | `@Airlock` post-execution | `OutputPolicy` withholds a result that is too large, does not match the tool's return type, or carries an operator-listed confidentiality marker (block reason `output_refused`), when `AirlockConfig(output_policy=...)` sets one | `agent_airlock.output_policy` | `tests/test_output_policy_0_17_0.py` |
| `output-truncation` | `@Airlock` post-execution | a string tool result longer than `max_output_chars` is truncated and its audit record marked truncated | `agent_airlock.sanitizer`, `agent_airlock.core` | `tests/test_sanitizer.py`, `tests/test_async.py` |
| `output-trust` | `@Airlock` post-execution | `ToolOutputTrustGuard` flags injected instructions and tool-poisoning cues in a tool result and envelopes it as untrusted data, refuses it or halts the run, when `AirlockConfig(output_trust_guard=...)` sets one | `agent_airlock.tool_output_trust_guard` | `tests/test_output_trust_guard_0_10_29.py`, `tests/test_tool_poisoning_0_10_38.py` |
| `paths` | `@Airlock` step 3 | a `FilesystemPolicy` refuses a path argument outside its allowed roots or matching a deny pattern, when `AirlockConfig(filesystem_policy=...)` sets one | `agent_airlock.filesystem` | `tests/test_filesystem.py`, `tests/test_argument_gates_0_10_24.py` |
| `policy-engines` | `@Airlock` step 2.78 | `ExternalPolicyGuard` decides a call with a Cedar, Rego or CEL policy over facts Airlock checked and normalised first, and refuses when the engine's extra is missing | `agent_airlock.policy_engines` | `tests/test_policy_engines_0_17_0.py` |
| `pq-transport` | `@Airlock` step 2.2 | a call is refused unless the host declared a post-quantum hybrid key exchange for its transport, when the policy sets `require_pq_key_exchange`; Airlock reads the declaration, never the handshake | `agent_airlock.policy`, `agent_airlock._pq` | `tests/test_pq_key_exchange_0_11_0.py` |
| `quarantine` | `@Airlock` step 2.78 | a `QuarantineGuard` bound in the policy's guards refuses every call from a quarantined agent or run, or to a quarantined tool, until a person releases it, across processes when its store is a file; shadow mode never waives it | `agent_airlock.quarantine` | `tests/test_quarantine_0_17_0.py` |
| `rate-limits` | `@Airlock` step 2 | `rate_limits` token buckets per tool pattern, kept per policy or per agent with `rate_limit_scope`, and `time_restrictions` windows refuse calls over quota or out of hours | `agent_airlock.policy` | `tests/test_rate_contract_0_10_29.py`, `tests/test_policy.py` |
| `red-team` | host-called | `airlock red-team` sends attack calls aimed at each tool's arguments through the decision engine the doors use, under the adopter's policy file, and reports what was stopped as text or SARIF; no tool runs | `agent_airlock.red_team` | `tests/test_red_team_0_17_0.py` |
| `sandbox` | `@Airlock` execute | a tool decorated with sandbox on runs in an E2B Firecracker microVM, and the call is refused when E2B is missing or fails; a tool not decorated so runs in the host process | `agent_airlock.sandbox` | `tests/test_sandbox_correctness_0_10_17.py` |
| `shadow` | `@Airlock` step 2 | under `SecurityPolicy(enforcement='shadow')` a refusal from step 2 on is recorded on the audit record and decision entry and the call runs, except the refusals that protect the run | `agent_airlock.core` | `tests/test_shadow_mode_0_13_0.py` |
| `shell-policy` | `@Airlock` step 2.77 | a shell command argument is followed through wrappers and interpreters and judged by deny, ask and allow rules, a writing redirection to a denied path is refused, and an ask rule escalates to the approver, when the policy sets `shell_command_policy` | `agent_airlock.shell_command_policy` | `tests/test_shell_command_policy_0_10_29.py` |
| `siem-export` | host-called | `airlock audit export --format ocsf` (or `--format asim`) writes one OCSF 1.10.0 or Microsoft Sentinel ASIM event per audit record for a SIEM to ingest | `agent_airlock.siem` | `tests/test_siem_0_15_0.py` |
| `signed-identity` | host-called | `sign_identity()` and `verify_identity()` give an agent an Ed25519-signed identity, which the host verifies itself | `agent_airlock.identity` | `tests/test_identity.py` |
| `signed-manifest` | host-called | `airlock manifest enforce` admits a stdio server launch only when it matches a signed manifest entry, as a CI or launcher gate | `agent_airlock.cli.manifest` | `tests/cli/test_manifest_cli.py` |
| `startup-hooks` | `@Airlock` step 0.5 | the first guarded call of a process walks the interpreter's startup hooks (.pth files and customize modules) and warns about one it does not recognise, or, with `startup_hook_check` set to deny, refuses every call while one is present | `agent_airlock.runtime.startup_hooks` | `tests/test_startup_hook_check.py` |
| `stdio-proxy` | host-called | `airlock run` starts a stdio MCP server with every tools/call checked against the tool's listed input schema, refuses a tool no listing showed, and pins each tool definition on first use | `agent_airlock.doors.stdio_proxy`, `agent_airlock.cli.run` | `tests/doors/test_stdio_proxy_0_16_0.py` |
| `strict-validation` | `@Airlock` execute | every argument is validated against the tool's signature in Pydantic strict mode, nested models included and with no type coercion, before the tool runs; the refusal names the field and the expected type in its fix hints and carries no secret value | `agent_airlock.validator` | `tests/test_core.py`, `tests/test_nested_strict_validation.py`, `tests/test_validator.py`, `tests/test_refusal_leaks_0_10_29.py` |
| `telemetry` | `@Airlock` wrapper | with `AirlockConfig(telemetry='otel')` each guarded call opens an OpenTelemetry span carrying its decision, and the audit record carries the span's trace and span ids | `agent_airlock.telemetry` | `tests/test_telemetry_0_15_0.py` |
| `tenant-resolver` | `@Airlock` step 2 | a policy resolver over the call's `AirlockContext` picks the policy for a tenant or agent from what the host set, never from an argument, and a resolver that returns no policy, or raises, refuses the call | `agent_airlock.core`, `agent_airlock.context` | `tests/test_call_path_0_10_28.py`, `tests/test_context.py`, `tests/test_argument_gates_0_10_24.py`, `tests/test_fail_closed_verdicts_0_10_29.py` |
| `token-audience` | `@Airlock` step 0.6 | the audience claim of the token the host verified and put on the call's context is compared with `expected_token_audience`; signature, expiry and issuer stay the host's to check | `agent_airlock.core`, `agent_airlock.config` | `tests/test_token_audience_call_path.py` |
| `tool-pins` | host-called | a `ToolDefinitionPinGuard` passed to `create_secure_mcp_server()` refuses a tool whose definition drifted from its pinned digest, at startup and on every tools/list and tools/call | `agent_airlock.mcp_spec.tool_definition_pin_guard`, `agent_airlock.mcp` | `tests/test_mcp_tool_pins_0_10_29.py`, `tests/mcp_spec/test_tool_definition_pin_guard.py` |
