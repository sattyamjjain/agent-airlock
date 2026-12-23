<!-- @generated from scripts/ssdf_coverage.yaml by scripts/gen_ssdf_map.py: do not edit by hand; byte-diffed in tests/test_trust_files_0_18_0.py -->

# NIST SSDF (SP 800-218) map

Framework: NIST SP 800-218, Secure Software Development Framework (SSDF) Version 1.1, released 2022-02-03 (https://doi.org/10.6028/NIST.SP.800-218)
Last verified: 2026-12-08

This page maps each task of the Secure Software Development Framework to the evidence in this repository that carries it out for agent-airlock: a workflow, a gate, a test or a document. The SSDF is written for organisations that produce software. agent-airlock is an open-source project with one maintainer, so some tasks that assume an organisation have no counterpart here, and the rows say so.

It is a map, not an attestation. Nobody has assessed the project against the SSDF, and the page claims no conformance with it.

**Covered**: the repository holds a workflow, gate, test or document that carries out the task as it applies to this project. **Partly**: it carries out part of the task, or the rest rests on settings or people outside the repository. **Not covered**: nothing in the repository carries it out, and the row says why.

Task summaries are paraphrases in this project's words; the publication's own text is at https://doi.org/10.6028/NIST.SP.800-218. The tasks the publication marks as moved (PW.3.1, PW.3.2, PW.4.3, PW.4.5, PW.5.2) are left out.

SP 800-218 Rev. 1 (SSDF Version 1.2) is an initial public draft, released 2025-12-17, and not final (https://csrc.nist.gov/projects/ssdf/publications). The map is re-checked at least every 180 days (its test fails after that) and moves to Version 1.2 once NIST publishes it as final.

## Summary

| Group | Tasks | Covered | Partly | Not covered |
|-------|-------|---------|--------|-------------|
| Prepare the Organization (PO) | 13 | 2 | 7 | 4 |
| Protect the Software (PS) | 4 | 2 | 2 | 0 |
| Produce Well-Secured Software (PW) | 16 | 9 | 7 | 0 |
| Respond to Vulnerabilities (RV) | 9 | 4 | 5 | 0 |
| All | 42 | 17 | 21 | 4 |

## Prepare the Organization (PO)

### PO.1: Define Security Requirements for Software Development

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PO.1.1 | Document the security requirements for the development infrastructure and processes | Partly | The contributor contract, the ruleset on main (pull requests and passing checks), SHA-pinned actions, hash-pinned tool locks and read-only default workflow tokens are written down, and the pins and locks are held by a test. There is no single requirements document, and the ruleset itself is a repository setting. | `AGENTS.md`, `GOVERNANCE.md`, `requirements/README.md`, `tests/test_supply_chain_pins.py`, `docs/security/code-scanning.md` |
| PO.1.2 | Document the security requirements the software must meet | Partly | The threat model, the page on what the library does not stop and the forbidden patterns in AGENTS.md (no shell=True, no raw eval or exec) state what the code must do and avoid. They are prose, kept current by review rather than by a requirements register. | `docs/explanation/threat-model.md`, `docs/security/limits.md`, `AGENTS.md` |
| PO.1.3 | Communicate requirements to suppliers of commercial components | Not covered | The project acquires no commercial components and has no supplier agreements. Its open-source dependencies are checked instead (PW.4.1, PW.4.4). | none |

### PO.2: Implement Roles and Responsibilities

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PO.2.1 | Define and maintain roles and responsibilities across the SDLC | Partly | GOVERNANCE.md and MAINTAINERS.md name the roles and who holds them, and CODEOWNERS requests the maintainer on every path. There is one maintainer, so most roles are one person. | `GOVERNANCE.md`, `MAINTAINERS.md`, `.github/CODEOWNERS` |
| PO.2.2 | Provide role-based security training | Not covered | Nothing in the repository describes training for contributors or the maintainer. | none |
| PO.2.3 | Obtain and convey management commitment to secure development | Not covered | There is no organisation above the maintainer. GOVERNANCE.md and SECURITY.md state the project's commitments, which is the nearest equivalent. | none |

### PO.3: Implement Supporting Toolchains

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PO.3.1 | Specify the tools each toolchain must include and how they fit together | Covered | The workflows define the toolchain: ruff, mypy strict, pytest with a coverage floor, Bandit and pip-audit in CI, CodeQL, OpenSSF Scorecard and ClusterFuzzLite, and the release's build and SBOM tools, each installed from a hash-pinned lock. | `.github/workflows/ci.yml`, `.github/workflows/codeql.yml`, `.github/workflows/scorecard.yml`, `.github/workflows/cflite.yml`, `.github/workflows/publish.yml`, `requirements/README.md` |
| PO.3.2 | Deploy, operate and maintain the tools securely | Covered | Every action is pinned to a commit, every tool CI and the release install comes from a hash-pinned lock, base images are pinned by digest, workflow tokens are read-only unless a job needs more, and Dependabot keeps all of them current. tests/test_supply_chain_pins.py fails when a lock drifts from its input. | `requirements/README.md`, `tests/test_supply_chain_pins.py`, `.github/dependabot.yml`, `docs/security/code-scanning.md` |
| PO.3.3 | Configure the tools to produce evidence of the practices | Partly | CodeQL and Scorecard upload SARIF to code scanning, the security job keeps a CycloneDX SBOM of the CI environment as a workflow artifact, and each release carries an SBOM, checksums and attestations. CI logs and code-scanning results are kept by GitHub under its retention rules, not in the repository. | `.github/workflows/codeql.yml`, `.github/workflows/scorecard.yml`, `.github/workflows/ci.yml`, `.github/workflows/publish.yml` |

### PO.4: Define and Use Criteria for Software Security Checks

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PO.4.1 | Define criteria for security checks and track them through the SDLC | Partly | A pull request merges only after the required checks pass, and claim gates fail CI when a public statement drifts from the code (for example every published advisory must be listed in SECURITY.md). The criteria live in the workflows and gates rather than one written policy. | `GOVERNANCE.md`, `.github/workflows/ci.yml`, `scripts/check_security_advisories.py`, `scripts/check_links.py` |
| PO.4.2 | Gather and safeguard the information the criteria need | Partly | The checks run on every pull request and their results stay with each run and in code scanning. Safeguarding that record is GitHub's. | `.github/workflows/ci.yml`, `.github/workflows/codeql.yml` |

### PO.5: Implement and Maintain Secure Environments for Software Development

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PO.5.1 | Separate and protect each development environment | Partly | Builds and tests run on ephemeral GitHub-hosted runners. The release splits into jobs so that only the upload job holds id-token: write, only release-assets holds contents: write and only serve-image holds packages: write, and the upload job installs nothing beyond its pinned build tools. | `.github/workflows/publish.yml`, `docs/security/code-scanning.md` |
| PO.5.2 | Secure and harden development endpoints | Not covered | GOVERNANCE.md records two-factor authentication on GitHub and PyPI, which protects accounts. Nothing in the repository describes how the machines used for development are hardened. | none |

## Protect the Software (PS)

### PS.1: Protect All Forms of Code from Unauthorized Access and Tampering

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PS.1.1 | Store all code with least-privilege access | Partly | Code lives in one GitHub repository with one administrator, and main accepts changes only through pull requests with passing checks. PyPI uploads use Trusted Publishing, so no long-lived upload token exists. The access settings themselves are outside the repository; GOVERNANCE.md states them. | `GOVERNANCE.md`, `.github/CODEOWNERS`, `.github/workflows/publish.yml` |

### PS.2: Provide a Mechanism for Verifying Software Release Integrity

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PS.2.1 | Make release integrity verification information available | Covered | Each PyPI file carries a Sigstore-signed PEP 740 attestation, each GitHub release carries SHA256SUMS and, since 0.18.2, a Sigstore bundle for the wheel and the sdist, and the serve image is signed keyless with cosign and has a build-provenance attestation. RELEASES.md shows the sigstore verify command and docs/doors/serve.md the cosign one. | `.github/workflows/publish.yml`, `RELEASES.md`, `docs/doors/serve.md`, `security-insights.yml` |

### PS.3: Archive and Protect Each Software Release

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PS.3.1 | Archive each release with its integrity and provenance data | Partly | Every release is tagged, its files stay on PyPI (which does not allow a version to be uploaded twice), and its SBOM and checksums stay attached to the GitHub release. The archive is those hosts; the project keeps no copy of its own. | `.github/workflows/publish.yml`, `RELEASES.md` |
| PS.3.2 | Collect and share provenance data, such as an SBOM, for each release | Covered | publish.yml builds a CycloneDX SBOM of the wheel's full dependency closure for every release, the serve image carries BuildKit's SBOM and provenance, and the cryptography bill of materials is generated from the source and checked in CI. | `.github/workflows/publish.yml`, `docs/security/cbom.cdx.json`, `scripts/gen_crypto_inventory.py` |

## Produce Well-Secured Software (PW)

### PW.1: Design Software to Meet Security Requirements and Mitigate Security Risks

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PW.1.1 | Use risk modelling such as threat modelling to assess security risk | Covered | The threat model names what is protected, who is trusted with what, and the attack classes; the limits page states class by class what the library does not stop and which layer owns it. | `docs/explanation/threat-model.md`, `docs/security/limits.md` |
| PW.1.2 | Track the security requirements, risks and design decisions | Partly | CHANGELOG.md records each release's behaviour changes and the reason for them, and docs/cve-triage.md records how disclosed CVEs are dispositioned. Decisions are tracked in prose and pull requests, not in a risk register. | `CHANGELOG.md`, `docs/cve-triage.md` |
| PW.1.3 | Build in support for standard security features and services | Covered | The library exports its audit records to existing log management (OCSF, Microsoft Sentinel ASIM, OpenTelemetry), checks OAuth token audiences issued by the identity provider, and can evaluate Cedar, Rego and CEL policies alongside its own policy model. | `docs/observability/ocsf.md`, `docs/observability/sentinel-asim.md`, `docs/observability/telemetry.md`, `docs/guide/token-audience-and-startup-hooks.md`, `docs/guide/external-policies.md` |

### PW.2: Review the Software Design to Verify Compliance with Security Requirements and Risk Information

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PW.2.1 | Have the design reviewed by an independent person or an automated process | Partly | With one maintainer there is no standing independent design review. Two independent reviews of the doors were carried out for 0.14.0, and each finding is a regression test. | `tests/doors/test_review_0_14_0.py`, `GOVERNANCE.md` |

### PW.4: Reuse Existing, Well-Secured Software When Feasible Instead of Duplicating Functionality

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PW.4.1 | Acquire and maintain well-secured third-party components | Covered | The installed core depends on Pydantic only, enforced by an exhaustive allowlist in CI; some optional extras carry floors set above releases with published advisories (the mcp and pydantic-ai floors in pyproject.toml name them); Dependabot proposes updates weekly. | `scripts/check_core_deps.py`, `pyproject.toml`, `.github/dependabot.yml` |
| PW.4.2 | Create and maintain in-house components under the SDLC | Covered | The package is the in-house component. It is built, tested and released only through the gated workflows the other rows describe. | `.github/workflows/ci.yml`, `.github/workflows/publish.yml` |
| PW.4.4 | Verify third-party components meet the requirements throughout their life | Covered | The security job audits the dependency closures users install (.[all] and .[crewai]) with pip-audit and fails on any finding, on every pull request, except one the workflow accepts by ID with its reason and a review date beside it; Dependabot raises updates for the Python, Actions, Docker and npm dependencies. | `.github/workflows/ci.yml`, `requirements/pip-audit.txt`, `.github/dependabot.yml` |

### PW.5: Create Source Code by Adhering to Secure Coding Practices

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PW.5.1 | Follow secure coding practices suited to the languages used | Covered | AGENTS.md forbids shell=True in the package, raw eval and exec, and mocked fixtures in CVE regression tests; ruff, mypy in strict mode and Bandit with no global skips run in CI. | `AGENTS.md`, `pyproject.toml`, `.github/workflows/ci.yml` |

### PW.6: Configure the Compilation, Interpreter, and Build Processes to Improve Executable Security

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PW.6.1 | Use compiler, interpreter and build tools with security features | Partly | The package is pure Python, so there is no compiler to configure. The release builds with the build backend from a hash-pinned lock, without build isolation, so it never fetches an unpinned backend. | `requirements/release-build.txt`, `.github/workflows/publish.yml` |
| PW.6.2 | Choose and apply approved configurations for those tools | Covered | pyproject.toml holds the approved configuration of mypy (strict), ruff and Bandit, and CI passes it explicitly (bandit -c pyproject.toml), so the configuration in the file is the one in force. | `pyproject.toml`, `.github/workflows/ci.yml` |

### PW.7: Review and/or Analyze Human-Readable Code to Identify Vulnerabilities and Verify Compliance with Security Requirements

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PW.7.1 | Decide whether to use code review, code analysis or both | Covered | Automated analysis (CodeQL security-extended, Bandit, ruff) runs on every pull request. The code-scanning page records why an approving human review is not required while there is one maintainer. | `.github/workflows/codeql.yml`, `.github/workflows/ci.yml`, `docs/security/code-scanning.md` |
| PW.7.2 | Perform the review or analysis and triage what it finds | Partly | Every pull request is analysed and findings go to code scanning; the code-scanning page records what was fixed and which alerts stay open on purpose, with the reason. No second person reviews the code. | `docs/security/code-scanning.md`, `.github/workflows/codeql.yml` |

### PW.8: Test Executable Code to Identify Vulnerabilities and Verify Compliance with Security Requirements

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PW.8.1 | Decide whether and how to test executable code | Covered | The test suite runs on every supported Python version with a coverage floor, alongside a signed CVE regression suite, Hypothesis property and differential tests, ClusterFuzzLite fuzzing and Docker sandbox tests. | `.github/workflows/ci.yml`, `.github/workflows/cflite.yml`, `tests/cves`, `tests/fuzz`, `fuzz` |
| PW.8.2 | Scope, design and run the tests and record their results | Partly | The tests run on every pull request and push to main and must pass to merge. Results are recorded in each CI run on GitHub rather than in the repository, and the CVE watcher files triage issues for newly disclosed CVEs. | `.github/workflows/ci.yml`, `.github/workflows/cve-watcher.yml` |

### PW.9: Configure Software to Have Secure Settings by Default

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| PW.9.1 | Define a secure baseline for every security-relevant setting | Partly | Strict argument validation, output masking, the audit log and the startup-hook warning are on by default, and a setting that nothing applies warns when set. A SecurityPolicy and most other checks are opt-in, and since 0.20.0 a policy's empty allowlist refuses every tool unless default_deny is turned off. | `src/agent_airlock/config.py`, `docs/security/limits.md`, `docs/security/hardening.md` |
| PW.9.2 | Implement the defaults and document each setting | Partly | The defaults are implemented in AirlockConfig and described in the configuration and hardening guides. No gate checks that every setting is documented. | `src/agent_airlock/config.py`, `docs/getting-started/configuration.md`, `docs/security/hardening.md` |

## Respond to Vulnerabilities (RV)

### RV.1: Identify and Confirm Vulnerabilities on an Ongoing Basis

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| RV.1.1 | Gather vulnerability information from users and public sources and investigate it | Covered | Reports arrive through GitHub private vulnerability reporting under the response targets in SECURITY.md; the CVE watcher polls NVD every six hours and files triage issues, which are closed with a disposition from the CVE triage rule. | `SECURITY.md`, `.github/workflows/cve-watcher.yml`, `scripts/cve_watcher.py`, `docs/cve-triage.md`, `docs/.well-known/security.txt` |
| RV.1.2 | Review, analyse or test the code to find undetected vulnerabilities | Covered | CodeQL runs weekly as well as on every pull request, ClusterFuzzLite runs a weekly batch, and the property and differential tests run with the suite. | `.github/workflows/codeql.yml`, `.github/workflows/cflite.yml`, `tests/fuzz` |
| RV.1.3 | Have a vulnerability disclosure and remediation policy and the process behind it | Covered | SECURITY.md sets the reporting channel, response targets and supported versions, RELEASES.md the backport rule, and each fixed advisory is published with a VEX document and listed in SECURITY.md, which a gate holds to GitHub's list. | `SECURITY.md`, `RELEASES.md`, `GOVERNANCE.md`, `scripts/check_security_advisories.py`, `vex`, `security-insights.yml` |

### RV.2: Assess, Prioritize, and Remediate Vulnerabilities

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| RV.2.1 | Analyse each vulnerability enough to plan the response | Partly | SECURITY.md commits to triage within 7 days, with a severity assigned; each published advisory states its severity and fixed version. The analysis itself stays in the private advisory, outside the repository. | `SECURITY.md`, `vex` |
| RV.2.2 | Plan and carry out the risk response | Covered | SECURITY.md targets a fix within 30 days for critical and high-severity issues, which are backported to the previous minor line for 90 days after the next one ships, and published as an advisory naming the fixed version, with a fixed statement in vex/. | `SECURITY.md`, `RELEASES.md`, `vex`, `scripts/gen_vex.py` |

### RV.3: Analyze Vulnerabilities to Identify Their Root Causes

| Task | What it asks (paraphrase) | Status | What this repository does | Evidence |
|------|---------------------------|--------|---------------------------|----------|
| RV.3.1 | Find the root cause of each identified vulnerability | Partly | Fixes record their cause in the changelog, and some have a write-up (the freeze() field drop). There is no root-cause record per advisory in the repository. | `CHANGELOG.md`, `docs/security/freeze-dropped-security-fields.md` |
| RV.3.2 | Analyse root causes over time for patterns | Partly | Recurring classes became gates: statements contradicted by the code led to the claims gates, and findings by class are recorded on the code-scanning page. This is done as patterns are noticed, not on a schedule. | `tests/test_claims_gates_0_12_1.py`, `docs/security/code-scanning.md` |
| RV.3.3 | Look for similar vulnerabilities and fix the whole class | Partly | Fixes are made by class where one is found (for example the 56 clear-text-logging and 22 URL-substring findings CodeQL reported were fixed as two classes), and each CVE fixture stays in the regression suite. | `docs/security/code-scanning.md`, `tests/cves` |
| RV.3.4 | Update the SDLC to stop the root cause recurring | Partly | Process gaps become gates: the advisory-parity gate after SECURITY.md fell behind the published advisories, the link gate after the README carried dead links. Each gate's docstring names the failure it answers. There is no scheduled review of the SDLC. | `scripts/check_security_advisories.py`, `scripts/check_links.py` |
