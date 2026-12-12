---
date: 2026-11-10
decided_by: Sattyam Jain (maintainer), go-ahead on the ten fixes in one 0.10.33 PR
recorded_by: Sattyam Jain
area: policies-and-presets
status: accepted
source: session 2026-11-10; PR #463 (0.10.33)
---
`CapabilityPolicy.require_sandbox_for` is enforced on the call path, at step 4. A tool that requires a capability the policy names there (`Capability.DANGEROUS` by default) is refused as `capability_denied` unless it is decorated `sandbox=True`.

Why: until 0.10.33 only `airlock scan-tools` read the field, so a granted dangerous tool ran unsandboxed while the setting said it could not. A stored setting that nothing enforces is the silent no-op the project forbids.
