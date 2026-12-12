---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: framework-adapters
status: accepted
source: session 2026-12-12 (0.20.0 work order, "do all the best recommended")
---
`google_adk_plugin` gets a real-SDK test, `tests/integrations/real_sdk/test_google_adk_plugin.py`,
in the google-adk entry of CI's `integrations` job. It runs the walker and `AirlockAdkPlugin`
on ADK's own `App` and `Runner` with an in-memory session and ADK's own `MockModel`
(`google.adk.cli.agent_test_runner`), which replays scripted model turns, so it needs no API
key and no network. google-adk 2.16.1 joined
`SUPPORTED_GOOGLE_ADK_VERSIONS` after the whole ADK test module passed on it. A ghost argument
is pinned as dropped by ADK, not as refused by Airlock: ADK's `FunctionTool` passes the
callable only the keys it declares, so Airlock never sees the key, even under
`unknown_args=BLOCK`. The test fails if a later ADK starts passing it through.

Why: the rule is a real-SDK CI test for every adapter
([rule](2026-12-06-adapters-tested-against-real-sdks.md)). The plugin was tested only
against stand-ins, and the real run showed what they could not: what ADK hands the
guarded tool. `MockModel` sits in ADK's CLI package, not a documented testing API: if a
release moves it, the entry goes red and the import is the thing to fix.
