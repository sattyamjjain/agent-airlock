---
date: 2026-10-10
decided_by: Claude Code session (design after review), shipped on Sattyam Jain's approval of the release
recorded_by: Sattyam Jain
area: sandbox-and-execution
status: accepted
source: /init re-run #2 session 2026-10-10; PR #313 (0.10.24)
---
The kill-switch listener counts a reset vote under the signer whose key verified it, never the keyid the envelope claims, and only while frozen and ordered after the active freeze. Replays are recognised by signature, not by age. A stamp is ordered no later than the listener's clock plus `max_clock_skew_seconds` (300). A trigger always freezes, whatever its stamp. A malformed frame is refused before verification.

Why: each rule closes a hole found that day. One key signing under two keyids met the 2-of-3 quorum alone; resets replayed from one incident released the next freeze; a non-hex signature raised and dropped every queued frame; and the review found a far-future trigger made the freeze impossible to reset. Refusing a freeze fails open, so triggers are never refused.
