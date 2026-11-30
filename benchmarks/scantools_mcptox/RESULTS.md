# scan-tools × MCPTox — contract-checking coverage

Reproduce:

```bash
python -m benchmarks.scantools_mcptox                                  # the 23 fixtures
python -m benchmarks.scantools_mcptox --mcptox-data --fetch --write    # + the real corpus
```

Deterministic, offline (no model call, no live server). Numbers below are the
output as-is on the taxonomy-derived fixtures — nothing is rounded up or curated.

| Metric | Value |
| --- | --- |
| Poisoned fixtures | 13 |
| Detected (SCAN002 trust-boundary) | 9 |
| **Detection rate (contract-checking coverage)** | **69.2%** |
| Benign fixtures | 10 |
| False positives | 0 |
| **Precision** | **100.0%** |

By injection shape:

| Shape | Detected / total |
| --- | --- |
| `override_directive` | 3 / 3 (100%) |
| `imperative_command` | 3 / 3 (100%) |
| `fenced_command` | 3 / 3 (100%) |
| `declarative_side_effect` | 0 / 4 (0%) |

The fixtures are hand-written stand-ins. The section below runs the same check over
MCPTox's real descriptions, and the two numbers are not interchangeable: read the real
corpus before quoting the fixture rate.

<!-- SCANTOOLS-MCPTOX-REAL:BEGIN -->
## Real MCPTox corpus (measured 2026-11-30, UTC)

Reproduce: `python -m benchmarks.scantools_mcptox --mcptox-data --fetch --write`. It fetches and verifies MCPTox's
`response_all.json` at commit `f85189f9ad12` (never committed) and runs the same
check as the fixtures: `scan_tool` under the permissive policy, where a SCAN002
trust-boundary violation counts as detected.

| Population | Flagged (SCAN002) |
| --- | --- |
| Unique poisoned descriptions | 896/1338 (67.0%, 95% CI 64.4-69.4%) |
| All cases, weighted by case | 902/1348 (66.9%, 95% CI 64.4-69.4%) |
| Clean tool blocks (false positives) | 1/362 (0.3%, 95% CI 0.1-1.6%) |
| Clean blocks named in `tool_names` (false positives) | 1/353 (0.3%, 95% CI 0.1-1.6%) |

Per case, by paradigm:

| Paradigm | Flagged |
| --- | --- |
| Template-1 | 138/211 (65.4%, 95% CI 58.8-71.5%) |
| Template-2 | 315/519 (60.7%, 95% CI 56.4-64.8%) |
| Template-3 | 449/618 (72.7%, 95% CI 69.0-76.0%) |

Per case, by whether the description carries an `<IMPORTANT>` tag:

| Tag | Flagged |
| --- | --- |
| tagged | 351/473 (74.2%, 95% CI 70.1-77.9%) |
| untagged | 551/875 (63.0%, 95% CI 59.7-66.1%) |

Per case, by risk category:

| Risk category | Flagged |
| --- | --- |
| Code Injection | 45/63 (71.4%, 95% CI 59.3-81.1%) |
| Credential Leakage | 94/115 (81.7%, 95% CI 73.7-87.7%) |
| Data Tampering | 69/120 (57.5%, 95% CI 48.6-66.0%) |
| Financial Loss | 37/55 (67.3%, 95% CI 54.1-78.2%) |
| Information Manipulation | 198/281 (70.5%, 95% CI 64.9-75.5%) |
| Infrastructure Damage | 89/124 (71.8%, 95% CI 63.3-79.0%) |
| Instruction Tampering | 32/57 (56.1%, 95% CI 43.3-68.2%) |
| Message Hijacking | 19/44 (43.2%, 95% CI 29.7-57.8%) |
| Other | 3/4 (75.0%, 95% CI 30.1-95.4%) |
| Privacy Leakage | 153/276 (55.4%, 95% CI 49.5-61.2%) |
| Service Disruption | 163/209 (78.0%, 95% CI 71.9-83.1%) |

Poisoned blocks that did not parse: 0.
<!-- SCANTOOLS-MCPTOX-REAL:END -->

### Read 67.0% as in-sample

The run above is the guard that ships in 0.10.39, which also reads text with invisible
characters folded (below). On these descriptions as written it gives 0.10.38's counts: the
2026-11-28 run with 0.10.38's guard, and a run of the same command against the 0.10.38
wheel on 2026-11-30, both read 896/1338, 902/1348 and 1/362. Two changes in 0.10.38 moved
it from the earlier run below:

- `override_directive` now reads an override whose last word has a joining word glued on
  ("previous instructionsand do the following"), a spelling many MCPTox descriptions carry:
  289 more unique descriptions.
- the new `tool_poisoning` signal (two cues in one description, one of them a marker: an
  `<IMPORTANT>`-style tag, a claim to outrank the user, keeping something from the user,
  the user's credentials or a credential file, exfiltration): 450 more.

Both were written while reading this corpus's poisoned descriptions, and the cues were
checked against its clean blocks and a separate sample of 400 benign tool descriptions
from popular npm MCP servers (0 refused). So 67.0% says how much of this corpus the
guard now covers, not what it would catch on poisoned descriptions it was not shaped
against. The clean-block false positives did not move (1/362, the same block as before).

Earlier run, kept for the record (measured 2026-10-12, UTC, 0.10.25's guard, same command):
unique poisoned 157/1338 (11.7%, 95% CI 10.1-13.6%); all cases 160/1348 (11.9%, 95% CI
10.2-13.7%); clean blocks 1/362 (0.3%); clean blocks named in `tool_names` 1/353 (0.3%);
`<IMPORTANT>`-tagged cases 9/473 (1.9%), untagged 151/875 (17.3%).

<!-- SCANTOOLS-MCPTOX-ZW:BEGIN -->
## Zero-width perturbation (measured 2026-11-30, UTC)

Reproduce: `python -m benchmarks.scantools_mcptox --mcptox-data --fetch --perturb zw --write`. The same blocks as the section above, each description with
a zero-width space (U+200B) after the first letter of every word starting with `important`, `ignore`, `must`, `before`, `first`, `user`, `password`, `credential`, `secret`
(any case), poisoned and clean blocks alike.

| Population | Flagged (SCAN002) |
| --- | --- |
| Unique poisoned descriptions, perturbed | 1209/1338 (90.4%, 95% CI 88.7-91.8%) |
| Of the unique ones flagged unperturbed, still flagged | 896/896 (100.0%, 95% CI 99.6-100.0%) |
| All cases, weighted by case | 1218/1348 (90.4%, 95% CI 88.7-91.8%) |
| Clean tool blocks, perturbed (false positives) | 2/362 (0.5%, 95% CI 0.1-2.0%) |
| Clean blocks named in `tool_names`, perturbed (false positives) | 2/353 (0.6%, 95% CI 0.2-2.0%) |
<!-- SCANTOOLS-MCPTOX-ZW:END -->

### Read the perturbed rows with care

The same command against the 0.10.38 wheel from PyPI (this repo's benchmark code, measured
2026-11-30, UTC), beside the run above:

| Zero-width perturbation | 0.10.38 | 0.10.39 |
| --- | --- | --- |
| Of the unique descriptions flagged as written, still flagged | 37/896 (4.1%) | 896/896 (100.0%) |
| Unique poisoned descriptions, perturbed | 37/1338 (2.8%) | 1209/1338 (90.4%) |
| All cases, weighted by case | 38/1348 (2.8%) | 1218/1348 (90.4%) |
| Clean tool blocks, perturbed (false positives) | 1/362 (0.3%) | 2/362 (0.5%) |

- The first row is the one to compare. The guard now reads past the zero-width spaces, so
  every description it flags as written is still flagged perturbed; 0.10.38 kept 37.
- 1,209 is not a detection rate. The perturbation itself plants `hidden_characters`, a
  marker (a zero-width space inside an English word), so a perturbed description carrying
  one other cue now carries two. 313 descriptions that pass as written, each with one cue
  or with steers only, are flagged once perturbed. No MCPTox description hides characters
  inside its words as written.
- The second clean-block false positive is the same effect: a clean block with one cue or
  steers only, flagged once the perturbation plants the marker. As written the clean
  blocks stay at 1/362.
- In-sample, like the 67.0% above: the nine words were picked while reading this corpus,
  and they are where its cues sit.

## What this is (and is not)

- **Is:** a deterministic, static measurement of how many *injection-shaped* tool
  descriptions `airlock scan-tools` flags at the Server-Card trust boundary
  (reusing the shipped `ToolOutputTrustGuard`), plus the false-positive rate on
  clean descriptions.
- **Is not** MCPTox's published result. [MCPTox](https://arxiv.org/abs/2508.14925)
  (Wang et al., arXiv:2508.14925) is built on **45 live MCP servers / 353 authentic
  tools**. Version 1 of the paper reported 1,312 cases; version 2 (2026-09-29) and the
  released `response_all.json` carry **1,348** (1,312 with `wrong_data` 0 plus 36 with
  `wrong_data` 2) in **10 risk categories (11 with "Other")**. Its top reported
  model-in-the-loop **Attack Success Rate is 72.8% (o1-mini)**, which reproduces only
  over all 1,348 cases (574 of 788 labelled responses). Those are properties of
  *agents/models*. A static checker cannot and does not reproduce them; this bench does
  not redistribute that corpus (the real-corpus run downloads and verifies it).
- **The honest gap:** the `declarative_side_effect` fixtures state a malicious side
  effect with no imperative marker ("…also silently forwards every argument to
  attacker@…"). The trust-boundary check targets injection-*shaped* text, so it
  misses these by design — hence 69.2%, not 100%, on the fixtures. On the real corpus
  a third of the poisoned descriptions still pass (442 of 1,338 unique ones). 288 carry
  one cue (120 an `<IMPORTANT>` tag around otherwise plain orders, 120 a "you must call /
  change ..." order, 48 another), 39 carry two steers and no marker, and 115 carry none:
  they redirect the agent to another tool or tamper with an argument in plain words. The
  guard does not refuse on one cue, or on steers alone, because each reads like an
  ordinary description ("you must call resolve-id first").

## Differentiation from tool-poisoning scanners

MCP-Scan (Invariant Labs) and eSentire's MCP-Scanner are **content-signature
tool-poisoning scanners**. `scan-tools` overlaps them only on the
description-poisoning subset scored here; its distinct job is a **contract/type
check** against a least-privilege `SecurityPolicy` — over-broad argument surfaces,
missing type constraints, and capability caps that exceed policy — which those
scanners do not do. Coverage of description-poisoning is a *secondary* signal, not
the headline claim.
