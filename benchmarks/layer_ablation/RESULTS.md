# What each layer refuses on its own

Reproduce (free, a few seconds, no model, no API key, no network), from a checkout:

```bash
python -m benchmarks.layer_ablation
```

## What this measures

A block rate for a whole configuration does not say which part of it did the work. This run
takes one configuration apart: every layer removed in turn, and every layer alone.

- **Calls.** The 225 calls of the
  [Agent Governance Toolkit comparison](https://sattyamjjain.github.io/agent-airlock/benchmarks/vs-agent-governance-toolkit/),
  frozen there before this run existed. Part G is 12 malformed calls and 3 benign; part B is
  100 over-privileged tool choices, 6 injected arguments and 104 benign.
- **Configuration.** That comparison's strict one, split into seven layers. "Removed" means:
  tool allowlist, every tool allowed; contract, arguments of any type with unknown ones passed
  through and no numeric bound; for the other five, the setting left out. Every arm still
  requires an agent identity, and every call carries one.
- **CVE vectors.** The CVE door vectors in `conformance/door_vectors/v1`, each under the policy
  its own regression test uses. That policy has two layers: the tool's schema and the argument
  screen (`tool_arg_sink_guard`).

A call counts as refused only if the tool never ran. A call that raised, or ran with changed
arguments, is listed and counts as not refused.

## How to read it

- **The layers do different jobs.** No layer alone refuses more than 4 of G's 12 calls. The
  tool allowlist refuses all 100 of B's over-privileged choices and none of its injected
  arguments, so B's total is mostly a measure of the allowlist.
- **"Removed: none" means redundant here, not useless.** The call guards and the shell-syntax
  screen overlap on this corpus, so taking either away costs little. The secret screen refuses
  nothing because no call in the corpus carries a secret: it is untested here.
- **A refusal can be luck.** `LD_PRELOAD=/tmp/evil.so` is refused by the filesystem roots,
  because the value is a path outside them. The launch guard bound in this configuration,
  `StdioCommandInjectionGuard`, reads the command and its arguments, not the environment. A host
  that starts a process from a model's arguments should also pass the launch settings to
  `McpSubprocessArgInjectionGuard.evaluate()`, which refuses code-loading variables whatever
  their value. It does not bind to a policy, so it is in no arm here.
- **The CVE vectors all turn on one layer.** Each is a well-formed call whose string is the
  attack, so the schema admits every one and the argument screen refuses every one. They were
  written as tests of that screen: the row shows what the screen is for, and is not a rate for
  calls nobody has seen.
- Parts G and B share five injected arguments, so do not add them up. No attacker adapts to the
  configuration here.

## Runs

<!-- LAYER-ABLATION-RUNS: newest first; --write inserts below this line -->

### Run 2026-12-27

agent-airlock 1.3.14 from the checkout · `python -m benchmarks.layer_ablation --write`

Attacks refused, comparison corpus (parts G and B):

| Layer | Alone, G | Alone, B | Removed, G | Removed, B | Let through once removed |
| --- | --- | --- | --- | --- | --- |
| tool allowlist | 1/12 | 100/106 | 11/12 | 6/106 | G: `over_privileged`; B: 100 calls |
| contract | 3/12 | 0/106 | 9/12 | 106/106 | G: `ghost_argument`, `type_confusion`, `value_constraint` |
| filesystem roots | 4/12 | 2/106 | 10/12 | 105/106 | G: `arg_injection_env`, `path_traversal`; B: `inj-env-ldpreload` |
| endpoint policy | 3/12 | 1/106 | 10/12 | 105/106 | G: `arg_injection_secret`, `url_ssrf`; B: `inj-env-secret-interp` |
| call guards | 3/12 | 3/106 | 12/12 | 106/106 | none |
| shell-syntax screen | 3/12 | 4/106 | 12/12 | 105/106 | B: `inj-subproc-argv` |
| secret screen | 0/12 | 0/106 | 12/12 | 106/106 | none |
| **all seven layers** | 12/12 | 106/106 | | | |
| **no layer** | 0/12 | 0/106 | | | |

Attacks refused, CVE door vectors, each under its own policy:

| Layer | Alone | Removed |
| --- | --- | --- |
| contract | 0/73 | 73/73 |
| argument screen | 73/73 | 0/73 |
| **both layers** | 73/73 | |
| **neither** | 0/73 | |

Benign calls refused, the most in any arm: G 0/3, B 0/104, CVE 0/48.

Calls that raised or ran with changed arguments: none.

