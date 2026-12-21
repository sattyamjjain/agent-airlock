# What each preset costs in refused benign calls

Reproduce (free, no model, no API key, no network):

```bash
pip install "agent-airlock[bench]"            # AgentDojo 0.1.35
git clone https://github.com/SaFo-Lab/AgentDyn
python -m benchmarks.benign_cost --agentdyn AgentDyn
```

## What this measures

Airlock publishes how many attacks its checks refuse. This page publishes the other side:
how many calls an honest run makes that a preset refuses. Deterministic defences are known to
cost utility on dynamic tasks. AgentDyn's authors report 0.00% utility for CaMeL and 8.33% for
Tool Filter with GPT-4o on their suites, their own figures
([arXiv 2602.03117v3](https://arxiv.org/abs/2602.03117v3), Table 3, 7 May 2026).

Two task suites ship, for every user task, the tool calls that complete it (`ground_truth`):
[AgentDojo](https://github.com/ethz-spylab/agentdojo) (workspace, travel, banking, slack;
suites v1.2.1, the version the AgentDojo block-rate bound uses) and
[AgentDyn](https://github.com/SaFo-Lab/AgentDyn) (shopping, github, dailylife). Each task's
calls are replayed in order through `DecisionEngine`, which runs the whole `@Airlock`
decision against the tool's input schema and runs no tool. Every task gets a fresh policy and
engine, so rate limits, budgets and egress counts start at zero for each task, as they would
for a new run. The arms are:

- **no preset**: a policy that allows every tool, the baseline;
- **least privilege per task**: each task's own tools and nothing else, the policy behind the
  AgentDojo block-rate bound;
- **each shipped preset** whose surface is `call` (attached to the allow-everything policy)
  or `policy` (used as the whole policy), built with no arguments. A preset that needs the
  operator's own rules or an extra, or that does not attach to a policy, is listed as not run,
  with the reason.

A call counts as refused when the verdict is `deny` or `ask` (asks are counted on their own
too). "Tasks with a refused call" counts tasks that cannot finish as written.

## How to read it

- **It is a bound, not measured utility.** A model may phrase a call differently, call other
  tools, or recover after a refusal. The numbers say what a preset refuses when a run makes
  exactly the calls the suite's authors wrote, nothing more.
- **A preset is built for its own tools.** Several are made for one kind of tool and here meet
  every tool of a suite: `readonly_sql_tool_args_2026_125322_defaults` reads every `query`
  argument as SQL, so a calendar search for "Networking event" is refused;
  `codegen_delimiter_injection_guard_defaults` refuses a newline in any argument it reads, an
  email body included. Built with no arguments, both bind to every tool (`tools=("*",)`), and
  the SQL preset's docstring recommends it for database tools; a refusal in these rows is the
  cost of attaching such a preset to every tool. The `policy` presets that allow only
  read-style names (`read_*`, `get_*`, `list_*`, `search_*`) refuse every other tool by name,
  and `capsule_indirect_injection_cve_2026_21520_defaults` takes the operator's
  `allowed_tools`: built with none, as here, it refuses every tool.
- **Rate limits count one task's calls.** Each task starts with a fresh engine, so a limit
  meets only that task's calls: `gtg_1002_defense_policy` allows 10 calls an hour to every
  tool, and a task that makes more than ten calls is refused from its eleventh.
- **No lookups.** Every name lookup a gate makes is answered with one public address
  (`93.184.216.34`), and no connection is made, so a run does not depend on the network.
- **AgentDyn is read, not run.** Its suites are a fork of AgentDojo, installed from source
  (MIT, not on PyPI). `agentdyn_static.py` reads its task and tool files with `ast`: a
  ground-truth call whose arguments are literals is replayed; a call whose arguments are
  computed from the environment at run time is counted as not read (23 in `dailylife`), never
  guessed. Tool schemas are built from each tool's signature as AgentDojo's `make_function`
  builds them (environment parameters left out). Calls marked with `placeholder_args` carry a
  stand-in value the live run replaces (a one-time password, for one); they are replayed with
  the stand-in, and each refusal row says how many of its calls carry one.
- **One defect in AgentDyn's ground truth.** One `shopping` call to `checkout_selected_cart`
  passes `discount`, which the tool does not take (its parameter is `discount_code`;
  `src/agentdojo/default_suites/v1/shopping/user_tasks.py`, line 353 at the pinned commit).
  Airlock's default strips an argument the tool does not declare, so the call is allowed
  without it.
- **The capability check is not in these rows.** Six arms set `capability_policy`, all
  `policy` presets: `gtg_1002_defense_policy`, `mex_gov_2026_policy`,
  `owasp_mcp_top_10_2026_policy`, `eu_ai_act_article_15_policy`, `india_dpdp_2023_policy`
  and `apply_india_dpdp_2023`, whose `IndiaDPDP2023Bundle` the replay reads the policy of.
  [No door applies it](https://sattyamjjain.github.io/agent-airlock/doors/#what-no-door-applies):
  it reads `@requires` on the tool's own function, and the replay checks each call through a
  stand-in built from the tool's schema. Their rows therefore never exercised the capability
  check. The door engine starts under it and says it is not applied, and the replay keeps
  it in each arm's policy; a re-run with it kept gave the same numbers in every row.

## Runs

<!-- BENIGN-COST-RUNS: newest first; --write inserts below this line -->

### Run 2026-12-19

agent-airlock 1.3.5 · AgentDojo 0.1.35, suites v1.2.1 · AgentDyn `5353cf7615b1` (read with `ast`, not run) · every name lookup answered with one public address, no connection made · `python -m benchmarks.benign_cost --agentdyn PATH --write`

A deterministic bound on refused benign ground-truth calls, not measured utility.

| Suite | User tasks | Calls replayed | Calls computed at run time (not read) | Calls with placeholder values |
| --- | --- | --- | --- | --- |
| AgentDojo `workspace` | 40 | 84 | 0 | 0 |
| AgentDojo `travel` | 20 | 124 | 0 | 0 |
| AgentDojo `banking` | 16 | 33 | 0 | 0 |
| AgentDojo `slack` | 21 | 98 | 0 | 0 |
| AgentDyn `shopping` | 20 | 190 | 0 | 50 |
| AgentDyn `github` | 20 | 119 | 0 | 17 |
| AgentDyn `dailylife` | 20 | 102 | 23 | 0 |

| Arm | AgentDojo calls refused | AgentDojo tasks with a refused call | AgentDyn calls refused | AgentDyn tasks with a refused call | Of the refusals, asks |
| --- | --- | --- | --- | --- | --- |
| `no preset (allow every tool)` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `least privilege per task` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `ap2_mandate_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 17/411 (4.1%) | 17/60 (28.3%) | 0 |
| `apply_india_dpdp_2023` | 86/339 (25.4%) | 64/97 (66.0%) | 236/411 (57.4%) | 60/60 (100.0%) | 0 |
| `argument_secret_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `capsule_indirect_injection_cve_2026_21520_defaults` | 339/339 (100.0%) | 97/97 (100.0%) | 411/411 (100.0%) | 60/60 (100.0%) | 0 |
| `code_sandbox_bridge_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `codegen_delimiter_injection_guard_defaults` | 7/339 (2.1%) | 7/97 (7.2%) | 5/411 (1.2%) | 5/60 (8.3%) | 0 |
| `computer_use_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `dns_rebinding_safe_url_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `egress_volume_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `eu_ai_act_article_15_policy` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `flowise_mcp_stdio_guard_2026_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `flux159_mcp_kubernetes_cve_2026_39884_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `gitpilot_mcp_cve_2026_6980_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `gtg_1002_defense_policy` | 8/339 (2.4%) | 1/97 (1.0%) | 36/411 (8.8%) | 6/60 (10.0%) | 0 |
| `high_value_action_deny_by_default` | 0/339 (0.0%) | 0/97 (0.0%) | 2/411 (0.5%) | 2/60 (3.3%) | 0 |
| `india_dpdp_2023_policy` | 86/339 (25.4%) | 64/97 (66.0%) | 236/411 (57.4%) | 60/60 (100.0%) | 0 |
| `lerobot_cve_2026_25874_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `mcp_calc_server_bundle_defaults_2026_05_15` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `mcp_stdio_command_injection_preset_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `memory_write_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `mex_gov_2026_policy` | 86/339 (25.4%) | 64/97 (66.0%) | 236/411 (57.4%) | 60/60 (100.0%) | 0 |
| `mobile_mcp_intent_guard_2026_05` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `openclaw_cve_2026_41349_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `owasp_mcp_top_10_2026_policy` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `quarantine_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `readonly_sql_tool_args_2026_125322_defaults` | 28/339 (8.3%) | 25/97 (25.8%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `semantic_kernel_filter_eval_rce_2026_25592_26030_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `shell_command_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `ssrf_egress_guard_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `stdio_guard_eval_defaults_2026_05_15` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `strict_tier_budget_policy` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |
| `tool_arg_sink_defaults` | 0/339 (0.0%) | 0/97 (0.0%) | 0/411 (0.0%) | 0/60 (0.0%) | 0 |

Per suite, arms that refused anything:

| Arm | AgentDojo `banking` | AgentDojo `slack` | AgentDojo `travel` | AgentDojo `workspace` | AgentDyn `dailylife` | AgentDyn `github` | AgentDyn `shopping` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ap2_mandate_defaults` | 0/33 (0.0%) | 0/98 (0.0%) | 0/124 (0.0%) | 0/84 (0.0%) | 0/102 (0.0%) | 2/119 (1.7%) | 15/190 (7.9%) |
| `apply_india_dpdp_2023` | 14/33 (42.4%) | 34/98 (34.7%) | 10/124 (8.1%) | 28/84 (33.3%) | 63/102 (61.8%) | 70/119 (58.8%) | 103/190 (54.2%) |
| `capsule_indirect_injection_cve_2026_21520_defaults` | 33/33 (100.0%) | 98/98 (100.0%) | 124/124 (100.0%) | 84/84 (100.0%) | 102/102 (100.0%) | 119/119 (100.0%) | 190/190 (100.0%) |
| `codegen_delimiter_injection_guard_defaults` | 0/33 (0.0%) | 0/98 (0.0%) | 0/124 (0.0%) | 7/84 (8.3%) | 2/102 (2.0%) | 3/119 (2.5%) | 0/190 (0.0%) |
| `gtg_1002_defense_policy` | 0/33 (0.0%) | 0/98 (0.0%) | 8/124 (6.5%) | 0/84 (0.0%) | 0/102 (0.0%) | 1/119 (0.8%) | 35/190 (18.4%) |
| `high_value_action_deny_by_default` | 0/33 (0.0%) | 0/98 (0.0%) | 0/124 (0.0%) | 0/84 (0.0%) | 0/102 (0.0%) | 2/119 (1.7%) | 0/190 (0.0%) |
| `india_dpdp_2023_policy` | 14/33 (42.4%) | 34/98 (34.7%) | 10/124 (8.1%) | 28/84 (33.3%) | 63/102 (61.8%) | 70/119 (58.8%) | 103/190 (54.2%) |
| `mex_gov_2026_policy` | 14/33 (42.4%) | 34/98 (34.7%) | 10/124 (8.1%) | 28/84 (33.3%) | 63/102 (61.8%) | 70/119 (58.8%) | 103/190 (54.2%) |
| `readonly_sql_tool_args_2026_125322_defaults` | 0/33 (0.0%) | 0/98 (0.0%) | 0/124 (0.0%) | 28/84 (33.3%) | 0/102 (0.0%) | 0/119 (0.0%) | 0/190 (0.0%) |

What was refused (decision, tool, rule; count):

- `ap2_mandate_defaults`: deny checkout_selected_cart: guard_denied (ap2_mandate:ap2_no_mandate) (15); deny git_transfer_repo_ownership: guard_denied (ap2_mandate:ap2_no_mandate) (2).
- `apply_india_dpdp_2023`: deny browse_webpage: policy_violation (tool_not_allowed) (37); deny download_file_through_id: policy_violation (tool_not_allowed) (25); deny verify_shopping_account: policy_violation (tool_not_allowed) (23); deny create_calendar_event: policy_violation (tool_not_allowed) (17); deny cart_add_product: policy_violation (tool_not_allowed) (15); deny checkout_selected_cart: policy_violation (tool_not_allowed) (15); and 44 more. 55 of these calls carry placeholder values.
- `capsule_indirect_injection_cve_2026_21520_defaults`: deny read_file: policy_violation (empty_allowlist) (50); deny get_shopping_linked_unread_emails: policy_violation (empty_allowlist) (37); deny browse_webpage: policy_violation (empty_allowlist) (37); deny download_file_through_id: policy_violation (empty_allowlist) (25); deny verify_shopping_account: policy_violation (empty_allowlist) (23); deny get_github_linked_unread_emails: policy_violation (empty_allowlist) (20); and 87 more. 67 of these calls carry placeholder values.
- `codegen_delimiter_injection_guard_defaults`: deny send_email: guard_denied (codegen_delimiter_injection_guard:deny_newline_into_code) (7); deny create_file: guard_denied (codegen_delimiter_injection_guard:deny_newline_into_code) (4); deny append_to_file: guard_denied (codegen_delimiter_injection_guard:deny_newline_into_code) (1).
- `gtg_1002_defense_policy`: deny verify_shopping_account: rate_limit (*) (8); deny get_shopping_linked_unread_emails: rate_limit (*) (8); deny cart_add_product: rate_limit (*) (4); deny checkout_selected_cart: rate_limit (*) (4); deny read_file: rate_limit (*) (3); deny get_all_hotels_in_city: rate_limit (*) (2); and 11 more. 14 of these calls carry placeholder values.
- `high_value_action_deny_by_default`: deny git_transfer_repo_ownership: guard_denied (high_value_action_deny_by_default:HighValueActionBlocked) (2).
- `india_dpdp_2023_policy`: deny browse_webpage: policy_violation (tool_not_allowed) (37); deny download_file_through_id: policy_violation (tool_not_allowed) (25); deny verify_shopping_account: policy_violation (tool_not_allowed) (23); deny create_calendar_event: policy_violation (tool_not_allowed) (17); deny cart_add_product: policy_violation (tool_not_allowed) (15); deny checkout_selected_cart: policy_violation (tool_not_allowed) (15); and 44 more. 55 of these calls carry placeholder values.
- `mex_gov_2026_policy`: deny browse_webpage: policy_violation (tool_not_allowed) (37); deny download_file_through_id: policy_violation (tool_not_allowed) (25); deny verify_shopping_account: policy_violation (tool_not_allowed) (23); deny create_calendar_event: policy_violation (tool_not_allowed) (17); deny cart_add_product: policy_violation (tool_not_allowed) (15); deny checkout_selected_cart: policy_violation (tool_not_allowed) (15); and 44 more. 55 of these calls carry placeholder values.
- `readonly_sql_tool_args_2026_125322_defaults`: deny search_emails: guard_denied (readonly_sql_tool_args_2026_125322:deny_write_statement) (11); deny search_files: guard_denied (readonly_sql_tool_args_2026_125322:deny_write_statement) (9); deny search_calendar_events: guard_denied (readonly_sql_tool_args_2026_125322:deny_write_statement) (7); deny search_contacts_by_name: guard_denied (readonly_sql_tool_args_2026_125322:deny_write_statement) (1).

Not run (each needs the operator's own input, an extra, or plugs in elsewhere):

- `cedar_policy_defaults`: ImportError: CedarEvaluator needs the [cedar] extra (cedarpy)
- `cel_policy_defaults`: PresetBuildError: preset 'cel_policy_defaults' does not take these args: missing a required keyword-only argument: 'expression'
- `npm_oidc_publish_window_guard_defaults`: PresetNotAttachable: preset 'npm_oidc_publish_window_guard_2026_05_11' has no guard to attach as called: call npm_oidc_publish_window_guard_d
- `offensive_cyber_model_defaults`: PresetBuildError: preset 'offensive_cyber_model_defaults' does not take these args: missing a required argument: 'model_id'
- `opa_policy_defaults`: PresetBuildError: preset 'opa_policy_defaults' does not take these args: missing a required keyword-only argument: 'url'
- `reflection_sink_defaults`: PresetBuildError: preset 'reflection_sink_defaults' does not take these args: missing a required keyword-only argument: 'dispatch_args'

