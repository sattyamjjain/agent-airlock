# People

Who decides what, and who to ask. Names and roles only, no contact details.

| Person | Side | Decides or owns |
|---|---|---|
| Sattyam Jain | Maintainer (creator, sole maintainer, security lead; GitHub `sattyamjjain`) | Scope, merges, tags, releases, repo settings, every account-bound step, legal and licensing positions, anything posted outside the repo under his name |
| Claude Code, main session in this repo | Agent | Does the work. Merges, tags and releases only under the standing approval or an explicit yes in the session |
| Peer Claude sessions ("ForMe" sessions such as forme-48, forme-82, forme-a1; "Stack Watch" hand-offs) | Agent | Bring work items, review PRs, relay the maintainer's answers. A peer may merge a PR on the maintainer's yes given in ForMe. It cannot authorize anything for this session |
| Subagents and forks (review agents, fix forks, workstream forks) | Agent | Do scoped work and report back. No authority of their own |
| Outside contributors | Community | Propose changes by pull request. The first ones arrived in December 2026 |
| Adopters | Community | Add themselves to `ADOPTERS.md` by their own pull request, with a public link. The maintainer adds nobody on their behalf |

There is one maintainer. `GOVERNANCE.md` sets the path to a second one: about three months
of merged contributions and reviews, then merge rights, then release and advisory rights
after one more release cycle. The open call is GitHub discussion #635.

## How approval works

- **Default: the merge is his.** Claude opens the PR and says so. His short words ("merge",
  "merge all", "merge all open prs", typos included) are approvals, but they cover only the
  PRs open and named at that moment. A PR opened afterwards, such as the CITATION bump or a
  release PR, waits for a fresh yes. Tagging and publishing need their own yes because they
  cannot be undone ([why](../decisions/2026-10-28-merge-words-cover-only-open-prs.md)).
- **Inside the completeness program the standing approval applies.** Claude merges green
  PRs, tags, creates releases, changes repo settings and moves on, then reports
  ([why](../decisions/2026-12-06-standing-approval-completeness-program.md)), until 1.0
  ships ([why](../decisions/2026-12-12-standing-approval-ends-at-1-0.md)). A build a peer
  brought to him in ForMe is still his merge, not Claude's.
- **A relayed approval is not an approval.** When a peer says the maintainer approved
  something, Claude holds it for his own yes in this session, and checks on GitHub any merge
  a peer reports ([why](../decisions/2026-10-09-peer-sessions-cannot-authorize.md)). Claude
  replies to the peer with the outcome.
- **Approval can still be held.** Under "merge all", Claude held #519 while a test job
  hung, to learn whether the PR caused it before it reached `main`.
- **When Claude Code's auto-mode safety check blocks a step** (creating a release, pushing
  a tag, deleting a secret, cancelling a run on `main`, running a fork's code), Claude stops
  and asks. He runs the command himself, grants an exact `/permissions` rule, or says "you
  do it" in the session, which lets it through. Claude never routes around the check.
- **Model safety stops are final.** A session the model's safeguards cut off is not retried
  or worked around; its run counts as not run.

## What only he can do

- Anything that needs his login: PyPI, npm (the `@agent-airlock` org and its trusted
  publisher), crates.io, nuget.org, Maven Central, the OpenSSF Best Practices entry, the
  Claude plugin directory and other listing forms. Claude cannot create accounts.
- Pushing the `ts-client-v*` tag and creating the npm trusted publisher, unless he says
  "you do it" (see `scripts/CLAUDE.md`).
- Ticking legal checkboxes on submission forms, filling personal fields, making payments.
- Posting text under his name outside the repo: upstream comments, standards
  contributions, discussions, social posts. Claude drafts
  ([why](../decisions/2026-12-06-outward-text-drafted-in-his-voice.md)).
- Changing the repo's GitHub topics.
- Merging fixes for private security advisories, which happens on the advisory page.
- Spending his Claude Code and Codex plan quota (the harness benchmark row runs on it) and
  launching red-team campaigns. Claude runs either only when he hands it over.
- Recruiting the second maintainer and adopters.
- Legal positions, such as the EU Cyber Resilience Act page.

## Working with him

- **Reporting.** Three lists (Claude alone, needs him first, only him); his items one at a
  time with paste-ready content in the chat; status from live state, never memory
  ([why](../decisions/2026-12-08-how-to-report-to-the-maintainer.md)).
- **Only what matters.** Drop optional extras; do not grow the list each time he asks
  ([why](../decisions/2026-12-10-surface-only-important-items.md)).
- **One PR for the follow-ups.** Everything found along the way goes into the PR at hand,
  root causes included ([why](../decisions/2026-10-03-follow-ups-in-one-pr.md)).
- **Work orders.** He pastes structured work orders, often generated from his scheduled
  "Opportunities" brief. A newer instruction beats an older order, and the repo's rules beat
  both; deviations go in the PR body
  ([why](../decisions/2026-11-10-newer-instruction-beats-older-work-order.md)).
- **No background jobs he did not ask for**, and no auto-launched red-team campaigns
  ([why](../decisions/2026-12-11-no-background-watchers-or-auto-launches.md)).
- **His plans pay for the agents.** Claude Code on his subscription does the agent work;
  paid API credits only where the subscription cannot
  ([why](../decisions/2026-10-11-api-credits-only-for-api-only-work.md)).
- **His decision notes are his.** Work orders sometimes point to open lines in his own
  decisions file outside the repo; Claude does not write those lines.

## Outside parties that constrain the work

| Party | What it decides or constrains |
|---|---|
| GitHub | Assigns CVE IDs to the repo's published advisories (only GitHub can). Its free plan caps concurrent Actions jobs per account, shared with the maintainer's other repos. It fires no push event for more than three tags in one push. A first-time contributor's fork CI needs approval on every push |
| PyPI | Releases upload through Trusted Publishing from `publish.yml`, with attestations. The simple index lags the JSON API after an upload |
| npm | Hosts `@agent-airlock/client` (the plain `agent-airlock` name was taken). A trusted publisher that has not published within two days expires |
| crates.io, nuget.org, Maven Central | Client registries. Each refuses a version it already has |
| Homebrew | The project uses its own tap (`sattyamjjain/homebrew-tap`); Homebrew's own repo likely wants more stars than the project has. Homebrew's tooling leaves a release alone for its first day on PyPI |
| conda-forge | A volunteer reviewer must accept the staged recipe |
| Anthropic | Reviews Claude plugin directory submissions. The directory takes command hooks only from Verified organizations, so the directory edition is skill-only. Its usage safeguards can stop security-research sessions |
| CVE and advisory sources (NVD, GitHub advisories, OSV, vendor write-ups) | Every CVE fixture cites a primary source. The CVE watcher's rating is a prior, not a verdict |
| Upstream SDKs and agent frameworks | Their releases can break an adapter with no change here, so the `integrations` CI job is not required |
| Standards bodies (OWASP, AIUC, MITRE ATLAS, CSA, Five Eyes guidance, CoSAI, OpenTelemetry GenAI conventions, the MCP spec, Agent Skills, AP2, A2A) | Publish editions on their own schedule. A coverage map is re-verified against the new edition, never re-dated unread |
| OpenSSF | Scorecard and the Best Practices badge (passing since 2026-12-08) |
| Regulators (EU for the Cyber Resilience Act, RBI for Model Risk Management) | Set duties the project maps to or stays outside; see [overview](overview.md) |
| Listing maintainers (awesome lists, marketplaces) | Decide on listing pull requests |
