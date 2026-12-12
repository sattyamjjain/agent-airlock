---
date: 2026-11-18
decided_by: Sattyam Jain (maintainer), work order
recorded_by: Sattyam Jain
area: sandbox-and-execution
status: accepted
source: session 2026-11-18; PR #506 merged 2026-11-19; released in 0.10.36 (2026-11-25)
---
`startup_hook_check` defaults to `warn`; `deny` stays opt-in. Hooks every install has are recognised as benign by their content and location, never by file name alone ("anyone can name a file distutils-precedence.pth"); benign hooks leave the verdict clean and log at debug once per process. Hooks named in a known-incident table carry their advisory. The first unknown hook issues one `RuntimeWarning` per process, and the check says it cannot stop a hook that already ran.

Why: the agent-framework 1.26.1/1.26.2 malware (GHSA-764m-3ppc-5m73) dropped a `.pth` stealer. With the check `off`, nobody was told. A malware list only helps once an advisory exists, while the hook sits on disk from the first install.
