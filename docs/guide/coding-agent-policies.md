# Coding-agent role policies

[`examples/coding-agent-policies/`](https://github.com/sattyamjjain/agent-airlock/tree/main/examples/coding-agent-policies)
holds five [policy files](policy-file.md), one for each role a coding agent plays: reading a
repository, running its tests, patching it, writing a report, and reviewing a pull request
whose author you do not trust. Each file opens with comments that say what it enforces and
what it does not. `airlock policy check` accepts every one, and
`tests/test_coding_agent_policies.py` holds each comment's claims through the Claude Code
hook, in a checkout that carries the links a pull request could add
(`notes.md -> /proc/self/environ`, `linkdir -> src`, a link to a CI workflow).

They are written in Claude Code's tool names (`Read`, `Grep`, `Glob`, `Write`, `Edit`,
`MultiEdit`, `NotebookEdit`, `Bash`, `WebFetch`, `WebSearch`). Another host names its tools
its own way, so rename them for it ([which schema a call is checked
against](../doors/hooks.md#which-schema-a-call-is-checked-against)).

## The five roles

| File | Role | Tools it admits | What it enforces | What it does not |
| --- | --- | --- | --- | --- |
| `discovery.toml` | read a repository you trust | `Read`, `Grep`, `Glob`, `Bash` limited to readers (`rg`, `cat`, `ls`, `find` without `-exec`, `head`, `tail`, `wc`, git `status`, `log`, `diff`, `show`, `blame`) | reads below `.` and no secret files; no writes, shell redirections included; no network client, no git remote, no internal address | Bash reads outside the checkout that `read_deny` does not name; what a recursive search opens; a link already on disk, for the shell; the repository's own `.git/config` |
| `validation.toml` | run the tests | `Read`, `Grep`, `Glob`, `Bash` limited to `pytest`, `npm test`, `go test`, `cargo test` and readers | network clients, `gh`, git's network commands and package installs refused by name; a command naming a metadata, private or loopback address refused; no writes | anything the tests do once they run: run it in a VM or container with no secrets |
| `patching.toml` | edit code | `Read`, `Grep`, `Glob`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Bash` limited to readers | writes below `.` only, never a CI workflow, test or coverage configuration, or a policy kept in the checkout, a write through a link included; no shell writes at all; no push | the same patterns refuse reading those files with `Read`; test files stay writable |
| `reporting.toml` | write a report from earlier findings | `Read`, `Grep`, `Glob`, `Write`, `Edit` | every path inside `reports/`, through no link; no Bash, no network | it cannot read the source: give it its inputs in `reports/` |
| `ci-untrusted-pr.toml` | review an untrusted pull request in CI | `Read`, `Grep`, `Glob` | the checkout and the diff only, through no link, never `.env` or `.git`; no shell, no writes, no network, no MCP tool | which files a search of a directory opens; what the review says |

Every file denies by default (`default_deny = true`), names the tools it refuses as well,
and counts nothing across calls, so in-process `airlock hook` runs it without
`--stateless-ok`.

## Using one

Check the file, then check that the hook can run it:

```console
$ airlock policy check examples/coding-agent-policies/discovery.toml
$ airlock hook --host claude-code --policy examples/coding-agent-policies/discovery.toml --self-test
```

Keep the file outside the checkout the agent works in (the [doors](../doors/hooks.md) pages
keep policies in `~/.config/airlock`): every file bounds `Read`, `Write` and the other path
tools to the checkout (and `ci-untrusted-pr.toml` to the diff's directory as well), which
puts the policy out of their reach, and `patching.toml` also refuses `.airlock/` and
`.config/airlock/` should you keep it inside. The loader refuses a file that group or
others can write.

`.` in a file is read once, when the file loads, from the directory of the process that
loads it: `airlock hook` in-process, or `airlock serve`. A payload's `cwd` anchors the
relative paths of a call, not the roots. Start the hook, or serve, in the checkout.

### In-process, with `airlock hook`

In Claude Code's settings, as on the [managed settings](../doors/managed-settings.md) page:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "cd /path/to/checkout && airlock hook --host claude-code --policy ~/.config/airlock/discovery.toml",
            "timeout": 30,
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
```

Each call starts a Python process (about 300 ms, [latency](../doors/hooks.md#latency)).
The [plugin](../doors/plugins.md) runs the same hook with `AIRLOCK_POLICY_FILE` set.

### Through `airlock serve`

```console
$ cd /path/to/checkout
$ airlock serve --policy ~/.config/airlock/patching.toml
```

The hook command is then `airlock-hook --host claude-code`, with `AIRLOCK_SERVE_URL` set
([airlock serve](../doors/serve.md)). One serve holds one policy and one `.`, so run one per
checkout and role, or write absolute roots.

### In CI, for a pull request you do not trust

`ci-untrusted-pr.toml` is the role for a review bot. Its comments list the workflow steps
it assumes:

- check out with `persist-credentials: false`, so `.git/config` holds no token: a `Grep`
  of `.` is checked by the directory it names, not by each file the search opens;
- before the agent starts, write the diff to a directory the pull request cannot reach and
  that the step creates (`mkdir /tmp/airlock-review`, which fails if it exists); on macOS
  write `/private/tmp/airlock-review`, since `/tmp` is a link there and the file refuses
  every path through a link;
- capture the agent's final answer as the review, and let a trusted step decide what to
  post. The file allows no write at all: `allowed_roots` bounds reads and writes alike, so
  it cannot let `Write` reach a report directory while `Read` reads the checkout.

The job should hold no secret the review does not need and a read-only token; the file is
one layer of that boundary, not all of it.

## Prior art

On 15 April 2026 Aonan Guan published
[Comment and Control](https://oddguan.com/blog/comment-and-control-prompt-injection-credential-theft-claude-code-gemini-cli-github-copilot/).
In Claude Code Security Review, a GitHub Action, a pull request title made Claude run
`ps auxeww | grep` and return the `ANTHROPIC_API_KEY` and `GITHUB_TOKEN` in the process
environment. GitHub Copilot Agent fell to the same `ps auxeww` read, and the Gemini CLI
Action leaked its `GEMINI_API_KEY` to prompt injection without `ps`. Anthropic said the
action "is not designed to be hardened against prompt injection" and added
[`--disallowed-tools 'Bash(ps:*)'`](https://github.com/anthropics/claude-code-security-review/commit/505701dace574618db40abde0a54dbdbc9935d84),
which refuses `ps` and leaves the rest of Bash. The post notes that `cat /proc/*/environ`
"achieves the same result".

These files start from the other end. `ci-untrusted-pr.toml` admits no Bash at all. The
roles that keep Bash name the programs they allow and refuse every other one, `ps`,
`printenv` and `env` included, and the shell's default `read_deny` refuses
`cat /proc/self/environ`. The tests hold each of those refusals.

## What none of them does

- Airlock checks each call before it runs. It does not sandbox Bash: a test run executes
  the code under test, and `validation.toml` needs a VM or container around it.
- `policy_v1` has no per-tool path rules. `allowed_roots` and `deny_patterns` bound every
  path argument, reads and writes alike; a shell command's writes are bounded by
  `redirect_deny` and `redirect_allow`.
- A shell list in a policy file replaces its default, and there is no "defaults plus these"
  form: setting `read_deny` drops the default credential and environment entries. These
  files set `redirect_deny = ["*"]`, which holds every path the default list holds and the
  rest, and leave `read_deny` and `read_allow` unset so their defaults stay.
- The shell check reads a command's words, not the links on disk, and a recursive search
  reads every file below the directory it names
  ([what it does not see](shell-commands.md#what-it-does-not-see)).
- A hook decides only the calls its host sends it; what each host can refuse is on the
  [coding-agent hooks](../doors/hooks.md#what-each-host-can-and-cannot-do) page.
