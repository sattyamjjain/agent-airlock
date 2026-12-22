# pre-commit hooks

The repository publishes four [pre-commit](https://pre-commit.com/) hooks in
`.pre-commit-hooks.yaml`. Each installs agent-airlock from the tagged revision into
pre-commit's own environment (`language: python`, Python 3.11 or later).

```yaml
repos:
  - repo: https://github.com/sattyamjjain/agent-airlock
    rev: <release tag>
    hooks:
      - id: airlock-scan-tools
        args: [--policy, permissive, --]
      - id: airlock-scan-skills
      - id: airlock-policy-check
      - id: airlock-hook-config-lint
```

| Hook | Runs | Default `files` |
| --- | --- | --- |
| `airlock-scan-tools` | [`airlock scan-tools`](../scan-tools.md) on each file | `mcp.json`, `.mcp.json`, `claude_desktop_config.json` |
| `airlock-scan-skills` | [`airlock scan-skills`](../cli/scan-skills.md) on each file | `SKILL.md` |
| `airlock-policy-check` | [`airlock policy check`](../cli/policy-check.md) on each file | a `.toml` or `.json` file whose name contains `policy` or `policies` |
| `airlock-hook-config-lint` | [`airlock hook-lint`](../cli/hook-lint.md) on the files | Claude Code `.claude/settings.json`, `.claude/settings.local.json` and `managed-settings.json`; any `hooks/hooks.json` (plugin bundles); `.codex/hooks.json`; `.cursor/hooks.json`; `.github/hooks/*.json` and `.github/copilot/settings.json`; `.gemini/settings.json`; Droid `.factory/hooks.json`, `.factory/settings.json` and `.factory/settings.local.json`; Augment `.augment/settings.json` and `.augment/settings.local.json`; Devin `.devin/hooks.v1.json`; Kiro `.kiro/hooks/*.json` |

Set `files:` in your own config when your tool manifests or policy files have other names.
A hook fails the commit on any non-zero exit of the command it runs, so for scan-tools and
scan-skills a warning fails it too. scan-skills reads the whole skill folder on disk, so a
`node_modules` or `site-packages` folder with scripts in it (SCAN018, a warning) fails the
hook even when git ignores the folder.

## Options

scan-tools, scan-skills and policy check read one path per run, so their hooks run the
command once per file and exit with the worst status. Options for them go in `args`,
ended by `--`; the file names follow the `--`:

```yaml
      - id: airlock-scan-tools
        args: [--policy, read-only, --trust-server, github, --]
        files: ^tools/.*\.json$
```

Since 0.18.0 `airlock-scan-tools` fails a config with no inlined tool schema (server
commands only) and any file it cannot parse. To accept the first, add `--allow-empty`:
`args: [--allow-empty, --]`. A file that cannot be parsed still fails.

Without a `--`, every argument is read as a file name. `airlock-hook-config-lint` takes
its options as they are (`args: [--output, json]`).

`airlock-hook-config-lint` fails a matched file that runs no Airlock hook
(`no-airlock-hook`), and exits 2 on one that holds no hooks section it knows (a
`.claude/settings.json` with only `permissions`, say). In a directory that also holds other
hooks (`.github/hooks/`, `.kiro/hooks/`), set `files:` to the files that run Airlock, or
pass `args: [--allow-none]`:

```yaml
      - id: airlock-hook-config-lint
        files: ^(\.claude/settings\.json|\.kiro/hooks/airlock\.json)$
```

## Checked

`pre-commit validate-manifest .pre-commit-hooks.yaml` passes (pre-commit 4.3.0, re-run
on 8 December 2026 after the Droid, Augment, Devin and Kiro paths were added), and
`pre-commit try-repo` against an earlier snapshot of the working tree ran all four hooks on
a sample repository: each reported its seeded problem (a Claude Code hook without
`onFailure`, a Codex hook without `|| exit 2`, an invalid policy file, a skill that pipes
`curl` into `bash`, a tool unannotated under `strict`), and all four passed once the
problems were fixed.
`tests/test_pre_commit_hooks_0_18_0.py` runs every hook's `entry` the way pre-commit does,
file names and the `--` included, and checks the `files` patterns.
