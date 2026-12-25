# agent-airlock for GitHub Copilot

This plugin adds one `preToolUse` hook. Before Copilot runs a tool, the hook asks Airlock
to check the call against your policy (argument contracts, paths, URLs, shell syntax,
secrets). A refused call gets exit 2 and `permissionDecision: "deny"` with Airlock's
reason, and Copilot does not run it.

With `AIRLOCK_SERVE_URL` set, the hook runs `airlock-hook --host copilot` against a
running `airlock serve`. Without it, `airlock hook --host copilot` decides in its own
process under the policy file `AIRLOCK_POLICY_FILE` names.

## Install

The hook runs whichever `airlock` is first on `PATH`, so install the package where
Copilot runs and pin it to this plugin's version:

```console
$ pip install "agent-airlock==1.3.13"
```

Then add this repository's marketplace (`.github/plugin/marketplace.json`) in Copilot and
install `agent-airlock-copilot`.

## Set up a policy first

With no policy file and no serve URL, Airlock refuses every call ("Airlock has no
policy"). Write a [policy file](https://sattyamjjain.github.io/agent-airlock/guide/policy-file/),
set `AIRLOCK_POLICY_FILE` to it in the environment Copilot runs in, and check it:

```console
$ airlock policy check policy.toml
$ airlock hook --host copilot --policy policy.toml --self-test
```

The [coding-agent role policies](https://github.com/sattyamjjain/agent-airlock/tree/main/examples/coding-agent-policies)
are a place to start. They use Claude Code's tool names, and Copilot names its tools in
lower case (`bash`, `edit`): a policy written for `Bash` does not match `bash`, so rename
them.

## Limits

- Copilot denies the call on any non-zero exit from the hook, a missing `airlock`
  included. A hook that times out lets the call run. The entry allows 30 seconds, and
  Airlock refuses after 10 seconds by default (`AIRLOCK_HOOK_TIMEOUT`, at most 25).
- In-process decisions start fresh on every call, so a policy with rate limits, sequence
  or run guards, budgets or the effect guard is refused. For those, run `airlock serve`
  and set `AIRLOCK_SERVE_URL`.
- This bundle has not been run under the real Copilot host. Its tests check it against
  Copilot's documented hook contract only.

More: [plugins and extensions](https://sattyamjjain.github.io/agent-airlock/doors/plugins/#copilot)
and [hooks](https://sattyamjjain.github.io/agent-airlock/doors/hooks/).
