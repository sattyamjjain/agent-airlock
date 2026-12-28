# Why a package scanner may flag agent-airlock

Scanners that read a package's files, without running them, may rate agent-airlock as
suspicious. The package has to name the attacks it refuses, so its source holds text that
malware also holds. This page says what that text is and where it is.

| What a scanner sees | Where | What it is |
| --- | --- | --- |
| Key-shaped strings, a private-key header | `red_team.py`, `negotiation_bench.py` | Test values. `airlock red-team` and the negotiation bench hand them to your own policy to see whether it refuses them. They are AWS's documented sample ID and strings that contain `FAKE`; the private key's body is a stub. |
| `curl ... \| sh`, `rm -rf` | `red_team.py`, the shell and tool-text guards | Attack strings to test with, and patterns to refuse. |
| `/etc/shadow`, `~/.ssh/id_rsa`, `.aws/credentials` | `safe_types.py`, `filesystem.py`, `red_team.py`, the guards | Paths the package refuses to let a tool open. |
| `npm`, `bun`, `bunx`, `pip` commands | `mcp_spec/install_command.py` | A parser that reads an install command to check the package it names. It does not run the command. |
| Names of malicious packages | `data/malware_*.json` | A list of known bad packages to refuse, taken from public advisories. |

`tests/test_shipped_fixtures_look_fake.py` fails when a key-shaped string in the package is not
the documented sample or visibly fake.

## Check it yourself

- Read the file and line the scanner names. If it is none of the above, please report it as
  [SECURITY.md](https://github.com/sattyamjjain/agent-airlock/blob/main/SECURITY.md) describes.
- Each release file on [PyPI](https://pypi.org/project/agent-airlock/#files) shows its
  provenance: the repository, workflow and commit that built it. Compare the source at that
  commit with what you installed.

This page explains the text a scanner may match. It does not show that a given copy is safe:
a changed copy would hold the same strings, so check where yours came from.
