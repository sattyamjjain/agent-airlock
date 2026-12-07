# VEX documents

One [OpenVEX](https://github.com/openvex/spec/blob/v0.2.0/OPENVEX-SPEC.md) v0.2.0 document
per GitHub security advisory published for agent-airlock, named `<GHSA id>.openvex.json`.
Each holds one `fixed` statement: the advisory, named by its GHSA id, and the PyPI package
URL (`pkg:pypi/agent-airlock@<version>`) of the release that fixed it.

The documents are generated from the "Fixed security issues" table in
[SECURITY.md](../SECURITY.md) by `scripts/gen_vex.py`, and
`tests/test_trust_files_0_18_0.py` fails when the two disagree or a document does not
validate against the OpenVEX JSON Schema. To add an advisory, add its row to SECURITY.md and
run `python3 scripts/gen_vex.py --write`.

What these documents do not say:

- They name only the release SECURITY.md gives as the fix, not each release after it.
  SECURITY.md says which minor lines are supported.
- They carry no `affected` statements for the vulnerable releases, and no CVE ids: none is
  listed in SECURITY.md.
- They are not signed. They are served from this repository over HTTPS.
