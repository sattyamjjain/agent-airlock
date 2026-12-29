# EU Cyber Resilience Act

This page sets out how I, as the maintainer, read the EU Cyber Resilience Act for this
project. It is not legal advice. Check it with your own counsel before relying on it.

agent-airlock is free and open-source software under the
[Apache-2.0 licence](https://github.com/sattyamjjain/agent-airlock/blob/main/LICENSE). I
maintain it alone, in my own time. The software, its updates and its security fixes are free
for everyone. Separately, I offer paid security reviews and configuration work. Paying for
that gets nobody a different version, an earlier fix or extra access.

## Where the project stands

The Cyber Resilience Act, [Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng),
applies to products made available on the EU market in the course of a commercial activity.
I publish agent-airlock, its updates and its fixes without charging for them, so I read it as
outside that scope, and I do not consider myself its manufacturer under the Act.

The Commission's [guidance on the Act](https://eur-lex.europa.eu/eli/C/2026/6013)
(OJ C/2026/6013, 17 November 2026) describes this case in Example 27 (paragraph 89): an
individual developer publishes free software with a link for voluntary donations, and the
guidance concludes the software is not placed on the market and the developer has no
obligations under the Act. Paragraphs 55 and 56 say the same of paid support offered
separately while the software stays free, and paragraphs 61 and 63 of donations, grants and
sponsorships. The guidance is not binding (paragraph 8).

This covers everything published from this repository: the Python package on PyPI, the
`airlock` CLI, the `airlock serve` image on GHCR, the client libraries, the plugins, the
GitHub Action and the pre-commit hooks.

If that changes, for example a paid edition, or paid support that decides who gets the
software or its fixes, I will update this page before it happens.

## If you build agent-airlock into your product

If you place a product on the EU market with agent-airlock inside it, you are the
manufacturer of that product, and due diligence on its components is yours (Article 13(5)).
The project publishes:

- a CycloneDX SBOM and SHA-256 checksums with every
  [release](https://github.com/sattyamjjain/agent-airlock/releases)
- PyPI attestations for the Python package
- a signed `airlock serve` container image with provenance
- an [OpenVEX document](https://github.com/sattyamjjain/agent-airlock/tree/main/vex) for
  each published advisory
- [SECURITY.md](../SECURITY.md), with response targets: acknowledge within 3 business days,
  triage within 7 days, fix critical issues within 30 days
- GitHub private vulnerability reporting and a
  [security.txt](https://sattyamjjain.github.io/agent-airlock/.well-known/security.txt) file
- [OpenSSF Scorecard](https://securityscorecards.dev/viewer/?uri=github.com/sattyamjjain/agent-airlock)
  and CodeQL results
- [RELEASES.md](https://github.com/sattyamjjain/agent-airlock/blob/main/RELEASES.md), which
  says which versions get fixes and for how long

These are targets I work to. They are not contractual commitments, and I do not sign
agreements that make me responsible for your product's conformity.

## Reporting a vulnerability

Use GitHub private vulnerability reporting, as [SECURITY.md](../SECURITY.md) describes.
Article 13(6) asks manufacturers to report vulnerabilities they find in a component to
whoever maintains it, and this is the place for that. If you have a fix, please send it too.

## What this page does not claim

It does not say agent-airlock meets the Cyber Resilience Act. Nobody has assessed the project
against the Act.
