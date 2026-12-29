# Export control

This page states the maintainers' understanding of how the US Export Administration
Regulations (EAR) and India's export-control list relate to agent-airlock. It is not legal advice, and it is not a
classification. If export control matters for your use, ask your own counsel.

## What is published

agent-airlock is open-source software under the
[Apache-2.0 licence](https://github.com/sattyamjjain/agent-airlock/blob/main/LICENSE). Its
source code is in a public GitHub repository
([sattyamjjain/agent-airlock](https://github.com/sattyamjjain/agent-airlock)), its packages are
on [PyPI](https://pypi.org/project/agent-airlock/), and the `airlock serve` container image is
on the GitHub Container Registry. Anyone can download all of them without an account or an
agreement.

## What cryptography it uses

The [cryptography inventory](../security/cryptography.md) lists every cryptographic call in
the source, module by module. It is generated from the code and checked in CI, so it changes
when the code does. In short:

- It hashes (SHA-256), computes and checks HMAC-SHA-256 tags, and draws random tokens from the
  operating system's random number generator.
- It signs and verifies with Ed25519 and ML-DSA, and verifies RSA-PSS signatures.
- It encrypts nothing, and it does not terminate TLS.

Every one of those calls goes to Python's standard library (`hashlib`, `hmac`, `secrets`) or
to the third-party [`cryptography`](https://pypi.org/project/cryptography/) package. The
algorithms are published ones. The maintainers know of no cryptographic algorithm implemented
in agent-airlock itself. `cryptography` is optional: `pip install agent-airlock` installs
Pydantic only, and `cryptography` arrives with the `[crypto]` and `[attested]` extras. The
`airlock serve` image does not install it.

## The EAR provisions on publicly available software

The text below was read from the Electronic Code of Federal Regulations, title 15, as
current on 2026-12-03.

- [15 CFR 734.3(b)(3)](https://www.ecfr.gov/current/title-15/section-734.3)
  lists information and "software" that are published, as described in § 734.7, among the
  items that are not subject to the EAR.
- [15 CFR 734.7](https://www.ecfr.gov/current/title-15/section-734.7) says software is
  "published" when it has been made available to the public without restrictions on its
  further dissemination, and § 734.7(a)(4) names public dissemination, including posting on
  the Internet on sites available to the public. Section 734.7(b) carves out published
  encryption software classified under ECCN 5D002: it remains subject to the EAR unless it is
  publicly available object code whose source code meets the criteria in § 742.15(b).
- [15 CFR 742.15(b)](https://www.ecfr.gov/current/title-15/section-742.15):
  under § 742.15(b)(1), publicly available encryption source code classified under ECCN
  5D002 is not subject to the EAR, subject to the notification requirement in
  § 742.15(b)(2). That notification applies to such source code that provides or performs
  "non-standard cryptography" as defined in part 772.
- [15 CFR 772.1](https://www.ecfr.gov/current/title-15/section-772.1) defines
  "non-standard cryptography" as cryptography that incorporates or uses proprietary or
  unpublished cryptographic functionality.

## India's SCOMET list

The maintainer is in India, whose export-control list is called SCOMET. The text below was
read from the [2025 list](https://www.mea.gov.in/images/CPV/SCOMET-List-2025.pdf) on
2026-12-29.

- Its General Software Note says the lists do not control "software" which is "in the public
  domain" (entry 2). The notes that keep information-security software controlled are written
  for entries 1 and 3.
- It defines "public domain" as a domain with no restrictions upon dissemination of
  information within or from it, and says copyright restrictions do not remove software from
  the public domain.

The maintainers' understanding is that agent-airlock, published as described above, is
software in the public domain in that sense. This is not a ruling from an Indian authority.

## The maintainers' understanding of the EAR

- agent-airlock is published within the meaning of § 734.7: its source and packages are
  posted on public sites without restrictions on further dissemination.
- The maintainers have not classified agent-airlock and make no claim about its Export
  Control Classification Number (ECCN). Whether any part of it would fall under ECCN 5D002 is a
  classification question this page does not answer.
- If a part did fall under 5D002, § 742.15(b) is the provision that describes when publicly
  available encryption source code is not subject to the EAR. The cryptography agent-airlock
  calls is published and comes from the libraries named above, which is why the maintainers
  do not regard it as "non-standard cryptography" under § 772.1.

## What this page does not cover

- Python, the `cryptography` package, the container image's base image and every other
  dependency are separate projects with their own export positions.
- Export rules of countries other than the United States and India.
- Sanctions programmes and any other US rules outside the EAR.

Questions about this page can be raised in a
[GitHub issue](https://github.com/sattyamjjain/agent-airlock/issues).
