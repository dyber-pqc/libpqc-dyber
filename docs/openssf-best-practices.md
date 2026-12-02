# OpenSSF Best Practices badge: evidence

The [OpenSSF Best Practices badge](https://www.bestpractices.dev) is
self-certified. A maintainer signs in with GitHub, adds the project, and
answers each criterion with a URL. This page maps the "passing" criteria
to the evidence in this repository, so the form can be filled in from it.
Keep it current when the evidence moves.

## Basics

| Criterion | Evidence |
|---|---|
| Description, website | `README.md`; <https://github.com/dyber-pqc/libpqc-dyber> |
| How to contribute; contribution requirements | `CONTRIBUTING.md` |
| FLOSS licence (OSI-approved) | `LICENSE-APACHE`, `LICENSE-MIT` (Apache-2.0 OR MIT) |
| Basic documentation; interface reference | `README.md`, `docs/`, the doc comments in `include/pqc/` |
| HTTPS site | GitHub |
| Discussion | GitHub issues and pull requests |
| English documentation | yes |

## Change control

| Criterion | Evidence |
|---|---|
| Public version control with history | GitHub |
| Unique version numbers; SemVer | `VERSION`, `docs/STABILITY.md` |
| Release notes for each release, including security fixes | `CHANGELOG.md`, GitHub releases |

## Reporting

| Criterion | Evidence |
|---|---|
| Bug reporting process; responses | GitHub issues, `.github/ISSUE_TEMPLATE/` |
| Vulnerability reporting process, private channel | `SECURITY.md`; GitHub private vulnerability reporting; security@dyber.org |
| Response to vulnerability reports within 14 days | `SECURITY.md`: acknowledged within 48 hours |

## Quality

| Criterion | Evidence |
|---|---|
| Working build system | CMake; `CONTRIBUTING.md` |
| Automated test suite; how to run it | `ctest`; `CONTRIBUTING.md` |
| Tests added for new functionality (policy and practice) | `CONTRIBUTING.md`; the git history |
| Compiler warnings enabled and addressed | `-Wall -Wextra -Werror` jobs in `.github/workflows/security.yml` |

## Security

| Criterion | Evidence |
|---|---|
| Developers know secure design and common errors | `CONTRIBUTING.md` (constant time, zeroization, known-answer tests), `docs/threat-model.md` |
| Uses published cryptographic algorithms; no home-grown crypto | NIST FIPS 203/204/205 and RFC 8554/8391 algorithms, the designers' reference implementations (`third_party.json`) |
| Delivery protected against MITM | GitHub over HTTPS; release `SHA256SUMS`, signed provenance attestations |
| Publicly known vulnerabilities fixed | GitHub Security Advisories; `CHANGELOG.md` |
| No leaked credentials | secret scanning and push protection enabled |

## Analysis

| Criterion | Evidence |
|---|---|
| Static analysis on every change | CodeQL (security-extended), cppcheck, the Clang static analyzer |
| Dynamic analysis | ASan, UBSan, MSan, Valgrind, ctgrind, ClusterFuzzLite fuzzing |

Once the badge is granted, add its README badge:
`[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/<id>/badge)](https://www.bestpractices.dev/projects/<id>)`.
The "silver" and "gold" levels add requirements this project does not yet
meet, mainly two or more maintainers and two-person review.
