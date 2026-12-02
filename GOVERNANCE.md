# Governance

libpqc-dyber is maintained by Dyber, Inc. This document says who decides
what, and how. It changes by pull request, like any other file.

## Roles

- **Maintainers** have merge rights, cut releases and handle security
  reports. They are listed below.
- **Contributors** are anyone who opens an issue or pull request.

| Maintainer | GitHub | Areas |
|---|---|---|
| Dyber, Inc. | @dyber-pqc | everything |

**Goal: at least two maintainers with merge rights**, so that no change
lands without review by someone other than its author, and the project
does not depend on one account. Until then the review rule below can't be
fully met, and this document says so rather than pretend otherwise.

## Changes

- **Every change reaches `main` through a pull request** with green CI.
  Branch protection enforces this; see "Repository settings".
- **A maintainer other than the author approves it.** With one
  maintainer, the maintainer merges their own pull request after CI
  passes, and says so in it.
- **Security fixes** may be prepared privately in a GitHub Security
  Advisory fork and merged when the advisory is published.

## Releases

- Releases follow [docs/RELEASING.md](docs/RELEASING.md) and
  [docs/STABILITY.md](docs/STABILITY.md).
- Release tags are signed by a maintainer.
- Every release lists its security fixes first, and credits the people
  who reported them.

## Security response

[SECURITY.md](SECURITY.md) gives the reporting channels and response
times. A maintainer:
1. acknowledges a report within 48 hours;
2. agrees a disclosure date with the reporter;
3. prepares the fix in a private advisory;
4. requests a CVE through GitHub;
5. publishes the advisory with the release that fixes the issue,
   crediting the reporter unless they ask otherwise.

## Adding a maintainer

A contributor with a record of reviewed, merged work can be proposed by
any maintainer in a pull request against this file. They are added when
every other maintainer approves.

## Repository settings

These are part of the governance, so they are written down here:
- `main` is protected: pull requests only, required status checks, no
  force pushes or deletion. Approvals are required as soon as there are
  two maintainers.
- Private vulnerability reporting, secret scanning and push protection
  are enabled.
- GitHub Actions are pinned to commit SHAs, and workflow tokens are
  read-only unless a job needs more.
