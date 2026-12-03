# Releasing

## One-time setup

These steps need the maintainers' own accounts, so they can't be automated
from the repository.

### Signed release tags

Release tags should be signed, and the release workflow checks them. Until
the repository variable `REQUIRE_SIGNED_TAGS` is `true`, an unsigned tag
only warns.

1. Add a signing key to the GitHub account that pushes tags, under
   *Settings → SSH and GPG keys → New SSH key*, key type **Signing key**.
   An existing SSH key works.
2. Configure git to sign with it:

   ```
   git config --global gpg.format ssh
   git config --global user.signingkey ~/.ssh/id_ed25519.pub
   git config --global tag.gpgSign true
   ```

3. When tags show as *Verified* on GitHub, set the repository variable
   `REQUIRE_SIGNED_TAGS` to `true` (*Settings → Secrets and variables →
   Actions → Variables*).

### PyPI: `pqc-dyber`

1. Sign in to <https://pypi.org> with the organisation's account and
   enable two-factor authentication.
2. Under *Your projects → Publishing → Add a new pending publisher*, add a
   GitHub publisher:
   - project `pqc-dyber`
   - owner `dyber-pqc`
   - repository `libpqc-dyber`
   - workflow `publish-bindings.yml`
   - environment `pypi`
3. In the repository, create the environment `pypi` (*Settings →
   Environments*). Optionally require a reviewer.
4. Set the repository variable `PUBLISH_PYPI` to `true`.

The next release tag publishes the wheels. There's no token to store.

### crates.io: `pqc-dyber`

crates.io allows trusted publishing only for a crate that already exists,
so the first version is published by hand:

1. Sign in to <https://crates.io> with GitHub and create an API token
   with the `publish-new` scope.
2. From a checkout of the release tag:

   ```
   python bindings/rust/vendor_libpqc.py
   cargo publish --manifest-path bindings/rust/Cargo.toml --allow-dirty
   ```

   Then delete the token.
3. On the crate's page, under *Settings → Trusted Publishing*, add:
   - repository `dyber-pqc/libpqc-dyber`
   - workflow `publish-bindings.yml`
   - environment `crates-io`
4. Create the environment `crates-io` and set the variable
   `PUBLISH_CRATES` to `true`.

### npm

The Node addon (`bindings/javascript`, `@dyber/pqc`) builds libpqc from
bundled sources with cmake-js when it is installed, so installing needs
CMake and a C compiler but no system libpqc. `npm pack` (and therefore
`npm publish`) first runs `scripts/vendor-libpqc.js`, which copies the C
library into the package and fails unless `package.json`'s `version`
equals `VERSION`. The *Bindings* workflow packs the addon and installs the
tarball on Linux, macOS and Windows.

The TypeScript declarations (`bindings/typescript`, `@dyber/pqc-types`)
are a separate package with the same version and a `~X.Y.Z` peer
dependency on `@dyber/pqc`.

Neither is published yet: the `@dyber` npm scope would need creating, and
no workflow publishes to npm. To publish by hand, set both `package.json`
versions to `VERSION`, then run `npm publish --access public` in
`bindings/javascript` and then in `bindings/typescript`.

## Cutting a release

1. Prepare a branch `release/X.Y.Z` with these changes:
   - set `VERSION` to `X.Y.Z`;
   - set `bindings/rust/Cargo.toml`'s `version` to the same;
   - rename the CHANGELOG's `[Unreleased]` to `[X.Y.Z] - YYYY-MM-DD`, with a
     summary, and add a new empty `[Unreleased]`;
   - update the README's "Which branch to use" if a security fix is in it.
2. Open a pull request. Every check must pass, including the ABI check
   (see [STABILITY.md](STABILITY.md) for the bump an ABI change needs).
3. Merge, then tag the merge commit with a signed, annotated tag, and push
   it:

   ```
   git tag -s vX.Y.Z -m "libpqc-dyber X.Y.Z — <summary>"
   git push origin vX.Y.Z
   ```

   A reporter is credited with a `Reported-by:` line in the tag message.
4. The tag runs:
   - `release.yml`, which builds and tests on five platforms, then
     publishes:
     - the archives;
     - `SHA256SUMS`;
     - the SPDX SBOM;
     - build-provenance and SBOM attestations;
     - the container image.
   - `publish-bindings.yml`, which publishes to PyPI and crates.io once
     they are set up.
5. Edit the GitHub release:
   - title it `libpqc-dyber X.Y.Z`;
   - write the notes (lead with security fixes and credit the reporters).
6. For a security fix, publish the GitHub Security Advisory with its CVE.

## Verifying a release

```
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify libpqc-dyber-linux-x86_64.tar.gz --repo dyber-pqc/libpqc-dyber
```
