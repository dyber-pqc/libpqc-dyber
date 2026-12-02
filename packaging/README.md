# Packaging libpqc-dyber

Recipes for package managers and distributions, and how to submit them.
Nothing here has been submitted anywhere; each section says what the
receiving project requires and what is left to do at release time.

| Directory | What | Tested with (`packaging/tests/`) |
|-----------|------|------------------------------------|
| [`vcpkg/ports/libpqc-dyber`](vcpkg/ports/libpqc-dyber) | vcpkg port (`portfile.cmake`, `vcpkg.json`, `usage`) | `x64-linux` and `x64-linux-dynamic`, with `[tools]` |
| [`conan`](conan) | Conan 2 recipe and `test_package` | static and shared, with `tools` |
| [`homebrew/libpqc-dyber.rb`](homebrew/libpqc-dyber.rb) | Homebrew formula | Linuxbrew image |
| [`debian`](debian) | `debian/` directory: `libpqc0`, `libpqc-dev`, `pqc-cli` | `dpkg-buildpackage` on Debian trixie, autopkgtests, lintian |
| [`consumer`](consumer) | A program that links the installed package through CMake and pkg-config | used by all of the above |

Run a test with `packaging/tests/run-in-docker.sh cmake|debian|conan|vcpkg|homebrew`
(see [`tests/README.md`](tests/README.md)); `.github/workflows/packaging.yml`
runs all five. The CMake package has also been checked with MSVC on
Windows (`packaging/consumer` against the installed DLL and static
library); macOS and the Windows vcpkg / Conan configurations have not.

## What the library installs

`cmake --install` puts in the prefix:

- `include/pqc/*.h` (including the generated `pqc_config.h`)
- `lib/libpqc.so.0` (SONAME `libpqc.so.0`; `.dylib` / `.dll` + import
  library elsewhere) and/or `lib/libpqc.a` (`pqc_static.lib` on MSVC when
  both are built)
- `lib/cmake/libpqc-dyber/`: a CMake package.
  `find_package(libpqc-dyber CONFIG)` gives `libpqc-dyber::pqc` (the
  shared library if installed, else the static one) and
  `libpqc-dyber::pqc_static`. The version file accepts requests for the
  same major.minor (0.x releases may change the API).
- `lib/pkgconfig/libpqc.pc`: `pkg-config --cflags --libs libpqc`
  (the name the Go and Rust bindings look for)
- `bin/pqc-cli` when `PQC_BUILD_CLI=ON`. `-DPQC_CLI_LINK_SHARED=ON` links
  it against the shared library, which distributions want; the default
  links it statically.

The OpenSSL provider (`integrations/openssl`) is not packaged by these
recipes; it builds against an installed libpqc-dyber through the CMake
package above and could become a separate package later (in Debian, for
example, `openssl-provider-pqc`).

## Release checklist

For each release `X.Y.Z`, after tagging `vX.Y.Z`:

1. Download `https://github.com/dyber-pqc/libpqc-dyber/archive/refs/tags/vX.Y.Z.tar.gz`
   and compute its SHA-256 and SHA-512.
2. vcpkg: set `"version"` in `vcpkg.json` and `SHA512` in `portfile.cmake`.
3. Conan: add the version, URL and SHA-256 to the Conan Center
   `conandata.yml`.
4. Homebrew: set `url` and `sha256`.
5. Debian: add a `debian/changelog` entry (`dch -v X.Y.Z-1`).
6. Run the tests above against the tag.

## vcpkg (microsoft/vcpkg)

The port builds the linkage the triplet asks for (`PQC_BUILD_SHARED` /
`PQC_BUILD_STATIC` from `VCPKG_LIBRARY_LINKAGE`), fixes up the CMake
package into `share/libpqc-dyber` and the pkg-config file, and with the
`tools` feature installs `pqc-cli` into `tools/libpqc-dyber`.

To submit:

1. Fork https://github.com/microsoft/vcpkg and copy
   `packaging/vcpkg/ports/libpqc-dyber` to `ports/libpqc-dyber`.
2. Set `SHA512` (run `vcpkg install libpqc-dyber --overlay-ports=...` with
   `SHA512 0`; vcpkg prints the right value).
3. `./vcpkg format-manifest ports/libpqc-dyber/vcpkg.json`, then
   `./vcpkg x-add-version libpqc-dyber`, which writes
   `versions/l-/libpqc-dyber.json` and `versions/baseline.json`.
4. Test at least `x64-linux`, `x64-windows`, `x64-windows-static` and
   `arm64-osx`, then open the PR. CI builds every triplet.

Prerequisites (vcpkg's maintainer guide,
https://learn.microsoft.com/vcpkg/contributing/maintainer-guide): a tagged
release (no `HEAD`-only ports); the upstream build installs a usable CMake
config (it does, since 0.4.0); the license file installed as `copyright`
(`vcpkg_install_copyright`); no vendored copies of libraries vcpkg already
ships (the reference implementations in `src/core/*/ref` are algorithm
code, not packaged libraries); names that do not clash with existing
ports (`libpqc-dyber` is not taken).

Not tested here: Windows, macOS and cross-compiling triplets; `uwp` and
`xbox` are excluded in `"supports"` because the library uses `bcrypt`
desktop APIs on Windows.

## Conan Center (conan-io/conan-center-index)

`conanfile.py` works in two modes:

- in this repository, `conan create packaging/conan --build=missing`
  exports the working tree and takes the version from `VERSION`;
- in Conan Center, with a `conandata.yml`, `source()` downloads the
  release tarball instead.

To submit:

1. Fork https://github.com/conan-io/conan-center-index and create
   `recipes/libpqc-dyber/all/` containing `conanfile.py`, `test_package/`
   (from this directory) and a `conandata.yml`:

   ```yaml
   sources:
     "X.Y.Z":
       url: "https://github.com/dyber-pqc/libpqc-dyber/archive/refs/tags/vX.Y.Z.tar.gz"
       sha256: "<sha256 of the tarball>"
   ```

   plus `recipes/libpqc-dyber/config.yml`:

   ```yaml
   versions:
     "X.Y.Z":
       folder: all
   ```

2. Remove `set_version()` and `export_sources()` (Conan Center recipes
   take the version from `config.yml` and the sources from
   `conandata.yml`), and run the hooks:
   `conan create recipes/libpqc-dyber/all --version X.Y.Z`.
3. Open the PR. New libraries need a first-time contributor to sign the
   CLA and pass the review checklist
   (https://github.com/conan-io/conan-center-index/blob/master/docs/adding_packages/README.md):
   official release tarballs, C libraries delete `compiler.libcxx` /
   `cppstd` (done), `package_info()` names matching upstream's CMake and
   pkg-config names (`libpqc-dyber::pqc`, `libpqc`; done), licenses in
   `licenses/` (done), no upstream CMake config files in the package
   (removed in `package()`).

## Homebrew (Homebrew/homebrew-core)

To submit:

1. Set `url` and `sha256` in `libpqc-dyber.rb`.
2. `brew install --build-from-source ./libpqc-dyber.rb`, `brew test libpqc-dyber`,
   `brew audit --new --strict --online libpqc-dyber`.
3. Open a PR adding `Formula/l/libpqc-dyber.rb` to
   https://github.com/Homebrew/homebrew-core. BrewTestBot builds bottles
   for the supported macOS versions and Linux.

Prerequisites (https://docs.brew.sh/Acceptable-Formulae): a stable tagged
release; notability — for a GitHub project, roughly 30 forks, 30 watchers
or 75 stars, and not self-submitted by the author unless it already meets
that; builds from source on supported macOS and Linux; a `test do` block
that exercises the library (this one compiles and runs an ML-KEM round
trip through pkg-config and runs `pqc-cli`). Until the project qualifies,
publish the formula in a tap instead (`dyber-pqc/homebrew-tap`, used as
`brew install dyber-pqc/tap/libpqc-dyber`); that needs no review.

## Debian (ITP)

`packaging/debian` is a `debian/` directory: copy it to the top of an
unpacked release tarball as `debian/` and run `dpkg-buildpackage`. It
builds three binary packages from source package `libpqc-dyber`:

- `libpqc0`: `libpqc.so.0*` (Multi-Arch: same)
- `libpqc-dev`: headers, `libpqc.so`, `libpqc.a`, `libpqc.pc`, the CMake
  package
- `pqc-cli`: `/usr/bin/pqc-cli`, linked against `libpqc0`

`debian/rules` runs the library's test suite (all of ctest except the
OpenSSL interoperability test and fuzzer smoke tests; several minutes;
`DEB_BUILD_OPTIONS=nocheck` skips it). On trixie, lintian reports only
what is expected before an ITP exists: no bug closed, the `#XXXXXX`
placeholder, and no manual page for `pqc-cli`. `debian/tests/` has two
autopkgtests: the consumer program (CMake package, static library and
pkg-config) and `pqc-cli`.

To get it into Debian:

1. File an Intent To Package bug against `wnpp`
   (`reportbug --email you@example.org wnpp`, choosing ITP), with the
   description from `debian/control`. Put the bug number in
   `debian/changelog` (`Closes: #NNNNNN`).
2. Set `Maintainer:` in `debian/control` and the changelog trailer to
   the person (or team) who will maintain the package; Debian needs an
   individual or a team list, not a company contact. Joining the Debian
   Security Tools team, or packaging under its umbrella, is an option.
3. Use the release tarball as `libpqc-dyber_X.Y.Z.orig.tar.gz`; the
   source format is `3.0 (quilt)`.
4. Check `debian/copyright` against the license headers of every vendored
   directory (listed in `third_party.json`); the stanzas here are taken
   from that file and must be verified file by file.
5. Build in a clean `sid` chroot (`sbuild` or `pbuilder`), run
   `lintian -EviIL +pedantic` and `autopkgtest`, and upload to
   https://mentors.debian.net, then ask for a sponsor on the
   debian-mentors list or in an RFS bug.

Things a sponsor will ask about:

- **ABI and SONAME.** The SONAME is `libpqc.so.0` and stays 0 for all
  0.x releases, while the 0.x API may change between minor versions
  (`.github/workflows/abi.yml` checks the exported functions). Before
  uploading, either bump the SONAME on every ABI break or keep 0.x out of
  Debian until 1.0; and consider a `debian/libpqc0.symbols` file
  (`dpkg-gensymbols`) so breaks show up at build time.
- **Experimental algorithms.** SNOVA is compiled in but hidden unless
  `PQC_ENABLE_EXPERIMENTAL=1`; say so in `README.Debian` if that is kept.
- **pqc-cli** has no manual page yet (a lintian warning); `help2man` or
  a hand-written page would fix that.
- **Embedded code copies.** The reference implementations under
  `src/core/*/ref` are not separately packaged in Debian, so there is
  nothing to unbundle, but the security team will want them listed
  (`debian/copyright` does).

## Consumer test

`packaging/consumer` builds `main.c` (version check, ML-KEM-768 round
trip, ML-DSA-65 sign/verify) against an installed package:

```sh
sh packaging/consumer/run.sh /opt/libpqc     # or no argument for /usr
```

It builds three ways: `find_package(libpqc-dyber CONFIG)` with
`libpqc-dyber::pqc`, the same with `libpqc-dyber::pqc_static`
(skipped if no static library is installed) and `pkg-config libpqc`.
