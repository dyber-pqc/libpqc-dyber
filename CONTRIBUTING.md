# Contributing to libpqc-dyber

Thank you for your interest. libpqc-dyber is maintained by Dyber, Inc. and
welcomes contributions. This is a cryptography library, so the bar for
correctness evidence is high. This guide says what that evidence is.

**Security issues:** do not open a public issue. Report privately as
[SECURITY.md](SECURITY.md) describes.

## Getting started

```sh
git clone https://github.com/dyber-pqc/libpqc-dyber.git
cd libpqc-dyber
cmake -B build -DCMAKE_BUILD_TYPE=Release -DPQC_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure --parallel 4
```

Every test must pass locally before you open a pull request. Useful
switches:

| Variable | Effect |
|---|---|
| `PQC_TEST_EXPERIMENTAL=1` | `test_kem` / `test_sig` also run experimental algorithms (reported, not failed) |
| `PQC_TEST_LARGE_TREES=1` | `test_sig` also runs LMS H15+ and XMSS 16/20 (minutes) |
| `PQC_TEST_SKIP_SLOW_KEYGEN=1` | `test_kem` skips Classic McEliece |
| `PQC_TEST_TRIALS=N` | `test_kem` uses N key pairs per KEM (1–3) |

## What a change needs

### Every change

- **Tests.** A bug fix comes with a test that fails without it. A
  regression test in `tests/unit/test_security_audit.c` is the right place
  for a security fix.
- **Zero warnings.** CI builds with `-Wall -Wextra -Werror` under gcc and
  clang, and with MSVC.
- **Portable C11:**
  - no VLAs;
  - `uint64_t`, not `unsigned long` (it is 32 bits on Windows);
  - nothing large on the stack (Windows' default stack is 1 MB).
- **A CHANGELOG entry** under `## [Unreleased]`, saying what changed for
  callers. Breaking changes are marked as such.
- **Commit messages:** an imperative subject line and a body that
  explains why. One logical change per commit.

### Cryptographic code

- **Known-answer tests.** An algorithm is checked against vectors someone
  else produced: NIST ACVP, the designers' official KAT files, RFC test
  cases or Project Wycheproof. A test that only checks the code against
  itself does not count.
  - Vector files and the scripts that convert them live in `tests/kat/`
    and `tests/kat/tools/`, with their source and version recorded.
- **Constant time.** Secret-dependent branches and memory indices are not
  allowed.
  - `tests/ct/` runs the ctgrind check, and CI blocks on the algorithms
    in `tests/ct/ct_gate.txt`.
  - A value that is public by specification (a rejection-sampling
    outcome, a public seed) is declassified with `PQC_CT_DECLASSIFY` and
    a comment saying why.
- **Zeroization.** Secret material in temporary buffers is wiped with
  `pqc_memzero` on every exit path.
- **Reference implementations.** Code taken from another project is
  vendored, not rewritten:
  - into `src/core/<kem|sig>/<family>/ref`;
  - by a `vendor_<family>.py` script that reproduces the directory
    exactly;
  - with a `README.md` recording the source URL, version, archive hash,
    licence and every local change.

  Add the component to `third_party.json`, which feeds the SBOM. The
  licence must be compatible with Apache-2.0 OR MIT.
- **New algorithms** are registered as experimental (hidden unless the
  caller opts in) until they reproduce their official known-answer tests.
  `test_kem` and `test_sig` then test them automatically.

### Public API

- The public API is the `PQC_API` declarations in `include/pqc/`.
  [docs/STABILITY.md](docs/STABILITY.md) says what may change in which
  release, and CI's ABI check enforces it.
- Document every public function: its parameters, return codes, buffer
  sizes and thread safety.

## Pull requests

1. Fork, branch from `main`, and keep the pull request to one topic.
2. CI must be green. That covers:
   - Linux, macOS, Windows and FreeBSD;
   - sanitizers and Valgrind;
   - the ctgrind gate;
   - the KAT job;
   - fuzzing;
   - CodeQL;
   - the ABI check;
   - every language binding.
3. A maintainer other than the author reviews and merges, as
   [GOVERNANCE.md](GOVERNANCE.md) describes.

## Licence

By contributing, you agree that your contribution is licensed under the
project's licence, Apache-2.0 OR MIT, at the recipient's option. Code you
did not write must carry its own compatible licence, recorded as above.
