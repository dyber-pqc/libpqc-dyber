# Changelog

All notable changes to libpqc-dyber will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

This release replaces most of the library's hand-written cryptography with
code that is either formally verified or the algorithm designers' own,
checks every shipped algorithm against independent test vectors and for
constant-time execution under gcc and clang, and adds the standard hybrids,
key formats and interoperability that let it work with other software.
**Keys, ciphertexts and signatures change for many algorithms; read
"Breaking changes" before upgrading.**

### Security

- **Timing leaks introduced by clang.** In builds made with clang at -O2,
  the compiler turned branch-free code into branches on secret data in
  BIKE, HQC and Streamlined NTRU Prime decapsulation and in Classic
  McEliece, FN-DSA and UOV key generation. The constant-time gate only ran
  gcc, so this was not seen; BIKE and HQC were in the gate. Fixed with
  value barriers (`src/core/common/ct_barrier.h`) without changing any
  output; the gate now also runs clang -O2.
- **FN-DSA:** gcc -O2 compiled the branch-free mask in `fpr_floor()` into a
  branch on the Gaussian sampler's secret centre. Fixed. FN-DSA's
  secret-key checks also stopped at the first bad coefficient; they now
  check every coefficient.
- **FrodoKEM was not FrodoKEM.** It matched none of the official
  known-answer files (the `-AES` variants did not use AES, among other
  differences) and did not interoperate with any other implementation. It
  is replaced by the FrodoKEM team's reference code; see below.
- **Out-of-bounds reads in the bindings** on inputs shorter than the
  algorithm's key, ciphertext or signature size: Node.js, `pqc-cli`, C++,
  Ruby, Perl, PHP, R and the MATLAB MEX file now check input lengths.
- **The algorithm registries were not thread-safe on first use** (see
  Fixed).
- **Zeroization.** Secret temporaries are wiped on every exit path,
  including errors; failed operations zero their secret outputs; and after
  each key generation, encapsulation, decapsulation and signing the stack
  the algorithm used is zeroed (`docs/zeroization.md`).
- **RNG.** Kernel sources only (`getrandom`, `getentropy`,
  `BCryptGenRandom`), complete reads, no silent truncation of requests over
  4 GiB on Windows, and no deadlock in a child after `fork()`.
- **XMSS** returns `PQC_ERROR_ALLOC` instead of publishing a key with an
  all-zero root, or a signature for an index whose state was not advanced,
  when memory runs out.

### Breaking changes

- Keys, ciphertexts and signatures change for: FrodoKEM, LMS (key
  derivation now follows RFC 8554 Appendix A), and Classic McEliece, NTRU,
  Streamlined NTRU Prime, FN-DSA, MAYO, UOV, CROSS and SNOVA (now the
  designers' reference implementations). Regenerate keys for these.
  ML-KEM, ML-DSA, SLH-DSA, HQC, BIKE and XMSS are unchanged from 0.3.2.
- The shared library exports only the `PQC_API` functions (67 of them);
  it exported every internal symbol before. Programs that called internal
  functions will not link.
- A failed signing call zeroes the signature buffer and sets its length to
  0; a failed key generation zeroes both key buffers.
- Bindings: Kotlin and Scala classes move to `com.dyber.pqc.kotlin` and
  `com.dyber.pqc.scalaapi`; MATLAB handles are opaque IDs and byte inputs
  must be exact-length `uint8`; PHP and Ruby raise dedicated exception
  classes; the C++ binding throws on wrong-sized inputs; `@dyber/pqc`
  needs Node 20.17+ and CMake to install.
- The OpenSSL provider's TLS groups are removed (they used wrong mappings
  and pre-standard code points and could never complete a handshake).

### Added

- **Standard hybrids:** the TLS 1.3 groups `X25519MLKEM768` and
  `SecP256r1MLKEM768` (RFC 10024), `X-Wing`
  (draft-connolly-cfrg-xwing-kem-11), and Composite ML-DSA (RFC 10073:
  `MLDSA44-Ed25519-SHA512`, `MLDSA44-ECDSA-P256-SHA256`,
  `MLDSA65-Ed25519-SHA512`, `MLDSA65-ECDSA-P256-SHA512`). Each is checked
  against the specification's published vectors (RFC 10024 against ACVP,
  RFC 7748, CAVP and Wycheproof vectors for each half), and the TLS groups
  were cross-checked with OpenSSL 3.5. The old custom hybrids still work
  but are deprecated (`docs/algorithms/hybrids.md`).
- **Key formats:** `pqc_kem_keygen_from_seed()` / `pqc_sig_keygen_from_seed()`
  for the standard seeds (ML-KEM d||z, ML-DSA xi, SLH-DSA), and
  `include/pqc/encoding.h`: SubjectPublicKeyInfo and PKCS#8 for ML-KEM
  (RFC 9935), ML-DSA (RFC 9881) and SLH-DSA (RFC 9909), with strict DER
  and key-consistency checks, tested against every example key in those
  RFCs (`docs/guides/key-formats.md`).
- **Pre-hash and external-mu signing:** HashML-DSA and HashSLH-DSA with all
  twelve FIPS-approved hash functions (`pqc_sig_sign_prehash`,
  `pqc_sig_sign_digest` and their verify counterparts), and ML-DSA external
  mu (`pqc_sig_compute_mu`, `pqc_sig_sign_mu`, `pqc_sig_verify_mu`),
  validated against NIST ACVP pre-hash, external-mu and internal-interface
  vectors.
- **Stateful signatures:** a reserve-then-sign API for LMS and XMSS
  (`pqc_sig_stateful_*`) that stores the advanced key through a caller's
  persist callback before releasing any signature, so a crash or restart
  cannot reuse a one-time key; new status `PQC_ERROR_STATE_PERSIST_FAILED`
  (`docs/stateful-signatures.md`).
- **Interoperability tests in CI:** ML-KEM, ML-DSA and SLH-DSA against
  OpenSSL 3.5 in both directions (keys exchanged as DER), and ML-KEM
  against Go `crypto/mlkem` and liboqs.
- **OpenSSL 3 provider** (`integrations/openssl`) that works end to end on
  OpenSSL 3.0 to 3.5: every algorithm the library provides, key files and
  X.509 certificates for ML-KEM, ML-DSA and SLH-DSA, checked against ACVP
  vectors and OpenSSL 3.5's own implementations.
- **Packaging:** a CMake package (`find_package(libpqc-dyber CONFIG)`), a
  pkg-config file, and vcpkg, Conan, Homebrew and Debian recipes, each
  built in CI (`packaging/`).
- **Every language binding built and tested in CI** (`bindings.yml`):
  assembly (x86-64, AArch64), C++, C#, Dart, Go, Java, Kotlin, MATLAB and
  Octave, Node.js, Perl, PHP, Python, R, Ruby, Rust, Scala, the shell CLI,
  Swift and TypeScript. The Perl, R, Swift, Kotlin, Scala and TypeScript
  bindings, and the Node addon's npm package, did not build or work before.
- `pqc_algorithm_info()`, declared since the first release but never
  defined.
- `docs/threat-model.md`, an API reference checked for completeness in CI
  (`docs/Doxyfile`), `GOVERNANCE.md`, a rewritten `CONTRIBUTING.md`, and
  `docs/openssf-best-practices.md`.

### Changed

- **ML-KEM and ML-DSA are mlkem-native and mldsa-native v2.1.0** (PQ Code
  Package), vendored unmodified, portable C. Their C code is proved
  memory-safe and free of integer overflow with CBMC. Formats, the FIPS 203
  input checks and FIPS 204 context and hedged signing are unchanged, and
  every NIST ACVP vector still passes. A monthly workflow re-runs the
  upstream proofs.
- **FrodoKEM** is the FrodoKEM team's reference code (PQCrypto-LWEKE v1.0,
  eFrodoKEM = NIST round 3) and reproduces the official KATs.
- **LMS** derives one-time keys and the randomizer C as in RFC 8554
  Appendix A, and reproduces RFC 8554 Test Case 2's key and signature.
- **Constant time:** every shipped algorithm except the experimental SNOVA
  is in the ctgrind gate, under gcc -O2 and clang -O2 (blocking) and on
  ARM64 (advisory). A weekly dudect-style timing test reports Welch
  t-statistics for decapsulation and signing.

### Changed: the experimental algorithm families now implement their specifications

The hand-written code for Classic McEliece, NTRU, Streamlined NTRU Prime,
FN-DSA, MAYO, UOV, SNOVA and CROSS did not work, and since 0.3.1 these
families have been hidden unless the caller opts in. Each is replaced by
its designers' official reference implementation. The code is vendored
under `src/core/<kem|sig>/<family>/ref` by a `vendor_<family>.py` script
that reproduces it exactly. Each family's `README.md` records:
- the source URL, version and archive hash;
- the licence;
- every local change.

Each family is checked against its official known-answer files, which
`tests/kat/test_kat_<family>` regenerate with NIST's DRBG and compare by
hash.

**Breaking:** keys, ciphertexts and signatures change for every one of
these families. Nothing produced by an earlier release works with them.
The algorithm names are unchanged. Every family except SNOVA is no longer
experimental: `pqc_kem_new()` and `pqc_sig_new()` return them without
`pqc_set_experimental(1)`, and `test_kem` and `test_sig` round-trip and
tamper-test them.

| Family | Source and licence | Official KATs reproduced | Constant time |
|---|---|---|---|
| Classic McEliece (5 sets) | round 4, `mceliece-20221023`, public domain | 50 / 50 | not in the gate |
| NTRU (4) | round 3, NIST-PQ-Submission-NTRU-20201016 (= jschanck/ntru `6d1f44f`), CC0-1.0 | 400 / 400 | not in the gate |
| Streamlined NTRU Prime (5) | round 3, `ntruprime-20201007`, public domain | 500 / 500 | not in the gate |
| FN-DSA (2) | Falcon round 3, `falcon-round3.zip`, MIT | 200 / 200 | not in the gate (see below) |
| MAYO (4) | MAYO-C tag `round2`, Apache-2.0 (AES: MIT) | 400 / 400 | **in the ctgrind gate** |
| UOV (3) | pqov tag `round2`, CC0-1.0 OR Apache-2.0 | 300 / 300 | not in the gate |
| CROSS (6) | CROSS-implementation tag `v2.2`, CC0-1.0 | 600 / 600 | not in the gate |
| SNOVA (2 of 3) | round 2 package, MIT | 200 / 200 | not constant time; **still experimental** |

Notes, by family:

- **Classic McEliece**
  - Key generation's buffers (up to 1.9 MB) are on the heap.
  - An RNG failure is reported rather than looping forever.
  - Signed-integer overflows in the control-bit computation, which UBSan
    reports in the reference, are fixed.
  - Classic-McEliece-6960119 rejects nonzero padding bits.
  - Secret keys are 6,492 / 13,608 / 13,932 / 13,948 / 14,120 bytes and
    ciphertexts 96 / 156 / 208 / 194 / 208 bytes.
  - Key generation is slow in unoptimised builds, so `test_kem` runs one
    McEliece trial, and `PQC_TEST_SKIP_SLOW_KEYGEN=1` (set in the MSan
    and Valgrind jobs) skips it.
- **NTRU**
  - The old code's inverse started from 1 and was never checked, its
    decapsulation could not recover encapsulation's coin, and it worked
    in the wrong ring.
  - The reference's `poly_Rq_mul` overflowed `int` (undefined behaviour,
    caught by UBSan); it now multiplies in `uint32_t`, with the same
    output.
  - Public keys and ciphertexts are 699 / 930 / 1,230 / 1,138 bytes.
- **Streamlined NTRU Prime**
  - The reference's variable-length arrays are fixed-size, so MSVC
    builds it.
  - Reported security categories are now the submission's: 2, 3, 4, 4
    and 5.
  - sntrup761's public key is 1,158 bytes.
- **FN-DSA**
  - FIPS 206 is still a draft, so FN-DSA-512 and FN-DSA-1024 implement
    Falcon round 3. They will follow FIPS 206 when it is final.
  - This is the integer-only (`FALCON_FPEMU`) build, so results do not
    depend on the compiler or FPU.
  - Signatures are detached, in Falcon's compressed format. The maximum
    size is 752 / 1,462 bytes.
  - **A timing leak is fixed.** gcc -O2 compiled the branch-free mask in
    the reference's `fpr_floor()` into a conditional jump on the Gaussian
    sampler's secret centre. The mask now goes through an optimisation
    barrier, and ctgrind no longer reports it.
  - FN-DSA's remaining 28 ctgrind sites are rejection loops the algorithm
    defines, public RNG output, or key-validity checks.
- **MAYO**
  - The old code had round-1 parameters.
  - Four later upstream fixes are backported (one was an uninitialised
    read found by MSan).
  - The large expanded keys are on the heap.
  - All four sets are clean under ctgrind and join `tests/ct/ct_gate.txt`.
- **UOV**
  - Classic (uncompressed) keys. UOV-Is is uov-Is, UOV-IIIs is uov-III
    and UOV-Vs is uov-V.
  - The old UOV-Is mixed uov-Ip's key sizes with uov-Is's signature.
    UOV-Is keys are now 412,160 bytes (public) and 348,704 bytes (secret).
- **CROSS**
  - "fast" and "small" map to the speed- and size-optimised RSDP sets.
  - Signing's per-round arrays (about 1.3 MB for 256-small) moved off
    the stack.
  - `assert()` calls that aborted the process on a bad signature are
    removed.
- **SNOVA**
  - SNOVA-24-5-4 and SNOVA-25-8-3 reproduce the official round-2 KATs.
  - SNOVA-25-8-3 is category 1, not 3.
  - **SNOVA-28-17-3 is not a SNOVA parameter set:** no release defines
    (28, 17, 3); round 1 had (28, 17, 2). It still resolves, so callers
    keep working, but it cannot be checked against anything, so the whole
    family stays experimental.
  - The reference is not constant time.

The KAT suites of the new families are excluded from the MemorySanitizer
jobs, because at MSan's slowdown they exceed the time limit. They run in
the KAT job and under ASan and UBSan. `third_party.json`, and so the SBOM,
lists every vendored component.

### Fixed

- **The algorithm registries were not thread-safe on first use.**
  - `pqc_kem_register_all()` and `pqc_sig_register_all()`, which run
    lazily on the first lookup, set their "initialized" flag before
    registering anything. A second thread arriving meanwhile searched a
    half-filled table, so `pqc_sig_new("ML-DSA-65")` could return NULL and
    the algorithm counts could be short. `pqc_init()` did not register, so
    calling it first did not help.
  - Registration now runs exactly once, with other callers waiting
    (`src/core/common/once.h`: `pthread_once`, or `InitOnceExecuteOnce` on
    Windows). The library links the platform thread library on POSIX.
  - `test_registry_threads` makes the first registry calls from 16
    threads at once.
  - Found through the Rust bindings' parallel tests.

### Added

- Packages for the bindings:
  - **Python** `pqc-dyber`: wheels that bundle the compiled library, one
    per platform (Linux x86-64 and ARM64, macOS x86-64 and arm64,
    Windows x86-64).
  - **Rust** `pqc-dyber`: a crate that carries the C sources.
  - Both are versioned with the library and built and tested by
    `.github/workflows/publish-bindings.yml`. It publishes them with
    trusted publishing (no stored tokens) once the registries are set up;
    see `docs/RELEASING.md`.
- Continuous fuzzing with ClusterFuzzLite:
  - every pull request that touches the library, 10 minutes under ASan
    and UBSan;
  - daily, an hour under ASan, UBSan and MSan.

  OSS-Fuzz project files are in `fuzzing/oss-fuzz/`.
- An ABI check against the latest release (`.github/workflows/abi.yml`,
  libabigail). An incompatible change fails without the version bump
  `docs/STABILITY.md` requires.
- An SPDX SBOM for each release (`tools/sbom.py`, `third_party.json`),
  attached to the release and attested. The release workflow also checks
  that the tag is signed: a warning, or an error once
  `REQUIRE_SIGNED_TAGS` is set.
- Docs:
  - `docs/STABILITY.md`: API, ABI and format stability policy;
  - `docs/RELEASING.md`: release process and one-time registry setup;
  - `docs/assurance/`: audit scope and NIST CAVP readiness.

- `test_kat_wycheproof` (label `kat`): Project Wycheproof vectors for the
  hybrids' classical primitives: 518 X25519, 210 Ed25519, 262 ECDSA P-256
  (SHA-256, r || s) and 355 ECDH P-256 cases. All pass.
- `test_kat_lms_rfc8554` (label `kat`): the RFC 8554 Appendix F
  signatures must verify and stop verifying when changed, and
  LMS-SHA256-H10 must reject Test Case 2's valid signature, whose LM-OTS
  type (W4) is not implemented. `lms_verify_impl()` is no longer static so
  the test can check the RFC's H5 trees.
- CodeQL code scanning with the security-extended queries
  (`.github/workflows/codeql.yml`), the OpenSSF Scorecard
  (`.github/workflows/scorecard.yml`) and Dependabot for GitHub Actions.
- Releases publish `SHA256SUMS` and a signed SLSA build-provenance
  attestation for each archive (`gh attestation verify`).

### Changed

- `test_kem` and `test_sig` test every registered algorithm that is not
  experimental, instead of an allow-list that had left out HQC, FrodoKEM,
  LMS and XMSS. Each KEM must also not reproduce its shared secret from a
  modified ciphertext. Each signature scheme must reject a changed
  message, signature, public key and a truncated signature, and a
  stateful scheme must advance its key. `PQC_TEST_EXPERIMENTAL=1` also
  runs the experimental algorithms (reported, not failed), and
  `PQC_TEST_LARGE_TREES=1` runs LMS H15 and up and XMSS 16 and 20.
- CI: every GitHub Action is pinned to a commit SHA, and `ci.yml` runs
  with a read-only token.
- README: the LMS signature sizes were those of RFC 8554's two-level HSS
  test case. They are 1,452 bytes (H10) and 1,772 bytes (H20).

## [0.3.2] - 2026-12-02

This is a security release. LMS verification now checks the typecodes
that RFC 8554 requires it to check, and XMSS now follows RFC 8391; XMSS
public keys grow to 68 bytes and keys from earlier releases must be
regenerated. Thanks to Ying Zhang (https://neuzhangy.github.io/), who
tested the stateful hash-based signatures against RFC 8554 and RFC 8391
and supplied a reproduction and an RFC 8391 test vector.

### Security

- **LMS: verification ignored all four typecodes.** `lms_verify_impl`
  read only I and T[1] from the public key and skipped the signature's
  LMS typecode, and `lmots_verify` skipped the signature's LM-OTS
  typecode, so a signature still verified after any typecode in the
  signature or public key was changed (for example the public key's LMS
  typecode from M32_H10 to M32_H15). RFC 8554 Algorithm 6a steps 2c and 2g
  require INVALID. Verification now rejects a public key whose LMS
  typecode is not the parameter set's or whose LM-OTS typecode is not
  SHA256_N32_W8, and a signature whose LM-OTS or LMS typecode differs from
  the public key's. Signing refuses a secret key whose stored typecodes
  or height are not the parameter set's (`PQC_ERROR_INVALID_KEY`) instead
  of emitting a signature no verifier accepts. LMS keys and signatures are
  unchanged.
- **XMSS was not RFC 8391.** F, H, H_msg and PRF were computed without the
  `toByte(t, 32)` domain-separation prefix of RFC 8391 Section 5.1,
  H_msg's key held a 4-byte index where RFC 8391 has
  `toByte(idx_sig, 32)`, and the public key was root || SEED (64 bytes)
  without the OID. XMSS signatures from this library failed RFC 8391
  verification and it rejected RFC 8391 signatures. All five hashes now
  follow RFC 8391, the WOTS+ secret keys are derived with SP 800-208's
  `PRF_keygen(SK_SEED, PUB_SEED || ADRS)`, and the public key is
  OID || root || SEED (68 bytes; OIDs 0x00000001, 0x00000002 and
  0x00000003 for XMSS-SHA2_10_256, _16_256 and _20_256). Verification
  rejects a public key whose OID is not the parameter set's. From the
  reporter's seeds the library now reproduces their RFC 8391 public key
  and signature byte for byte.

### Changed

- **XMSS keys and signatures change and are incompatible with 0.3.1.**
  The public key grows from 64 to 68 bytes. Keys generated by 0.3.1 or
  earlier must be regenerated: the secret key now records the OID (at
  offset 136), and `pqc_sig_sign_stateful()` returns
  `PQC_ERROR_INVALID_KEY` for a secret key without it rather than spend a
  one-time key on a signature that cannot verify.
- README: a "Which branch to use" section. Build from `main` or a release
  tag; the `release/*` branches are frozen and do not receive fixes.
- CI: `test_kat_stateful_hbs` is excluded from the MemorySanitizer jobs,
  as `test_security_audit` already is. It builds full LMS and XMSS trees
  and exceeds its time limit under MSan. It still runs in the KAT job and
  under AddressSanitizer and UndefinedBehaviorSanitizer.
- README: removed claims the code does not support. There are no SIMD or
  assembly code paths (the AVX2, AVX-512, NEON, SVE and SHA-NI rows
  described code that does not exist; CPU features are detected but
  unused). FN-DSA (FIPS 206) is a draft and does not work yet, so it is
  off the FIPS badge, and the "17 families" badge counted the eight
  families that are hidden as not working. "Production-grade" and "built
  from scratch, not a fork" are replaced by what CI checks and where the
  code comes from: ML-KEM and ML-DSA are adapted from the pq-crystals
  reference code and HQC is the HQC team's reference implementation. The
  platform table now lists what CI tests.
- Release: removed the PyPI, crates.io, npm and NuGet publish jobs. The
  bindings were never published (the jobs had no registry tokens and
  failed on every release), and the README's `pip install`, `npm install`,
  `cargo add` and `dotnet add package` lines named packages that are not
  ours. The README and Python guide now install the bindings from
  `bindings/` in this repository.

### Added

- `test_kat_stateful_hbs` (label `kat`): LMS-SHA256-H10 must reject each
  of seven typecode changes, and XMSS-SHA2_10_256 must verify an RFC 8391
  vector and reproduce it byte for byte from its seeds
  (`tests/kat/xmss_sha2_10_256_rfc8391.txt`, contributed by Ying Zhang).
- A container image on GitHub Packages, `ghcr.io/dyber-pqc/libpqc-dyber`
  (linux/amd64 and linux/arm64), with the shared and static libraries,
  headers and `pqc-cli` under `/usr/local`. The release workflow publishes
  it for each release tag, tagged with the version and `latest`; it can
  also be run by hand for an existing tag.

## [0.3.1] - 2026-11-17

This is a security release. HQC is replaced by the HQC v5.1 reference
implementation, verified against the official known-answer tests and for
constant-time execution; HQC keys and ciphertexts change. Algorithms that do
not yet work are hidden unless the caller opts in. The sanitizer jobs in CI
now fail the build on a finding.

### Security

- **HQC was not HQC, and was not constant time.** The code in
  `src/core/kem/hqc` used its own hashes, samplers, key format and
  shared-secret derivation (SHA-512 of the message and ciphertext, a
  64-byte secret, an 80-byte secret key holding the public key), so
  nothing it produced interoperated with any other HQC implementation.
  The 0.3.0 ctgrind run also found eight timing leaks in each parameter
  set: a fixed-weight sampler that branched and indexed on secret
  positions, multiplication indexed by secret positions, table-based
  GF(2^8) arithmetic and a branching decoder.

  It is replaced by the HQC team's reference implementation of HQC v5.1
  (tag v5.1.0 of gitlab.com/pqc-hqc/hqc, public domain), vendored in
  `src/core/kem/hqc/ref` with the changes listed in
  `src/core/kem/hqc/README.md`. It reproduces all 300 official
  known-answer vectors (see Added). One of those changes fixes a
  portability bug upstream: `BITMASK` shifted `1UL`, which is 32 bits on
  Windows, and for HQC-5 the shift count is 37, so with MSVC HQC-256
  produced keys and ciphertexts that matched none of the official vectors
  while still decapsulating its own output.

  Under ctgrind it is clean at all three levels, and HQC is now in the CI
  gate. The one finding was the rejection sampler for the secret vectors,
  whose iteration count reveals how many candidates it rejected; the
  specification defines that sampler, the rejected values are discarded,
  and the accept bit is declassified with a comment saying so.
- **Algorithms that do not work are hidden unless the caller opts in.**
  Classic McEliece, NTRU, NTRU Prime, MAYO, UOV, SNOVA, CROSS and FN-DSA
  (see Known issues) were registered like any other algorithm, so
  `pqc_kem_new("MAYO-1")` returned a handle that looked usable. Now
  `pqc_kem_new()`/`pqc_sig_new()` return NULL for them,
  `pqc_*_is_enabled()` returns 0 and the enumeration skips them, unless
  the caller calls `pqc_set_experimental(1)` or sets
  `PQC_ENABLE_EXPERIMENTAL=1`. `pqc_kem_is_experimental()` and
  `pqc_sig_is_experimental()` report which ones are affected. The code is
  still built and still covered by the bounds, size, implicit-rejection
  and fuzz tests.

### Changed

- **HQC keys, ciphertexts and shared secrets all change**, to the v5.1
  encodings: secret keys are 32 bytes (the KEM seed), public keys 2,241 /
  4,514 / 7,237 bytes, ciphertexts 4,433 / 8,978 / 14,421 bytes, and the
  shared secret 32 bytes (was 64). Keys from earlier releases do not work
  and must be regenerated. The algorithm names stay HQC-128, HQC-192 and
  HQC-256. FIPS 207 is not final; HQC will follow it when it is.
- CI: the Security Audit's full-suite AddressSanitizer,
  UndefinedBehaviorSanitizer and MemorySanitizer jobs are now gates. On
  the 0.3.0 release the UBSan job ran out of its 60 minutes after every
  completed suite had passed, and `continue-on-error` reported it as
  advisory. The suites now run in parallel within a 90-minute limit, and a
  finding or a timeout fails the run.
- CI: the per-commit Sanitizers (address, undefined, memory) jobs in
  `ci.yml` are now gates too. They were advisory, and the UBSan job did not
  set `halt_on_error`, so undefined behaviour was printed but never failed a
  test. They now set it, build UBSan at -O1 and run the suites in parallel.
- CI: the benchmark regression check builds the base commit and the pull
  request and times both on the same runner, in base/PR/PR/base order. It
  used to compare against numbers from a different machine. A change
  counts only if it exceeds the 10% threshold plus that benchmark's own
  run-to-run spread.

### Added

- `pqc_set_experimental()`, `pqc_experimental_enabled()`,
  `pqc_kem_is_experimental()`, `pqc_sig_is_experimental()`.
- **Known-answer tests for HQC.** `tests/kat/test_kat_hqc` regenerates
  the official `kats/ref/hqc-{1,3,5}/PQCkemKAT_32.rsp` files (100 vectors
  each, NIST's AES-256 CTR DRBG) and compares their SHA-256 with the
  published files', decapsulates every vector, and checks that a
  ciphertext modified in u, v or the salt decapsulates to the rejection
  secret computed independently from the specification.

## [0.3.0] - 2026-11-16

This is a security and conformance release.

- **ML-DSA and SLH-DSA now implement FIPS 204 and FIPS 205.** Before
  this release neither interoperated with any other implementation:
  signatures verified under libpqc-dyber, because signing and
  verification shared the same deviations, and nowhere else. Both now
  pass NIST's ACVP vectors and are checked against OpenSSL 3.5 in both
  directions, with and without a context string.
- **BIKE now implements the round 4 specification** and reproduces all
  300 official known-answer vectors. Before, it was a different KEM on
  the same code, and a malformed ciphertext could hold a core for
  minutes.
- **ML-KEM now performs the FIPS 203 input checks** it skipped, and
  passes NIST's ACVP vectors.
- **Constant-time execution is now verified**, by a Valgrind ("ctgrind")
  check that blocks CI for ML-KEM, ML-DSA, SLH-DSA, BIKE, FrodoKEM, the
  hybrids, LMS and XMSS. Fixing what it found closed a decryption-failure
  timing oracle in FrodoKEM and in BIKE, made P-256 scalar multiplication
  constant time, and removed secret-dependent branches from ML-DSA
  signing.
- **Fuzz targets** for signature verification and KEM decapsulation now
  run in CI; the first run found undefined behaviour in NTRU.

**This release changes signature bytes, SLH-DSA public keys, and
everything BIKE produces.**

- ML-DSA keys are unchanged. Signatures made by 0.2.x do not verify under
  0.3.0, and the reverse.
- SLH-DSA keys must be regenerated: `PK.root` is a function of the
  address layout, which changed. Signatures do not carry over either.
- `ML-DSA-65+Ed25519` and `ML-DSA-87+P256` signatures change with their
  ML-DSA half.
- The `SPHINCS+-*` names share the SLH-DSA core, so their keys and
  signatures change too. They sign without the FIPS 205 message prefix
  and take no context string. Their conformance to SPHINCS+ round 3 is
  not tested; use the `SLH-DSA-*` names.
- BIKE keys, ciphertexts and shared secrets all change, and the secret
  key is now h0 || h1 || sigma as in the specification: 3114, 6198 and
  10276 bytes at L1, L3 and L5, 32 bytes shorter than before. BIKE keys
  must be regenerated.
- ML-KEM keys and outputs are unchanged, but encapsulation to a key that
  fails the FIPS 203 modulus check, and decapsulation with a key that
  fails the hash check, now return `PQC_ERROR_INVALID_KEY`. The ML-KEM
  hybrids inherit this.

Reported by Conner (Spartan8806). Testing his findings against OpenSSL
turned up the SLH-DSA address-layout and SHA-2 defects below, which a
round-trip test could not see; the rest came from the verification work
that followed (constant-time checking, fuzzing, and known-answer tests).

### Security

- **ML-DSA signed the message without the FIPS 204 section 5.2 prefix.**
  `mu` was computed as `H(tr || M)`, which is ML-DSA.Sign_internal on the
  raw message. ML-DSA.Sign hashes `M' = 0x00 || len(ctx) || ctx || M`.
  The leading `0x00` separates pure ML-DSA from HashML-DSA, and the
  context string is how an application stops a signature made for one
  purpose being accepted for another. Without the prefix there was
  neither, and no conformant verifier accepted the signatures. The
  lattice arithmetic was correct.
- **SLH-DSA signed the message without the FIPS 205 section 10.2
  prefix**: the same omission, in `slh_sign` / `slh_verify`.
- **SLH-DSA cleared the FORS and WOTS+ key-pair address.**
  `slhdsa_set_type()` is a correct setTypeAndClear, but FIPS 205
  Algorithms 6, 7, 8, 14, 15 and 17 restore the key-pair address right
  after it, and this code did not. Every FORS instance depended on
  `idx_tree` alone and was the same across all 2^h' leaves of a layer-0
  tree, so distinct FORS few-time key pairs fell from 2^h to 2^(h-h'):
  512 times more reuse for 128s and 192s, and 8 times for 128f and 192f.
  The same defect class as the XMSS leaf index fixed in 0.2.0.
- **SLH-DSA `H_msg` produced one byte too few** in 8 of the 12 parameter
  sets. It emitted `ceil((k*a + h) / 8)` bytes, while the digest split
  reads `m = ceil(k*a/8) + ceil((h-h/d)/8) + ceil((h/d)/8)`. The missing
  byte, zeroed by the caller, was the top of `idx_leaf`: 128f and 256f
  signed with layer-0 leaf 0 only, and 128s and 192s reached 2 of 512
  leaves.
- **SLH-DSA used its own ADRS layout.** FIPS 205 section 4.2 gives the
  tree address 12 bytes. This code gave it 8, which put type, key pair,
  chain and hash four bytes early and left the last word always zero.
  Every tweakable hash input in all twelve parameter sets differed from
  the standard.
- **SLH-DSA-SHA2 did not compress the address.** FIPS 205 section 11.2
  hashes the 22-byte ADRSc; this code hashed the full 32-byte ADRS. A
  comment described this as a simplification.
- **SLH-DSA-SHA2 at security categories 3 and 5 computed F with
  SHA-512.** Section 11.2.2 moves only H and T_l to SHA-512; F and PRF
  stay on SHA-256.
- **SLH-DSA-SHA2 `H_msg` seeded MGF1 with the inner hash alone.** The
  standard seeds it with `R || PK.seed || SHA-x(R || PK.seed || PK.root
  || M)`.

The entries below were found by the new constant-time check (see Added).
None of them changes any output.

- **FrodoKEM decapsulation branched on whether the ciphertext was
  valid.** After the re-encryption check, which itself was constant time,
  it chose between `k'` and the rejection seed `s` with an `if`, under a
  comment saying it must not branch. Anyone able to submit modified
  ciphertexts and time the result could tell which ones decrypted
  correctly: the decryption-failure oracle that implicit rejection exists
  to remove. It now selects with a mask and hashes once. Packing the
  re-encrypted ciphertext and decoding the decrypted message also
  branched on each bit; both are now branch-free.
- **P-256 scalar multiplication was not constant time** (listed as a
  known issue in 0.2.1). It skipped the addition for zero bits of the
  scalar, over formulas with special-case branches, and the scalar is the
  private key in ECDH and the nonce in ECDSA signing. It is now a fixed
  sequence of 256 doublings and additions using the complete formulas of
  Renes, Costello and Batina (2016), with the result selected by mask.
  `p256_fe_cmp`, used for the range checks on private scalars and nonces,
  returned at the first differing limb; it is now branch-free too.
- **ML-DSA signing branched on secret coefficients** in two places: the
  norm checks on `z`, `r0` and `ct0` returned at the first coefficient
  over the bound, and `MakeHint` compared with branches. Both are now
  branch-free, so the only thing the signing loop reveals is whether an
  attempt was rejected, which its running time reveals anyway.

Found by NIST's ACVP vectors for ML-KEM (see Added):

- **ML-KEM did not perform the input checks FIPS 203 requires.**
  Encapsulation did not apply the modulus check of section 7.2, so an
  encapsulation key with a coefficient of q or more was used as if it
  were reduced; decapsulation did not apply the hash check of section
  7.3, so a decapsulation key whose embedded encapsulation key and stored
  H(ek) disagreed was used anyway. Both now fail with
  `PQC_ERROR_INVALID_KEY`. ACVP has 20 key-check vectors per parameter
  set, 10 of them invalid keys; all 30 invalid keys were accepted. Valid keys
  and all outputs are unchanged; the decapsulation check is constant time
  and ctgrind stays clean. The hybrid KEMs inherit both checks.

Found by the new fuzz targets (see Added):

- **NTRU polynomial multiplication overflowed a signed integer.** Both
  multiplication routines summed products in an `int32_t`; with q = 4096
  and n = 821 a coefficient reaches about 1.4 x 10^10. That is undefined
  behaviour, and decapsulating a malformed NTRU-HPS-4096-821 or
  NTRU-HRSS-701 ciphertext triggered it immediately. They now accumulate
  in `uint32_t`, which wraps, and since every modulus is a power of two
  of at most 2^16 the result is unchanged. Both also skipped zero
  coefficients of the first operand, often a secret; that branch is gone.
  NTRU still does not round-trip (Known issues).
- **BIKE decapsulation could be made to run for minutes, and leaked
  through its timing.** The decoder was an ad-hoc bit-flipping loop of up
  to 100 iterations with approximate thresholds, quadratic in the block
  length r per iteration, that stopped as soon as the syndrome cleared.
  In a release build (gcc -O2, x86-64) it took about 1, 3 and 5 s for a
  valid ciphertext at L1, L3 and L5, and 22, 60 and 148 s for a random
  one, so anyone able to send a ciphertext could occupy a core for
  minutes. Its running time also depended on the secret key and on
  whether decoding succeeded, and it read the syndrome at addresses
  derived from the secret key.

  It is replaced by the Black-Gray-Flip decoder of the BIKE
  specification (Algorithm 3: five iterations, tau = 3, the specified
  threshold function, and the two masked iterations), implemented in
  constant time: the secret key positions are extracted by a full scan,
  counters for every position come from rotating the whole syndrome by
  each secret position with a masked barrel shift into bit-sliced
  counters, and the iteration count is fixed. 1,000 round trips per level
  decoded correctly and every modified ciphertext was rejected.

  Decapsulation also chose between the real and the rejection secret
  with an `if` on a validity bit computed with `&&` -- the same oracle as
  FrodoKEM above -- and `bike_gf2x_mul` skipped zero bits of its second
  operand, the secret h0 when computing the syndrome, and reduced with a
  branch per bit. Both are now constant time.
- **BIKE was not the BIKE KEM.** The code in `src/core/kem/bike` sampled
  the error vector directly, sent H(e) as the second ciphertext component,
  keyed on e, and stored an extra seed in the secret key; the
  specification samples a message m, derives e = H(m), sends m XOR L(e),
  and keys on m. Hashes and samplers differed too. Nothing it produced
  interoperated with BIKE. It now follows Table 3 of the round 4
  specification (v5.1): Algorithm 3 (WSHAKE256-PRF) for keys and errors,
  L and K as SHA3-384, implicit rejection to K(sigma, c), and the
  specified key and ciphertext encodings, and it reproduces all 300
  official known-answer vectors byte for byte (see Added).

  Key generation and encapsulation are now constant time as well. Key
  generation inverted h0 with a variable-time extended Euclid; it now
  uses Fermat's little theorem with the Itoh-Tsujii chain over a
  Karatsuba multiplier with a masked carry-less product. Algorithm 3 is
  implemented with masked duplicate checks and a scatter that visits
  every word. Under ctgrind BIKE went from 30 findings per parameter set
  (in key generation, encapsulation and decapsulation) to none, and it is
  now in the CI gate. In a gcc -O2 release build, key generation takes
  15, 53 and 109 ms at L1, L3 and L5, encapsulation 0.9, 3.1 and 6.1 ms,
  and decapsulation 5, 16 and 34 ms whatever the ciphertext; before, a
  malformed ciphertext took 22 to 148 s to decapsulate.

### Added

- **Constant-time verification ("ctgrind").** `tests/ct/test_ct` replaces
  the RNG with one that marks every byte it returns as undefined to
  Valgrind; memcheck then reports any branch or memory address derived
  from secret data, through keygen, encapsulation, decapsulation of a
  valid and of a modified ciphertext, and signing. Values that the
  specifications make public -- the matrix seed rho, the ML-DSA challenge,
  SLH-DSA's randomizer R and the roots it signs, signatures and public
  keys -- are marked public at the point they become so with
  `PQC_CT_DECLASSIFY()` (`src/core/common/ct_check.h`), each with a
  comment saying why; that annotation compiles to nothing outside a
  `PQC_ENABLE_CT_TESTING` build. `tests/ct/run_ctgrind.py` runs one
  Valgrind process per algorithm and reports each finding by operation
  and source line.

  Before the fixes above, ML-KEM had 2 sites, ML-DSA 9, the P-256 hybrids
  7 and 17, FrodoKEM 1 that hid 2 more behind it, and SLH-DSA, SPHINCS+,
  XMSS and LMS 1 to 3 each. All of those are now clean, and
  `tests/ct/ct_gate.txt` lists them: ML-KEM, ML-DSA, SLH-DSA, the four
  hybrids, BIKE, FrodoKEM, LMS-SHA256-H10 and XMSS-SHA2-10-256. CI fails if any
  of them regresses. Every other algorithm is run weekly and reported;
  see Known issues.

  A clean result means memcheck saw no secret-dependent branch or address
  on the paths exercised, in that build (gcc -O2, x86-64). It does not
  see variable-time instructions such as division, paths not taken, or
  what another compiler would emit. It is evidence, not proof.
- `test_security_audit`: the implicit-rejection group now also checks
  that a modified ciphertext yields a secret different from the real one,
  and the same secret each time, and that every KEM in the group except
  NTRU round-trips. With the FrodoKEM select inverted, it fails.
- **Fuzz targets.** `tests/fuzz/fuzz_sig_verify` feeds attacker-chosen
  signatures, public keys, context strings (including over-long ones) and
  signature lengths to verification for every signature algorithm, and
  mutations of a valid signature so inputs get past the format checks.
  `tests/fuzz/fuzz_kem` feeds attacker-chosen and mutated ciphertexts to
  decapsulation and attacker-chosen public keys to encapsulation, for
  every KEM. Built with `-DPQC_BUILD_FUZZERS=ON` (Clang), under
  AddressSanitizer and UndefinedBehaviorSanitizer. The CI fuzzing job,
  which until now printed a message and fuzzed nothing, runs each for 10
  minutes with a corpus cached between runs and fails on any crash,
  sanitizer report or timeout. Algorithms whose key generation is too
  slow under ASan to set up per process (Classic McEliece, the larger
  LMS and XMSS trees, the SLH-DSA/SPHINCS+ SHAKE "s" sets) and FN-DSA
  are fuzzed with attacker-chosen keys only.
- **Known-answer tests for BIKE**, the first for a post-quantum algorithm
  in this repository. `tests/kat/test_kat_bike` regenerates the complete
  NIST response file for each level -- 100 vectors from NIST's AES-256
  CTR DRBG, exactly as PQCgenKAT_kem does -- and compares its SHA-256
  with that of the official `PQCkemKAT_BIKE_{3114,6198,10276}.rsp` from
  NIST's round 4 package (BIKE-Round4.zip). Only the hashes are stored.
  It also decapsulates every vector, and checks that a modified
  ciphertext decapsulates to K(sigma, c'), which the KATs do not cover.
  Taking K from the wrong half of the digest fails both. Labelled `kat`
  in ctest. `tests/kat/nist_drbg.c` holds the DRBG and a test-only
  AES-256 (checked against FIPS 197 C.3), for reuse by later KATs.
- `pqc_sha3_384()`, with FIPS 202 test vectors in `test_hash`.
- **Known-answer tests for ML-KEM**, from NIST's ACVP vectors for FIPS
  203 (usnistgov/ACVP-Server, pinned commit; provenance in the file
  header). `tests/kat/test_kat_mlkem` runs 240 of them across the three
  parameter sets: key generation from (d, z), encapsulation from (ek, m),
  decapsulation including ciphertexts that must be implicitly rejected,
  and the section 7.2 and 7.3 key checks. ACVP gives d, z and m directly,
  so they are fed through the RNG hook, and a test fails if the library
  draws other than exactly 64 bytes for key generation or 32 for
  encapsulation. `tests/kat/mlkem_acvp.txt` (646 KB) keeps inputs
  verbatim and large outputs as SHA-256; `tests/kat/tools/
  acvp_mlkem_to_kat.py` regenerates it from the ACVP JSON. Key
  generation, encapsulation and decapsulation passed all 180 vectors
  unchanged; the key checks found the defect above.
- **Known-answer tests for ML-DSA and SLH-DSA**, from NIST's ACVP
  vectors for FIPS 204 and 205 (same source and pinned commit).
  `tests/kat/test_kat_sig_acvp` runs key generation from the seeds,
  deterministic and hedged signing, and verification (including the
  invalid signatures), through `pqc_sig_sign_ctx` /
  `pqc_sig_verify_ctx`, feeding seeds and signing randomness through the
  RNG hook and failing if the library draws other than the specified
  number of bytes. ML-DSA: 210 vectors (75 key generation, 90 signing,
  45 verification); SLH-DSA: 344 (120, 168, 56). All passed with no
  library changes, which confirms the 0.3.0 FIPS 204 / 205 fixes against
  NIST rather than only OpenSSL. With ML-DSA's domain-separation byte
  changed from 0x00 to 0x01, all 90 signing vectors fail.

  Not run, because the library has no API for them: the internal
  interface, HashML-DSA / HashSLH-DSA (pre-hash) and ML-DSA's
  external-mu groups. The vector files' headers count them. SLH-DSA
  verification vectors carry whole signatures (about 10 MB as hex for
  all sets), so `tests/kat/slhdsa_acvp.txt` keeps those for the four
  128-bit parameter sets only (56 of 168); `tests/kat/tools/
  acvp_sig_to_kat.py` can regenerate the full set. ctest runs one
  SLH-DSA signing vector per parameter set; the CI known-answer job runs
  all 168. The two vector files are 2.3 and 3.4 MB.

- `pqc_sig_sign_ctx()` and `pqc_sig_verify_ctx()`: sign and verify with a
  context string of up to 255 bytes. `pqc_sig_sign()` and
  `pqc_sig_verify()` are these with an empty context. For an algorithm
  with no context input, a non-empty context returns
  `PQC_ERROR_NOT_SUPPORTED` rather than being dropped.
- `tests/interop/`: a small command-line front end to the signature API,
  and `openssl_interop.py`, which signs with libpqc-dyber and verifies
  with OpenSSL and the reverse, for all 3 ML-DSA and 12 SLH-DSA parameter
  sets, with and without a context. It also checks that a signature is
  rejected under a different context by both implementations. 90 checks.
  As negative controls: with the old ML-DSA message hashing put back, 15
  of the 18 ML-DSA checks fail; with the old SLH-DSA address layout and
  SHA-2 hashing, all 48 cross-implementation SLH-DSA checks fail.
  Registered with ctest under the `interop`
  label (skipped where OpenSSL lacks the algorithms), and run in a new CI
  job against the system OpenSSL on Ubuntu 26.04, where a skip counts as
  a failure.
- `test_security_audit`: an SLH-DSA invariant group. Distinct key-pair
  indices must give distinct FORS and WOTS+ public keys, the caller's
  key-pair address must survive a call, and `H_msg` must write exactly m
  bytes. Also a context-string group for the new API.

### Changed

- SLH-DSA PRF_msg with SHA-256 now streams the message instead of copying
  messages under 64 KiB into a stack buffer first.
- The two CI jobs named "Constant-Time Verification" ran plain Valgrind
  memcheck. They set `PQC_CT_TESTING`, which nothing in the library read,
  so they could not see a timing leak. They now run the ctgrind check
  above: per commit on the gated algorithms (blocking), and weekly on all
  of them.
- `test_fndsa_quick` printed "FAIL" when FN-DSA key generation failed --
  which it always does -- and exited 0, so CI showed it passing. It now
  exits 1 on any failure and covers both parameter sets. It is registered
  as an expected failure judged by its output: it passes only if both
  sets report the known key-generation failure and no sanitizer reports
  an error, so a memory error in FN-DSA key generation still fails CI.
  When key generation starts working the test fails, as a prompt to make
  it an ordinary one.
- BIKE's position sampler drew 31-bit candidates and rejected those out
  of range, accepting about 6 in a million, so key generation took 0.6
  to 0.9 s and encapsulation 0.3 to 0.4 s. It is replaced by the
  specified Algorithm 3, which never rejects.
- BIKE is on the round-trip allow list in `test_kem_all.c`.
- CI, benchmark and release builds on macOS move to macOS 15
  (`macos-15` for arm64, `macos-15-intel` for x86_64). GitHub retired the
  `macos-13` and `macos-14` images they used, so those jobs had stopped
  running at all.

### Known issues

From the ctgrind run over every algorithm:

- **HQC is not constant time** (8 findings in each parameter set):
  fixed-weight sampling that branches and indexes on secret positions,
  sparse polynomial multiplication indexed by secret positions,
  table-based GF(2^m) arithmetic and a branching decoder. This is
  structural and left for a dedicated change.
- CROSS, Classic McEliece, MAYO, NTRU, NTRU Prime, SNOVA and UOV do not
  round-trip under the check (decapsulation disagrees with encapsulation,
  or a signature does not verify), and FN-DSA key generation fails
  (already listed under 0.2.0). This matches their absence from the
  round-trip allow lists. A timing result means nothing until they are
  correct. LMS H20 and H25 key generation is not implemented.

## [0.2.1] - 2026-11-10

This is a security release. The classical half of every hybrid scheme —
X25519, Ed25519, ECDH P-256 and ECDSA P-256 — did not implement its
specification. None of them matched a single published test vector, and
in 0.2.0 none of the four hybrid schemes completed a round trip: across
50 fresh key pairs each, `ML-KEM-768+X25519` never agreed on a shared
secret, `ML-KEM-1024+P256` failed in encapsulation every time, and
neither `ML-DSA-65+Ed25519` nor `ML-DSA-87+P256` produced a signature
that verified.

**Hybrid keys, ciphertexts, shared secrets and signatures from earlier
versions are not compatible with this release.** Anyone holding
`ML-KEM-768+X25519`, `ML-KEM-1024+P256`, `ML-DSA-65+Ed25519` or
`ML-DSA-87+P256` key material must regenerate it. The post-quantum
algorithms on their own (ML-KEM, ML-DSA and the rest) are untouched; their
keys and outputs do not change.

Found while validating the library against @noble/post-quantum and
OpenSSL 3.5 for a WebAssembly build: ML-KEM and ML-DSA matched byte for
byte, X25519 did not. The first two entries below are that report; the
rest came from auditing the remaining code in `src/core/hybrid/` the same
way. None of it had known-answer tests, and the hybrid schemes were not on
the round-trip allow list either.

Reported by Conner (Spartan8806, https://github.com/spartan8806).

### Security

- **X25519: the Montgomery ladder ran on a different curve.** The ladder
  step computed `z2 = E * (AA + 121666 * E)`. RFC 7748 specifies
  `E * (AA + 121665 * E)`, which equals `E * (BB + 121666 * E)`; the code
  added `AA` where it needed `BB`. The result is a ladder for the curve
  with A = 486666 rather than 486662: not X25519, not interoperable with
  anything, and on a curve nobody has analysed.
- **Curve25519: `fe25519_frombytes` dropped twelve bits of every field
  element.** It loaded 48 bits into each 51-bit limb, losing bits 48-50,
  99-101, 150-152 and 201-203, and folded bit 255 into the value instead
  of ignoring it as RFC 7748 requires. Any coordinate with one of those
  bits set decoded to the wrong value. This affected X25519 public keys
  and every Ed25519 constant and point.
- **Curve25519: `fe25519_tobytes` never performed the final reduction.**
  The low limb of p was written as 2^56 - 19 instead of 2^51 - 19, so the
  conditional subtraction of p could not trigger. Values in [p, 2^255)
  were emitted unreduced, and `fe25519_iszero` reported a nonzero value
  for anything that reduced to p — which is what `x - x` produces.
- **Curve25519: `fe25519_mul121666` overflowed without a 128-bit integer
  type.** The path used by compilers that lack `__int128` (MSVC among
  them) multiplied a 51-bit limb by 121666 in 64 bits; the product needs
  68. It now goes through the general multiplication.
- **Curve25519: `fe25519_sub` could underflow.** It added 2p and did not
  carry, so subtracting the result of an earlier subtraction could take a
  limb below zero. It now adds 8p and carries.
- **Ed25519: the curve constants d and 2d were wrong.** 21 of the 32
  bytes of d and 22 of 2d differed from the real values, so no point
  operation was on the Ed25519 curve.
- **Ed25519: point addition mixed two formulas.** It took `C = 2d*T1*T2`
  and `D = 2*Z1*Z2` from one variant of the extended-coordinate addition
  and the undoubled `E` and `H` from another, halving both coordinates of
  every sum.
- **Ed25519: verification accepted S >= l.** The range check required by
  RFC 8032 section 5.1.7 was a comment with no code, so `(R, S + l)`
  verified whenever `(R, S)` did. Point decoding likewise accepted
  y >= p and x = 0 with the sign bit set, both of which RFC 8032 section
  5.1.3 says must fail.
- **Ed25519: `sc25519_reduce` dropped carries on its correction step.**
  Not reachable in practice (probability around 2^-124); fixed so the
  function is correct for every input.
- **P-256: point doubling corrupted its own input.**
  `p256_point_double(r, r)` — how scalar multiplication calls it — wrote
  the new Y before reading the old Y to compute Z. Every scalar
  multiplication, and so every key, shared secret and signature, was
  wrong.
- **P-256: `p256_scalar_mul` did not reduce mod n.** It kept the low 256
  bits of the 512-bit product and subtracted n from that a few times. No
  ECDSA value computed with it was correct. It now folds the high half
  down using 2^256 mod n, in constant time.
- **P-256: `p256_fe_mul` discarded a carry.** The Solinas reduction
  stopped one pass early, giving a result off by a multiple of 2^256 for
  some operands: 12 of 4.8 x 10^10 uniformly random pairs (about one in
  2^32) and 1,473 of 300,000 pairs built from runs of zero and one bits.
  Rare enough to pass any casual test; a scalar multiplication performs
  several thousand of these.
- **ECDSA P-256: the message hash was used unreduced.** Both the RFC 6979
  nonce derivation (`bits2octets`) and the signing equation took the hash
  as a raw 256-bit integer; it must be reduced mod n. Affects one hash in
  2^32.
- **P-256: point decoding accepted coordinates >= p**, which name the
  same point as their reduced form but are not valid encodings.
- **ECDH and ECDSA P-256 accepted a private scalar of 0 or >= n.** Both
  now refuse.

### Fixed

- `p256_fe_sub` no longer branches on the borrow of its (possibly secret)
  operands.
- The second 64x64 multiplication helper in `field_p256.c`, used only by
  `p256_scalar_mul` on compilers without `__int128`, missed a carry. Both
  callers now share one helper.

### Added

- `tests/unit/test_hybrid_classical.c`: known-answer tests for the four
  classical primitives. RFC 7748 section 5.2 (both single-shot vectors
  and the iterated test at 1 and 1,000 iterations; set `PQC_TEST_SLOW=1`
  for 1,000,000) and the section 6.1 Diffie-Hellman exchange; RFC 8032
  section 7.1 TEST 1, 2, 3 and SHA(abc); the NIST CAVP ECC CDH primitive
  vector for P-256; RFC 6979 appendix A.2.5 for ECDSA. Also the rejection
  cases above, a regression vector for each arithmetic defect, and
  round trips of all four hybrid schemes through the public API. 138
  checks; 61 of them fail against 0.2.0.
- The four hybrid schemes are now on the round-trip allow lists in
  `test_kem_all.c` and `test_sig_all.c`.

### Known issues

Not addressed by this release:

- **The hybrid KEM combiner does not bind the classical ciphertext or
  public key.** `hybrid_kem.c` derives the shared secret as
  `SHA-256(ss_pq || ss_classical) || SHA-256(ss_classical || ss_pq)`.
  Neither the X25519/P-256 ephemeral share nor the recipient's classical
  public key is hashed in. If ML-KEM were broken, what is left is unhashed
  Diffie-Hellman, which is malleable, so the combined KEM would not be
  IND-CCA secure. For ML-KEM-768 + X25519 the construction to adopt is
  X-Wing (draft-connolly-cfrg-xwing-kem). Changing the combiner changes
  every shared secret again, so it is left for a release of its own.
- **P-256 scalar multiplication is not constant time.** It is a plain
  double-and-add that skips the addition on zero bits, over point
  formulas that branch on special cases. The scalar is secret in ECDH
  and in ECDSA signing. The field and scalar multiplication, addition
  and subtraction underneath are branch-free.
- Hybrid signatures are the two component signatures concatenated over
  the same message with no domain separation, so each half is also a
  valid signature on its own under its component key.
- Ed25519 verification accepts small-order and mixed-order public keys.
  RFC 8032 permits this; some protocols need the stricter policy.
- `ecdh_p256_shared_secret` returns SHA-256 of the shared x-coordinate
  rather than the coordinate itself, so the P-256 half of
  `ML-KEM-1024+P256` is not the raw ECDH output other libraries produce.

## [0.2.0] - 2026-07-29

This is a security release. It fixes five critical memory-safety defects,
two signature schemes that were cryptographically broken, and a
decapsulation oracle in three KEMs. **It changes key and signature sizes
for CROSS, NTRU and NTRU Prime — keys generated by 0.1.0 are not
compatible.** Anyone using those algorithms must regenerate keys.

Reported by Conner (Spartan8806, https://github.com/spartan8806), with
three further defects found while verifying the report and two more found
by the sanitizer jobs once they were running again.

### Security

- **XMSS: signatures intermittently failed to verify.** `xmss_hash_f`
  leaves the `keyAndMask` address field set, and a WOTS+ chain whose
  base-w digit is zero performs no hash steps at all — so the address fed
  to the next chain's secret-key PRF depended on how many steps the
  previous chain took, which differs between key generation (always w-1
  steps) and signing (digit-many steps). Affected chains derived
  different secrets in the two paths. This was latent until the
  `keyAndMask` fix below made that field significant; before then every
  node shared one key and the leftover state could not matter. Reproduced
  at roughly 1 run in 12, and on every platform.
- **FN-DSA: undefined behaviour converting out-of-range doubles to
  `int32_t`** in `ntru_solve.c` and `sign.c`. The NTRU solver can diverge
  and produce magnitudes around 1e15; an out-of-range or NaN
  float-to-integer conversion is undefined, not wrapping. Conversions are
  now clamped, leaving the caller's own correctness checks to reject the
  result. Caught by the UndefinedBehaviorSanitizer job.

- **SNOVA, CROSS: heap buffer overflow in `sign()`** (critical). The declared
  `max_signature_size` was smaller than what the serialiser emits, so signing
  into a correctly sized buffer wrote past its end on every call. SNOVA sizes
  are now derived from `(n, l)`; CROSS sizes are worst-case bounds for the
  encoding it actually produces. Both packers now refuse rather than exceed
  the buffer.
- **NTRU, NTRU Prime: heap buffer overflow in keygen and encaps** (critical,
  found during verification). Public size constants were copied from the
  respective specifications while the code uses a different, larger encoding.
  Sizes are now derived from the real layout in one place. This also fixes
  decapsulation deriving the wrong shared secret, which was a consequence of
  the truncated key material.
- **NTRU: stack buffer overrun in `ntru_poly_inv_mod_q`** (found during
  verification). Abandoned extended-GCD scratch arrays were sized
  `NTRU_MAX_N` but indexed at `[n]`, overrunning on NTRU-HPS-4096-821. The
  dead arrays were removed.
- **XMSS: every leaf derived the same WOTS+ one-time key** (critical).
  `xmss_wots_keygen`/`sign`/`pk_from_sig` re-set the address type, which
  zeroes the type-specific fields and wiped the leaf index the caller had
  just set. Signatures still round-tripped, so this was invisible to
  round-trip tests.
- **LMS: signatures never verified.** The authentication path was derived
  from the secret seed rather than taken from the Merkle tree, and the
  verifier's left/right child order was inverted. The path now comes from
  the real tree, shared with root computation.
- **XMSS: WOTS+ checksum dropped its most significant nibble**, leaving the
  final chain constant at zero.
- **HQC, BIKE, FrodoKEM: decapsulation returned the validity bit**, exposing
  a plaintext-checking oracle through the public API. These now always return
  `PQC_OK`; the ciphertext comparisons are branchless. The same branch was
  removed from NTRU Prime.
- **Signature length was ignored by six `verify()` implementations**, causing
  out-of-bounds reads on truncated input. `pqc_sig_verify()` now rejects
  over-long lengths before dispatch, and CROSS, LMS, MAYO, SNOVA, UOV and
  XMSS validate their own.
- **XMSS: per-node hash keys and bitmasks collapsed to one per tree level.**
  The key/bitmask selector aliased the tree index; it now uses the RFC 8391
  `keyAndMask` field at offset 28. The L-tree address is likewise preserved.
- **`pqc_randombytes()` return value ignored at 14 call sites.** A failing
  caller-supplied RNG left buffers untouched, so keys, seeds and nonces were
  derived from uninitialised memory. All sites now propagate the failure;
  the affected KEM internals return a status instead of `void`.
- **FN-DSA: signed integer overflow in `ntru_solve.c`** (undefined behaviour).
  Field-norm accumulation now uses unsigned arithmetic.

### Fixed

- **`pqc_hybrid_kem_count()`, `pqc_hybrid_kem_name()`,
  `pqc_hybrid_sig_count()` and `pqc_hybrid_sig_name()` are now
  implemented.** All four are declared in the installed header
  `include/pqc/hybrid.h` but were never defined anywhere in `src/`, so any
  consumer that referenced them failed to link — which is how the Go
  binding was failing. They are driven off the same vtable lists used for
  registration, so the enumeration cannot drift from what is actually
  registered.
- **`pqc_sig_sign()` no longer dereferences a NULL function pointer for
  stateful schemes.** LMS and XMSS leave `.sign` NULL and are signed
  through `pqc_sig_sign_stateful()`; the stateless entry point did not
  check, so calling it on one of them crashed rather than reporting the
  misuse. It now returns `PQC_ERROR_NOT_SUPPORTED`.

### Changed

- LMS-SHA256-H20 and H25 keygen now return `PQC_ERROR_NOT_SUPPORTED` rather
  than substituting a hash of the secret seed for the Merkle root. Trees
  above height 15 are not computable without cached traversal state, which
  the 64-byte secret key has no room for.
- CROSS signature sizes increased substantially; they now bound the encoding
  this implementation emits, which is not the specification's compact one.
- NTRU and NTRU Prime key and ciphertext sizes changed to match the encoding
  actually used. Keys from earlier builds are not compatible.

### Added

- `tests/unit/test_security_audit.c`: regression tests asserting the
  violated invariant for each defect above, rather than round-trip success.
  Several of these defects were invisible to round-trip testing because
  signing and verification shared the broken code. 125 checks.
- The signature-buffer bounds group sweeps every registered algorithm
  (`pqc_sig_algorithm_count()`) rather than a fixed list: 54 considered, 47
  signed. Staying inside `max_signature_size()` is a property every
  algorithm owes its caller whether or not it is otherwise correct, so it
  is deliberately not gated on brokenness — excluding schemes by name for
  being broken is how the SNOVA and CROSS overflow survived. Remaining
  skips are for key-generation cost only.
- The WOTS+ round-trip invariant (`pk_from_sig(sign(m), m) == keygen()`)
  over many base-w digit patterns, which is what isolated the XMSS
  chain-secret defect above.

### Changed (CI)

- The Security Audit workflow gains a non-advisory regression job that runs
  the new suite under ASan and UBSan. Every other job in that workflow is
  advisory (`continue-on-error`), so nothing there could previously fail a
  run on a real finding.
- All jobs across every workflow now declare `timeout-minutes`; a previous
  CI run reached 14 hours before being cancelled.
- The NuGet publish step passes its token through the environment rather
  than the command line, where it was visible in the process list.

  Note: the scheduled Security Audit runs that failed between May and June
  did so because the repository's GitHub account was locked for billing
  ("The job was not started because your account is locked due to a billing
  issue"), not because of workflow configuration. Those jobs never started.
  The changes above do not address that, and the audit only resumes
  examining the code once Actions billing is in good standing.

### Known issues

The following are pre-existing and not addressed by this release. All are
already excluded from the benchmark suite.

- Classic McEliece, NTRU and NTRU Prime: decapsulation derives a shared
  secret that does not match encapsulation.
- MAYO, UOV, SNOVA and CROSS: signatures do not verify against their own
  public keys.
- FN-DSA: key generation fails; `ffSampling` uses a single global sigma
  rather than per-coefficient Gram-Schmidt sigmas, and the `ccs`
  acceptance factor is consequently still omitted.
- LMS-SHA256-H20 and H25 cannot generate keys (see above).

## [0.1.0] - 2026-03-26

### Added
- Initial project structure and build system
- Core cryptographic utilities (constant-time ops, secure memory, CSPRNG)
- Hash primitives: SHA-256, SHA-512, SHA-3, SHAKE-128/256, Keccak-f[1600]
- ML-KEM (FIPS 203): ML-KEM-512, ML-KEM-768, ML-KEM-1024
- ML-DSA (FIPS 204): ML-DSA-44, ML-DSA-65, ML-DSA-87
- SLH-DSA (FIPS 205): All 12 parameter sets
- FN-DSA (FIPS 206 draft): FN-DSA-512, FN-DSA-1024
- Additional KEMs: HQC, BIKE, Classic McEliece, FrodoKEM, NTRU, NTRU-Prime
- Additional signatures: SPHINCS+, MAYO, UOV, SNOVA, CROSS
- Stateful signatures: LMS (RFC 8554), XMSS (RFC 8391)
- Hybrid schemes: PQC + X25519/Ed25519/P-256
- Language bindings for 20 languages
- Comprehensive test suite with KAT validation
- CI/CD for Linux, macOS, Windows, FreeBSD
