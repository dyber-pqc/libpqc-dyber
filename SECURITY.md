# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in libpqc-dyber, please report it responsibly.

**DO NOT** open a public GitHub issue for security vulnerabilities.

Instead, report it privately in either of these ways:

- On GitHub: [Report a vulnerability](https://github.com/dyber-pqc/libpqc-dyber/security/advisories/new)
  under the repository's Security tab. Only the maintainers see the report,
  and the fix and advisory can be prepared with you in a private fork.
- By email: **security@dyber.org**

Include:
- Description of the vulnerability
- Steps to reproduce
- Affected versions
- Potential impact

We will acknowledge receipt within 48 hours and provide a detailed response within 7 days.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.3.x (latest patch) | Yes |
| 0.3.1 and earlier | No: security fixes in 0.3.2 ([GHSA-4gr7-wr55-h487](https://github.com/dyber-pqc/libpqc-dyber/security/advisories/GHSA-4gr7-wr55-h487)) and 0.3.1 ([GHSA-g2fp-9rxh-v24m](https://github.com/dyber-pqc/libpqc-dyber/security/advisories/GHSA-g2fp-9rxh-v24m)) |

Only the latest minor release line gets security fixes while the major
version is 0; see [docs/STABILITY.md](docs/STABILITY.md). Published
advisories are listed under the repository's
[Security tab](https://github.com/dyber-pqc/libpqc-dyber/security/advisories).

Release archives come with `SHA256SUMS`, an SPDX SBOM, and signed
build-provenance and SBOM attestations; see
[docs/RELEASING.md](docs/RELEASING.md#verifying-a-release). For the audit
and NIST CAVP plans, see [docs/assurance/](docs/assurance/).

## Security Considerations

libpqc-dyber implements post-quantum cryptographic algorithms. Not every
algorithm in this repository is finished — see "Implementation status" below
before depending on one.

What CI verifies:

- Memory safety, under AddressSanitizer, UndefinedBehaviorSanitizer and
  Valgrind memcheck, across the test suite
- Published known-answer vectors for the hash layer (FIPS 180-4, FIPS 202,
  RFC 4231) and for the classical primitives used by the hybrid schemes
  (RFC 7748, RFC 8032, RFC 6979, NIST CAVP)
- The hybrids' classical primitives against Project Wycheproof: 518
  X25519, 210 Ed25519, 262 ECDSA P-256 and 355 ECDH P-256 cases, including
  invalid-curve and twist points, low-order points, non-canonical
  encodings and signature malleability (`tests/kat/wycheproof/`)
- LMS verification against the RFC 8554 Appendix F signatures, including
  rejection of a valid signature whose LM-OTS type is not implemented, and
  XMSS against an RFC 8391 key and signature reproduced byte for byte
- Interoperability of ML-DSA and SLH-DSA with OpenSSL (3.5 or later), in
  both directions, for every parameter set, with and without a context
  string
- Constant-time execution, with the ctgrind approach: `tests/ct/test_ct`
  marks every byte from the RNG as undefined to Valgrind, which then
  reports any branch or memory address derived from secret data. Blocking
  for ML-KEM, ML-DSA, SLH-DSA, BIKE, FrodoKEM, MAYO, the hybrid schemes,
  LMS-SHA256-H10 and XMSS-SHA2-10-256 (`tests/ct/ct_gate.txt`); run
  weekly, and reported, for every algorithm. This covers the paths the
  test exercises in a gcc -O2 x86-64 build; it does not see
  variable-time instructions or what other compilers emit.
- ML-KEM against NIST's ACVP vectors for FIPS 203 (key generation,
  encapsulation, decapsulation and the section 7.2 / 7.3 input checks;
  240 tests)
- ML-DSA and SLH-DSA against NIST's ACVP vectors for FIPS 204 and 205
  (key generation, deterministic and hedged signing, verification;
  210 and 344 tests, through the pure external interface)
- BIKE against all 300 official round 4 known-answer vectors, and HQC
  against all 300 official v5.1 vectors, by regenerating the response
  files with NIST's DRBG (`tests/kat/`)
- The official reference implementations vendored for Classic McEliece,
  NTRU, Streamlined NTRU Prime, FN-DSA (Falcon round 3), MAYO, UOV, CROSS
  and SNOVA, against their designers' official known-answer files, every
  vector of every parameter set (SNOVA-28-17-3 excepted: it has none)
- Round-trip and tamper tests for every algorithm that is not
  experimental, found by enumeration rather than an allow-list: each KEM
  must agree on the shared secret and not reproduce it from a modified
  ciphertext; each signature scheme must reject a changed message,
  signature, public key or truncated signature. A regression suite
  asserts the specific invariant behind each previously reported defect.
- Zero-warning builds, reproducible builds, and static analysis
  (cppcheck, the Clang static analyzer, and CodeQL with the
  security-extended queries)
- Supply chain: every GitHub Action is pinned to a commit SHA and kept
  current by Dependabot, workflow tokens are read-only unless a job needs
  more, and the OpenSSF Scorecard runs weekly. Release archives ship with
  a `SHA256SUMS` file and a signed build-provenance attestation; check a
  download with
  `gh attestation verify <file> --repo dyber-pqc/libpqc-dyber`.

Design intent that CI does **not** yet verify:

- Constant-time execution of Classic McEliece, NTRU, Streamlined NTRU
  Prime, FN-DSA, UOV and CROSS. They reproduce their official
  known-answer tests but are not yet in the ctgrind gate. FN-DSA's
  remaining ctgrind reports are rejection loops the algorithm defines,
  public RNG output and key-validity checks (see
  `src/core/sig/fndsa/README.md`). SNOVA's reference code is not constant
  time, and SNOVA is still experimental.
- Known-answer vectors for FrodoKEM, which round-trips but is not yet
  checked against its KATs, and for LMS key generation (below).
- LMS key generation against RFC 8554 Test Case 2. LM-OTS private keys
  are derived from H(I || q || SEED) rather than directly from SEED as in
  RFC 8554 Appendix A, which is optional, so the RFC's public key for a
  given SEED and I is not reproduced.
- HashML-DSA / HashSLH-DSA (pre-hash signing), which is not implemented,
  and the internal and external-mu signing interfaces, which are not
  exposed, so their ACVP vectors cannot be run.
- Fuzzing at OSS-Fuzz scale. ClusterFuzzLite fuzzes signature
  verification and KEM decapsulation / encapsulation (`tests/fuzz/`) for
  10 minutes on each pull request and an hour a day per sanitizer; that
  is continuous, but far smaller than OSS-Fuzz. A few algorithms are
  fuzzed with attacker-chosen keys only, because setting up valid keys
  for them is too slow under AddressSanitizer.

Secret key material is zeroized on deallocation.

## Implementation status

Every algorithm family is tested against an independent reference:
- ML-KEM, ML-DSA and SLH-DSA against NIST's ACVP vectors;
- HQC, BIKE, Classic McEliece, NTRU, Streamlined NTRU Prime, FN-DSA,
  MAYO, UOV, CROSS and SNOVA against their official known-answer files;
- LMS against RFC 8554 and XMSS against an RFC 8391 vector;
- the classical halves of the hybrid schemes against RFC, NIST CAVP and
  Wycheproof vectors.

Two families are not checked against known-answer files: FrodoKEM, which
only round-trips, and SNOVA-28-17-3, which is not a SNOVA parameter set
and has none. SNOVA is the one family still hidden behind
`pqc_set_experimental(1)`, because of SNOVA-28-17-3. The "Known issues"
section of CHANGELOG.md is the maintained list; it is kept specific on
purpose.

## Scope

The following are in scope for security reports:
- Timing side-channel vulnerabilities
- Memory safety issues (buffer overflows, use-after-free, etc.)
- Incorrect algorithm implementations that weaken security
- Key material leakage

## Acknowledgments

We gratefully acknowledge security researchers who responsibly disclose vulnerabilities.
