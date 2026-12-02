# Third-party security audit: scope and preparation

An independent audit is the strongest trust signal a cryptographic library
can give, and it complements what CI checks automatically. This document
is the brief to hand an auditor, and the checklist for getting ready.

## Proposed scope

In priority order. The first two are what users depend on today.

1. **ML-KEM, ML-DSA, SLH-DSA** (`src/core/kem/mlkem`, `src/core/sig/mldsa`,
   `src/core/sig/slhdsa`):
   - conformance;
   - constant-time behaviour;
   - input validation (FIPS 203 section 7.2/7.3 checks);
   - secret zeroization.
2. **Hybrid schemes** (`src/core/hybrid`):
   - the combiner construction;
   - the classical halves (X25519, Ed25519, P-256 ECDH and ECDSA), their
     field arithmetic and point validation;
   - deterministic nonces (RFC 6979).
3. **LMS and XMSS** (`src/core/sig/lms`, `src/core/sig/xmss`):
   - state handling (the caller must persist the updated key);
   - typecode/OID checks;
   - key derivation.
4. **HQC, BIKE, FrodoKEM**:
   - vendored or reference-derived code;
   - the glue around it;
   - implicit rejection.
5. **Common code**:
   - RNG (`pqc_randombytes`, OS sources, the `pqc_set_rng` override);
   - `pqc_memzero`;
   - the constant-time helpers (`ct_ops`);
   - the algorithm registry (thread safety, fixed in this cycle);
   - the public API's length and NULL handling.
6. **Supply chain**: the release workflow, provenance attestations and the
   SBOM.

**Out of scope:**
- the experimental algorithms, hidden unless the caller opts in;
- the language bindings, apart from Python and Rust, whose packages are
  published.

## What to give the auditor

- A pinned commit or release tag.
- [SECURITY.md](../../SECURITY.md): what CI verifies, and what it does not.
- [CHANGELOG.md](../../CHANGELOG.md): every past security fix, with
  causes. The published GitHub Security Advisories.
- The regression suite (`tests/unit/test_security_audit.c`), the
  known-answer tests (`tests/kat/`), the constant-time harness
  (`tests/ct/`) and the fuzz targets (`tests/fuzz/`).
- A threat model. The attacker:
  - controls ciphertexts, signatures and public keys;
  - may measure timing locally or over the network;
  - may call the API concurrently;
  - does not control the OS RNG.

  Out of scope for the attacker: physical side channels (power, EM) and
  fault injection.

## Choosing an auditor

Look for a firm with published post-quantum or cryptographic-library
audits, and ask for references. Examples include:
- Trail of Bits;
- NCC Group (Cryptography Services);
- Quarkslab;
- X41 D-Sec.

For open-source projects, **OSTIF** (the Open Source Technology Improvement
Fund, <https://ostif.org>) scopes audits, matches projects with auditors
and helps fund them. Funds such as the Sovereign Tech Agency and
Alpha-Omega have also paid for audits of open-source security software.

Typical engagements for a library this size run a few weeks. Ask that the
report may be published; publishing it, with the fixes, is most of the
value.

## Before the audit

- [ ] Experimental algorithms either verified against their KATs or
      removed, so the audited surface is the shipped surface.
- [ ] Open findings from earlier reports closed. The CHANGELOG lists them.
- [ ] CodeQL, Scorecard and ClusterFuzzLite running clean on `main`.
- [ ] A release tag for the audit, with its SBOM and provenance.
- [ ] A named contact for the auditor (`security@dyber.org`).

After the audit, fix the findings in a release, publish the report in
`docs/assurance/`, and publish an advisory for each security finding.
