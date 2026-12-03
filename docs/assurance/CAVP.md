# NIST CAVP validation: readiness

A CAVP certificate is NIST's statement that an algorithm implementation
produced correct answers to NIST's test vectors under a specific
operational environment (compiler, OS, CPU). It is a prerequisite for a
FIPS 140-3 module validation (CMVP), and many procurement policies ask for
it on its own.

This document records what libpqc-dyber already does toward CAVP and what
remains. **Certificates can't be self-issued:** testing runs through
NIST's ACVP server, which a vendor reaches through an NVLAP-accredited
Cryptographic and Security Testing (CST) laboratory. NIST publishes the
list of accredited labs:
<https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program>.

## Candidate algorithms

| Algorithm | Standard | ACVP spec | Modes to register | Already tested in CI against |
|---|---|---|---|---|
| ML-KEM-512/768/1024 | FIPS 203 | ML-KEM 1.0 | keyGen, encapDecap (incl. 7.2/7.3 input checks) | NIST ACVP vectors, 240 tests (`tests/kat/test_kat_mlkem.c`) |
| ML-DSA-44/65/87 | FIPS 204 | ML-DSA 1.0 | keyGen, sigGen (deterministic, hedged; pure, external interface), sigVer | NIST ACVP vectors, 210 tests (`tests/kat/test_kat_sig_acvp.c`) |
| SLH-DSA (12 sets) | FIPS 205 | SLH-DSA 1.0 | keyGen, sigGen, sigVer (pure, external interface) | NIST ACVP vectors, 344 tests |
| LMS (SHA-256/M32, H10, H15; W8) | SP 800-208 | LMS 1.0 | keyGen, sigGen, sigVer | RFC 8554 Appendix F (verification), typecode tampering |
| SHA-2, SHA-3, SHAKE, HMAC | FIPS 180-4, 202, 198-1 | SHA2, SHA3, SHAKE, HMAC | as used | FIPS 180-4/202, RFC 4231 vectors |
| ECDSA / ECDH P-256 | FIPS 186-5, SP 800-56A | ECDSA 1.0, KAS-ECC-SSC | sigGen, sigVer, SSC | NIST CAVP vectors, Wycheproof |

The post-quantum algorithms are the ones worth certifying. The classical
ones matter only if the hybrid schemes are inside a future FIPS module
boundary.

## Gaps to close before lab testing

1. **An ACVP test harness.** The lab's tooling sends ACVP *prompt* JSON
   and expects *response* JSON back. The CI tests already parse ACVP's
   `internalProjection` files, but nothing yet reads a prompt and writes a
   response. A small CLI (`tools/acvp/`) that does that for the algorithms
   above is the main engineering item. libacvp
   (<https://github.com/cisco/libacvp>) is one existing client
   framework.
2. **Internal interfaces some ACVP modes need.**
   - ML-DSA and SLH-DSA *internal* signing (`Sign_internal`, external-μ for
     ML-DSA) and HashML-DSA / HashSLH-DSA (pre-hash) aren't exposed.
     Either register only the modes the library implements (pure,
     external interface), or expose the internal functions to the harness.
   - LMS keyGen/sigGen vectors fix SEED and I and expect the public key
     that RFC 8554 Appendix A's derivation gives. LMS here derives
     one-time keys from `H(I || q || SEED)`, not directly from SEED as in
     Appendix A, so **ACVP LMS keyGen would fail as it stands**. Switching to the Appendix A derivation changes every
     existing LMS key, so it needs a minor release (see
     [STABILITY.md](../STABILITY.md)).
   - ACVP's LMS tests also cover the M24 parameter sets and other
     LM-OTS widths. Register only what is implemented (M32, W8).
3. **Fix the operational environments** to certify (e.g. Ubuntu 24.04 /
   x86-64 / gcc, Windows / MSVC, macOS / arm64), and record the exact
   build flags. A certificate names each environment.

## Process and cost

1. Engage a CST lab. Ask for algorithm testing (CAVP) only, or CAVP as the
   first phase of a FIPS 140-3 module validation.
2. The lab registers the algorithms and environments with ACVP. The
   harness is first run against the ACVP **demo** server, then
   **production**.
3. NIST issues the certificates once the lab submits passing results.
   Typically that is weeks after the harness passes on demo.
4. FIPS 140-3 (CMVP) is a separate, much larger effort: a defined module
   boundary, self-tests, a security policy document, entropy assessment
   (SP 800-90B), and NIST's review queue, typically many months.

## Status

| Item | Status |
|---|---|
| ACVP vectors pass in CI (ML-KEM, ML-DSA, SLH-DSA) | done |
| LMS checked against RFC 8554 | done (verification) |
| ACVP prompt/response harness | not started |
| LMS key derivation per Appendix A | not started (breaking for LMS keys) |
| CST lab engaged | not started |
