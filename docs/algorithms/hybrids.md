# Hybrid schemes (PQ/T)

A hybrid combines a post-quantum algorithm with a traditional one, so it
stays secure as long as either holds. libpqc-dyber offers the hybrids the
IETF has standardised. They interoperate with other implementations and
are checked against published vectors. It also keeps the library's own
pre-standard hybrids, which are deprecated.

All of them use the ordinary KEM and signature API: pass the name to
`pqc_kem_new()` or `pqc_sig_new()`.

## Standard hybrids

| Name (`pqc/algorithms.h`)                          | Specification | pk | sk | ct / sig | ss |
|----------------------------------------------------|---------------|---:|---:|---:|---:|
| `X25519MLKEM768` (`PQC_KEM_X25519MLKEM768`)          | RFC 10024, TLS group 0x11EC | 1216 | 2432 | 1120 | 64 |
| `SecP256r1MLKEM768` (`PQC_KEM_SECP256R1MLKEM768`)    | RFC 10024, TLS group 0x11EB | 1249 | 2432 | 1153 | 64 |
| `X-Wing` (`PQC_KEM_XWING`)                           | draft-connolly-cfrg-xwing-kem-11 | 1216 | 32 | 1120 | 32 |
| `MLDSA44-Ed25519-SHA512`                             | RFC 10073 | 1344 | 64 | 2484 | |
| `MLDSA44-ECDSA-P256-SHA256`                          | RFC 10073 | 1377 | 83 | up to 2492 | |
| `MLDSA65-Ed25519-SHA512`                             | RFC 10073 | 1984 | 64 | 3373 | |
| `MLDSA65-ECDSA-P256-SHA512`                          | RFC 10073 | 2017 | 83 | up to 3381 | |

RFC 10024 was published from draft-ietf-tls-ecdhe-mlkem-05, and RFC 10073
from draft-ietf-lamps-pq-composite-sigs-19. X-Wing is still an Internet-Draft;
-11 is the revision implemented.

### Which one to use

- **TLS 1.3 key exchange:** `X25519MLKEM768`. Use `SecP256r1MLKEM768` where
  both halves must be FIPS-approved.
- **A KEM outside TLS** (HPKE, file encryption, a custom protocol):
  `X-Wing`. The TLS groups concatenate the two secrets without hashing in
  the ciphertexts, which is secure only because the TLS transcript binds
  them. Do not use them as general-purpose KEMs.
- **Signatures:** `MLDSA65-Ed25519-SHA512` or `MLDSA65-ECDSA-P256-SHA512`
  (the ML-DSA-44 ones for category 2).

## The TLS groups on the KEM API

RFC 10024 defines key shares, not a KEM. The mapping:

| KEM call | TLS role | Input | Output |
|---|---|---|---|
| `pqc_kem_keygen(pk, sk)` | client builds its `key_share` | | `pk` = client `key_exchange`; `sk` = the client's private state |
| `pqc_kem_encaps(ct, ss, pk)` | server answers | client `key_exchange` | `ct` = server `key_exchange`; `ss` = shared secret |
| `pqc_kem_decaps(ss, ct, sk)` | client finishes | server `key_exchange` | `ss` = shared secret |

`ss` is the value that goes into the TLS 1.3 key schedule as the (EC)DHE
input. Byte layouts (RFC 10024 sections 4.1 to 4.3):

| | X25519MLKEM768 | SecP256r1MLKEM768 |
|---|---|---|
| `pk` (client share) | ML-KEM-768 ek (1184) ‖ X25519 public (32) | P-256 point (65) ‖ ML-KEM-768 ek (1184) |
| `ct` (server share) | ML-KEM-768 ct (1088) ‖ X25519 public (32) | P-256 point (65) ‖ ML-KEM-768 ct (1088) |
| `ss` | ML-KEM secret (32) ‖ X25519 secret (32) | ECDH x-coordinate (32) ‖ ML-KEM secret (32) |
| `sk` (library format, not sent) | ML-KEM-768 dk (2400) ‖ X25519 private (32) | P-256 scalar (32) ‖ ML-KEM-768 dk (2400) |

Points are uncompressed (`04 ‖ X ‖ Y`). The ML-KEM part comes first in
X25519MLKEM768 but second in SecP256r1MLKEM768. That asymmetry is in the
RFC, for historical and FIPS reasons.

The checks the RFC requires are made, and a failed check zeroes the output:

- encapsulation refuses a client ek that fails the FIPS 203 section 7.2
  modulus check, a P-256 point that is not an uncompressed point on the
  curve, and an X25519 share that gives an all-zero secret
  (`PQC_ERROR_INVALID_KEY`: abort with `illegal_parameter`);
- decapsulation refuses a P-256 point that is not on the curve and an
  all-zero X25519 secret (`PQC_ERROR_DECAPSULATION_FAILED`). The ciphertext
  length is fixed by the API.

`sk` holds the client's ephemeral keys. TLS uses each key share once: do not
reuse one. Randomness is drawn in share order. X25519MLKEM768 draws ML-KEM's
d ‖ z (64 bytes), then the X25519 key (32) for keygen, and m (32), then the
X25519 key (32) for encaps. SecP256r1MLKEM768 draws the P-256 scalar first
(32 bytes, redrawn in the negligible case that it is out of range), then the
ML-KEM bytes.

SecP384r1MLKEM1024 (0x11ED) is not provided, because the library has no
P-384.

## X-Wing

`sk` is the 32-byte seed. `pk` = ML-KEM-768 ek ‖ X25519 public key. `ct` =
ML-KEM-768 ciphertext ‖ X25519 ephemeral public key. `ss` =
SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ `5c2e2f2f5e5c`). Key generation draws
32 bytes (the seed) and encapsulation 64 (eseed), as in the draft's
`GenerateKeyPair` and `Encapsulate`. The decapsulation key is re-expanded
from the seed on every call. As the draft says, X25519 outputs are not
checked for zero. Encapsulation refuses an ek that fails the FIPS 203
modulus check.

## Composite ML-DSA

Composite ML-DSA signs the message representative

    M' = "CompositeAlgorithmSignatures2025" ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M)

with pure ML-DSA, using the Label as ML-DSA's context. It signs M' with the
traditional algorithm too. Ed25519 is pure Ed25519. ECDSA is
ecdsa-with-SHA256 with RFC 6979 nonces.

- Keys and signatures use the RFC's raw encodings (section 4):
  - `pk` = ML-DSA pk ‖ (Ed25519 pk, or the uncompressed P-256 point);
  - `sk` = the 32-byte ML-DSA seed ‖ (the Ed25519 private key, or a DER
    `ECPrivateKey` per RFC 5915 with the named curve and no public key:
    51 bytes);
  - signature = ML-DSA signature ‖ (Ed25519 signature, or a DER
    `Ecdsa-Sig-Value`). With ECDSA the signature's length varies, so use
    the length `pqc_sig_sign()` returns.
- The application context `ctx` (up to 255 bytes) goes through
  `pqc_sig_sign_ctx()` / `pqc_sig_verify_ctx()`. The plain calls use an
  empty context.
- The ML-DSA key is expanded from its seed for every signature (RFC 10073
  section 3.2), so signing costs one ML-DSA key generation more than plain
  ML-DSA.
- A signature verifies only if both parts verify. Neither part is a
  signature on the message by itself.

RFC 10073 pairs ML-DSA-87 only with P-384, brainpoolP384r1, Ed448, P-521
and RSA. None of these is in the library, so there is no ML-DSA-87
composite. The RSA, P-384, brainpool and Ed448 composites for ML-DSA-44 and
ML-DSA-65 are not provided either. X.509 and PKCS #8 wrapping are outside
this library's scope; the raw encodings above are what goes inside them.

## Deprecated: the library's own hybrids

| Deprecated name | Replace with |
|---|---|
| `ML-KEM-768+X25519` | `X25519MLKEM768` in TLS, `X-Wing` elsewhere |
| `ML-KEM-1024+P256` | `SecP256r1MLKEM768` in TLS. There is no standard ML-KEM-1024 + P-256 |
| `ML-DSA-65+Ed25519` | `MLDSA65-Ed25519-SHA512` |
| `ML-DSA-87+P256` | No standard equivalent (see above). The nearest is `MLDSA65-ECDSA-P256-SHA512` |

These hybrids predate the standards:

- the KEMs output SHA-256(ss_PQ ‖ ss_EC) ‖ SHA-256(ss_EC ‖ ss_PQ), and
  `ML-KEM-1024+P256` uses SHA-256 of the ECDH x-coordinate;
- the signatures sign the raw message with each component, so either half
  is a valid stand-alone signature.

No other implementation speaks these formats. Their keys, ciphertexts and
signatures are not compatible with the standard schemes: the standard
schemes need new keys. The deprecated names keep working for now, so that
existing data can still be read. They will be removed in a future major
release.

## Verification

| Test (CTest, label `kat`) | Checks |
|---|---|
| `test_kat_xwing` | The 3 vectors of draft-connolly-cfrg-xwing-kem-11 Appendix C (identical to the draft repository's `test-vectors.json`): keygen, encaps, decaps, and the registered KEM's randomness use. |
| `test_kat_composite_mldsa` | RFC 10073 Appendix D (M' examples) and Appendix E (identical to `lamps-wg/draft-composite-sigs@f0627ab`), for each of the four composites. Keys are rebuilt from their components and match byte for byte. The published signatures verify, with and without context. Tampered and re-encoded signatures, and the parts on their own, are rejected. The deterministic Ed25519 part of a fresh signature equals the published one. |
| `test_kat_tls_hybrid` | RFC 10024 publishes no vectors. The groups are checked against vectors built from published ones for each half: NIST ACVP ML-KEM-768 (keygen, encaps, decaps), RFC 7748 section 6.1 and all 518 Wycheproof X25519 cases, and NIST CAVP plus the 346 uncompressed-point Wycheproof cases for P-256 ECDH. Also the ek, low-order and off-curve rejections. |
| `test_kem`, `test_sig` | Round trip and tamper tests for every registered algorithm. |
| Interop with OpenSSL 3.5.10 (one-off, not in CTest) | For both TLS groups, 50 exchanges with OpenSSL as client and libpqc-dyber as server, and 50 the other way round. OpenSSL's `EVP_PKEY` keys of type `X25519MLKEM768` and `SecP256r1MLKEM768` were used. The shares were exchanged in their raw `key_exchange` encoding, and the shared secrets were equal every time. |
| ctgrind (`tests/ct/ct_gate.txt`) | Every standard hybrid runs clean under the constant-time check. SecP256r1MLKEM768 is not in the gate file: the harness changes the first ciphertext byte, which for this group is the P-256 point's prefix, so the ciphertext is refused before the implicit-rejection path is reached. |

The vector files are `tests/kat/xwing_draft11.txt` and
`tests/kat/composite_mldsa_rfc10073.txt`. They are regenerated from the
specification text by `tests/kat/tools/xwing_extract.py` and
`tests/kat/tools/composite_extract.py`, and their headers record the source
URL and SHA-256.
