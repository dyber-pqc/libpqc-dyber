# Key formats and interoperability

libpqc-dyber reads and writes ML-KEM, ML-DSA and SLH-DSA keys in the
encodings that OpenSSL 3.5+, Go, BoringSSL, Bouncy Castle and the other
PKIX implementations use, and can generate key pairs from the standard
seeds. This page describes the API (`include/pqc/kem.h`, `sig.h`,
`encoding.h`) and how it is tested against other implementations.

## Seeds

FIPS 203 and FIPS 204 define a key pair as a function of a short seed:

| Algorithm | Seed | Standard | Expands with |
|---|---|---|---|
| ML-KEM-512/768/1024 | 64 bytes, `d ‖ z` | FIPS 203 §7.1 | `ML-KEM.KeyGen_internal(d, z)` (Algorithm 16) |
| ML-DSA-44/65/87 | 32 bytes, `ξ` | FIPS 204 §5.1, §6.1 | `ML-DSA.KeyGen_internal(ξ)` (Algorithm 6) |
| SLH-DSA (all 12 sets) | 3n bytes, `SK.seed ‖ SK.prf ‖ PK.seed` | FIPS 205 §9.1 | `slh_keygen_internal` (Algorithm 18) |

```c
PQC_KEM *kem = pqc_kem_new("ML-KEM-768");
uint8_t seed[64];                       /* pqc_kem_seed_size(kem) */
uint8_t *pk = malloc(pqc_kem_public_key_size(kem));
uint8_t *sk = malloc(pqc_kem_secret_key_size(kem));

pqc_randombytes(seed, sizeof seed);
pqc_kem_keygen_from_seed(kem, pk, sk, seed, sizeof seed);
/* store `seed`; pk and sk can always be recomputed from it */
```

`pqc_kem_keygen()` / `pqc_sig_keygen()` are exactly "draw `seed_size`
random bytes, then call `*_keygen_from_seed()`", so keeping the seed costs
nothing. Both IETF documents below recommend storing the seed rather than
the expanded key: it is smaller, and the expansion cannot be inverted.
`pqc_*_seed_size()` returns 0 for algorithms without a standard seed, and
`pqc_*_keygen_from_seed()` then returns `PQC_ERROR_NOT_SUPPORTED`.

## SubjectPublicKeyInfo and PKCS#8

| Algorithm | Document | OIDs |
|---|---|---|
| ML-KEM | [RFC 9935](https://www.rfc-editor.org/rfc/rfc9935) | 2.16.840.1.101.3.4.4.1–3 |
| ML-DSA | [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) | 2.16.840.1.101.3.4.3.17–19 |
| SLH-DSA | [RFC 9909](https://www.rfc-editor.org/rfc/rfc9909) | 2.16.840.1.101.3.4.3.20–31 |

Public keys are a `SubjectPublicKeyInfo` whose BIT STRING holds the raw
FIPS key; the AlgorithmIdentifier has no parameters. Private keys are a
`OneAsymmetricKey` (PKCS#8, RFC 5958). For ML-KEM and ML-DSA its
`privateKey` holds one of three forms:

| `pqc_privkey_format_t` | RFC name | Contents | OpenSSL `output_formats` |
|---|---|---|---|
| `PQC_PRIVKEY_SEED` | `seed [0]` | the seed (recommended) | `seed-only` |
| `PQC_PRIVKEY_EXPANDED` | `expandedKey` | the expanded key `pqc_*_keygen()` returns | `priv-only` |
| `PQC_PRIVKEY_BOTH` | `both` | `SEQUENCE { seed, expandedKey }` | `seed-priv` (OpenSSL's default) |

SLH-DSA has one form, the raw `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`;
the API calls it `PQC_PRIVKEY_EXPANDED`.

```c
size_t len = 0;
pqc_pkcs8_encode("ML-KEM-768", PQC_PRIVKEY_SEED, seed, 64, NULL, 0,
                 NULL, 0, NULL, &len);            /* size query */
uint8_t *der = malloc(len);
pqc_pkcs8_encode("ML-KEM-768", PQC_PRIVKEY_SEED, seed, 64, NULL, 0,
                 NULL, 0, der, &len);

const char *alg;
pqc_privkey_format_t fmt;
size_t skl = pqc_kem_secret_key_size(kem);
pqc_pkcs8_decode(der, len, &alg, &fmt, NULL, NULL, sk, &skl, NULL, NULL);
/* sk is the expanded key whatever form the file used */
```

Every output is a buffer and a length pointer: a NULL buffer skips the
output but still reports the size it needs; a buffer that is too small is
`PQC_ERROR_BUFFER_TOO_SMALL` with the size needed stored.

### What a decoder accepts

The DER reader (`src/core/encoding/der.c`) is written for these structures
only and accepts only their distinguished encoding: definite, minimal
lengths; no trailing data at any level; absent AlgorithmIdentifier
parameters; a zero unused-bits octet; minimal INTEGERs; exact key and seed
lengths; and the private-key CHOICE told apart by its tag, never by its
length (RFC 9935 §6, RFC 9881 §6). `publicKey [1]` is accepted only in
version 2 keys; `attributes [0]` are accepted and ignored.

Before a private key is returned, or written, it is checked:

- a seed is expanded and must reproduce any `expandedKey` or `publicKey`
  stored with it (the consistency check of RFC 9935 §8 and RFC 9881 §8.2);
- an ML-KEM expanded key must pass the FIPS 203 §7.3 hash check, the §7.2
  modulus check on its embedded public key, and a pairwise test (a K-PKE
  encryption to the public key must decrypt under the private key);
- an ML-DSA expanded key must have `s1`, `s2` in range and the `t0` and
  `tr` key generation would give; its public key is recomputed from it;
- an SLH-DSA key's `PK.root` is recomputed from `SK.seed` and `PK.seed`.

An ML-KEM public key must pass the FIPS 203 §7.2 modulus check. The
inconsistent example keys of RFC 9935 Appendix C.4 and RFC 9881 Appendix
C.4 are all rejected (`PQC_ERROR_INVALID_KEY`).

## How this is tested

| Test | Checks against |
|---|---|
| `tests/kat/test_kat_mlkem.c`, `test_kat_sig_acvp.c` (`seedgen`) | every ACVP keyGen vector (NIST ACVP-Server), now also through `*_keygen_from_seed()` |
| `tests/kat/test_kat_key_encoding.c` | every example key in RFC 9935, RFC 9881 and RFC 9909 Appendix C: decode, the form found, byte-exact re-encoding, the seed `00 01 … ` expanding to the published keys, and rejection of the inconsistent examples; plus strict-DER rejections, truncations, bit flips and round trips |
| `tests/interop/openssl_kem_interop.py` | OpenSSL ≥ 3.5, ML-KEM both ways with SPKI / PKCS#8 in all three forms written by each side, implicit rejection |
| `tests/interop/openssl_interop.py` | OpenSSL ≥ 3.5, ML-DSA / SLH-DSA signing both ways, raw keys wrapped independently and keys from this encoder in every form |
| `tests/interop/mlkem_peer_interop.py` with `go/mlkem_go.go` | Go `crypto/mlkem` (ML-KEM-768/1024): seeds, both directions, implicit rejection, modulus check |
| the same driver with `liboqs/oqs_kem.c` | liboqs 0.16.0 (ML-KEM-512/768/1024) |

The OpenSSL, Go and liboqs jobs are in `.github/workflows/interop.yml`
(ML-KEM) and the `interop` job of `ci.yml` (signatures). To run them
locally, build `pqc_kem_tool` / `pqc_sig_tool` (in `tests/`) and run the
scripts; each has a usage line at the top.

The vector file `tests/kat/key_encoding_rfc.txt` is generated from the RFC
text by `tests/kat/tools/rfc_key_examples.py`; its header records each
RFC's URL and SHA-256.
