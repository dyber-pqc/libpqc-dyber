# libpqc-dyber OpenSSL 3 provider

An OpenSSL 3.0+ provider module (`pqc_provider`) that exposes the
libpqc-dyber KEMs and signature schemes through OpenSSL's EVP API and the
`openssl` command line.

| Operation | Algorithms |
|-----------|------------|
| Key generation, `EVP_PKEY_fromdata` / `todata` | all advertised |
| `EVP_PKEY_encapsulate` / `decapsulate`, `openssl pkeyutl -encap/-decap` (3.5+) | all KEMs |
| `EVP_PKEY_sign` / `verify`, `EVP_DigestSign` / `DigestVerify`, `openssl pkeyutl -sign/-verify -rawin` | all signature schemes |
| SubjectPublicKeyInfo / PKCS#8, DER and PEM (`genpkey`, `pkey`, files) | ML-KEM, ML-DSA, SLH-DSA |
| X.509 certificates (`req -x509`, `verify`, `x509`) | ML-DSA, SLH-DSA |

The algorithms are whatever the libpqc build provides, decided when the
provider loads: one compiled out of libpqc, or marked experimental by it
(SNOVA today, unless `PQC_ENABLE_EXPERIMENTAL=1`), is not advertised.

- **KEMs:** ML-KEM-512/768/1024; HQC-128/192/256; BIKE-L1/L3/L5;
  Classic-McEliece-348864/460896/6688128/6960119/8192128;
  FrodoKEM-640/976/1344-AES/SHAKE; NTRU-HPS-2048-509/677, NTRU-HPS-4096-821,
  NTRU-HRSS-701; sntrup761/857/953/1013/1277; ML-KEM-768+X25519,
  ML-KEM-1024+P256.
- **Signatures:** ML-DSA-44/65/87; SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f};
  FN-DSA-512/1024; SPHINCS+-{SHA2,SHAKE}-{128,192,256}{s,f};
  MAYO-1/2/3/5; UOV-Is/IIIs/Vs; SNOVA-24-5-4/25-8-3/28-17-3;
  CROSS-RSDP-{128,192,256}-{fast,small}; LMS-SHA256-H10/15/20/25;
  XMSS-SHA2-10/16/20-256; ML-DSA-65+Ed25519, ML-DSA-87+P256.

`openssl list -kem-algorithms -signature-algorithms -provider pqc_provider`
prints the list for your build.

## Building

You need OpenSSL 3.0 or later with its headers (`libssl-dev`,
`openssl-devel`, Homebrew `openssl@3`), CMake 3.16+ and a C11 compiler.

In the libpqc-dyber tree:

```sh
cmake -S . -B build -DPQC_BUILD_OPENSSL_PROVIDER=ON
cmake --build build
ctest --test-dir build -L openssl-provider --output-on-failure
```

Standalone, against an installed libpqc-dyber (it is found through its
CMake package, `lib/cmake/libpqc-dyber`):

```sh
cmake -S integrations/openssl -B build-prov -DCMAKE_PREFIX_PATH=/opt/libpqc
cmake --build build-prov
```

Point CMake at a particular OpenSSL with `-DOPENSSL_ROOT_DIR=...`.

## Installing and loading

`cmake --install` puts the module in `<prefix>/<libdir>/ossl-modules`,
which is OpenSSL's module directory when the prefix is OpenSSL's (CMake
prints the directory this OpenSSL uses; `openssl version -m` shows it too).
Choose another with `-DPQC_OPENSSL_MODULES_DIR=...`, or leave the module
anywhere and point `OPENSSL_MODULES` at its directory.

The module links the libpqc shared library from the CMake package, so
libpqc must be on the loader path (or installed system-wide).

Load it per command:

```sh
openssl list -providers -provider pqc_provider -provider default
```

or for every application with a configuration file
([`openssl.cnf.example`](openssl.cnf.example)) and `OPENSSL_CONF`, or in
code:

```c
OSSL_PROVIDER *pqc = OSSL_PROVIDER_load(NULL, "pqc_provider");
OSSL_PROVIDER *dflt = OSSL_PROVIDER_load(NULL, "default");
```

Load `default` (or at least `base`) alongside: the provider does not decode
PEM itself and relies on OpenSSL's PEM-to-DER decoder, and OpenSSL needs
the default provider for everything that is not post-quantum.

## Names, OIDs and OpenSSL 3.5's own ML-KEM / ML-DSA / SLH-DSA

ML-KEM, ML-DSA and SLH-DSA are registered under exactly the names OpenSSL
3.5's default provider uses, with the NIST OIDs as aliases (for example
`ML-KEM-768:MLKEM768:id-alg-ml-kem-768:2.16.840.1.101.3.4.4.2`), so keys,
files and certificates are interchangeable between the two
implementations and both providers can be loaded at once without a name
conflict. On OpenSSL 3.0 - 3.4 the provider registers the OIDs itself.

When both providers implement an algorithm, OpenSSL picks either unless
told otherwise. Every algorithm here carries the property
`provider=libpqc-dyber`; select ours with a property query:

```sh
# Prefer ours, fall back to others for everything else (PEM decoding, ...)
openssl pkeyutl -sign -rawin -inkey key.pem -in msg -out sig \
    -provider pqc_provider -provider default -propquery '?provider=libpqc-dyber'

# Require ours: fine for genpkey; reading PEM files needs the default
# provider's PEM decoder, so use the '?' form there
openssl genpkey -algorithm ML-KEM-768 -out key.pem \
    -provider pqc_provider -provider default -propquery provider=libpqc-dyber
```

In code: `EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", "provider=libpqc-dyber")`,
or `EVP_set_default_properties(NULL, "?provider=libpqc-dyber")`, or
`default_properties` in the configuration file (see the example).

The other algorithms have no OpenSSL implementation, so there is nothing to
choose between.

## Command-line examples

```sh
P="-provider pqc_provider -provider default"

# ML-DSA
openssl genpkey -algorithm ML-DSA-65 -out sk.pem $P
openssl pkey -in sk.pem -pubout -out pk.pem $P
openssl pkeyutl -sign   -rawin -inkey sk.pem -in msg -out msg.sig $P
openssl pkeyutl -verify -rawin -pubin -inkey pk.pem -in msg -sigfile msg.sig $P
# with a FIPS 204 / 205 context string
openssl pkeyutl -sign -rawin -inkey sk.pem -in msg -out msg.sig \
    -pkeyopt hexcontext-string:0102 $P

# ML-KEM (pkeyutl -encap / -decap need OpenSSL 3.5+)
openssl genpkey -algorithm ML-KEM-768 -out kem.pem $P
openssl pkey -in kem.pem -pubout -out kem.pub $P
openssl pkeyutl -encap -pubin -inkey kem.pub -out ct.bin -secret ss1.bin $P
openssl pkeyutl -decap -inkey kem.pem -in ct.bin -secret ss2.bin $P

# A self-signed ML-DSA certificate
openssl req -x509 -new -key sk.pem -subj "/CN=example" -days 365 -out cert.pem $P
openssl verify -CAfile cert.pem cert.pem $P
```

## Key formats

SubjectPublicKeyInfo holds the raw FIPS 203/204/205 public key in the BIT
STRING; the AlgorithmIdentifier has no parameters. PKCS#8:

| Algorithm | Written | Read |
|-----------|---------|------|
| ML-KEM | `expandedKey` (draft-ietf-lamps-kyber-certificates) | `expandedKey`, or `both` (seed + expanded key, what OpenSSL 3.5 writes by default) |
| ML-DSA | `expandedKey`, with the public key in OneAsymmetricKey's `[1] publicKey` (version 1) | `expandedKey` or `both`, with or without `[1] publicKey` |
| SLH-DSA | the raw 4n-byte private key (RFC 9909) | the same |

OpenSSL 3.5 reads all of these. Encrypted PKCS#8 can be read (OpenSSL
decrypts it before our decoder sees it) but not written.

For EVP_PKEY_fromdata / todata and `EVP_PKEY_get_octet_string_param` the
parameters are `pub` and `priv`, the raw libpqc encodings, and
`encoded-pub-key` (the raw public key) for
`EVP_PKEY_{get1,set1}_encoded_public_key`. A key imported with both halves
is checked: the embedded public key must match (ML-KEM, SLH-DSA,
SPHINCS+), or a sign/verify or encapsulate/decapsulate pairwise test must
pass (the others, except LMS and XMSS).

## Limitations

- **Seed-only private keys** (the ML-KEM / ML-DSA `seed` form) are refused:
  libpqc has no API to expand a seed into a key pair. When reading the
  `both` form the expanded key is used and the seed is not checked against
  it. OpenSSL 3.5 can rewrite such a key in a form we read:
  `openssl pkey -in seed.pem -out expanded.pem -provparam ml-kem.output_formats=priv-only`
  (or `ml-dsa.output_formats`).
- **ML-DSA keys read from PKCS#8 without the `[1] publicKey` field** (for
  example OpenSSL's `priv-only` output) can sign but have no public key, so
  `pkey -pubout` and verification with that key fail; recomputing the
  public key needs ML-DSA internals libpqc does not expose. Keys written by
  this provider carry the public key.
- **No file format for the other algorithms.** HQC, BIKE, Classic McEliece,
  FrodoKEM, NTRU, NTRU Prime, FN-DSA, SPHINCS+, MAYO, UOV, SNOVA, CROSS,
  LMS, XMSS and the hybrids have no NIST-assigned OID or published key
  encoding, so their keys exist only in memory (generate, or import with
  EVP_PKEY_fromdata). `openssl genpkey -out` fails for them.
- **LMS and XMSS** sign with `pqc_sig_sign_stateful`, which advances the
  one-time-signature index in the key object (under a lock). Duplicating
  the private key (`EVP_PKEY_dup`) or exporting it (`EVP_PKEY_todata`,
  `priv` parameter) is refused, since two copies would reuse one-time keys.
  The state lives only in memory: persist it yourself, through libpqc,
  before relying on these keys across processes. Key generation for the
  H20/H25 and XMSS-16/20 parameter sets takes minutes to hours.
- **Pre-hashing is not supported.** Signatures are over the message
  (ML-DSA and SLH-DSA in their "pure" form; HashML-DSA / HashSLH-DSA are not
  offered). `EVP_DigestSignInit` with a digest name fails;
  `openssl pkeyutl -digest` does not apply.
- **No TLS groups.** Earlier versions of this provider advertised TLS 1.3
  groups; they were mapped to the wrong KEMs, used pre-standard code points
  and could not complete a handshake (the key manager lacked the encoded
  public key parameters), and libpqc's hybrid KEMs use their own combiner,
  not the X25519MLKEM768 / SecP256r1MLKEM768 construction. OpenSSL 3.5+
  has its own ML-KEM and hybrid TLS groups.
- **ML-DSA's other parameters** (`mu`, `deterministic`, `message-encoding`)
  and SLH-DSA's `deterministic` / `test-entropy` are not supported; the
  context string (`context-string`, up to 255 bytes) is.
- **Windows and macOS** builds are expected to work (the module is
  `pqc_provider.dll` / `pqc_provider.dylib`) but are not tested; the tests
  run on Linux with OpenSSL 3.0 and 3.5.

## Tests

`ctest -L openssl-provider` runs two tests:

- `tests/test_openssl_provider.c` (through EVP only, the provider loaded
  with OpenSSL's `base` provider in its own library context so nothing else
  can stand in for it): every advertised algorithm through key generation,
  encapsulation/decapsulation or signing/verification, negative checks,
  `todata`/`fromdata` and PKCS#8 / SubjectPublicKeyInfo round trips; the
  NIST ACVP vectors in `tests/kat/` (ML-KEM decapsulation, ML-DSA and
  SLH-DSA signature verification with context strings) through the
  provider; and on OpenSSL 3.5+ a cross-check against OpenSSL's own
  ML-KEM, ML-DSA and SLH-DSA in both directions, exchanging public and
  private keys as DER. `--all` adds the slow LMS / XMSS parameter sets.
- `tests/cli_test.sh`: the same through the `openssl` command line
  (`genpkey`, `pkey`, `pkeyutl`, `req`, `verify`), with OpenSSL's own
  implementation as the other side on 3.5+, and both providers loaded at
  once with `-propquery`.

`.github/workflows/openssl-provider.yml` runs both on Ubuntu 24.04
(OpenSSL 3.0) and Debian trixie (OpenSSL 3.5).

## Architecture

```
OSSL_provider_init()                       pqc_provider.c
  registers OIDs (3.0 - 3.4), builds the algorithm tables from the
  algorithms libpqc provides
  +-- OSSL_OP_KEYMGMT    pqc_keymgmt_prov.c  generation, import/export, params
  +-- OSSL_OP_KEM        pqc_kem_prov.c      encapsulate / decapsulate
  +-- OSSL_OP_SIGNATURE  pqc_sig_prov.c      sign / verify, DigestSign/Verify
  +-- OSSL_OP_ENCODER    pqc_codec_prov.c    PKCS#8, SPKI (DER, PEM), text
  +-- OSSL_OP_DECODER    pqc_codec_prov.c    PKCS#8, SPKI (DER)
```

`pqc_provider.h` lists every algorithm once (`PQC_PROV_ALG_LIST`); the
per-algorithm entry points OpenSSL needs (key manager `new` / `gen_init`,
decoder `newctx`) are generated from it.

## License

Copyright (c) 2024-2026 Dyber, Inc. Apache-2.0 OR MIT.
