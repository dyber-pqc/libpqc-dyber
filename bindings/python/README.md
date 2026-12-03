# pqc-dyber

Python bindings for [libpqc-dyber](https://github.com/dyber-pqc/libpqc-dyber),
a C11 post-quantum cryptography library: ML-KEM (FIPS 203), ML-DSA
(FIPS 204), SLH-DSA (FIPS 205), HQC, BIKE, FrodoKEM, LMS (RFC 8554), XMSS
(RFC 8391) and hybrid schemes with X25519, Ed25519 and P-256.

```
pip install pqc-dyber
```

The wheels include the compiled library, so nothing else needs to be
installed. The package version matches the library version it bundles.

```python
from pqc_dyber import KEM, Signature

kem = KEM("ML-KEM-768")
pk, sk = kem.keygen()
ct, ss = kem.encaps(pk)
assert kem.decaps(ct, sk) == ss

sig = Signature("ML-DSA-65")
pk, sk = sig.keygen()
signature = sig.sign(b"hello", sk)
assert sig.verify(b"hello", signature, pk)
```

To use a different build of the library, set `PQC_LIB_PATH` to the shared
library file, or `PQC_LIB_DIR` to its directory.

See the project's
[SECURITY.md](https://github.com/dyber-pqc/libpqc-dyber/blob/main/SECURITY.md)
for what is verified and how to report a vulnerability.

Licensed under Apache-2.0 OR MIT.
