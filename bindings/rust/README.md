# pqc-dyber

Rust bindings for [libpqc-dyber](https://github.com/dyber-pqc/libpqc-dyber),
a C11 post-quantum cryptography library: ML-KEM (FIPS 203), ML-DSA
(FIPS 204), SLH-DSA (FIPS 205), HQC, BIKE, FrodoKEM, LMS (RFC 8554), XMSS
(RFC 8391) and hybrid schemes with X25519, Ed25519 and P-256.

```toml
[dependencies]
pqc-dyber = "0.3"
```

The crate carries the library's C sources and builds them with CMake, so a
C compiler and CMake 3.16 or later are needed at build time. The crate
version matches the library version it builds. To link a system-wide
libpqc instead, set `LIBPQC_USE_SYSTEM=1`; it must be the same version,
found through pkg-config.

```rust
use pqc_dyber::{Kem, Sig, init, cleanup};

init().expect("library init");

let kem = Kem::new("ML-KEM-768").expect("kem");
let (pk, sk) = kem.keygen().expect("keygen");
let (ct, ss1) = kem.encaps(&pk).expect("encaps");
let ss2 = kem.decaps(&ct, &sk).expect("decaps");
assert_eq!(ss1, ss2);

let sig = Sig::new("ML-DSA-65").expect("sig");
let (pk, sk) = sig.keygen().expect("keygen");
let signature = sig.sign(b"hello", &sk).expect("sign");
sig.verify(b"hello", &signature, &pk).expect("verify");

cleanup();
```

See the project's
[SECURITY.md](https://github.com/dyber-pqc/libpqc-dyber/blob/main/SECURITY.md)
for what is verified and how to report a vulnerability.

Licensed under Apache-2.0 OR MIT.
