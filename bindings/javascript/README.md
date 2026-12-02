# @dyber/pqc

Node.js (Node-API) bindings for [libpqc-dyber](https://github.com/dyber-pqc/libpqc-dyber).

The package carries the libpqc C sources and compiles them, with the addon,
when it is installed. Installing therefore needs:

- Node.js 20.17 or later;
- CMake 3.16 or later on `PATH`;
- a C compiler: GCC or Clang on Linux and macOS, Visual Studio (MSVC) on Windows.

No system-wide libpqc is used.

```js
const { KEM, Signature, kemAlgorithms } = require('@dyber/pqc');

const kem = new KEM('ML-KEM-768');
const { publicKey, secretKey } = kem.keygen();
const { ciphertext, sharedSecret } = kem.encaps(publicKey);
kem.decaps(ciphertext, secretKey).equals(sharedSecret); // true

const sig = new Signature('ML-DSA-65');
const keys = sig.keygen();
const s = sig.sign(Buffer.from('message'), keys.secretKey);
sig.verify(Buffer.from('message'), s, keys.publicKey); // true
```

Byte arguments are `Buffer`s or `Uint8Array`s, and their lengths are
checked against the algorithm's sizes. Failures throw `PQCError`, whose
`code` is the libpqc status name (for example `PQC_ERROR_NOT_SUPPORTED`
for an unknown algorithm) and whose `status` is its value.

LMS and XMSS are stateful: sign with `signStateful(message, secretKey)`,
which updates `secretKey` in place. Store the updated key before you use
the signature; signing twice from the same key state breaks the scheme.

TypeScript declarations are in the companion package `@dyber/pqc-types`
(`bindings/typescript`).

## Developing

From a git checkout, `npm install` in this directory builds the addon from
the repository's sources (two directories up) and `npm test` runs the tests.
`npm pack` first copies the C library into `libpqc/`
(`scripts/vendor-libpqc.js`), so that the tarball builds on its own.
