# @dyber/pqc-types

TypeScript declarations for [`@dyber/pqc`](../javascript), the Node.js
binding of libpqc-dyber. `@dyber/pqc` is plain JavaScript; this package
declares the `@dyber/pqc` module in `index.d.ts`.

```sh
npm install @dyber/pqc
npm install --save-dev @dyber/pqc-types
```

Load the declarations once, in `tsconfig.json`:

```json
{ "compilerOptions": { "types": ["node", "@dyber/pqc-types"] } }
```

or with `/// <reference types="@dyber/pqc-types" />` in a source file. Then:

```ts
import { KEM, Signature, PQCError } from '@dyber/pqc';

const kem = new KEM('ML-KEM-768');
const { publicKey, secretKey } = kem.keygen();
```

## Tests

`npm test` type-checks `test/pqc.test.ts` against `index.d.ts` with strict
`tsc`, including calls the declarations must reject, then runs it against
an installed `@dyber/pqc`. It also checks that the declared constants and
exports match the runtime. Install `@dyber/pqc` first, e.g. from a tarball
made by `npm pack` in `bindings/javascript`:

```sh
npm install --no-save ../javascript/dyber-pqc-0.3.2.tgz
npm test
```
