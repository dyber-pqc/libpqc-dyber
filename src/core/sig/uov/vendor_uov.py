"""Vendor the UOV round-2 reference implementation into src/core/sig/uov/ref.

Source: https://github.com/pqov/pqov, tag round2
(commit 49dc53c09717763759911c47c7e4c8000fda1cc5), the portable reference
build (src/, src/ref/, utils/; no AVX2, NEON or GFNI code), "classic"
variant. Run from the repository root:

    python src/core/sig/uov/vendor_uov.py <extracted pqov-49dc53c... directory>
"""
import os
import re
import shutil
import sys

SRC = sys.argv[1]
DST = 'src/core/sig/uov/ref'

FILES = {
    'src': ['api.h', 'blas.h', 'blas_comm.h', 'blas_matrix.c', 'blas_matrix.h',
            'config.h', 'gf16.h', 'ov.c', 'ov.h', 'ov_blas.h', 'ov_keypair.c',
            'ov_keypair.h', 'ov_keypair_computation.c',
            'ov_keypair_computation.h', 'ov_publicmap.c',
            'parallel_matrix_op.c', 'parallel_matrix_op.h', 'params.h',
            'sign.c'],
    'src/ref': ['blas_matrix_ref.c', 'blas_matrix_ref.h', 'blas_u32.h'],
    'utils': ['aes128_4r_ffs.c', 'aes128_4r_ffs.h', 'utils_malloc.h',
              'utils_prng.c', 'utils_prng.h'],
}

HEADER = ('/*\n'
          ' * Vendored from the UOV reference implementation, NIST round 2\n'
          ' * (https://github.com/pqov/pqov, tag round2, commit 49dc53c09717),\n'
          ' * which is dedicated to the public domain (CC0) or, at your option,\n'
          ' * licensed under Apache-2.0. Changes for libpqc-dyber: SHAKE256 and\n'
          ' * the RNG come from the library (utils_hash.h, utils_randombytes.h),\n'
          ' * randombytes() reports failure and key generation and signing\n'
          ' * return it, the AES-128 functions are prefixed per parameter set\n'
          ' * (namespace.h), and the reference\'s Valgrind markers for the\n'
          ' * vinegar retry and pk_seed are PQC_CT_DECLASSIFY (ctgrind), and\n'
          ' * gf16.h passes the bits it multiplies by through a value barrier\n'
          ' * so that clang keeps them branch-free. See ../README.md.\n'
          ' */\n')


def replace_once(s, old, new, what):
    assert s.count(old) == 1, what
    return s.replace(old, new)


def patch(name, s):
    if name == 'config.h':
        # The hash and RNG adapters below replace the OpenSSL ones, so do not
        # select OpenSSL by default.
        s = replace_once(s, '// default:\n#define _UTILS_OPENSSL_\n',
                         '// default: libpqc-dyber (utils_hash.h, utils_randombytes.h)\n',
                         'config.h: _UTILS_OPENSSL_ default')
    if name == 'sign.c':
        s = replace_once(s, '    randombytes( sk_seed, LEN_SKSEED );\n',
                         '    if (randombytes( sk_seed, LEN_SKSEED )) {  // libpqc-dyber: RNG failure\n'
                         '        return -2;\n'
                         '    }\n',
                         'sign.c: keypair randombytes')
    if name == 'ov.c':
        s = replace_once(s, '    randombytes( salt, _SALT_BYTE );\n',
                         '    if (randombytes( salt, _SALT_BYTE )) {  // libpqc-dyber: RNG failure\n'
                         '        return -2;\n'
                         '    }\n',
                         'ov.c: salt randombytes')
    # Constant-time check (tests/ct). The reference marks two values public
    # for Valgrind when built with _VALGRIND_ (liboqs's constant-time
    # test): whether the vinegar's linear system was solvable, which is
    # rejection sampling (a failed vinegar is discarded and the signer
    # tries the next counter), and pk_seed, which is part of the public
    # key. Those two become PQC_CT_DECLASSIFY, which is active in a
    # PQC_CT_TESTING build. Its other _VALGRIND_ blocks stay off: the ones
    # in sign.c and ov.c mark the key seed, sk, salt and vinegar secret,
    # which tests/ct already does through the RNG, and the ones in
    # blas_u32.h mark a partly initialised word defined, which would also
    # mark the secret bytes in it public.
    if name == 'ov.c':
        old = ('        #if defined(_VALGRIND_)\n'
               '        VALGRIND_MAKE_MEM_DEFINED(&l1_succ, sizeof(unsigned) );  // this is reject sampling\n'
               '        #endif\n')
        assert s.count(old) == 2, 'ov.c: l1_succ'
        s = s.replace(old, '        PQC_CT_DECLASSIFY(&l1_succ, sizeof(unsigned) );  // this is reject sampling (libpqc-dyber: was _VALGRIND_ only)\n')
        s = replace_once(s, '#include "utils_malloc.h"\n',
                         '#include "utils_malloc.h"\n#include "core/common/ct_check.h"  // libpqc-dyber\n',
                         'ov.c: ct_check include')
    if name == 'gf16.h':
        # gf16v_mul_u32() and gf256v_mul_u32() multiply by single bits of
        # the scalar b. clang -O2 turns those multiplications into
        # branches on b (found by ctgrind in key generation, where b comes
        # from the secret O). A value barrier on each bit keeps them
        # arithmetic; the result is unchanged.
        s = replace_once(s, '#include <stdint.h>\n',
                         '#include <stdint.h>\n#include "core/common/ct_barrier.h"  // libpqc-dyber\n',
                         'gf16.h: ct_barrier include')
        s, n0 = re.subn(r'\* \(b32 & 1\)', '* pqc_ct_barrier_u32(b32 & 1)', s)
        s, n1 = re.subn(r'\* \(\(b32 >> (\d)\) & 1\)', r'* pqc_ct_barrier_u32((b32 >> \1) & 1)', s)
        assert (n0, n1) == (2, 10), ('gf16.h: bit multiplies', n0, n1)
    if name == 'ov_keypair.c':
        old = ('    #if defined(_VALGRIND_)\n'
               '    // mark pk_seed as public\n'
               '    VALGRIND_MAKE_MEM_DEFINED(pk_seed, LEN_PKSEED );\n'
               '    #endif\n')
        assert s.count(old) == 3, 'ov_keypair.c: pk_seed'
        s = s.replace(old, '    // mark pk_seed as public (libpqc-dyber: was _VALGRIND_ only)\n'
                           '    PQC_CT_DECLASSIFY(pk_seed, LEN_PKSEED );\n')
        s = replace_once(s, '#include "utils_malloc.h"\n',
                         '#include "utils_malloc.h"\n#include "core/common/ct_check.h"  // libpqc-dyber\n',
                         'ov_keypair.c: ct_check include')
    return s


if os.path.isdir(DST):
    shutil.rmtree(DST)
os.makedirs(DST)

for d, names in FILES.items():
    for name in names:
        s = open(os.path.join(SRC, d, name), encoding='utf-8').read().replace('\r\n', '\n')
        s = patch(name, s)
        open(os.path.join(DST, name), 'w', encoding='utf-8', newline='\n').write(HEADER + s)

open(os.path.join(DST, 'utils_hash.h'), 'w', newline='\n').write('''/*
 * libpqc-dyber: the reference's hash adapter (utils/utils_hash.h) over the
 * library's incremental SHAKE256, which is what the reference selects by
 * default (it does not define _HASH_SHAKE128_).
 */
#ifndef _UTILS_HASH2_H_
#define _UTILS_HASH2_H_

#include <stddef.h>
#include <string.h>
#include "config.h"
#include "params.h"
#include "pqc/common.h"
#include "core/common/hash/sha3.h"

typedef pqc_shake256_ctx hash_ctx;

static inline int hash_init(hash_ctx *ctx) {
    pqc_shake256_init(ctx);
    return 0;
}

static inline int hash_update(hash_ctx *ctx, const unsigned char *mesg, size_t mlen) {
    if (mlen) {
        pqc_shake256_absorb(ctx, mesg, mlen);
    }
    return 0;
}

static inline int hash_ctx_copy(hash_ctx *nctx, const hash_ctx *octx) {
    memcpy(nctx, octx, sizeof *nctx);
    return 0;
}

/* Squeezes dlen bytes and wipes the context (the reference frees it). */
static inline int hash_final_digest(unsigned char *digest, size_t dlen, hash_ctx *ctx) {
    pqc_shake256_finalize(ctx);
    if (dlen) {
        pqc_shake256_squeeze(ctx, digest, dlen);
    }
    pqc_memzero(ctx, sizeof *ctx);
    return 0;
}

#endif
''')

open(os.path.join(DST, 'utils_randombytes.h'), 'w', newline='\n').write('''/*
 * libpqc-dyber: the reference's randombytes() is the library RNG. Unlike
 * the reference it returns nonzero on failure, which key generation and
 * signing pass on (see sign.c and ov.c).
 */
#ifndef _UTILS_RANDOMBYTES_H_
#define _UTILS_RANDOMBYTES_H_

#include <stddef.h>
#include "config.h"
#include "params.h"
#include "pqc/rand.h"

static inline int randombytes(unsigned char *x, unsigned long long xlen) {
    return pqc_randombytes(x, (size_t)xlen) == PQC_OK ? 0 : -1;
}

#endif
''')

# Every other external symbol is already prefixed per parameter set by the
# reference (PQOV_NAMESPACE in params.h); the fixsliced AES is not.
names = set()
s = open(os.path.join(DST, 'aes128_4r_ffs.c'), encoding='utf-8').read()
for m in re.finditer(r'^void\s+(\w+)\s*\(', s, re.M):
    names.add(m.group(1))
assert names == {'aes128_keyschedule_ffs_lut', 'aes128_encrypt_ffs',
                 'aes128_4r_keyschedule_ffs_lut', 'aes128_4r_encrypt_ffs'}, names
with open(os.path.join(DST, 'namespace.h'), 'w', newline='\n') as fh:
    fh.write('/*\n * libpqc-dyber: per-parameter-set prefixes for the vendored symbols\n'
             ' * that the reference does not put through PQOV_NAMESPACE().\n */\n')
    fh.write('#ifndef PQC_UOV_NAMESPACE_H\n#define PQC_UOV_NAMESPACE_H\n')
    fh.write('#include "params.h"\n')
    for n in sorted(names):
        fh.write(f'#define {n} PQOV_NAMESPACE({n})\n')
    fh.write('#endif\n')
print(sorted(names))
