"""Vendor the NTRU round 3 reference implementation into src/core/kem/ntru/ref.

Run from the repository root:
    python src/core/kem/ntru/vendor_ntru.py <extracted NIST-PQ-Submission-NTRU-20201016 directory>

The source is the round 3 NIST submission package,
https://ntru.org/release/NIST-PQ-Submission-NTRU-20201016.tar.gz
(SHA-256 a71686f095e9982b8c6e124b88496d6671d1a4d7a107404f3e3733cc8090d5c7),
directory Reference_Implementation/crypto_kem. Its C files are identical to
https://github.com/jschanck/ntru at commit
6d1f44f53670b917c3bec9c93a17c43ea806df3d (2020-10-16), which is released
under CC0 1.0 (that repository's LICENSE).
"""
import os
import re
import shutil
import sys

SRC = os.path.join(sys.argv[1], 'Reference_Implementation', 'crypto_kem')
DST = 'src/core/kem/ntru/ref'

SETS = ['ntruhps2048509', 'ntruhps2048677', 'ntruhps4096821', 'ntruhrss701']

# Identical in all four parameter sets (checked below).
COMMON = ['cmov.c', 'cmov.h', 'crypto_hash_sha3256.h', 'kem.c', 'kem.h',
          'owcpa.c', 'owcpa.h', 'pack3.c', 'poly.c', 'poly.h', 'poly_lift.c',
          'poly_mod.c', 'poly_r2_inv.c', 'poly_rq_mul.c', 'poly_s3_inv.c',
          'sample.c', 'sample.h', 'sample_iid.c']
# HPS only (fixed-weight sampling).
HPS_ONLY = ['crypto_sort_int32.c', 'crypto_sort_int32.h']
# Different per parameter set: ref/<set>/.
PER_SET = ['params.h', 'api.h']
# packq.c packs mod-q polynomials and depends only on q; stored in ref/ as
# packq<q>.c (it includes "poly.h", which a subdirectory would not find).
PACKQ = {'packq2048.c': ['ntruhps2048509', 'ntruhps2048677'],
         'packq4096.c': ['ntruhps4096821'],
         'packq8192.c': ['ntruhrss701']}
# Not taken: fips202.c/.h (the library's Keccak is used instead), rng.c/.h
# (NIST's KAT DRBG; the library RNG is used), PQCgenKAT_kem.c, Makefile,
# api_bytes.h (duplicates api.h).

HEADER = ('/*\n'
          ' * Vendored from the NTRU round 3 reference implementation\n'
          ' * (NIST-PQ-Submission-NTRU-20201016, Reference_Implementation;\n'
          ' * identical to https://github.com/jschanck/ntru commit 6d1f44f53670),\n'
          ' * released under CC0 1.0. Changes for libpqc-dyber: poly_Rq_mul\n'
          ' * multiplies in uint32_t (the uint16_t operands promoted to int\n'
          ' * overflowed), kem.c returns an error if the RNG fails, two\n'
          ' * prototypes carry the same array bounds as their definitions, and\n'
          ' * SHA3-256 and the RNG come from the library (fips202.h, rng.h).\n'
          ' * See src/core/kem/ntru/README.md.\n'
          ' */\n')


def read(path):
    return open(path, encoding='utf-8').read().replace('\r\n', '\n')


def patch(name, s):
    def sub(old, new, count=1):
        nonlocal s
        assert s.count(old) == count, f'{name}: anchor {old!r} found {s.count(old)} times'
        s = s.replace(old, new)

    if name == 'poly_rq_mul.c':
        # a->coeffs[x] * b->coeffs[y] multiplies two uint16_t values promoted
        # to int, which overflows (undefined behaviour) once both exceed
        # 46341. Only the product mod 2^16 is used, so multiply unsigned.
        sub('r->coeffs[k] += a->coeffs[k+i] * b->coeffs[NTRU_N-i];',
            'r->coeffs[k] += (uint16_t)((uint32_t)a->coeffs[k+i] * b->coeffs[NTRU_N-i]);')
        sub('r->coeffs[k] += a->coeffs[k-i] * b->coeffs[i];',
            'r->coeffs[k] += (uint16_t)((uint32_t)a->coeffs[k-i] * b->coeffs[i]);')
    elif name == 'kem.c':
        # The reference ignores randombytes()' result; the library RNG can
        # fail (or a caller-installed one can), and a key or coin made from
        # an unfilled buffer must not be returned as if it were good.
        for call in ('randombytes(seed, NTRU_SAMPLE_FG_BYTES);',
                     'randombytes(sk+NTRU_OWCPA_SECRETKEYBYTES, NTRU_PRFKEYBYTES);',
                     'randombytes(rm_seed, NTRU_SAMPLE_RM_BYTES);'):
            sub('  ' + call + '\n',
                '  if (' + call[:-1] + ' != 0)\n    return -1;\n')
    elif name == 'owcpa.h':
        # Declared with seed[NTRU_SEEDBYTES] but defined (and called) with
        # seed[NTRU_SAMPLE_FG_BYTES]; GCC's -Warray-parameter rejects the
        # mismatch. Upstream made the same change after round 3.
        sub('unsigned char *sk,\n                   const unsigned char seed[NTRU_SEEDBYTES]);',
            'unsigned char *sk,\n                   const unsigned char seed[NTRU_SAMPLE_FG_BYTES]);')
    elif name == 'pack3.c':
        # Defined with msg[NTRU_OWCPA_MSGBYTES] but declared in poly.h with
        # msg[NTRU_PACK_TRINARY_BYTES], which is what they read and write
        # (-Warray-parameter). Upstream made the same change after round 3.
        sub('msg[NTRU_OWCPA_MSGBYTES]', 'msg[NTRU_PACK_TRINARY_BYTES]', 2)
    return s


def copy(src, dst):
    s = patch(os.path.basename(src), read(src))
    open(dst, 'w', encoding='utf-8', newline='\n').write(HEADER + s)


# The shared files must really be shared.
for f in COMMON:
    ref = read(os.path.join(SRC, SETS[0], f))
    for v in SETS[1:]:
        assert read(os.path.join(SRC, v, f)) == ref, f'{f} differs in {v}'
for f in HPS_ONLY:
    ref = read(os.path.join(SRC, SETS[0], f))
    for v in SETS[1:3]:
        assert read(os.path.join(SRC, v, f)) == ref, f'{f} differs in {v}'
    assert not os.path.exists(os.path.join(SRC, 'ntruhrss701', f))
for f, users in PACKQ.items():
    ref = read(os.path.join(SRC, users[0], 'packq.c'))
    for v in users[1:]:
        assert read(os.path.join(SRC, v, 'packq.c')) == ref, f'packq.c differs in {v}'
assert sorted(sum(PACKQ.values(), [])) == sorted(SETS)

os.makedirs(DST, exist_ok=True)
for e in os.listdir(DST):
    q = os.path.join(DST, e)
    shutil.rmtree(q) if os.path.isdir(q) else os.remove(q)

for f in COMMON + HPS_ONLY:
    copy(os.path.join(SRC, SETS[0], f), os.path.join(DST, f))
for f, users in PACKQ.items():
    copy(os.path.join(SRC, users[0], 'packq.c'), os.path.join(DST, f))
for v in SETS:
    os.makedirs(os.path.join(DST, v))
    for f in PER_SET:
        copy(os.path.join(SRC, v, f), os.path.join(DST, v, f))

# Parameter-set-selecting stubs: the vendored sources include these by
# plain name; NTRU_SET_ID is set by the translation unit that includes them.
for name, guard in (('params.h', 'PQC_NTRU_SELECT_PARAMS_H'),
                    ('api.h', 'PQC_NTRU_SELECT_API_H')):
    body = '\n'.join(
        f'#{"if" if i == 0 else "elif"} NTRU_SET_ID == {i + 1}\n#include "{v}/{name}"'
        for i, v in enumerate(SETS))
    open(os.path.join(DST, name), 'w', newline='\n').write(
        f'/* Selects the per-parameter-set {name} (libpqc-dyber). */\n'
        f'#ifndef {guard}\n#define {guard}\n{body}\n'
        f'#else\n#error "NTRU_SET_ID must be 1 to {len(SETS)}"\n#endif\n#endif\n')
open(os.path.join(DST, 'packq.c'), 'w', newline='\n').write(
    '/* Selects the mod-q packing for the parameter set\'s q (libpqc-dyber). */\n'
    '#include "params.h"\n' +
    '\n'.join(f'#{"if" if i == 0 else "elif"} NTRU_Q == {f[5:-2]}\n#include "{f}"'
              for i, f in enumerate(PACKQ)) +
    '\n#else\n#error "no packing for this NTRU_Q"\n#endif\n')
open(os.path.join(DST, 'rng.h'), 'w', newline='\n').write('''/* libpqc-dyber: the reference's randombytes() is the library RNG. */
#ifndef PQC_NTRU_RNG_H
#define PQC_NTRU_RNG_H

#include <stddef.h>
#include <stdint.h>
#include "pqc/rand.h"

static inline int randombytes(unsigned char *x, unsigned long long xlen) {
    return pqc_randombytes(x, (size_t)xlen) == PQC_OK ? 0 : -1;
}

#endif
''')

open(os.path.join(DST, 'fips202.h'), 'w', newline='\n').write('''/*
 * libpqc-dyber: the one hash the NTRU reference uses (SHA3-256, through
 * crypto_hash_sha3256.h), over the library's Keccak.
 */
#ifndef PQC_NTRU_FIPS202_H
#define PQC_NTRU_FIPS202_H

#include <stddef.h>
#include <stdint.h>
#include "core/common/hash/sha3.h"

static inline void sha3_256(unsigned char *output, const unsigned char *input,
                            unsigned long long inlen) {
    pqc_sha3_256(output, input, (size_t)inlen);
}

#endif
''')

# Every external symbol of the reference is already declared through
# CRYPTO_NAMESPACE; check that, then define CRYPTO_NAMESPACE per set.
declared = set()
for f in os.listdir(DST):
    if f.endswith('.h'):
        for m in re.finditer(r'^#define (\w+) CRYPTO_NAMESPACE\(\w+\)', read(os.path.join(DST, f)), re.M):
            declared.add(m.group(1))
defined = set()
for f in os.listdir(DST):
    if f.endswith('.c') and f != 'packq.c':
        s = read(os.path.join(DST, f))
        for m in re.finditer(r'^(?!static)[A-Za-z_][\w \t\*]*?\b([A-Za-z_]\w*)\s*\([^;{]*\)\s*\{', s, re.M):
            defined.add(m.group(1))
missing = defined - declared
assert not missing, f'external symbols outside CRYPTO_NAMESPACE: {sorted(missing)}'

open(os.path.join(DST, 'namespace.h'), 'w', newline='\n').write('''/*
 * libpqc-dyber: per-parameter-set prefixes for the vendored NTRU symbols.
 * The reference declares every external symbol through CRYPTO_NAMESPACE
 * (vendor_ntru.py checks this); NTRU_SET is the set's name, e.g.
 * ntruhps2048509, so poly_Rq_mul becomes pqc_ntruhps2048509_poly_Rq_mul.
 */
#ifndef PQC_NTRU_NAMESPACE_H
#define PQC_NTRU_NAMESPACE_H
#define NTRU_NS_(set, x) pqc_##set##_##x
#define NTRU_NS2_(set, x) NTRU_NS_(set, x)
#define CRYPTO_NAMESPACE(x) NTRU_NS2_(NTRU_SET, x)
#endif
''')
print('namespaced:', sorted(defined))
