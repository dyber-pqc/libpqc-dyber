"""Vendor the Classic McEliece round-4 reference implementation into
src/core/kem/mceliece/ref.

Source: https://classic.mceliece.org/nist/mceliece-20221023.tar.gz
(the round-4 NIST submission package, 2022-10-23; SHA-256
0428f1c9aeb3472ab580f21693d7fa26ccc92f29beee40a78cc88dab79dfb7a3).
All of the official software is in the public domain.

Run from the repository root:
    python src/core/kem/mceliece/vendor_mceliece.py <extracted mceliece-20221023 directory>
"""
import os
import re
import shutil
import sys

SRC = os.path.join(sys.argv[1], 'Reference_Implementation', 'kem')
DST = 'src/core/kem/mceliece/ref'

SETS = ['mceliece348864', 'mceliece460896', 'mceliece6688128',
        'mceliece6960119', 'mceliece8192128']

# Copied from each parameter set's directory (and its subroutines/).
FILES = ['api.h', 'benes.c', 'benes.h', 'bm.c', 'bm.h', 'controlbits.c',
         'controlbits.h', 'decrypt.c', 'decrypt.h', 'encrypt.c', 'encrypt.h',
         'gf.c', 'gf.h', 'int32_sort.h', 'operations.c', 'operations.h',
         'params.h', 'pk_gen.c', 'pk_gen.h', 'root.c', 'root.h', 'sk_gen.c',
         'sk_gen.h', 'synd.c', 'synd.h', 'transpose.c', 'transpose.h',
         'uint64_sort.h', 'util.c', 'util.h']
SUBROUTINES = ['crypto_int16.h', 'crypto_int32.h', 'crypto_uint16.h',
               'crypto_uint32.h', 'crypto_uint64.h']
# Not copied: crypto_hash.h, randombytes.h, crypto_kem.h,
# crypto_kem_<set>.h and subroutines/crypto_declassify.h are replaced by
# the adapters below; nist/ (the KAT generator and NIST's DRBG), Makefile,
# build, run, KATNUM and namespacing are build scaffolding.

HEADER = ('/*\n'
          ' * Vendored from the Classic McEliece round-4 reference implementation\n'
          ' * (https://classic.mceliece.org, mceliece-20221023.tar.gz,\n'
          ' * Reference_Implementation/kem/{set}), which is in the public domain.\n'
          ' * Changes for libpqc-dyber: key generation keeps its large buffers\n'
          ' * (up to 1.7 MB) on the heap instead of the stack and without VLAs,\n'
          ' * an RNG failure is returned instead of ignored, controlbits.c and\n'
          ' * int32_sort.h shift and subtract in uint32_t where int32_t would\n'
          ' * overflow, gf.c, pk_gen.c and controlbits.c pass masks and bits\n'
          ' * through a value barrier so that clang keeps them branch-free, and\n'
          ' * SHAKE256, the RNG and crypto_declassify come from the library.\n'
          ' * See ../../README.md.\n'
          ' */\n')


def sub1(s, old, new, what):
    """Replace exactly one occurrence of old."""
    n = s.count(old)
    assert n == 1, f'{what}: expected 1 match, found {n}'
    return s.replace(old, new)


BARRIER = '#include "core/common/ct_barrier.h" /* libpqc-dyber */\n'


def ct_barriers(name, s):
    """Value barriers (core/common/ct_barrier.h) where clang -O2 turned
    the reference's masked arithmetic into secret-dependent branches, found
    by ctgrind (tests/ct) in key generation. The arithmetic is unchanged."""
    if name == 'gf.c':
        # t0 * (bit of t1): clang branches on the bit.
        s = sub1(s, '#include "gf.h"\n', '#include "gf.h"\n' + BARRIER, 'gf.c include')
        s = sub1(s, '\ttmp = t0 * (t1 & 1);\n',
                 '\ttmp = t0 * pqc_ct_barrier_u32(t1 & 1); /* libpqc-dyber: barrier */\n',
                 'gf_mul bit 0')
        s = sub1(s, '\t\ttmp ^= (t0 * (t1 & (1 << i)));\n',
                 '\t\ttmp ^= (t0 * pqc_ct_barrier_u32(t1 & (1 << i))); /* libpqc-dyber: barrier */\n',
                 'gf_mul bit i')
    elif name == 'pk_gen.c':
        # The row-reduction masks: clang branches around the row update.
        s = sub1(s, '#include "crypto_declassify.h"\n',
                 '#include "crypto_declassify.h"\n' + BARRIER, 'pk_gen.c include')
        s, n = re.subn(r'^(\t+)mask = -mask;\n',
                       r'\1mask = -mask;\n'
                       r'\1mask = (unsigned char) pqc_ct_barrier_u32(mask); /* libpqc-dyber: barrier */\n',
                       s, flags=re.M)
        assert n == 2, f'pk_gen masks: {n}'
    elif name == 'controlbits.c':
        # layer(): clang branches on the control bit instead of masking.
        s = sub1(s, '#include "crypto_declassify.h"\n',
                 '#include "crypto_declassify.h"\n' + BARRIER, 'controlbits.c include')
        s = sub1(s, '      m = -m;\n      d &= m;\n',
                 '      m = -m;\n'
                 '      m = (int16_t) pqc_ct_barrier_u32((uint32_t) m); /* libpqc-dyber: barrier */\n'
                 '      d &= m;\n', 'layer mask')
    return s


def patch(name, s):
    return ct_barriers(name, patch_base(name, s))


def patch_base(name, s):
    if name == 'operations.c':
        # Key generation: r, perm and pi, and the buffers pk_gen and
        # controlbitsfrompermutation use, total 0.3 MB to 1.9 MB depending
        # on the set (pk_gen's matrix alone is up to 1.7 MB). Windows gives
        # a thread 1 MB of stack, so they live in one heap block.
        s = sub1(s, '#include <stdint.h>\n#include <string.h>\n',
                 '#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n\n'
                 '#include "pqc/common.h"\n', 'operations.c includes')
        head, sep, body = s.partition('int crypto_kem_keypair\n')
        assert sep, 'operations.c: keypair anchor'
        body = sub1(body, '\tunsigned char r[ SYS_N/8 + (1 << GFBITS)*sizeof(uint32_t) + SYS_T*2 + 32 ];\n',
                    '\tstruct keygen_ws *ws;\n', 'keypair r')
        body = sub1(body, '\tuint32_t perm[ 1 << GFBITS ]; // random permutation as 32-bit integers\n',
                    '', 'keypair perm')
        body = sub1(body, '\tint16_t pi[ 1 << GFBITS ]; // random permutation\n',
                    '', 'keypair pi')
        body = re.sub(r'\br\b', 'ws->r', body)
        body = re.sub(r'\bperm\b', 'ws->perm', body)
        body = re.sub(r'\bpi\b', 'ws->pi', body)
        body = sub1(body, '\trandombytes(seed+1, 32);\n',
                    '\tws = malloc(sizeof *ws);\n'
                    '\tif (ws == NULL)\n'
                    '\t\treturn -3;\n\n'
                    '\tif (randombytes(seed+1, 32) != 0)\n'
                    '\t{\n'
                    '\t\tfree(ws);\n'
                    '\t\treturn -2;\n'
                    '\t}\n', 'keypair randombytes')
        body = sub1(body, 'pk_gen(pk, skp - IRR_BYTES, ws->perm, ws->pi)',
                    'pk_gen(pk, skp - IRR_BYTES, ws->perm, ws->pi, ws->buf, ws->mat)',
                    'keypair pk_gen')
        body = sub1(body, 'controlbitsfrompermutation(skp, ws->pi, GFBITS, 1 << GFBITS);',
                    'controlbitsfrompermutation(skp, ws->pi, GFBITS, 1 << GFBITS, ws->temp, ws->pi_test);',
                    'keypair controlbits')
        body = sub1(body, '\t\tbreak;\n\t}\n\n\treturn 0;\n}',
                    '\t\tbreak;\n\t}\n\n'
                    '\tpqc_memzero(ws, sizeof *ws);\n'
                    '\tfree(ws);\n\n'
                    '\treturn 0;\n}', 'keypair end')
        ws = ('/* libpqc-dyber: key generation\'s large buffers, kept off the stack. */\n'
              'struct keygen_ws\n'
              '{\n'
              '\tunsigned char r[ SYS_N/8 + (1 << GFBITS)*sizeof(uint32_t) + SYS_T*2 + 32 ];\n'
              '\tuint32_t perm[ 1 << GFBITS ]; // random permutation as 32-bit integers\n'
              '\tint16_t pi[ 1 << GFBITS ]; // random permutation\n'
              '\tuint64_t buf[ 1 << GFBITS ]; // for pk_gen\n'
              '\tunsigned char mat[ PK_NROWS * (SYS_N/8) ]; // for pk_gen\n'
              '\tint32_t temp[ 2 * (1 << GFBITS) ]; // for controlbitsfrompermutation\n'
              '\tint16_t pi_test[ 1 << GFBITS ]; // for controlbitsfrompermutation\n'
              '};\n\n')
        s = head + ws + sep + body
        # Encapsulation: an RNG failure in gen_e is reported (-2).
        s = sub1(s, '\tencrypt(c, pk, e);\n',
                 '\tif (encrypt(c, pk, e) != 0)\n\t\treturn -2;\n', 'enc encrypt')

    elif name == 'encrypt.c':
        s = sub1(s, 'static void gen_e(unsigned char *e)',
                 'static int gen_e(unsigned char *e)', 'gen_e signature')
        s, n = re.subn(r'\t\trandombytes\(([^;]*)\);\n',
                       '\t\tif (randombytes(\\1) != 0)\n\t\t\treturn -1;\n', s)
        assert n == 1, 'gen_e randombytes'
        s = sub1(s, '}\n\n/* input: public key pk, error vector e */',
                 '\n\treturn 0;\n}\n\n/* input: public key pk, error vector e */',
                 'gen_e end')
        s = sub1(s, 'void encrypt(unsigned char *s, const unsigned char *pk, unsigned char *e)\n{\n\tgen_e(e);\n',
                 'int encrypt(unsigned char *s, const unsigned char *pk, unsigned char *e)\n{\n'
                 '\tif (gen_e(e) != 0)\n\t\treturn -1;\n', 'encrypt head')
        s = sub1(s, '\tsyndrome(s, pk, e);\n}', '\tsyndrome(s, pk, e);\n\n\treturn 0;\n}',
                 'encrypt end')

    elif name == 'encrypt.h':
        s = sub1(s, 'void encrypt(unsigned char *, const unsigned char *, unsigned char *);',
                 'int encrypt(unsigned char *, const unsigned char *, unsigned char *);',
                 'encrypt.h')

    elif name == 'pk_gen.c':
        s = sub1(s, 'int pk_gen(unsigned char * pk, unsigned char * sk, uint32_t * perm, int16_t * pi)\n',
                 'int pk_gen(unsigned char * pk, unsigned char * sk, uint32_t * perm, int16_t * pi, '
                 'uint64_t * buf, unsigned char * mat_mem)\n', 'pk_gen signature')
        s = sub1(s, '\tuint64_t buf[ 1 << GFBITS ];\n', '', 'pk_gen buf')
        s = sub1(s, '\tunsigned char mat[ PK_NROWS ][ SYS_N/8 ];\n',
                 '\tunsigned char (*mat)[ SYS_N/8 ] = (unsigned char (*)[ SYS_N/8 ]) mat_mem;\n',
                 'pk_gen mat')

    elif name == 'pk_gen.h':
        s = sub1(s, 'int pk_gen(unsigned char *, unsigned char *, uint32_t *, int16_t *);',
                 'int pk_gen(unsigned char *, unsigned char *, uint32_t *, int16_t *, uint64_t *, unsigned char *);',
                 'pk_gen.h')

    elif name == 'controlbits.c':
        # The VLAs (64 KB and 16 KB for n = 8192) come from the caller.
        s = sub1(s, 'void controlbitsfrompermutation(unsigned char *out,const int16 *pi,long long w,long long n)\n'
                    '{\n  int32 temp[2*n];\n  int16 pi_test[n], diff;\n',
                 'void controlbitsfrompermutation(unsigned char *out,const int16 *pi,long long w,long long n,'
                 'int32 *temp,int16 *pi_test)\n{\n  int16 diff;\n', 'controlbits VLAs')
        # cbrecursion packs (id << 16) + value and shifts it left by 16 or
        # 20 to drop the id, which overflows int32 (undefined behaviour;
        # UBSan reports it). Shift in uint32_t instead: the same bits on
        # every two's-complement target.
        s, n = re.subn(r'\(([AB]\[x(?:\+1)?\])<<(16|20)\)',
                       r'((int32) ((uint32_t) \1<<\2))', s)
        assert n == 8, f'controlbits shifts: {n}'

    elif name == 'controlbits.h':
        s = sub1(s, 'extern void controlbitsfrompermutation(unsigned char *,const int16_t *,long long,long long);',
                 'extern void controlbitsfrompermutation(unsigned char *,const int16_t *,long long,long long,'
                 'int32_t *,int16_t *);', 'controlbits.h')

    elif name == 'int32_sort.h':
        # b - a can overflow int32 (cbrecursion sorts values whose top bit
        # is set), which is undefined behaviour; UBSan reports it. Subtract
        # in uint32 instead: the same bits on every two's-complement target.
        s = sub1(s, '  int32_t c = b - a; \\\n',
                 '  int32_t c = (int32_t) ((uint32_t) b - (uint32_t) a); \\\n',
                 'int32_MINMAX')
    return s


os.makedirs(DST, exist_ok=True)
for e in os.listdir(DST):
    q = os.path.join(DST, e)
    shutil.rmtree(q) if os.path.isdir(q) else os.remove(q)

ADAPTERS = {
    'randombytes.h': '''/* libpqc-dyber: the reference's randombytes() is the library RNG. */
#ifndef MCELIECE_RANDOMBYTES_H
#define MCELIECE_RANDOMBYTES_H

#include <stddef.h>
#include "pqc/rand.h"

/* 0 on success, -1 if the RNG failed. */
static inline int randombytes(unsigned char *out, size_t outlen)
{
\treturn pqc_randombytes(out, outlen) == PQC_OK ? 0 : -1;
}

#endif
''',
    'crypto_hash.h': '''/* libpqc-dyber: SHAKE256 from the library's Keccak. */
#ifndef MCELIECE_CRYPTO_HASH_H
#define MCELIECE_CRYPTO_HASH_H

#include "core/common/hash/sha3.h"

#define crypto_hash_32b(out,in,inlen) \\
  pqc_shake256(out,32,in,inlen)

#define shake(out,outlen,in,inlen) \\
  pqc_shake256(out,outlen,in,inlen)

#endif
''',
    'crypto_declassify.h': '''/*
 * libpqc-dyber: crypto_declassify() is the library's ctgrind annotation
 * (core/common/ct_check.h); it compiles to nothing outside a
 * PQC_CT_TESTING build. The reference declassifies only the outcome of
 * its rejection-sampling and retry tests.
 */
#ifndef crypto_declassify_h
#define crypto_declassify_h

#include "core/common/ct_check.h"

#define crypto_declassify(x,n) PQC_CT_DECLASSIFY((x),(n))

#endif
''',
    'crypto_kem.h': '''/* libpqc-dyber: the KEM entry points, prefixed by parameter set (../namespace.h). */
#ifndef crypto_kem_H
#define crypto_kem_H

#define crypto_kem_keypair CRYPTO_NAMESPACE(crypto_kem_keypair)
#define crypto_kem_enc CRYPTO_NAMESPACE(crypto_kem_enc)
#define crypto_kem_dec CRYPTO_NAMESPACE(crypto_kem_dec)

#endif
''',
}


def write(path, text):
    open(path, 'w', encoding='utf-8', newline='\n').write(text)


for p in SETS:
    d = os.path.join(DST, p)
    os.makedirs(d)
    for f in FILES + SUBROUTINES:
        src = os.path.join(SRC, p, 'subroutines' if f in SUBROUTINES else '', f)
        s = open(src, encoding='utf-8').read().replace('\r\n', '\n')
        write(os.path.join(d, f), HEADER.format(set=p) + patch(f, s))
    for f, text in ADAPTERS.items():
        write(os.path.join(d, f), text)

# CRYPTO_NAMESPACE is the reference's own hook: every external symbol is
# declared through it. MCELIECE_PARAM is set by the file that compiles one
# parameter set (mceliece348864.c, ...).
write(os.path.join(DST, 'namespace.h'), '''/* libpqc-dyber: per-parameter-set prefixes for the vendored Classic McEliece symbols. */
#ifndef PQC_MCELIECE_NAMESPACE_H
#define PQC_MCELIECE_NAMESPACE_H
#ifndef MCELIECE_PARAM
#error "MCELIECE_PARAM must name the parameter set, e.g. 348864"
#endif
#define MCELIECE_NS_(p, x) pqc_mceliece##p##_##x
#define MCELIECE_NS2_(p, x) MCELIECE_NS_(p, x)
#define CRYPTO_NAMESPACE(x) MCELIECE_NS2_(MCELIECE_PARAM, x)
#endif
''')
print('vendored', ', '.join(SETS))
