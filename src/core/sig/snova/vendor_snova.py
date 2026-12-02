"""Vendor the SNOVA Round 2 reference implementation into src/core/sig/snova/ref.

Source: SNOVA_Round2.zip, the SNOVA team's NIST round 2 submission package,
from https://github.com/PQCLAB-SNOVA/NIST_Submissions (commit 396499ce7741;
SHA-256 9f6bb1b0d4ec869f02d13ad5d1c5274ad3c7d07121fe30e202ab58b9fe361368).
Its Reference_Implementation/src is identical (up to line endings) to src/ in
https://github.com/PQCLAB-SNOVA/SNOVA at commit 13182903755a ("NIST Round2
version"). MIT licence (Reference_Implementation/LICENSE); the portable AES
in src/aes/aes_c.c is liboqs's adaptation of BearSSL's aes_ct64 (MIT).

Run from the repository root:
    python src/core/sig/snova/vendor_snova.py <extracted SNOVA_Round2 directory>
"""
import os
import re
import shutil
import sys

SRC = os.path.join(sys.argv[1], 'Reference_Implementation', 'src')
LICENSE = os.path.join(sys.argv[1], 'Reference_Implementation', 'LICENSE')
DST = 'src/core/sig/snova/ref'

FILES = ['snova.c', 'snova.h', 'snova_kernel.h', 'params.h', 'deriv_params.h',
         'gf16.h', 'gf16_init.h', 'gf16_matrix.h', 'gf16_matrix_inline.h',
         'ct_functions.c', 'ct_functions.h']

HEADER = ('/*\n'
          ' * Vendored from the SNOVA Round 2 reference implementation\n'
          ' * (NIST round 2 package SNOVA_Round2.zip, Reference_Implementation/src;\n'
          ' * identical to https://github.com/PQCLAB-SNOVA/SNOVA commit\n'
          ' * 13182903755a), MIT licence, see LICENSE. Changes for libpqc-dyber:\n'
          ' * the GNU __attribute__((aligned(32))) qualifiers are removed (not\n'
          ' * portable, and the reference code does not rely on them), a\n'
          ' * final newline is added where one was missing,\n'
          ' * snova_set_zero() wipes through pqc_memzero() so the compiler cannot\n'
          ' * drop it, and SHAKE256 and AES-128-CTR come from shims (shake/,\n'
          ' * aes/). See ../README.md.\n'
          ' */\n')

AES_HEADER = ('/*\n'
              ' * Vendored from the SNOVA Round 2 reference implementation\n'
              ' * (Reference_Implementation/src/aes/aes_c.c: liboqs\'s adaptation of\n'
              ' * BearSSL\'s constant-time aes_ct64 by Thomas Pornin, MIT licence, see\n'
              ' * LICENSE). Changes for libpqc-dyber: only the bitsliced AES core and\n'
              ' * aes_ctr() are kept; liboqs\'s heap-allocated key-schedule API, which\n'
              ' * exits the process when malloc fails, and the ECB and incremental\n'
              ' * CTR helpers are removed. snova_aes.h builds AES_128_CTR() on what is\n'
              ' * left. See ../../README.md.\n'
              ' */\n')

if os.path.isdir(DST):
    shutil.rmtree(DST)
os.makedirs(os.path.join(DST, 'shake'))
os.makedirs(os.path.join(DST, 'aes'))


def read(path):
    return open(path, encoding='utf-8').read().replace('\r\n', '\n')


def write(path, text):
    open(path, 'w', encoding='utf-8', newline='\n').write(text)


def sub_once(s, old, new, what):
    assert s.count(old) == 1, what
    return s.replace(old, new)


for f in FILES:
    s = read(os.path.join(SRC, f))
    s = s.replace(' __attribute__((aligned(32)))', '')
    assert '__attribute__' not in s, f
    if not s.endswith('\n'):
        s += '\n'   # snova.c lacks one; clang -Wpedantic flags it
    if f == 'gf16_matrix_inline.h':
        # gf16m_det5() has one caller, under #elif rank == 5; compile it
        # only then, so it does not index past smaller matrices.
        s = sub_once(s, 'static inline gf16_t gf16m_det5(gf16m_t entry) {\n',
                     '/* libpqc-dyber: only compiled for rank 5, its only caller. For the smaller\n * ranks it indexed past the matrix in code that never runs, which static\n * analysis (CodeQL) reports as possible overflows. */\n#if rank == 5\nstatic inline gf16_t gf16m_det5(gf16m_t entry) {\n',
                     'gf16_matrix_inline.h: det5 start')
        s = sub_once(s, '        gf16_get_mul(a234, b234);\n}\n',
                     '        gf16_get_mul(a234, b234);\n}\n#endif /* rank == 5 */\n',
                     'gf16_matrix_inline.h: det5 end')
    if f == 'ct_functions.c':
        s = sub_once(s, '#include <string.h>\n',
                     '#include <string.h>\n#include "core/common/mem_internal.h"\n',
                     'ct_functions.c: include')
        s = sub_once(s, '    memset(ptr, 0, size);\n', '    pqc_memzero(ptr, size);\n',
                     'ct_functions.c: snova_set_zero')
    write(os.path.join(DST, f), HEADER + s)

shutil.copyfile(LICENSE, os.path.join(DST, 'LICENSE'))
shutil.copyfile(os.path.join(SRC, 'aes', 'LICENSE.txt'), os.path.join(DST, 'aes', 'LICENSE'))

# The portable AES: keep the BearSSL core (everything before aes_ecb()) and
# aes_ctr(); drop aes_ecb(), the incremental CTR helpers and the liboqs API.
s = read(os.path.join(SRC, 'aes', 'aes_c.c'))
core_end = s.index('static void aes_ecb(')
ctr_start = s.index('static void aes_ctr(')
ctr_end = s.index('void oqs_aes128_load_schedule_c(')
assert core_end < ctr_start < ctr_end
s = s[:core_end] + s[ctr_start:ctr_end].rstrip() + '\n'
s = sub_once(s, '#include "aes.h"\n#include "oqs_common.h"\n', '', 'aes_c.c: includes')
write(os.path.join(DST, 'aes', 'aes_c.c'), AES_HEADER + s)

write(os.path.join(DST, 'aes', 'snova_aes.h'), '''/*
 * libpqc-dyber: replaces the reference's aes/snova_aes.h and snova_aes.c.
 * AES_128_CTR() is the reference's portable path (oqs_aes128_load_schedule_c
 * followed by oqs_aes128_ctr_enc_sch_c with a zero 16-byte IV), with the key
 * schedule on the stack instead of the heap. The key is the public-key seed.
 */
#ifndef SNOVA_AES_H
#define SNOVA_AES_H

#include <stddef.h>
#include <stdint.h>

#include "aes_c.c"

static int AES_128_CTR(unsigned char *output, size_t outputByteLen,
                       const unsigned char *input, size_t inputByteLen)
{
    static const unsigned char iv[16] = {0};
    uint64_t skey[22];
    uint64_t sk_exp[PQC_AES128_STATESIZE];

    (void)inputByteLen; /* always 16 */
    br_aes_ct64_keysched(skey, input, 16);
    br_aes_ct64_skey_expand(sk_exp, skey, 10);
    aes_ctr(output, outputByteLen, iv, 16, sk_exp, 10);
    return (int)outputByteLen;
}

#endif
''')

write(os.path.join(DST, 'shake', 'snova_shake.h'), '''/*
 * libpqc-dyber: replaces the reference's shake/ directory (XKCP). The
 * reference calls the XKCP Keccak_Hash* interface for SHAKE256 only, with
 * lengths in bits that are always whole bytes; this maps it onto the
 * library's incremental SHAKE256. SHAKE128 (PK_EXPAND_SHAKE) is not built.
 */
#ifndef SNOVA_SHAKE_H
#define SNOVA_SHAKE_H

#include <stddef.h>
#include <stdint.h>

#include "core/common/hash/sha3.h"

typedef struct {
    pqc_shake256_ctx ctx;
} Keccak_HashInstance;

static inline void snova_keccak_init_shake256(Keccak_HashInstance *h)
{
    pqc_shake256_init(&h->ctx);
}
#define Keccak_HashInitialize_SHAKE256(h) snova_keccak_init_shake256(h)

static inline void Keccak_HashUpdate(Keccak_HashInstance *h,
                                     const uint8_t *data, size_t databitlen)
{
    pqc_shake256_absorb(&h->ctx, data, databitlen / 8);
}

static inline void Keccak_HashFinal(Keccak_HashInstance *h, uint8_t *unused)
{
    (void)unused;
    pqc_shake256_finalize(&h->ctx);
}

static inline void Keccak_HashSqueeze(Keccak_HashInstance *h, uint8_t *out,
                                      size_t outbitlen)
{
    pqc_shake256_squeeze(&h->ctx, out, outbitlen / 8);
}

#endif
''')

# Prefix every external symbol with the parameter set so the three sets link
# side by side. Definitions live in .c files and in snova_kernel.h and
# gf16_init.h, which define functions in a header.
names = set()
for f in ('snova.c', 'ct_functions.c', 'snova_kernel.h', 'gf16_init.h'):
    s = read(os.path.join(DST, f))
    for m in re.finditer(r'^(?!static)[A-Za-z_][\w \t\*]*?\b([A-Za-z_]\w*)\s*\([^;{]*\)\s*\{', s, re.M):
        names.add(m.group(1))
names |= {'fixed_abq', 'gf16_tables_is_init'}   # global variables
names -= {'if', 'for', 'while', 'switch', 'return', 'sizeof'}
with open(os.path.join(DST, 'namespace.h'), 'w', newline='\n') as fh:
    fh.write('/* libpqc-dyber: per-parameter-set prefixes for the vendored SNOVA symbols. */\n')
    fh.write('#ifndef PQC_SNOVA_NAMESPACE_H\n#define PQC_SNOVA_NAMESPACE_H\n')
    fh.write('#define SNOVA_NS_(v, o, l, x) pqc_snova_##v##_##o##_##l##_##x\n')
    fh.write('#define SNOVA_NS2_(v, o, l, x) SNOVA_NS_(v, o, l, x)\n')
    fh.write('#define SNOVA_NS(x) SNOVA_NS2_(v_SNOVA, o_SNOVA, l_SNOVA, x)\n')
    for n in sorted(names):
        fh.write(f'#define {n} SNOVA_NS({n})\n')
    fh.write('#endif\n')
print(sorted(names))
