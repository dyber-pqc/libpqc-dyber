"""Vendor the FrodoKEM reference implementation into src/core/kem/frodo/ref.

The library's FrodoKEM is the NIST round 3 algorithm, which the FrodoKEM
team's v1.0 release ships as eFrodoKEM (same algorithm, same KATs). This
copies eFrodoKEM from that release.

Run from the repository root:
    python src/core/kem/frodo/vendor_frodo.py <extracted PQCrypto-LWEKE-1.0 directory>

Source: https://github.com/microsoft/PQCrypto-LWEKE, tag v1.0
(commit a2f9dec8917ccc3464b3378d46b140fa7353320d; archive
https://github.com/microsoft/PQCrypto-LWEKE/archive/refs/tags/v1.0.tar.gz,
SHA-256 545a94127029434505515a176283df0e9f474a2c2a6290bfa5bb2c52e9a551d4).
MIT licence (Copyright (c) Microsoft Corporation); aes_c.c is tiny-AES,
public domain.
"""
import os
import re
import shutil
import sys

SRC = sys.argv[1]
DST = 'src/core/kem/frodo/ref'

EFRODO = ['ekem.c', 'efrodo640.c', 'efrodo976.c', 'efrodo1344.c',
          'api_efrodo640.h', 'api_efrodo976.h', 'api_efrodo1344.h',
          'frodo_macrify.c', 'frodo_macrify.h', 'noise.c', 'util.c']
COMMON = [('aes/aes_c.c', 'aes_c.c'), ('aes/aes.h', 'aes.h')]

HEADER = ('/*\n'
          ' * Vendored from the FrodoKEM reference implementation, release v1.0\n'
          ' * (https://github.com/microsoft/PQCrypto-LWEKE, tag v1.0, commit\n'
          ' * a2f9dec8917c), eFrodoKEM, which is the NIST round 3 FrodoKEM.\n'
          ' * MIT licence, Copyright (c) Microsoft Corporation (aes_c.c is\n'
          ' * tiny-AES, public domain). Changes for libpqc-dyber, made by\n'
          ' * vendor_frodo.py: include paths are local; SHAKE, the RNG and the\n'
          ' * build configuration come from the library (fips202.h, random.h,\n'
          ' * config.h); the AES state is passed to the round functions rather\n'
          ' * than kept in a file-scope pointer (concurrent calls raced on it);\n'
          ' * 16-bit loads and stores through casted byte pointers are done\n'
          ' * byte by byte (they could be misaligned); the CDF tables are\n'
          ' * static const; seed_A, which is public, is declassified for\n'
          ' * ctgrind. See ../README.md.\n'
          ' */\n')

os.makedirs(DST, exist_ok=True)
for e in os.listdir(DST):
    q = os.path.join(DST, e)
    shutil.rmtree(q) if os.path.isdir(q) else os.remove(q)


def sub(s, old, new, count, what):
    n = s.count(old)
    assert n == count, f'{what}: expected {count} of {old!r}, found {n}'
    return s.replace(old, new)


def resub(s, pattern, repl, count, what):
    s2, n = re.subn(pattern, repl, s)
    assert n == count, f'{what}: expected {count} matches of {pattern!r}, found {n}'
    return s2


def patch(name, s):
    s = s.replace('"../../common/sha3/fips202.h"', '"fips202.h"')
    s = s.replace('"../../common/random/random.h"', '"random.h"')
    s = s.replace('"../../common/aes/aes.h"', '"aes.h"')

    if name == 'aes_c.c':
        # The cipher state was a file-scope pointer set by each block
        # encryption, so two threads encrypting at once wrote into each
        # other's output. Pass it explicitly instead.
        s = sub(s, 'static state_t* state;\n',
                '/* libpqc-dyber: no file-scope state pointer; see the header. */\n',
                1, name)
        s = sub(s, 'static void AddRoundKey(const uint8_t* RoundKey, uint8_t round)',
                'static void AddRoundKey(state_t* state, const uint8_t* RoundKey, uint8_t round)', 1, name)
        for fn in ('SubBytes', 'ShiftRows', 'MixColumns'):
            s = sub(s, f'static void {fn}(void)', f'static void {fn}(state_t* state)', 1, name)
        s = sub(s, 'static void Cipher(const uint8_t* RoundKey, uint32_t Nr)',
                'static void Cipher(state_t* state, const uint8_t* RoundKey, uint32_t Nr)', 1, name)
        s = sub(s, 'AddRoundKey(RoundKey, ', 'AddRoundKey(state, RoundKey, ', 3, name)
        s = sub(s, 'SubBytes();', 'SubBytes(state);', 2, name)
        s = sub(s, 'ShiftRows();', 'ShiftRows(state);', 2, name)
        s = sub(s, 'MixColumns();', 'MixColumns(state);', 1, name)
        s = sub(s, '  state = (state_t*)output;', '  state_t* state = (state_t*)output;', 2, name)
        s = sub(s, 'Cipher(schedule, 10);', 'Cipher(state, schedule, 10);', 1, name)
        s = sub(s, 'Cipher(schedule, 14);', 'Cipher(state, schedule, 14);', 1, name)

    if name == 'frodo_macrify.c':
        # Copying e into out 32 bits at a time through casted uint16_t
        # pointers: a misaligned access if out or e is only 2-byte aligned.
        s = resub(s, r'for \(i = 0; i < \(PARAMS_N\*PARAMS_NBAR\); i \+= 2\) \{\s*\n'
                     r'\s*\*\(\(uint32_t\*\)&out\[i\]\) = \*\(\(uint32_t\*\)&e\[i\]\);\s*\n'
                     r'\s*\}[ \t]*',
                  'memcpy(out, e, PARAMS_N*PARAMS_NBAR*sizeof(uint16_t));', 1, name)
        # The row index was stored into a uint8_t array through a uint16_t
        # pointer (misaligned if the array is not 2-byte aligned). Store
        # its two little-endian bytes instead; the bytes are the same.
        s = sub(s, '    uint16_t* seed_A_origin = (uint16_t*)&seed_A_separated;\n', '', 2, name)
        s = resub(s, r'seed_A_origin\[0\] = UINT16_TO_LE\(([^;]*)\);',
                  r'seed_A_separated[0] = (uint8_t)((\1) & 0xFF); seed_A_separated[1] = (uint8_t)((uint16_t)(\1) >> 8);',
                  12, name)

    if name == 'ekem.c':
        s = sub(s, '#include "random.h"\n',
                '#include "random.h"\n#include "core/common/ct_check.h"\n', 1, name)
        # seed_A is the first part of the public key. ctgrind marks every
        # RNG byte secret, so without this the AES key schedule's S-box
        # lookups on seed_A (FrodoKEM-*-AES) are reported.
        s = sub(s, '    shake(pk_seedA, BYTES_SEED_A, randomness_z, BYTES_SEED_A);\n',
                '    shake(pk_seedA, BYTES_SEED_A, randomness_z, BYTES_SEED_A);\n'
                '    PQC_CT_DECLASSIFY(pk_seedA, BYTES_SEED_A);  /* public: part of pk */\n', 1, name)
        # S^T in the secret key was read through a casted uint16_t pointer
        # into the caller's byte array; read the little-endian bytes.
        s = sub(s, '    const uint16_t *sk_S = (uint16_t *) &sk[CRYPTO_BYTES + CRYPTO_PUBLICKEYBYTES];\n',
                '    const uint8_t *sk_S = &sk[CRYPTO_BYTES + CRYPTO_PUBLICKEYBYTES];\n', 1, name)
        s = sub(s, '        S[i] = LE_TO_UINT16(sk_S[i]);\n',
                '        S[i] = (uint16_t)(sk_S[2*i] | (sk_S[2*i + 1] << 8));\n', 1, name)
        s = sub(s, '    for (size_t i = 0; i < PARAMS_N * PARAMS_NBAR; i++) {\n'
                   '        S[i] = (uint16_t)',
                '    PQC_CT_DECLASSIFY(pk_seedA, BYTES_SEED_A);  /* public: the copy of pk in sk */\n\n'
                '    for (size_t i = 0; i < PARAMS_N * PARAMS_NBAR; i++) {\n'
                '        S[i] = (uint16_t)', 1, name)

    if name == 'util.c':
        s = sub(s, '#include "frodo_macrify.h"
',
                '#include "frodo_macrify.h"
#include "core/common/ct_barrier.h"
', 1, name)
        # ct_select's selector comes from ct_verify, so after inlining the
        # compiler knows it is 0 or -1 and clang -O2 turns the masked select
        # into a load from a or b chosen by the selector: a secret-dependent
        # address in decapsulation. A value barrier hides the range.
        s = sub(s, '    for (size_t i = 0; i < len; i++) {
'
                   '        r[i] = (~selector & a[i]) | (selector & b[i]);
',
                '    uint8_t mask = (uint8_t)pqc_ct_barrier_u32((uint8_t)selector);

'
                '    for (size_t i = 0; i < len; i++) {
'
                '        r[i] = (uint8_t)((~mask & a[i]) | (mask & b[i]));
', 1, name)

    if name.startswith('efrodo') and name.endswith('.c'):
        s = resub(s, r'\nuint16_t CDF_TABLE\[', '\nstatic const uint16_t CDF_TABLE[', 1, name)
        s = resub(s, r'\nuint16_t CDF_TABLE_LEN = ', '\nstatic const uint16_t CDF_TABLE_LEN = ', 1, name)

    return s


def copy(src, name):
    s = open(src, encoding='utf-8').read().replace('\r\n', '\n')
    s = patch(name, s)
    open(os.path.join(DST, name), 'w', encoding='utf-8', newline='\n').write(HEADER + s)


for f in EFRODO:
    copy(os.path.join(SRC, 'eFrodoKEM/src', f), f)
for src, name in COMMON:
    copy(os.path.join(SRC, 'common', src), name)
shutil.copyfile(os.path.join(SRC, 'LICENSE'), os.path.join(DST, 'LICENSE'))

open(os.path.join(DST, 'config.h'), 'w', newline='\n').write('''/*
 * libpqc-dyber: replaces the reference's config.h. Only the portable
 * "fast generic" code is built (no AVX2, no AES-NI, no OpenSSL); the
 * including translation unit defines USE_AES128_FOR_A or
 * USE_SHAKE128_FOR_A.
 */
#ifndef _CONFIG_H_
#define _CONFIG_H_

#include <stdint.h>

#define USE_FAST_GENERIC
#define ALIGN_HEADER(N)
#define ALIGN_FOOTER(N)

#if !defined(USE_AES128_FOR_A) && !defined(USE_SHAKE128_FOR_A)
#error "define USE_AES128_FOR_A or USE_SHAKE128_FOR_A"
#endif

/* Matrix and secret-key entries are little-endian 16-bit words. */
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \\
    (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#define LE_TO_UINT16(n) ((uint16_t)(((((uint16_t)(n) & 0xFF)) << 8) | (((uint16_t)(n) & 0xFF00) >> 8)))
#define UINT16_TO_LE(n) ((uint16_t)(((((uint16_t)(n) & 0xFF)) << 8) | (((uint16_t)(n) & 0xFF00) >> 8)))
#else
#define LE_TO_UINT16(n) (n)
#define UINT16_TO_LE(n) (n)
#endif

#endif
''')

open(os.path.join(DST, 'fips202.h'), 'w', newline='\n').write('''/* libpqc-dyber: the reference's SHAKE functions are the library's. */
#ifndef FRODO_FIPS202_H
#define FRODO_FIPS202_H

#include <stddef.h>
#include <stdint.h>
#include "core/common/hash/sha3.h"

static inline void shake128(unsigned char *output, unsigned long long outlen,
                            const unsigned char *input, unsigned long long inlen) {
    pqc_shake128(output, (size_t)outlen, input, (size_t)inlen);
}

static inline void shake256(unsigned char *output, unsigned long long outlen,
                            const unsigned char *input, unsigned long long inlen) {
    pqc_shake256(output, (size_t)outlen, input, (size_t)inlen);
}

#endif
''')

open(os.path.join(DST, 'random.h'), 'w', newline='\n').write('''/* libpqc-dyber: the reference's randombytes() is the library RNG. */
#ifndef FRODO_RANDOM_H
#define FRODO_RANDOM_H

#include <stddef.h>
#include "pqc/rand.h"

static inline int randombytes(unsigned char *random_array, unsigned long long nbytes) {
    return pqc_randombytes(random_array, (size_t)nbytes) == PQC_OK ? 0 : 1;
}

#endif
''')

# Namespace every external symbol so the six parameter sets link side by
# side (each translation unit compiles the whole reference once).
names = set()
for f in os.listdir(DST):
    if not f.endswith('.c'):
        continue
    s = open(os.path.join(DST, f), encoding='utf-8').read()
    for m in re.finditer(r'^(?!static)[A-Za-z_][\w \t\*]*?\b([A-Za-z_]\w*)\s*\([^;{]*\)\s*\{', s, re.M):
        names.add(m.group(1))
for lvl in (640, 976, 1344):
    names.add(f'crypto_kem_keypair_enc_eFrodo{lvl}')
    names.add(f'crypto_kem_dec_eFrodo{lvl}')
names -= {'if', 'for', 'while', 'switch', 'return', 'sizeof',
          'crypto_kem_keypair_enc', 'crypto_kem_dec'}
with open(os.path.join(DST, 'namespace.h'), 'w', newline='\n') as fh:
    fh.write('/* libpqc-dyber: per-parameter-set prefixes for the vendored FrodoKEM symbols. */\n')
    fh.write('#ifndef PQC_FRODO_NAMESPACE_H\n#define PQC_FRODO_NAMESPACE_H\n')
    fh.write('#define FRODO_NS_(v, x) pqc_##v##_##x\n#define FRODO_NS2_(v, x) FRODO_NS_(v, x)\n')
    fh.write('#define FRODO_NS(x) FRODO_NS2_(FRODO_VARIANT, x)\n')
    for n in sorted(names):
        fh.write(f'#define {n} FRODO_NS({n})\n')
    fh.write('#endif\n')
print(sorted(names))
