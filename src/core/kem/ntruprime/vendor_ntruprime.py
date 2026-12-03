"""Vendor the Streamlined NTRU Prime reference implementation into
src/core/kem/ntruprime/ref.

The source is the NTRU Prime team's NIST round-3 submission package,
https://ntruprime.cr.yp.to/nist/ntruprime-20201007.tar.gz (SHA-256
280e5dad090144446a49cc0e283163b8167a7961f5ccb183817501fcc3b695ce).

Run from the repository root:
    python src/core/kem/ntruprime/vendor_ntruprime.py <extracted ntruprime-20201007 directory>
"""
import os
import re
import shutil
import sys

SRC = os.path.join(sys.argv[1], 'Reference_Implementation', 'kem')
DST = 'src/core/kem/ntruprime/ref'
SETS = (761, 857, 953, 1013, 1277)

# Identical in every sntrupNNN directory (checked below); taken from sntrup761.
COMMON = ['kem.c', 'params.h', 'Encode.c', 'Encode.h', 'Decode.c', 'Decode.h',
          'int32.c', 'int32.h', 'uint32.c', 'uint32.h',
          'int8.h', 'int16.h', 'uint16.h', 'uint64.h',
          'subroutines/crypto_sort_uint32.c', 'subroutines/crypto_sort_uint32.h']
# Differ per parameter set.
PER_SET = ['api.h', 'paramsmenu.h']

HEADER = ('/*\n'
          ' * Vendored from the Streamlined NTRU Prime reference implementation\n'
          ' * (NIST round-3 submission package ntruprime-20201007,\n'
          ' * https://ntruprime.cr.yp.to/nist/ntruprime-20201007.tar.gz,\n'
          ' * Reference_Implementation/kem/sntrupNNN), by Daniel J. Bernstein,\n'
          ' * Chitchanok Chuengsatiansup, Tanja Lange and Christine van Vredendaal;\n'
          ' * public domain. Changes for libpqc-dyber: the variable-length arrays\n'
          ' * in Encode(), Decode() and Hash_prefix() have fixed sizes (MSVC has\n'
          ' * no VLAs), HashConfirm() marks its unused pk parameter, KeyGen()\n'
          ' * marks whether g was invertible public for ctgrind, Decrypt() and\n'
          ' * Decap() pass their masks through a value barrier, and SHA-512\n'
          ' * and the RNG come from the library (crypto_hash_sha512.h,\n'
          ' * randombytes.h). See ../README.md.\n'
          ' */\n')


def read(path):
    return open(path, encoding='utf-8').read().replace('\r\n', '\n')


def patch(s, old, new, what):
    assert s.count(old) == 1, what
    return s.replace(old, new)


def fix(name, s):
    if name == 'kem.c':
        # Hash_prefix copies b || in into a VLA. Its longest input is the
        # public key (Rq_bytes) or Hash3(r) || c || confirm in HashSession;
        # give the buffer that fixed size instead.
        s = patch(s,
                  '#define Hash_bytes 32\n',
                  '#define Hash_bytes 32\n'
                  '\n'
                  '/* libpqc-dyber: longest Hash_prefix input (no VLA; MSVC has none) */\n'
                  '#define Hash_prefix_maxinlen \\\n'
                  '  (Rq_bytes > Hash_bytes+Rounded_bytes+32 ? Rq_bytes : Hash_bytes+Rounded_bytes+32)\n',
                  'kem.c: Hash_bytes anchor')
        s = patch(s,
                  '  unsigned char x[inlen+1];\n',
                  '  unsigned char x[Hash_prefix_maxinlen+1]; /* libpqc-dyber: was x[inlen+1] */\n',
                  'kem.c: Hash_prefix VLA')
        # HashConfirm's pk is used only by NTRU LPRime (-Wunused-parameter).
        s = patch(s,
                  '  Hash_prefix(x,3,r,Inputs_bytes);\n'
                  '  for (i = 0;i < Hash_bytes;++i) x[Hash_bytes+i] = cache[i];\n',
                  '  (void)pk; /* libpqc-dyber: unused for Streamlined NTRU Prime */\n'
                  '  Hash_prefix(x,3,r,Inputs_bytes);\n'
                  '  for (i = 0;i < Hash_bytes;++i) x[Hash_bytes+i] = cache[i];\n',
                  'kem.c: HashConfirm anchor')
        # Constant-time check (tests/ct): key generation retries until g
        # is invertible mod 3, as the specification's KeyGen does. Mark
        # each attempt's outcome public. ct_check.h goes before params.h,
        # whose one-letter macros (p, q, w) must not reach memcheck.h.
        s = patch(s,
                  '#include "params.h"\n',
                  '#include "core/common/ct_barrier.h" /* libpqc-dyber */\n'
                  '#include "core/common/ct_check.h" /* libpqc-dyber */\n'
                  '#include "params.h"\n',
                  'kem.c: params.h include')
        # clang -O2 turns the 0/-1 masks of Decrypt() and Decap() into a
        # branch (Decrypt) and a load from an address chosen by the mask
        # (Decap): found by ctgrind. A value barrier hides that they are
        # masks; the arithmetic is unchanged.
        s = patch(s,
                  '  mask = Weightw_mask(ev); /* 0 if weight w, else -1 */\n',
                  '  mask = Weightw_mask(ev); /* 0 if weight w, else -1 */\n'
                  '  mask = (int)pqc_ct_barrier_u32((uint32_t)mask); /* libpqc-dyber: ct_barrier.h */\n',
                  'kem.c: Decrypt mask')
        s = patch(s,
                  '  mask = Ciphertexts_diff_mask(c,cnew);\n',
                  '  mask = Ciphertexts_diff_mask(c,cnew);\n'
                  '  mask = (int)pqc_ct_barrier_u32((uint32_t)mask); /* libpqc-dyber: ct_barrier.h */\n',
                  'kem.c: Decap mask')
        s = patch(s,
                  '  for (;;) {\n'
                  '    Small_random(g);\n'
                  '    if (R3_recip(ginv,g) == 0) break;\n'
                  '  }\n',
                  '  for (;;) {\n'
                  '    int invertible; /* libpqc-dyber: see below */\n'
                  '    Small_random(g);\n'
                  '    /* libpqc-dyber (ctgrind): KeyGen draws g until it is\n'
                  '     * invertible mod 3, and a rejected g is discarded. Whether\n'
                  '     * an attempt succeeds says nothing about the g that is\n'
                  '     * kept, only how many were drawn before it, so the\n'
                  '     * outcome is marked public. */\n'
                  '    invertible = R3_recip(ginv,g) == 0;\n'
                  '    PQC_CT_DECLASSIFY(&invertible, sizeof invertible);\n'
                  '    if (invertible) break;\n'
                  '  }\n',
                  'kem.c: KeyGen rejection loop')
    elif name == 'Encode.c':
        # len <= p at the top call (kem.c) and halves on each recursion.
        s = patch(s,
                  '    uint16 R2[(len+1)/2];\n    uint16 M2[(len+1)/2];\n',
                  '    /* libpqc-dyber: fixed sizes instead of (len+1)/2, as len <= SNTRUP_P */\n'
                  '    uint16 R2[(SNTRUP_P+1)/2];\n    uint16 M2[(SNTRUP_P+1)/2];\n',
                  'Encode.c: VLA')
    elif name == 'Decode.c':
        s = patch(s,
                  '    uint16 R2[(len+1)/2];\n    uint16 M2[(len+1)/2];\n'
                  '    uint16 bottomr[len/2];\n    uint32 bottomt[len/2];\n',
                  '    /* libpqc-dyber: fixed sizes instead of (len+1)/2 and len/2, as len <= SNTRUP_P */\n'
                  '    uint16 R2[(SNTRUP_P+1)/2];\n    uint16 M2[(SNTRUP_P+1)/2];\n'
                  '    uint16 bottomr[SNTRUP_P/2];\n    uint32 bottomt[SNTRUP_P/2];\n',
                  'Decode.c: VLA')
    assert not re.search(r'\[[^\]]*\b(len|inlen|outlen)\b[^\]]*\];', s), name + ': VLA left'
    return s


def write(path, s):
    open(path, 'w', encoding='utf-8', newline='\n').write(s)


os.makedirs(DST, exist_ok=True)
for e in os.listdir(DST):
    q = os.path.join(DST, e)
    shutil.rmtree(q) if os.path.isdir(q) else os.remove(q)

base = os.path.join(SRC, 'sntrup761')
for f in COMMON:
    s = read(os.path.join(base, f))
    for n in SETS:
        assert read(os.path.join(SRC, f'sntrup{n}', f)) == s, f'{f} differs in sntrup{n}'
    name = os.path.basename(f)
    write(os.path.join(DST, name), HEADER + fix(name, s))

for n in SETS:
    d = os.path.join(DST, f'sntrup{n}')
    os.makedirs(d)
    for f in PER_SET:
        write(os.path.join(d, f), HEADER.replace('sntrupNNN', f'sntrup{n}') +
              read(os.path.join(SRC, f'sntrup{n}', f)))

# Parameter-set-selecting stubs: the vendored sources include these by
# plain name; SNTRUP_P is set by the translation unit that includes them.
for name, guard in (('api.h', 'PQC_SNTRUP_SELECT_API_H'),
                    ('paramsmenu.h', 'PQC_SNTRUP_SELECT_PARAMSMENU_H')):
    branches = ''.join(f'#{"if" if i == 0 else "elif"} SNTRUP_P == {n}\n#include "sntrup{n}/{name}"\n'
                       for i, n in enumerate(SETS))
    write(os.path.join(DST, name), f'''/* Selects the per-parameter-set {name} (libpqc-dyber). */
#ifndef {guard}
#define {guard}
{branches}#else
#error "SNTRUP_P must be one of {', '.join(map(str, SETS))}"
#endif
#endif
''')

write(os.path.join(DST, 'crypto_kem.h'), '''/*
 * libpqc-dyber: the eBACS crypto_kem API of the reference, with
 * parameter-set-prefixed names (namespace.h).
 */
#ifndef PQC_SNTRUP_CRYPTO_KEM_H
#define PQC_SNTRUP_CRYPTO_KEM_H

#define crypto_kem_keypair CRYPTO_NAMESPACE(crypto_kem_keypair)
#define crypto_kem_enc CRYPTO_NAMESPACE(crypto_kem_enc)
#define crypto_kem_dec CRYPTO_NAMESPACE(crypto_kem_dec)

int crypto_kem_keypair(unsigned char *pk, unsigned char *sk);
int crypto_kem_enc(unsigned char *c, unsigned char *k, const unsigned char *pk);
int crypto_kem_dec(unsigned char *k, const unsigned char *c, const unsigned char *sk);

#endif
''')

write(os.path.join(DST, 'crypto_hash_sha512.h'), '''/* libpqc-dyber: the reference's SHA-512 is the library's. */
#ifndef PQC_SNTRUP_CRYPTO_HASH_SHA512_H
#define PQC_SNTRUP_CRYPTO_HASH_SHA512_H

#include <stddef.h>
#include <stdint.h>
#include "core/common/hash/sha2.h"

static inline int crypto_hash_sha512(unsigned char *out, const unsigned char *in,
                                     unsigned long long inlen)
{
    pqc_sha512(out, in, (size_t)inlen);
    return 0;
}

#endif
''')

write(os.path.join(DST, 'randombytes.h'), '''/*
 * libpqc-dyber: the reference's randombytes() is the library RNG.
 *
 * The reference cannot report an RNG failure (randombytes() returns
 * nothing, and key generation draws a varying amount of randomness), so
 * a failure is recorded in a thread-local flag that the glue
 * (../sntrup_level.inc) clears before and checks after each call.
 */
#ifndef PQC_SNTRUP_RANDOMBYTES_H
#define PQC_SNTRUP_RANDOMBYTES_H

#include <stddef.h>
#include <string.h>
#include "pqc/rand.h"

#if defined(_MSC_VER)
#define SNTRUP_THREAD_LOCAL __declspec(thread)
#else
#define SNTRUP_THREAD_LOCAL _Thread_local
#endif

static SNTRUP_THREAD_LOCAL int sntrup_rng_failed;

static inline void randombytes(unsigned char *x, unsigned long long xlen)
{
    if (pqc_randombytes(x, (size_t)xlen) != PQC_OK) {
        memset(x, 0, (size_t)xlen);
        sntrup_rng_failed = 1;
    }
}

#endif
''')

# Every external symbol must be prefixed so the parameter sets link side
# by side. The reference already wraps most in CRYPTO_NAMESPACE; collect
# the non-static function definitions and check that each one is covered.
defined = set()
for f in os.listdir(DST):
    if f.endswith('.c'):
        s = read(os.path.join(DST, f))
        for m in re.finditer(r'^(?!static)[A-Za-z_][\w \t\*]*?\b([A-Za-z_]\w*)\s*\([^;{]*\)\s*\n?\{', s, re.M):
            defined.add(m.group(1))
covered = set()
for f in os.listdir(DST):
    if f.endswith('.h'):
        covered |= set(re.findall(r'#define (\w+) CRYPTO_NAMESPACE\(\1\)', read(os.path.join(DST, f))))
extra = sorted(defined - covered)
write(os.path.join(DST, 'namespace.h'), '/* libpqc-dyber: per-parameter-set prefixes for the vendored sntrup symbols. */\n'
      '#ifndef PQC_SNTRUP_NAMESPACE_H\n#define PQC_SNTRUP_NAMESPACE_H\n'
      '#define SNTRUP_NS_(n, x) pqc_sntrup##n##_##x\n'
      '#define SNTRUP_NS2_(n, x) SNTRUP_NS_(n, x)\n'
      '#define CRYPTO_NAMESPACE(x) SNTRUP_NS2_(SNTRUP_P, x)\n' +
      ''.join(f'#define {n} CRYPTO_NAMESPACE({n})\n' for n in extra) +
      '#endif\n')
print('external symbols:', sorted(defined))
print('prefixed in namespace.h:', extra)
