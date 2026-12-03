"""Vendor the MAYO round-2 implementation (MAYO-C) into src/core/sig/mayo/ref.

Run from the repository root:
    python src/core/sig/mayo/vendor_mayo.py <extracted MAYO-C-round2 directory>

Source: https://github.com/PQCMayo/MAYO-C, tag round2
(commit 11ff0f04eb58f955d14d11b8739b8093720678ae), archive
https://codeload.github.com/PQCMayo/MAYO-C/tar.gz/refs/tags/round2, SHA-256
2aef85a56396ba3d431ca978980316c63edf10317dd9bde1a3cd42f1106a083a.
Apache-2.0. Every change made here is listed in ../README.md.
"""
import os
import re
import shutil
import sys

SRC = sys.argv[1]
DST = 'src/core/sig/mayo/ref'

# (upstream path, vendored name). Only the portable C code: the AVX2 and
# NEON back ends, the dynamic-parameter build and upstream's SHAKE and RNG
# are not used.
FILES = [
    ('include/mayo.h', 'mayo.h'),
    ('include/mem.h', 'mem.h'),
    ('src/common/mem.c', 'mem.c'),
    ('src/common/aes_ctr.h', 'aes_ctr.h'),
    ('src/common/aes_c.c', 'aes_c.c'),
    ('src/arithmetic.c', 'arithmetic.c'),
    ('src/arithmetic.h', 'arithmetic.h'),
    ('src/simple_arithmetic.h', 'simple_arithmetic.h'),
    ('src/mayo.c', 'mayo.c'),
    ('src/generic/arithmetic_fixed.h', 'arithmetic_fixed.h'),
    ('src/generic/echelon_form.h', 'echelon_form.h'),
    ('src/generic/generic_arithmetic.h', 'generic_arithmetic.h'),
]

# Headers upstream includes with <...> from its own -I paths. Quoting them
# makes the vendored copy find its own files and nothing else on the
# library's include path (mem.h, fips202.h and randombytes.h are generic
# names).
LOCAL_HEADERS = ['mayo.h', 'mem.h', 'aes_ctr.h', 'arithmetic.h',
                 'simple_arithmetic.h', 'arithmetic_fixed.h',
                 'arithmetic_dynamic.h', 'echelon_form.h',
                 'generic_arithmetic.h', 'shuffle_arithmetic.h',
                 'm4_arithmetic.h', 'fips202.h', 'randombytes.h']

HEADER = ('/*\n'
          ' * Vendored from MAYO-C, the MAYO team\'s implementation of MAYO for\n'
          ' * round 2 of NIST\'s additional signatures (https://github.com/PQCMayo/\n'
          ' * MAYO-C, tag round2, commit 11ff0f04eb58), Apache-2.0: see LICENSE and\n'
          ' * NOTICE in this directory. Modified for libpqc-dyber: local headers\n'
          ' * are included with quotes; SHAKE256, the RNG and zeroization come from\n'
          ' * the library (fips202.h, randombytes.h, mem.c); AES-128-CTR keeps its\n'
          ' * key schedule on the stack; key generation, signing and verification\n'
          ' * keep the expanded keys on the heap; the constant-time annotations use\n'
          ' * PQC_CT_DECLASSIFY; four later upstream fixes are backported.\n'
          ' * See ../README.md.\n'
          ' */\n')


def sub1(s, old, new, what):
    """Replace exactly one occurrence of old, or fail loudly."""
    n = s.count(old)
    assert n == 1, f'{what}: anchor found {n} times'
    return s.replace(old, new)


def transform(name, s):
    s = s.replace('\r\n', '\n')

    for h in LOCAL_HEADERS:
        s = s.replace(f'#include <{h}>', f'#include "{h}"')

    # Upstream's ENABLE_CT_TESTING annotations become the library's. Each
    # marks a value public that the specification makes public: the public
    # seed, the salt, and whether a signing attempt must be repeated.
    s = s.replace('#ifdef ENABLE_CT_TESTING\n#include <valgrind/memcheck.h>\n#endif\n',
                  '#include "core/common/ct_check.h"\n')
    s, n = re.subn(r'#ifdef ENABLE_CT_TESTING\n(\s*)VALGRIND_MAKE_MEM_DEFINED\((.*?)\);(.*)\n#endif\n',
                   r'\1PQC_CT_DECLASSIFY(\2);\3\n', s)
    expect = {'mayo.c': 3, 'arithmetic.c': 1}.get(name, 0)
    assert n == expect, f'{name}: {n} CT annotations, expected {expect}'
    assert 'VALGRIND' not in s and 'ENABLE_CT_TESTING' not in s, name

    if name == 'mem.c':
        # Zeroization through the library's pqc_memzero (SecureZeroMemory,
        # memset_s or explicit_bzero where available).
        s = sub1(s, '''void mayo_secure_free(void *mem, size_t size) {
    if (mem) {
        typedef void *(*memset_t)(void *, int, size_t);
        static volatile memset_t memset_func = memset;
        memset_func(mem, 0, size);
        free(mem);
    }
}
void mayo_secure_clear(void *mem, size_t size) {
    typedef void *(*memset_t)(void *, int, size_t);
    static volatile memset_t memset_func = memset;
    memset_func(mem, 0, size);
}''', '''void mayo_secure_free(void *mem, size_t size) {
    if (mem) {
        pqc_memzero(mem, size);
        free(mem);
    }
}
void mayo_secure_clear(void *mem, size_t size) {
    pqc_memzero(mem, size);
}''', 'mem.c: secure_clear')
        s = sub1(s, '#include <stdint.h>\n', '#include <stdint.h>\n#include "pqc/common.h"\n', 'mem.c: include')

    if name == 'aes_c.c':
        # MAYO uses AES only as AES-128-CTR with a zero IV (the PRF that
        # expands the public seed). Keep the BearSSL constant-time core and
        # the CTR mode; drop the ECB mode, AES-192/256 and the context API,
        # whose key expansion malloc'd the schedule and called exit() when
        # that failed. AES_128_CTR now expands the schedule on the stack.
        head = s[:s.index('#define AES128_KEYBYTES')]
        a = s.index('static inline uint32_t br_dec32le')
        core = s[a:s.index('static void aes_ecb(unsigned char *out', a)]
        a = s.index('static void aes_ctr(unsigned char *out')
        ctr = s[a:s.index('void aes128_ecb_keyexp(aes128ctx *r', a)]
        assert 'aes_ecb(' not in core + ctr and 'aes128ctx' not in core + ctr
        s = (head + '#include "aes_ctr.h"\n\n' + core + ctr.rstrip('\n') + '\n\n' +
             '/*\n'
             ' * libpqc-dyber: replaces the context-based upstream function, which\n'
             ' * malloc\'d the key schedule and called exit() if that failed. Same\n'
             ' * output: AES-128 in CTR mode, key = input, IV = 0.\n'
             ' */\n'
             'int AES_128_CTR(unsigned char *output, size_t outputByteLen,\n'
             '                const unsigned char *input, size_t inputByteLen) {\n'
             '    uint64_t skey[22];\n'
             '    uint64_t sk_exp[88];\n'
             '    unsigned char iv[16] = { 0 };\n'
             '\n'
             '    (void)inputByteLen;\n'
             '    br_aes_ct64_keysched(skey, input, 16);\n'
             '    br_aes_ct64_skey_expand(sk_exp, skey, 10);\n'
             '    aes_ctr(output, outputByteLen, iv, sk_exp, 10);\n'
             '    return (int)outputByteLen;\n'
             '}\n')

    if name == 'echelon_form.h':
        # Backport of upstream commit 412cb8a (#14): pivot_row is secret,
        # so below_pivot is computed as a mask rather than a comparison a
        # compiler may turn into a branch (GCC did on RV32).
        s = sub1(s, 'unsigned char below_pivot = (row > pivot_row);',
                 'unsigned char below_pivot = ct_compare_8(row > pivot_row, 0);',
                 'echelon_form.h: below_pivot')
        s = sub1(s, 'below_pivot * elt_to_elim,', 'below_pivot & elt_to_elim,',
                 'echelon_form.h: elt_to_elim')

    if name == 'mayo.c':
        # --- mayo_sign_signature -------------------------------------
        a = s.index('int mayo_sign_signature(')
        b = s.index('int mayo_sign(const mayo_params_t *p')
        f = s[a:b]
        # The expanded secret key (P1, L and O; 850 KB for MAYO-5) goes on
        # the heap: Windows threads have a 1 MB stack.
        f = sub1(f, '    alignas(32) sk_t sk;                    // secret data\n',
                 '    sk_t *sk = (sk_t *)malloc(sizeof(sk_t)); // secret data (libpqc-dyber: on the heap)\n',
                 'sign: sk declaration')
        f = sub1(f, '    ret = mayo_expand_sk(p, csk, &sk);\n',
                 '    if (sk == NULL) {\n'
                 '        return MAYO_ERR;\n'
                 '    }\n'
                 '\n'
                 '    ret = mayo_expand_sk(p, csk, sk);\n',
                 'sign: expand_sk')
        f = sub1(f, '    mayo_secure_clear(sk.O, sizeof(sk.O));\n'
                    '    mayo_secure_clear(&sk, sizeof(sk_t));\n',
                 '    mayo_secure_clear(sk->O, sizeof(sk->O));\n'
                 '    mayo_secure_free(sk, sizeof(sk_t));\n',
                 'sign: clear sk')
        f, n = re.subn(r'\bsk\.', 'sk->', f)
        assert n == 2, f'sign: {n} sk. uses'
        assert 'alignas' not in f and '&sk' not in f
        # Backport of upstream commit 4b7cd94 (#9): A is zero-initialized.
        # Back substitution in sample_solution reads A eight rows at a
        # time, so when m is not a multiple of 8 it reads padding rows past
        # row m that nothing writes. What it computes from them only lands
        # in rows that are not read again, so the result is the same, but
        # the reads were of uninitialized memory (MemorySanitizer flags it).
        f = sub1(f, '    unsigned char A[((M_MAX+7)/8*8) * (K_MAX * O_MAX + 1)];   // secret data\n',
                 '    unsigned char A[((M_MAX+7)/8*8) * (K_MAX * O_MAX + 1)] = { 0 };   // secret data\n',
                 'sign: A initialization')
        # Backport of upstream commit 64e15c6 (#10): if none of the 256
        # attempts finds a solution, fail instead of emitting a signature
        # built from the last, unsolved attempt.
        f = sub1(f, '    unsigned char *vi;\n',
                 '    unsigned char *vi;\n    int sol_found = 0;\n', 'sign: sol_found decl')
        f = sub1(f, '        if (sample_solution(p, A, y, r, x, param_k, param_o, param_m, param_A_cols)) {\n'
                    '            break;\n',
                 '        if (sample_solution(p, A, y, r, x, param_k, param_o, param_m, param_A_cols)) {\n'
                 '            sol_found = 1;\n'
                 '            break;\n', 'sign: sol_found set')
        f = sub1(f, '    for (int i = 0; i <= param_k - 1; ++i) {\n'
                    '        vi = Vdec + i * (param_n - param_o);\n',
                 '    if (!sol_found) {\n'
                 '        ret = MAYO_ERR;\n'
                 '        goto err;\n'
                 '    }\n'
                 '\n'
                 '    for (int i = 0; i <= param_k - 1; ++i) {\n'
                 '        vi = Vdec + i * (param_n - param_o);\n', 'sign: sol_found check')
        s = s[:a] + f + s[b:]

        # --- mayo_sign: backport of upstream commit fa1a5fb (siglen is
        # read on the error path, where mayo_sign_signature has not set it).
        s = sub1(s, '    size_t siglen;\n    memmove(sm + param_sig_bytes, m, mlen);\n',
                 '    size_t siglen = param_sig_bytes;\n    memmove(sm + param_sig_bytes, m, mlen);\n',
                 'mayo_sign: siglen')

        # --- mayo_keypair_compact ------------------------------------
        a = s.index('int mayo_keypair_compact(')
        b = s.index('int mayo_expand_pk(')
        f = s[a:b]
        f = sub1(f, '    uint64_t P[P1_LIMBS_MAX + P2_LIMBS_MAX];\n',
                 '    uint64_t *P = (uint64_t *)malloc(sizeof(uint64_t) * (P1_LIMBS_MAX + P2_LIMBS_MAX)); // libpqc-dyber: on the heap\n'
                 '    if (P == NULL) {\n'
                 '        return MAYO_ERR;\n'
                 '    }\n',
                 'keypair: P declaration')
        # Backport of upstream commit fa1a5fb: S holds the encoded oil
        # space, so clear it too.
        f = sub1(f, '    mayo_secure_clear(O, sizeof(O));\n'
                    '    mayo_secure_clear(P2, PARAM_P2_limbs(p)*sizeof(uint64_t));\n'
                    '    mayo_secure_clear(P3, sizeof(P3));\n',
                 '    mayo_secure_clear(S, PK_SEED_BYTES_MAX + O_BYTES_MAX);\n'
                 '    mayo_secure_clear(O, sizeof(O));\n'
                 '    mayo_secure_clear(P2, PARAM_P2_limbs(p)*sizeof(uint64_t));\n'
                 '    mayo_secure_clear(P3, sizeof(P3));\n'
                 '    free(P);\n',
                 'keypair: clear')
        s = s[:a] + f + s[b:]

        # --- mayo_verify ---------------------------------------------
        a = s.index('int mayo_verify(')
        f = s[a:]
        f = sub1(f, '    uint64_t pk[P1_LIMBS_MAX + P2_LIMBS_MAX + P3_LIMBS_MAX] = {0};\n',
                 '    uint64_t *pk = (uint64_t *)calloc(P1_LIMBS_MAX + P2_LIMBS_MAX + P3_LIMBS_MAX, sizeof(uint64_t)); // libpqc-dyber: on the heap\n',
                 'verify: pk declaration')
        f = sub1(f, '    int ret = mayo_expand_pk(p, cpk, pk);\n'
                    '    if (ret != MAYO_OK) {\n'
                    '        return MAYO_ERR;\n'
                    '    }\n',
                 '    if (pk == NULL) {\n'
                 '        return MAYO_ERR;\n'
                 '    }\n'
                 '    int ret = mayo_expand_pk(p, cpk, pk);\n'
                 '    if (ret != MAYO_OK) {\n'
                 '        free(pk);\n'
                 '        return MAYO_ERR;\n'
                 '    }\n',
                 'verify: expand_pk')
        f = sub1(f, '    eval_public_map(p, s, P1, P2, P3, y);\n',
                 '    eval_public_map(p, s, P1, P2, P3, y);\n    free(pk);\n',
                 'verify: free')
        s = s[:a] + f

    return s


def write(path, text):
    with open(path, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(text)


if os.path.isdir(DST):
    shutil.rmtree(DST)
os.makedirs(DST)

for src, name in FILES:
    with open(os.path.join(SRC, src), encoding='utf-8') as fh:
        write(os.path.join(DST, name), HEADER + transform(name, fh.read()))

for name in ('LICENSE', 'NOTICE'):
    shutil.copyfile(os.path.join(SRC, name), os.path.join(DST, name))

write(os.path.join(DST, 'fips202.h'), '''/* libpqc-dyber: MAYO's shake256() is the library's SHAKE256. */
#ifndef MAYO_FIPS202_H
#define MAYO_FIPS202_H

#include <stddef.h>
#include <stdint.h>
#include "core/common/hash/sha3.h"

static inline int shake256(unsigned char *output, size_t outputByteLen,
                           const unsigned char *input, size_t inputByteLen) {
    pqc_shake256(output, outputByteLen, input, inputByteLen);
    return (int)outputByteLen;
}

#endif
''')

write(os.path.join(DST, 'randombytes.h'), '''/* libpqc-dyber: MAYO's randombytes() is the library RNG. */
#ifndef MAYO_RANDOMBYTES_H
#define MAYO_RANDOMBYTES_H

#include <stddef.h>
#include <stdint.h>
#include "pqc/rand.h"

static inline int randombytes(unsigned char *x, size_t xlen) {
    return pqc_randombytes(x, xlen) == PQC_OK ? 0 : -1;
}

#endif
''')

# Prefix every external symbol by parameter set so the four link side by
# side. mayo.h and arithmetic.h already prefix the API functions,
# m_upper and sample_solution with MAYO_NAMESPACE (pqmayo_MAYO_<n>_opt_);
# the rest -- the AES and zeroization functions and mem.c's blocker
# variables -- get pqc_mayo<n>_ here.
names = set()
for f in os.listdir(DST):
    if not f.endswith('.c'):
        continue
    with open(os.path.join(DST, f), encoding='utf-8') as fh:
        s = fh.read()
    for m in re.finditer(r'^(?!static)[A-Za-z_][\w \t\*]*?\b([A-Za-z_]\w*)\s*\([^;{]*\)\s*\{', s, re.M):
        names.add(m.group(1))
    for m in re.finditer(r'^volatile [\w ]+?\b(\w+) = ', s, re.M):
        names.add(m.group(1))
already = set()
for f in os.listdir(DST):
    if f.endswith('.h'):
        with open(os.path.join(DST, f), encoding='utf-8') as fh:
            already |= set(re.findall(r'#define (\w+) MAYO_NAMESPACE\(\1\)', fh.read()))
names -= already
names -= {'if', 'for', 'while', 'switch', 'return', 'sizeof'}
assert names == {'AES_128_CTR', 'mayo_secure_clear', 'mayo_secure_free',
                 'uint32_t_blocker', 'uint64_t_blocker', 'unsigned_char_blocker'}, sorted(names)
with open(os.path.join(DST, 'namespace.h'), 'w', newline='\n') as fh:
    fh.write('/* libpqc-dyber: per-parameter-set prefixes for the vendored MAYO symbols. */\n')
    fh.write('#ifndef PQC_MAYO_NAMESPACE_H\n#define PQC_MAYO_NAMESPACE_H\n')
    fh.write('#define MAYO_NS_(l, x) pqc_mayo##l##_##x\n#define MAYO_NS2_(l, x) MAYO_NS_(l, x)\n')
    fh.write('#define MAYO_NS(x) MAYO_NS2_(MAYO_LEVEL, x)\n')
    for n in sorted(names):
        fh.write(f'#define {n} MAYO_NS({n})\n')
    fh.write('#endif\n')
print(sorted(names))
