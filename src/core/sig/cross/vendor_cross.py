"""Vendor the CROSS v2.2 reference implementation into src/core/sig/cross/ref.

Run from the repository root:
    python src/core/sig/cross/vendor_cross.py <extracted CROSS-implementation-2.2 directory>

Source: https://github.com/CROSS-signature/CROSS-implementation, tag v2.2
(commit b2a84251c83840e016aaaabc5ca82fafc91ee5ef), directory
Reference_Implementation. Every change is made here and listed in
../README.md; rerunning the script on the same archive reproduces ref/.
"""
import os
import re
import shutil
import sys

SRC = os.path.join(sys.argv[1], 'Reference_Implementation')
DST = 'src/core/sig/cross/ref'

INCLUDE = ['CROSS.h', 'csprng_hash.h', 'fp_arith.h', 'merkle_tree.h',
           'pack_unpack.h', 'parameters.h', 'restr_arith.h', 'seedtree.h']
LIB = ['CROSS.c', 'csprng_hash.c', 'merkle.c', 'pack_unpack.c', 'seedtree.c']
# Not copied: sha3.h, fips202.[ch] and keccakf1600.[ch] (replaced by the
# library's SHAKE, see sha3.h below), and api.h / sign.c (the NIST
# signed-message API; the library calls CROSS_sign / CROSS_verify directly).

HEADER = ('/*\n'
          ' * Vendored from the CROSS reference implementation, version 2.2\n'
          ' * (https://github.com/CROSS-signature/CROSS-implementation, tag v2.2,\n'
          ' * commit b2a84251c838), which is in the public domain (CC0-1.0).\n'
          ' * Changes for libpqc-dyber: SHAKE and the RNG come from the library\n'
          ' * (sha3.h, randombytes.h); CROSS.c keeps the per-round arrays on the\n'
          ' * heap, reports RNG and allocation failures, and does not assert on\n'
          ' * signature contents; fixed-size arrays replace the VLAs;\n'
          ' * PQC_CT_DECLASSIFY marks public values for ctgrind, and\n'
          ' * RESTR_TO_VAL keeps its shift count behind a value barrier. The\n'
          ' * algorithm and its output are unchanged. See ../README.md.\n'
          ' */\n')


def replace(s, old, new, count, what):
    n = s.count(old)
    assert n == count, f'{what}: expected {count} x {old!r}, found {n}'
    return s.replace(old, new)


def resub(s, pattern, repl, count, what, flags=0):
    s2, n = re.subn(pattern, repl, s, flags=flags)
    assert n == count, f'{what}: expected {count} x /{pattern}/, found {n}'
    return s2


# Arrays sized by the number of rounds T that move from the stack into a
# heap workspace: (name, occurrences in CROSS_sign, in CROSS_verify).
HEAP_ARRAYS = [
    ('round_seeds', 2, 2),       # one per NO_TREES / tree branch
    ('seed_tree', 1, 1),
    ('merkle_tree_0', 1, 0),
    ('e_bar_prime', 1, 0),
    ('v_bar', 1, 0),
    ('u_prime', 1, 0),
    ('v_G_bar', 1, 0),
    ('cmt_0', 1, 1),
    ('cmt_1', 1, 1),
    ('y', 1, 1),
    ('y_digest_chall_1', 1, 1),
]

WORKSPACES = '''
/*
 * libpqc-dyber: the arrays that grow with the number of rounds T live on
 * the heap instead of the stack. For CROSS-RSDP-256-small they add up to
 * about 1.3 MB in signing, more than a default Windows thread stack.
 * pqc_calloc() zero-fills them, as the "= {0}" initialisers they replace
 * did, and pqc_free() wipes them before freeing.
 */
typedef struct {
    uint8_t round_seeds[T*SEED_LENGTH_BYTES];
#if !defined(NO_TREES)
    uint8_t seed_tree[SEED_LENGTH_BYTES*NUM_NODES_SEED_TREE];
    uint8_t merkle_tree_0[NUM_NODES_MERKLE_TREE * HASH_DIGEST_LENGTH];
#endif
    FZ_ELEM e_bar_prime[T][N];
    FZ_ELEM v_bar[T][N];
    FP_ELEM u_prime[T][N];
#if defined(RSDPG)
    FZ_ELEM v_G_bar[T][M];
#endif
    uint8_t cmt_0[T][HASH_DIGEST_LENGTH];
    uint8_t cmt_1[T*HASH_DIGEST_LENGTH];
    FP_ELEM y[T][N];
    uint8_t y_digest_chall_1[T*DENSELY_PACKED_FP_VEC_SIZE+HASH_DIGEST_LENGTH];
} CROSS_sign_ws_t;

typedef struct {
    uint8_t round_seeds[T*SEED_LENGTH_BYTES];
#if !defined(NO_TREES)
    uint8_t seed_tree[SEED_LENGTH_BYTES*NUM_NODES_SEED_TREE];
#endif
    uint8_t cmt_0[T][HASH_DIGEST_LENGTH];
    uint8_t cmt_1[T*HASH_DIGEST_LENGTH];
    FP_ELEM y[T][N];
    uint8_t y_digest_chall_1[T*DENSELY_PACKED_FP_VEC_SIZE+HASH_DIGEST_LENGTH];
} CROSS_verify_ws_t;
'''


def heap_arrays(region, which, what):
    """Turn each listed local array into a pointer into the workspace.
    Only arrays whose first dimension grows with T (or the 2T-1 tree
    nodes) match; per-round locals such as verify's e_bar_prime[N] stay."""
    for entry in HEAP_ARRAYS:
        name, count = entry[0], entry[which]
        pat = (r'^([ \t]+)(unsigned char|uint8_t|FZ_ELEM|FP_ELEM)[ \t]+' +
               re.escape(name) +
               r'(\[[^\]\n]*\b(?:T|NUM_NODES_\w+)\b[^\]\n]*\](?:\[[^\]\n]+\])*)'
               r'(?:[ \t]*=[ \t]*\{0\})?;[ \t]*$')

        def repl(m, name=name):
            dims = re.findall(r'\[[^\]]+\]', m.group(3))
            if len(dims) == 1:
                return f'{m.group(1)}{m.group(2)} *{name} = ws->{name};'
            return f'{m.group(1)}{m.group(2)} (*{name}){"".join(dims[1:])} = ws->{name};'
        region = resub(region, pat, repl, count, f'{what}: {name}', re.M)
        # sizeof of an array that is now a pointer must name the field.
        if count:
            region = region.replace(f'sizeof({name})', f'sizeof(ws->{name})')
    return region


def patch_cross_c(s):
    s = replace(s, '#include "seedtree.h"\n',
                '#include "seedtree.h"\n#include "core/common/mem_internal.h"\n'
                + WORKSPACES, 1, 'CROSS.c includes')

    # Key generation: report an RNG failure instead of ignoring it.
    s = replace(s, 'void CROSS_keygen(sk_t *SK,', 'int CROSS_keygen(sk_t *SK,', 1, 'keygen')
    s = replace(s, '  randombytes(SK->seed_sk,KEYPAIR_SEED_LENGTH_BYTES);\n',
                '  if (randombytes(SK->seed_sk,KEYPAIR_SEED_LENGTH_BYTES) != 0)\n'
                '    return -2;\n', 1, 'keygen rng')
    s = replace(s, '  pack_fp_syn(PK->s,s);\n}\n',
                '  pack_fp_syn(PK->s,s);\n  return 0;\n}\n', 1, 'keygen end')

    sign_at = s.index('/* sign cannot fail */\nvoid CROSS_sign(')
    verify_at = s.index('/* verify returns 1 if signature is ok, 0 otherwise */\nint CROSS_verify(')
    head, sign, verify = s[:sign_at], s[sign_at:verify_at], s[verify_at:]

    sign = replace(sign, '/* sign cannot fail */\nvoid CROSS_sign(',
                   '/* libpqc-dyber: returns 0, -1 if out of memory, -2 if the RNG fails */\n'
                   'int CROSS_sign(', 1, 'sign')
    sign = replace(sign, '    memset(sig,0,sizeof(CROSS_sig_t));\n',
                   '    memset(sig,0,sizeof(CROSS_sig_t));\n'
                   '    CROSS_sign_ws_t *ws = (CROSS_sign_ws_t *)pqc_calloc(1, sizeof *ws);\n'
                   '    if (ws == NULL)\n'
                   '        return -1;\n', 1, 'sign alloc')
    sign = replace(sign, '    randombytes(root_seed,SEED_LENGTH_BYTES);\n'
                         '    randombytes(sig->salt,SALT_LENGTH_BYTES);\n',
                   '    if (randombytes(root_seed,SEED_LENGTH_BYTES) != 0 ||\n'
                   '        randombytes(sig->salt,SALT_LENGTH_BYTES) != 0) {\n'
                   '        pqc_free(ws, sizeof *ws);\n'
                   '        return -2;\n'
                   '    }\n', 1, 'sign rng')
    sign = heap_arrays(sign, 1, 'sign')
    sign = replace(sign, '            published_rsps++;\n        }\n    }\n}\n',
                   '            published_rsps++;\n        }\n    }\n'
                   '    pqc_free(ws, sizeof *ws);\n    return 0;\n}\n', 1, 'sign end')

    verify = replace(verify, '/* verify returns 1 if signature is ok, 0 otherwise */\n',
                     '/* verify returns 1 if signature is ok, 0 otherwise\n'
                     ' * (libpqc-dyber: and -1 if out of memory) */\n', 1, 'verify')
    verify = replace(verify, '                 const CROSS_sig_t *const sig){\n'
                             '    CSPRNG_STATE_T csprng_state;\n',
                     '                 const CROSS_sig_t *const sig){\n'
                     '    CSPRNG_STATE_T csprng_state;\n'
                     '    CROSS_verify_ws_t *ws = (CROSS_verify_ws_t *)pqc_calloc(1, sizeof *ws);\n'
                     '    if (ws == NULL)\n'
                     '        return -1;\n', 1, 'verify alloc')
    verify = heap_arrays(verify, 2, 'verify')
    # A VLA (the bound is a const int, not a constant expression): MSVC
    # does not support them.
    verify = replace(verify, '            uint8_t csprng_input[csprng_input_length];\n',
                     '            uint8_t csprng_input[SALT_LENGTH_BYTES+SEED_LENGTH_BYTES];\n',
                     1, 'verify VLA')
    # The reference asserts that the signature is valid (unless built with
    # SKIP_ASSERT), which aborts on any forgery or corrupted signature in a
    # build without NDEBUG. A verifier must return 0 instead.
    verify = resub(verify, r'\n[ \t]*#ifndef SKIP_ASSERT\n[ \t]*assert\(\w+\);\n[ \t]*#endif', '',
                   3, 'verify asserts')
    verify = replace(verify, '    return is_signature_ok;\n}',
                     '    pqc_free(ws, sizeof *ws);\n    return is_signature_ok;\n}', 1, 'verify end')

    s = head + sign + verify
    for name, _, _ in HEAP_ARRAYS:
        assert f'sizeof({name})' not in s, name
    return s


REJECT_COMMENT = (
    '        /* libpqc-dyber (ctgrind): this samples a secret by rejection from\n'
    '         * a fixed-length SHAKE output, discarding candidates >= {bound}. Each\n'
    '         * candidate is accepted independently of the values kept, so the\n'
    '         * outcome reveals only which candidates were discarded. Mark it\n'
    '         * public so that ctgrind checks everything else. */\n')


def ct_annotations(name, s):
    """PQC_CT_DECLASSIFY annotations for the constant-time check
    (tests/ct). They compile to nothing outside a PQC_CT_TESTING build."""
    if name == 'csprng_hash.h':
        # ct_check.h comes before parameters.h, whose one-letter macros
        # must not reach valgrind/memcheck.h.
        s = replace(s, '#include "parameters.h"\n',
                    '#include "core/common/ct_barrier.h"\n'
                    '#include "core/common/ct_check.h"\n#include "parameters.h"\n',
                    1, 'csprng_hash.h ct_check include')
        # The samplers of secrets: u_prime (csprng_fp_vec), e_bar and
        # e_bar_prime (csprng_fz_vec, and csprng_fz_inf_w for RSDP(G)).
        # The public V and W matrices and chall_1 are expanded from public
        # seeds (below) and need nothing.
        for bound, count in (('P', 1), ('Z', 2)):
            s = replace(s,
                        '        res[placed] = sub_buffer & mask;\n'
                        f'        if (res[placed] < {bound}) {{\n'
                        '           placed++;\n',
                        '        res[placed] = sub_buffer & mask;\n'
                        + REJECT_COMMENT.format(bound=bound) +
                        f'        int accept = res[placed] < {bound};\n'
                        '        PQC_CT_DECLASSIFY(&accept, sizeof accept);\n'
                        '        if (accept) {\n'
                        '           placed++;\n',
                        count, f'csprng_hash.h rejection < {bound}')
    elif name == 'fp_arith.h':
        # RESTR_TO_VAL() shifts a constant table by 8 times a secret
        # exponent. clang -O2 vectorises loops over it, and memcheck cannot
        # check the count of a vector shift, so ctgrind reports it (vector
        # shifts take constant time on x86: a limit of the checker, not a
        # leak). A barrier on the exponent keeps those loops scalar so
        # that ctgrind can check them; the value is unchanged.
        s = replace(s,
                    '#define RESTR_TO_VAL(x) ( (FP_ELEM) (RESTR_G_TABLE >> (8*(uint64_t)(x))) )\n',
                    '/* libpqc-dyber: the barrier keeps loops over this scalar, see\n'
                    ' * core/common/ct_barrier.h and ../README.md. */\n'
                    '#define RESTR_TO_VAL(x) ( (FP_ELEM) (RESTR_G_TABLE >> (8*(uint64_t)pqc_ct_barrier_u32(x))) )\n',
                    1, 'fp_arith.h RESTR_TO_VAL')
    elif name == 'CROSS.c':
        # seed_pk is half of the public key; the matrices V (and W) are
        # expanded from it, by the verifier too.
        s = replace(s,
                    '  csprng_randombytes((uint8_t *)seed_e_seed_pk,\n'
                    '                     2*KEYPAIR_SEED_LENGTH_BYTES,\n'
                    '                     &csprng_state);\n',
                    '  csprng_randombytes((uint8_t *)seed_e_seed_pk,\n'
                    '                     2*KEYPAIR_SEED_LENGTH_BYTES,\n'
                    '                     &csprng_state);\n'
                    '  /* libpqc-dyber (ctgrind): seed_pk is part of the public key. */\n'
                    '  PQC_CT_DECLASSIFY(seed_e_seed_pk[1], KEYPAIR_SEED_LENGTH_BYTES);\n',
                    3, 'CROSS.c seed_pk')
        # The salt, digest_cmt and digest_chall_2 are fields of the
        # signature. chall_1 is expanded from H(H(m) || digest_cmt || salt),
        # and chall_2 (which rounds are opened) from digest_chall_2; the
        # verifier recomputes both from the signature.
        s = replace(s,
                    '        pqc_free(ws, sizeof *ws);\n'
                    '        return -2;\n'
                    '    }\n',
                    '        pqc_free(ws, sizeof *ws);\n'
                    '        return -2;\n'
                    '    }\n'
                    '    /* libpqc-dyber (ctgrind): the salt is part of the signature. */\n'
                    '    PQC_CT_DECLASSIFY(sig->salt, SALT_LENGTH_BYTES);\n',
                    1, 'CROSS.c salt')
        s = replace(s,
                    '    hash(sig->digest_cmt, digest_cmt0_cmt1, sizeof(digest_cmt0_cmt1), HASH_DOMAIN_SEP_CONST);\n',
                    '    hash(sig->digest_cmt, digest_cmt0_cmt1, sizeof(digest_cmt0_cmt1), HASH_DOMAIN_SEP_CONST);\n'
                    '    /* libpqc-dyber (ctgrind): digest_cmt is part of the signature. */\n'
                    '    PQC_CT_DECLASSIFY(sig->digest_cmt, HASH_DIGEST_LENGTH);\n',
                    1, 'CROSS.c digest_cmt')
        s = replace(s,
                    '    hash(sig->digest_chall_2, y_digest_chall_1, sizeof(ws->y_digest_chall_1), HASH_DOMAIN_SEP_CONST);\n',
                    '    hash(sig->digest_chall_2, y_digest_chall_1, sizeof(ws->y_digest_chall_1), HASH_DOMAIN_SEP_CONST);\n'
                    '    /* libpqc-dyber (ctgrind): digest_chall_2 is part of the signature. */\n'
                    '    PQC_CT_DECLASSIFY(sig->digest_chall_2, HASH_DIGEST_LENGTH);\n',
                    1, 'CROSS.c digest_chall_2')
    return s


def patch(name, s):
    s = ct_annotations(name, patch_inner(name, s))
    return s


def patch_inner(name, s):
    if name == 'CROSS.c':
        s = patch_cross_c(s)
    elif name == 'CROSS.h':
        s = replace(s, '/* keygen cannot fail */\nvoid CROSS_keygen(',
                    '/* libpqc-dyber: returns 0, or -2 if the RNG fails */\nint CROSS_keygen(',
                    1, 'CROSS.h keygen')
        s = replace(s, '/* sign cannot fail */\nvoid CROSS_sign(',
                    '/* libpqc-dyber: returns 0, -1 if out of memory, -2 if the RNG fails */\n'
                    'int CROSS_sign(', 1, 'CROSS.h sign')
        s = replace(s, '/* verify returns 1 if signature is ok, 0 otherwise */\n',
                    '/* verify returns 1 if signature is ok, 0 otherwise\n'
                    ' * (libpqc-dyber: and -1 if out of memory) */\n', 1, 'CROSS.h verify')
    elif name == 'csprng_hash.h':
        s = resub(s, r'void randombytes\(unsigned char \* x,\s*unsigned long long xlen\);',
                  '#include "randombytes.h"', 1, 'csprng_hash.h randombytes')
    elif name == 'seedtree.c':
        # VLAs (const uint32_t bound): MSVC does not support them.
        s = replace(s, 'unsigned char csprng_input[csprng_input_len];',
                    'unsigned char csprng_input[SALT_LENGTH_BYTES + SEED_LENGTH_BYTES];',
                    3, 'seedtree VLA')
    return s


os.makedirs(DST, exist_ok=True)
for e in os.listdir(DST):
    q = os.path.join(DST, e)
    shutil.rmtree(q) if os.path.isdir(q) else os.remove(q)

for sub, files in (('include', INCLUDE), ('lib', LIB)):
    for f in files:
        s = open(os.path.join(SRC, sub, f), encoding='utf-8').read().replace('\r\n', '\n')
        s = patch(f, s)
        open(os.path.join(DST, f), 'w', encoding='utf-8', newline='\n').write(HEADER + s)

open(os.path.join(DST, 'sha3.h'), 'w', newline='\n').write('''/*
 * libpqc-dyber: replaces the reference's sha3.h. The same SHAKE wrappers
 * (SHAKE128 for category 1, SHAKE256 otherwise, as the reference selects
 * them) over the library's incremental SHAKE, with size_t lengths where
 * the reference used unsigned int.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include "core/common/hash/sha3.h"

#if defined(CATEGORY_1)
#define SHAKE_STATE_STRUCT pqc_shake128_ctx
#define CROSS_SHAKE_(f) pqc_shake128_##f
#else
#define SHAKE_STATE_STRUCT pqc_shake256_ctx
#define CROSS_SHAKE_(f) pqc_shake256_##f
#endif

static inline
void xof_shake_init(SHAKE_STATE_STRUCT *state, int val)
{
   (void)val;
   CROSS_SHAKE_(init)(state);
}

static inline
void xof_shake_update(SHAKE_STATE_STRUCT *state,
                      const unsigned char *input,
                      size_t inputByteLen)
{
   CROSS_SHAKE_(absorb)(state, (const uint8_t *)input, inputByteLen);
}

static inline
void xof_shake_final(SHAKE_STATE_STRUCT *state)
{
   CROSS_SHAKE_(finalize)(state);
}

static inline
void xof_shake_extract(SHAKE_STATE_STRUCT *state,
                       unsigned char *output,
                       size_t outputByteLen)
{
   CROSS_SHAKE_(squeeze)(state, (uint8_t *)output, outputByteLen);
}
''')

open(os.path.join(DST, 'randombytes.h'), 'w', newline='\n').write('''/*
 * libpqc-dyber: the reference's randombytes() is the library RNG, and
 * returns nonzero on failure (the reference's returned nothing).
 */
#pragma once

#include <stddef.h>
#include "pqc/rand.h"

static inline int randombytes(unsigned char *x, unsigned long long xlen)
{
   return pqc_randombytes(x, (size_t)xlen) == PQC_OK ? 0 : -1;
}
''')

# Namespace every external symbol so the six parameter sets link side by
# side: the functions the reference's headers declare (static functions
# need no prefix, each parameter set being one translation unit).
names = set()
for f in os.listdir(DST):
    if not f.endswith('.h'):
        continue
    s = open(os.path.join(DST, f), encoding='utf-8').read()
    for m in re.finditer(r'^(?!static|#)[A-Za-z_][\w \t\*]*?\b([A-Za-z_]\w*)\s*\([^;{]*?\)\s*;', s, re.M):
        names.add(m.group(1))
# Every non-static function the .c files define must be covered.
for f in LIB:
    s = open(os.path.join(DST, f), encoding='utf-8').read()
    for m in re.finditer(r'^(?!static|#)([A-Za-z_][\w \t\*]*?)\b([A-Za-z_]\w*)\s*\([^;{]*\)\s*\{', s, re.M):
        before = s[:m.start()].rstrip().rsplit('\n', 1)[-1]
        if before.strip() in ('static', 'static inline'):
            continue
        assert m.group(2) in names, f'{f}: {m.group(2)} is not namespaced'
with open(os.path.join(DST, 'namespace.h'), 'w', newline='\n') as fh:
    fh.write('/* libpqc-dyber: per-parameter-set prefixes for the vendored CROSS symbols. */\n')
    fh.write('#ifndef PQC_CROSS_NAMESPACE_H\n#define PQC_CROSS_NAMESPACE_H\n')
    fh.write('#define CROSS_NS_(p, x) pqc_cross_##p##_##x\n#define CROSS_NS2_(p, x) CROSS_NS_(p, x)\n')
    fh.write('#define CROSS_NS(x) CROSS_NS2_(CROSS_PARAMSET, x)\n')
    for n in sorted(names):
        fh.write(f'#define {n} CROSS_NS({n})\n')
    fh.write('#endif\n')
print(sorted(names))
