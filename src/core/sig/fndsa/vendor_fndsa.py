"""Vendor the Falcon round 3 reference implementation into src/core/sig/fndsa/ref.

Source: falcon-round3.zip from https://falcon-sign.info/ (the round 3
submission package, 2020-10-01; SHA-256
d625407dbda9e5835f610aaeba1147e029988a6610e0107dfd292033138e1d47), MIT
licence. The code is Reference_Implementation/falcon512/falcon512int, the
integer-only build (floating point emulated with integer operations,
FALCON_FPEMU); falcon1024int is the same code, which this script checks.

Run from the repository root:
    python src/core/sig/fndsa/vendor_fndsa.py <extracted falcon-round3 directory>
"""
import os
import sys

SRC = sys.argv[1]
DST = 'src/core/sig/fndsa/ref'
REF512 = os.path.join(SRC, 'Reference_Implementation/falcon512/falcon512int')
REF1024 = os.path.join(SRC, 'Reference_Implementation/falcon1024/falcon1024int')

# shake.c is replaced by the library's SHAKE256; nist.c and api.h (the NIST
# API wrapper, one per degree) are replaced by ../fndsa.c.
FILES = ['codec.c', 'common.c', 'fft.c', 'fpr.c', 'fpr.h', 'inner.h',
         'keygen.c', 'rng.c', 'sign.c', 'vrfy.c']

HEADER = ('/*\n'
          ' * Vendored from the Falcon round 3 reference implementation\n'
          ' * (falcon-round3.zip from https://falcon-sign.info/,\n'
          ' * Reference_Implementation/falcon512/falcon512int, which is\n'
          ' * identical to falcon1024int), MIT licence (below). Changes for\n'
          ' * libpqc-dyber: global symbols are prefixed pqc_fndsa_ (FALCON_PREFIX)\n'
          ' * SHAKE256 is the library\'s (inner.h), fpr_floor() keeps its\n'
          ' * select branch-free under optimisation (fpr.h), and for the\n'
          ' * constant-time check rejection-sampling outcomes are marked public\n'
          ' * (fndsa_ct_public), the secret-key checks in codec.c and vrfy.c\n'
          ' * no longer branch per coefficient, and value barriers keep clang\n'
          ' * from branching in zint_norm_zero() and from vectorising\n'
          ' * fpr_rint(). See ../README.md.\n'
          ' */\n')

OLD_PREFIX = '#define FALCON_PREFIX   falcon_inner\n'
NEW_PREFIX = '#define FALCON_PREFIX   pqc_fndsa\n'

OLD_SHAKE = '''typedef struct {
	union {
		uint64_t A[25];
		uint8_t dbuf[200];
	} st;
	uint64_t dptr;
} inner_shake256_context;

#define inner_shake256_init      Zf(i_shake256_init)
#define inner_shake256_inject    Zf(i_shake256_inject)
#define inner_shake256_flip      Zf(i_shake256_flip)
#define inner_shake256_extract   Zf(i_shake256_extract)

void Zf(i_shake256_init)(
	inner_shake256_context *sc);
void Zf(i_shake256_inject)(
	inner_shake256_context *sc, const uint8_t *in, size_t len);
void Zf(i_shake256_flip)(
	inner_shake256_context *sc);
void Zf(i_shake256_extract)(
	inner_shake256_context *sc, uint8_t *out, size_t len);
'''

NEW_SHAKE = '''/*
 * libpqc-dyber: the library's incremental SHAKE256 replaces shake.c.
 * inject = absorb, flip = finalize (pad and switch to output),
 * extract = squeeze; the output stream is the same.
 */
#include "core/common/hash/sha3.h"

typedef pqc_shake256_ctx inner_shake256_context;

#define inner_shake256_init(sc)               pqc_shake256_init(sc)
#define inner_shake256_inject(sc, in, len) \\
	pqc_shake256_absorb((sc), (const uint8_t *)(in), (len))
#define inner_shake256_flip(sc)               pqc_shake256_finalize(sc)
#define inner_shake256_extract(sc, out, len) \\
	pqc_shake256_squeeze((sc), (uint8_t *)(out), (len))
'''


# fpr_floor(): gcc -O2 turns the final branch-free select into a conditional
# jump on whether |x| < 0.5, and the Gaussian sampler calls it on its secret
# centre (found by ctgrind). The mask goes through a value barrier instead.
OLD_FLOOR_HEAD = 'static inline int64_t\nfpr_floor(fpr x)\n'
NEW_FLOOR_HEAD = '''/*
 * libpqc-dyber: an optimisation barrier. The compiler can no longer see
 * that v is a 0/all-ones mask, so it cannot turn a masked select into a
 * branch.
 */
static inline uint64_t
fpr_value_barrier(uint64_t v)
{
#if defined(__GNUC__) || defined(__clang__)
	__asm__ ("" : "+r" (v));
#else
	volatile uint64_t w = v;
	v = w;
#endif
	return v;
}

static inline int64_t
fpr_floor(fpr x)
'''
OLD_FLOOR_SELECT = '\txi ^= (xi ^ -(int64_t)t) & -(int64_t)((uint32_t)(63 - cc) >> 31);\n'
NEW_FLOOR_SELECT = '''\t/*
\t * libpqc-dyber: the mask goes through fpr_value_barrier(); gcc -O2
\t * otherwise compiles this select to a branch on |x| < 0.5, which
\t * the Gaussian sampler evaluates on its secret centre.
\t */
\txi ^= (xi ^ -(int64_t)t)
\t\t& (int64_t)fpr_value_barrier(
\t\t\t-(uint64_t)((uint32_t)(63 - cc) >> 31));
'''


# ---------------------------------------------------------------------------
# Constant-time check (tests/ct, ctgrind). ctgrind reports every branch on a
# value derived from the RNG. Each remaining site in the reference is one of:
#
#  - a decision the algorithm makes public: whether a rejection-sampled
#    candidate is kept (the rejected one is discarded), or a step the
#    specification says need not be constant-time. Those are wrapped in
#    fndsa_ct_public(), which marks the decision public and returns it.
#  - a validity check on the secret key that returned at the first bad
#    coefficient. Those now check every coefficient without branching and
#    mark only the overall result public; every valid key passes them.
#  - values that are public outputs (the public key h, the nonce and s2),
#    which ../fndsa.c marks public where it publishes them.
#
# None of this changes what the functions compute for valid inputs.
# ---------------------------------------------------------------------------

CT_HELPER_ANCHOR = '#include "core/common/hash/sha3.h"\n'
CT_HELPER = '''#include "core/common/hash/sha3.h"
#include "core/common/ct_barrier.h"
#include "core/common/ct_check.h"

/*
 * libpqc-dyber: returns b, and marks it public for the constant-time
 * check (tests/ct; PQC_CT_DECLASSIFY does nothing in other builds). Used
 * only on decisions that the algorithm makes public; each use says why.
 */
static inline int
fndsa_ct_public(int b)
{
	PQC_CT_DECLASSIFY(&b, sizeof b);
	return b;
}
'''


def func_span(s, head):
    """Start and end of the function whose definition starts with head."""
    assert s.count(head) == 1, head
    a = s.index(head)
    b = s.index('\n}\n', a) + 3
    return a, b


def sub_in_func(s, head, old, new, count=1):
    a, b = func_span(s, head)
    body = s[a:b]
    assert body.count(old) == count, f'{head!r}: {old!r} x {body.count(old)}'
    return s[:a] + body.replace(old, new) + s[b:]


def sub_all(s, old, new, count, what):
    assert s.count(old) == count, f'{what}: {old!r} x {s.count(old)}'
    return s.replace(old, new)


def ct_sign_c(s):
    # SamplerZ (spec algorithm 15) is isochronous: the rejection rate does
    # not depend on the centre or sigma (ccs = sigma_min / sigma).
    s = sub_in_func(s, 'Zf(sampler)(void *ctx, fpr mu, fpr isigma)\n',
        '\t\tif (BerExp(&spc->p, x, ccs)) {\n',
        '\t\t/*\n'
        '\t\t * libpqc-dyber (ctgrind): rejection sampling. SamplerZ\n'
        '\t\t * (algorithm 15 of the specification) is isochronous: the\n'
        '\t\t * acceptance rate depends on neither the centre nor sigma\n'
        '\t\t * (that is what the ccs scaling is for), and a rejected z\n'
        '\t\t * is discarded. The outcome is marked public.\n'
        '\t\t */\n'
        '\t\tif (fndsa_ct_public(BerExp(&spc->p, x, ccs))) {\n')
    # BerExp's lazy comparison: algorithm 14, line 9 of the specification
    # says the loop "does not need to be done in constant-time".
    s = sub_in_func(s, 'BerExp(prng *p, fpr x, fpr ccs)\n',
        '\t} while (!w && i > 0);\n',
        '\t\t/*\n'
        '\t\t * libpqc-dyber (ctgrind): the comparison is lazy, and the\n'
        '\t\t * specification (algorithm 14, line 9) says this loop\n'
        '\t\t * "does not need to be done in constant-time". It runs\n'
        '\t\t * again only when a fresh random byte equals the byte of z\n'
        '\t\t * (probability 1/256 whatever z is), and the number of\n'
        '\t\t * bytes it reads is part of the specified algorithm.\n'
        '\t\t */\n'
        '\t} while (fndsa_ct_public(!w) && i > 0);\n')
    # The whole signature is restarted if (s1, s2) is not short enough.
    s = sub_all(s, '\tif (Zf(is_short_half)(sqn, s2tmp, logn)) {\n',
        '\t/*\n'
        '\t * libpqc-dyber (ctgrind): if (s1, s2) is too long, the\n'
        '\t * signature is discarded and signing restarts with fresh\n'
        '\t * randomness, as the specification does. The outcome is\n'
        '\t * marked public.\n'
        '\t */\n'
        '\tif (fndsa_ct_public(Zf(is_short_half)(sqn, s2tmp, logn))) {\n',
        2, 'sign.c: is_short_half')
    return s


def rk(indent):
    """The comment on each of key generation's rejection tests."""
    return (f'{indent}/* libpqc-dyber (ctgrind): key generation discards (f, g)\n'
            f'{indent} * and starts again when this fails, so the outcome is\n'
            f'{indent} * marked public. */\n')


def ct_keygen_c(s):
    s = sub_in_func(s, 'poly_small_mkgauss(RNG_CONTEXT *rng, int8_t *f, unsigned logn)\n',
        '\t\tif (s < -127 || s > 127) {\n',
        '\t\t/*\n'
        '\t\t * libpqc-dyber (ctgrind): rejection sampling of one\n'
        '\t\t * coefficient; a rejected s is discarded. The outcome is\n'
        '\t\t * marked public. (With N = 512 or 1024 it never happens.)\n'
        '\t\t */\n'
        '\t\tif (fndsa_ct_public((s < -127) | (s > 127))) {\n')
    s = sub_in_func(s, 'poly_small_mkgauss(RNG_CONTEXT *rng, int8_t *f, unsigned logn)\n',
        '\t\t\tif ((mod2 ^ (unsigned)(s & 1)) == 0) {\n',
        '\t\t\t/*\n'
        '\t\t\t * libpqc-dyber (ctgrind): the last coefficient is\n'
        '\t\t\t * drawn again until the sum is odd; a rejected s is\n'
        '\t\t\t * discarded. The number of draws depends on mod2 only\n'
        '\t\t\t * through how far the Gaussian is from being equally\n'
        '\t\t\t * often odd and even, which is negligible. The outcome\n'
        '\t\t\t * is marked public.\n'
        '\t\t\t */\n'
        '\t\t\tif (fndsa_ct_public((mod2 ^ (unsigned)(s & 1)) == 0)) {\n')
    head = 'Zf(keygen)(inner_shake256_context *rng,\n'
    s = sub_in_func(s, head,
        '\t\t\tif (f[u] >= lim || f[u] <= -lim\n'
        '\t\t\t\t|| g[u] >= lim || g[u] <= -lim)\n',
        rk('\t\t\t') +
        '\t\t\tif (fndsa_ct_public((f[u] >= lim) | (f[u] <= -lim)\n'
        '\t\t\t\t| (g[u] >= lim) | (g[u] <= -lim)))\n')
    s = sub_in_func(s, head,
        '\t\tif (norm >= 16823) {\n',
        rk('\t\t') +
        '\t\tif (fndsa_ct_public(norm >= 16823)) {\n')
    s = sub_in_func(s, head,
        '\t\tif (!fpr_lt(bnorm, fpr_bnorm_max)) {\n',
        rk('\t\t') +
        '\t\tif (fndsa_ct_public(!fpr_lt(bnorm, fpr_bnorm_max))) {\n')
    # Failures inside the NTRU solver: the reference's own comments note
    # that each one makes key generation discard (f, g).
    s = sub_in_func(s, 'poly_big_to_small(int8_t *d, const uint32_t *s, int lim, unsigned logn)\n',
        '\t\tif (z < -lim || z > lim) {\n',
        rk('\t\t') +
        '\t\tif (fndsa_ct_public((z < -lim) | (z > lim))) {\n')
    s = sub_in_func(s, 'solve_NTRU_deepest(unsigned logn_top,\n',
        '\tif (!zint_bezout(Gp, Fp, fp, gp, len, t1)) {\n',
        rk('\t') +
        '\tif (!fndsa_ct_public(zint_bezout(Gp, Fp, fp, gp, len, t1))) {\n')
    s = sub_in_func(s, 'solve_NTRU_deepest(unsigned logn_top,\n',
        '\tif (zint_mul_small(Fp, len, q) != 0\n'
        '\t\t|| zint_mul_small(Gp, len, q) != 0)\n',
        rk('\t') +
        '\tif (fndsa_ct_public(zint_mul_small(Fp, len, q) != 0)\n'
        '\t\t|| fndsa_ct_public(zint_mul_small(Gp, len, q) != 0))\n')
    s = sub_in_func(s, 'solve_NTRU_intermediate(unsigned logn_top,\n',
        '\t\t\tif (!fpr_lt(fpr_mtwo31m1, xv)\n'
        '\t\t\t\t|| !fpr_lt(xv, fpr_ptwo31m1))\n',
        rk('\t\t\t') +
        '\t\t\tif (fndsa_ct_public(!fpr_lt(fpr_mtwo31m1, xv))\n'
        '\t\t\t\t|| fndsa_ct_public(!fpr_lt(xv, fpr_ptwo31m1)))\n')
    s = sub_in_func(s, 'solve_NTRU_binary_depth1(unsigned logn_top,\n',
        '\t\tif (!fpr_lt(z, fpr_ptwo63m1) || !fpr_lt(fpr_mtwo63m1, z)) {\n',
        rk('\t\t') +
        '\t\tif (fndsa_ct_public(!fpr_lt(z, fpr_ptwo63m1))\n'
        '\t\t\t|| fndsa_ct_public(!fpr_lt(fpr_mtwo63m1, z))) {\n')
    s = sub_in_func(s, 'solve_NTRU(unsigned logn, int8_t *F, int8_t *G,\n',
        '\t\tif (z != r) {\n',
        rk('\t\t') +
        '\t\tif (fndsa_ct_public(z != r)) {\n')
    return s


def ct_vrfy_c(s):
    s = sub_in_func(s, 'Zf(compute_public)(uint16_t *h,\n',
        '\t\tif (tt[u] == 0) {\n',
        '\t\t/*\n'
        '\t\t * libpqc-dyber (ctgrind): f is not invertible mod q. Key\n'
        '\t\t * generation (the only caller) then discards (f, g) and\n'
        '\t\t * starts again, so the outcome is marked public.\n'
        '\t\t */\n'
        '\t\tif (fndsa_ct_public(tt[u] == 0)) {\n')
    # complete_private() recomputes G from the decoded secret key. Its two
    # checks (f invertible mod q, G in range) pass for every valid key;
    # check all coefficients without branching, and mark only the result
    # public. mq_div_12289() by zero is defined (it returns 0).
    head = 'Zf(complete_private)(int8_t *G,\n'
    s = sub_in_func(s, head,
        '\tsize_t u, n;\n\tuint16_t *t1, *t2;\n',
        '\tsize_t u, n;\n\tuint16_t *t1, *t2;\n'
        '\tunsigned bad; /* libpqc-dyber: see below */\n')
    s = sub_in_func(s, head,
        '\tfor (u = 0; u < n; u ++) {\n'
        '\t\tif (t2[u] == 0) {\n'
        '\t\t\treturn 0;\n'
        '\t\t}\n',
        '\t/*\n'
        '\t * libpqc-dyber (ctgrind): the checks below no longer return\n'
        '\t * at the first bad coefficient of the secret key; they\n'
        '\t * collect the result in bad, and only that is marked public.\n'
        '\t * Every valid key passes them.\n'
        '\t */\n'
        '\tbad = 0;\n'
        '\tfor (u = 0; u < n; u ++) {\n'
        '\t\tbad |= (unsigned)(t2[u] == 0);\n')
    s = sub_in_func(s, head,
        '\t\tif (gi < -127 || gi > +127) {\n'
        '\t\t\treturn 0;\n'
        '\t\t}\n'
        '\t\tG[u] = (int8_t)gi;\n'
        '\t}\n'
        '\treturn 1;\n',
        '\t\tbad |= (unsigned)((gi < -127) | (gi > +127));\n'
        '\t\tG[u] = (int8_t)gi;\n'
        '\t}\n'
        '\tif (fndsa_ct_public(bad != 0)) {\n'
        '\t\treturn 0;\n'
        '\t}\n'
        '\treturn 1;\n')
    return s


def ct_codec_c(s):
    # The secret key's encoder and decoder: the same change as in
    # complete_private(). The encoder's range check passes for every key
    # keygen() produces; the decoder's rejects only an encoding that no
    # valid key has.
    head = 'Zf(trim_i8_encode)(\n'
    s = sub_in_func(s, head,
        '\tfor (u = 0; u < n; u ++) {\n'
        '\t\tif (x[u] < minv || x[u] > maxv) {\n'
        '\t\t\treturn 0;\n'
        '\t\t}\n'
        '\t}\n',
        '\t/*\n'
        '\t * libpqc-dyber (ctgrind): check every coefficient of the\n'
        '\t * secret polynomial without branching, and mark only the\n'
        '\t * result public; every key that keygen() produces passes.\n'
        '\t */\n'
        '\tbad = 0;\n'
        '\tfor (u = 0; u < n; u ++) {\n'
        '\t\tbad |= (unsigned)((x[u] < minv) | (x[u] > maxv));\n'
        '\t}\n'
        '\tif (fndsa_ct_public(bad != 0)) {\n'
        '\t\treturn 0;\n'
        '\t}\n')
    s = sub_in_func(s, head,
        '\tuint32_t acc, mask;\n\tunsigned acc_len;\n',
        '\tuint32_t acc, mask;\n\tunsigned acc_len;\n'
        '\tunsigned bad; /* libpqc-dyber: see below */\n')
    head = 'Zf(trim_i8_decode)(\n'
    s = sub_in_func(s, head,
        '\tuint32_t acc, mask1, mask2;\n\tunsigned acc_len;\n',
        '\tuint32_t acc, mask1, mask2;\n\tunsigned acc_len;\n'
        '\tunsigned bad; /* libpqc-dyber: see below */\n')
    s = sub_in_func(s, head,
        '\tu = 0;\n\tacc = 0;\n',
        '\tu = 0;\n\tbad = 0;\n\tacc = 0;\n')
    s = sub_in_func(s, head,
        '\t\t\tif (w == -mask2) {\n'
        '\t\t\t\t/*\n'
        '\t\t\t\t * The -2^(bits-1) value is forbidden.\n'
        '\t\t\t\t */\n'
        '\t\t\t\treturn 0;\n'
        '\t\t\t}\n',
        '\t\t\t/*\n'
        '\t\t\t * The -2^(bits-1) value is forbidden.\n'
        '\t\t\t * libpqc-dyber (ctgrind): noted in bad instead of\n'
        '\t\t\t * returning at once, so that decoding the secret key\n'
        '\t\t\t * does not branch on it; checked after the loop.\n'
        '\t\t\t */\n'
        '\t\t\tbad |= (unsigned)(w == -mask2);\n')
    s = sub_in_func(s, head,
        '\tif ((acc & (((uint32_t)1 << acc_len) - 1)) != 0) {\n',
        '\tif (fndsa_ct_public(bad != 0)) {\n'
        '\t\treturn 0;\n'
        '\t}\n'
        '\tif ((acc & (((uint32_t)1 << acc_len) - 1)) != 0) {\n')
    return s


def ct_fpr_h(s):
    # clang -O2 vectorises loops over fpr_rint() (signing's s2 loop, the
    # NTRU solver's rounding loops). The vector code shifts by the secret
    # exponent with a vector shift whose count memcheck cannot track, so
    # ctgrind reports every such shift. Vector shifts take constant time
    # on x86, so this is a limit of the checker, not a leak, but it hides
    # the rest of these loops from it. A barrier on the per-element
    # exponent keeps them scalar (and does not change the result).
    return sub_in_func(s, 'fpr_rint(fpr x)\n',
        '\te = 1085 - ((int)(x >> 52) & 0x7FF);\n',
        '\te = 1085 - ((int)(x >> 52) & 0x7FF);\n'
        '\t/* libpqc-dyber: keeps loops over fpr_rint() scalar, see\n'
        '\t * core/common/ct_barrier.h and ../README.md. */\n'
        '\te = (int)pqc_ct_barrier_u32((uint32_t)e);\n')


def ct_keygen_c_clang(s):
    # zint_norm_zero(): clang -O2 turns the masked update of r into a
    # branch on r (secret, in key generation).
    return sub_in_func(s, 'zint_norm_zero(uint32_t *restrict x, const uint32_t *restrict p, size_t len)\n',
        '\t\tr |= cc & ((r & 1) - 1);\n',
        '\t\t/* libpqc-dyber: the barrier keeps clang from branching on r\n'
        '\t\t * (core/common/ct_barrier.h). */\n'
        '\t\tr |= cc & pqc_ct_barrier_u32((r & 1) - 1);\n')


CT_PATCHES = {'sign.c': ct_sign_c,
              'keygen.c': lambda s: ct_keygen_c_clang(ct_keygen_c(s)),
              'vrfy.c': ct_vrfy_c, 'codec.c': ct_codec_c, 'fpr.h': ct_fpr_h}


def read(path):
    with open(path, encoding='utf-8') as fh:
        return fh.read().replace('\r\n', '\n')


os.makedirs(DST, exist_ok=True)
for e in os.listdir(DST):
    os.remove(os.path.join(DST, e))

for f in FILES:
    s = read(os.path.join(REF512, f))
    assert s == read(os.path.join(REF1024, f)), f + ': falcon512int and falcon1024int differ'
    if f == 'inner.h':
        assert s.count(OLD_PREFIX) == 1, 'inner.h: FALCON_PREFIX anchor'
        s = s.replace(OLD_PREFIX, NEW_PREFIX)
        assert s.count(OLD_SHAKE) == 1, 'inner.h: SHAKE256 anchor'
        s = s.replace(OLD_SHAKE, NEW_SHAKE)
        assert s.count(CT_HELPER_ANCHOR) == 1, 'inner.h: ct helper anchor'
        s = s.replace(CT_HELPER_ANCHOR, CT_HELPER)
    if f in CT_PATCHES:
        s = CT_PATCHES[f](s)
    if f == 'fpr.h':
        assert s.count(OLD_FLOOR_HEAD) == 1, 'fpr.h: fpr_floor anchor'
        s = s.replace(OLD_FLOOR_HEAD, NEW_FLOOR_HEAD)
        assert s.count(OLD_FLOOR_SELECT) == 1, 'fpr.h: fpr_floor select anchor'
        s = s.replace(OLD_FLOOR_SELECT, NEW_FLOOR_SELECT)
    with open(os.path.join(DST, f), 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(HEADER + s)
print('vendored', len(FILES), 'files into', DST)
