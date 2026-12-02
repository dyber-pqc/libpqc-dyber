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
          ' * and SHAKE256 is the library\'s (inner.h). See ../README.md.\n'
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
    with open(os.path.join(DST, f), 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(HEADER + s)
print('vendored', len(FILES), 'files into', DST)
