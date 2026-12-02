/*
 * libpqc-dyber OpenSSL 3.x Provider — Internal Header
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

#ifndef PQC_PROVIDER_H
#define PQC_PROVIDER_H

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/crypto.h>

#include <pqc/pqc.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The property every algorithm of this provider carries. Select ours with
 * the query "provider=libpqc-dyber", or prefer it with "?provider=libpqc-dyber". */
#define PQC_PROV_PROPERTY "provider=libpqc-dyber"

/* OpenSSL 3.0 - 3.4 headers lack these names; the values are OpenSSL's. */
#ifndef OSSL_SIGNATURE_PARAM_CONTEXT_STRING
# define OSSL_SIGNATURE_PARAM_CONTEXT_STRING "context-string"
#endif

/* -------------------------------------------------------------------------- */
/* Algorithm descriptors                                                       */
/* -------------------------------------------------------------------------- */

typedef enum {
    PQC_PROV_KEM = 1,
    PQC_PROV_SIG = 2
} pqc_prov_kind_t;

/*
 * How keys of an algorithm are serialised in SubjectPublicKeyInfo and
 * PKCS#8. Only algorithms with a NIST-assigned OID and a published
 * encoding have one; keys of the others exist only in memory (EVP_PKEY
 * objects, EVP_PKEY_fromdata / EVP_PKEY_todata).
 */
typedef enum {
    PQC_CODEC_NONE = 0,
    PQC_CODEC_MLKEM,   /* draft-ietf-lamps-kyber-certificates           */
    PQC_CODEC_MLDSA,   /* draft-ietf-lamps-dilithium-certificates       */
    PQC_CODEC_SLHDSA   /* RFC 9909                                       */
} pqc_codec_t;

typedef struct {
    const char     *name;        /* libpqc name; also the primary OpenSSL name */
    const char     *ossl_names;  /* colon-separated OpenSSL names and aliases  */
    pqc_prov_kind_t kind;
    pqc_codec_t     codec;
    const char     *oid;         /* dotted OID, or NULL                        */
    const char     *oid_sn;      /* OpenSSL short name for the OID, or NULL    */
    const char     *description;
} PQC_PROV_ALG;

/*
 * X(id, kind, name, ossl_names, codec, oid, oid_sn)
 *
 * The OpenSSL name lists for ML-KEM, ML-DSA and SLH-DSA are exactly the
 * ones OpenSSL 3.5's default provider registers, so both providers can be
 * loaded at once without a name conflict. The OID short names likewise
 * match OpenSSL 3.5's objects table.
 */
#define PQC_MLKEM_ARC  "2.16.840.1.101.3.4.4."
#define PQC_SIGALG_ARC "2.16.840.1.101.3.4.3."

#define PQC_PROV_ALG_LIST(X) \
    X(mlkem512,  KEM, "ML-KEM-512",  "ML-KEM-512:MLKEM512:id-alg-ml-kem-512:" PQC_MLKEM_ARC "1",  MLKEM, PQC_MLKEM_ARC "1", "id-alg-ml-kem-512") \
    X(mlkem768,  KEM, "ML-KEM-768",  "ML-KEM-768:MLKEM768:id-alg-ml-kem-768:" PQC_MLKEM_ARC "2",  MLKEM, PQC_MLKEM_ARC "2", "id-alg-ml-kem-768") \
    X(mlkem1024, KEM, "ML-KEM-1024", "ML-KEM-1024:MLKEM1024:id-alg-ml-kem-1024:" PQC_MLKEM_ARC "3", MLKEM, PQC_MLKEM_ARC "3", "id-alg-ml-kem-1024") \
    X(hqc128, KEM, "HQC-128", "HQC-128", NONE, NULL, NULL) \
    X(hqc192, KEM, "HQC-192", "HQC-192", NONE, NULL, NULL) \
    X(hqc256, KEM, "HQC-256", "HQC-256", NONE, NULL, NULL) \
    X(bikel1, KEM, "BIKE-L1", "BIKE-L1", NONE, NULL, NULL) \
    X(bikel3, KEM, "BIKE-L3", "BIKE-L3", NONE, NULL, NULL) \
    X(bikel5, KEM, "BIKE-L5", "BIKE-L5", NONE, NULL, NULL) \
    X(mce348864,  KEM, "Classic-McEliece-348864",  "Classic-McEliece-348864",  NONE, NULL, NULL) \
    X(mce460896,  KEM, "Classic-McEliece-460896",  "Classic-McEliece-460896",  NONE, NULL, NULL) \
    X(mce6688128, KEM, "Classic-McEliece-6688128", "Classic-McEliece-6688128", NONE, NULL, NULL) \
    X(mce6960119, KEM, "Classic-McEliece-6960119", "Classic-McEliece-6960119", NONE, NULL, NULL) \
    X(mce8192128, KEM, "Classic-McEliece-8192128", "Classic-McEliece-8192128", NONE, NULL, NULL) \
    X(frodo640aes,    KEM, "FrodoKEM-640-AES",    "FrodoKEM-640-AES",    NONE, NULL, NULL) \
    X(frodo640shake,  KEM, "FrodoKEM-640-SHAKE",  "FrodoKEM-640-SHAKE",  NONE, NULL, NULL) \
    X(frodo976aes,    KEM, "FrodoKEM-976-AES",    "FrodoKEM-976-AES",    NONE, NULL, NULL) \
    X(frodo976shake,  KEM, "FrodoKEM-976-SHAKE",  "FrodoKEM-976-SHAKE",  NONE, NULL, NULL) \
    X(frodo1344aes,   KEM, "FrodoKEM-1344-AES",   "FrodoKEM-1344-AES",   NONE, NULL, NULL) \
    X(frodo1344shake, KEM, "FrodoKEM-1344-SHAKE", "FrodoKEM-1344-SHAKE", NONE, NULL, NULL) \
    X(ntruhps2048509, KEM, "NTRU-HPS-2048-509", "NTRU-HPS-2048-509", NONE, NULL, NULL) \
    X(ntruhps2048677, KEM, "NTRU-HPS-2048-677", "NTRU-HPS-2048-677", NONE, NULL, NULL) \
    X(ntruhps4096821, KEM, "NTRU-HPS-4096-821", "NTRU-HPS-4096-821", NONE, NULL, NULL) \
    X(ntruhrss701,    KEM, "NTRU-HRSS-701",     "NTRU-HRSS-701",     NONE, NULL, NULL) \
    X(sntrup761,  KEM, "sntrup761",  "sntrup761",  NONE, NULL, NULL) \
    X(sntrup857,  KEM, "sntrup857",  "sntrup857",  NONE, NULL, NULL) \
    X(sntrup953,  KEM, "sntrup953",  "sntrup953",  NONE, NULL, NULL) \
    X(sntrup1013, KEM, "sntrup1013", "sntrup1013", NONE, NULL, NULL) \
    X(sntrup1277, KEM, "sntrup1277", "sntrup1277", NONE, NULL, NULL) \
    X(mlkem768_x25519, KEM, "ML-KEM-768+X25519", "ML-KEM-768+X25519", NONE, NULL, NULL) \
    X(mlkem1024_p256,  KEM, "ML-KEM-1024+P256",  "ML-KEM-1024+P256",  NONE, NULL, NULL) \
    X(mldsa44, SIG, "ML-DSA-44", "ML-DSA-44:MLDSA44:id-ml-dsa-44:" PQC_SIGALG_ARC "17", MLDSA, PQC_SIGALG_ARC "17", "id-ml-dsa-44") \
    X(mldsa65, SIG, "ML-DSA-65", "ML-DSA-65:MLDSA65:id-ml-dsa-65:" PQC_SIGALG_ARC "18", MLDSA, PQC_SIGALG_ARC "18", "id-ml-dsa-65") \
    X(mldsa87, SIG, "ML-DSA-87", "ML-DSA-87:MLDSA87:id-ml-dsa-87:" PQC_SIGALG_ARC "19", MLDSA, PQC_SIGALG_ARC "19", "id-ml-dsa-87") \
    X(slh_sha2_128s,  SIG, "SLH-DSA-SHA2-128s",  "SLH-DSA-SHA2-128s:id-slh-dsa-sha2-128s:"   PQC_SIGALG_ARC "20", SLHDSA, PQC_SIGALG_ARC "20", "id-slh-dsa-sha2-128s") \
    X(slh_sha2_128f,  SIG, "SLH-DSA-SHA2-128f",  "SLH-DSA-SHA2-128f:id-slh-dsa-sha2-128f:"   PQC_SIGALG_ARC "21", SLHDSA, PQC_SIGALG_ARC "21", "id-slh-dsa-sha2-128f") \
    X(slh_sha2_192s,  SIG, "SLH-DSA-SHA2-192s",  "SLH-DSA-SHA2-192s:id-slh-dsa-sha2-192s:"   PQC_SIGALG_ARC "22", SLHDSA, PQC_SIGALG_ARC "22", "id-slh-dsa-sha2-192s") \
    X(slh_sha2_192f,  SIG, "SLH-DSA-SHA2-192f",  "SLH-DSA-SHA2-192f:id-slh-dsa-sha2-192f:"   PQC_SIGALG_ARC "23", SLHDSA, PQC_SIGALG_ARC "23", "id-slh-dsa-sha2-192f") \
    X(slh_sha2_256s,  SIG, "SLH-DSA-SHA2-256s",  "SLH-DSA-SHA2-256s:id-slh-dsa-sha2-256s:"   PQC_SIGALG_ARC "24", SLHDSA, PQC_SIGALG_ARC "24", "id-slh-dsa-sha2-256s") \
    X(slh_sha2_256f,  SIG, "SLH-DSA-SHA2-256f",  "SLH-DSA-SHA2-256f:id-slh-dsa-sha2-256f:"   PQC_SIGALG_ARC "25", SLHDSA, PQC_SIGALG_ARC "25", "id-slh-dsa-sha2-256f") \
    X(slh_shake_128s, SIG, "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128s:id-slh-dsa-shake-128s:" PQC_SIGALG_ARC "26", SLHDSA, PQC_SIGALG_ARC "26", "id-slh-dsa-shake-128s") \
    X(slh_shake_128f, SIG, "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-128f:id-slh-dsa-shake-128f:" PQC_SIGALG_ARC "27", SLHDSA, PQC_SIGALG_ARC "27", "id-slh-dsa-shake-128f") \
    X(slh_shake_192s, SIG, "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192s:id-slh-dsa-shake-192s:" PQC_SIGALG_ARC "28", SLHDSA, PQC_SIGALG_ARC "28", "id-slh-dsa-shake-192s") \
    X(slh_shake_192f, SIG, "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-192f:id-slh-dsa-shake-192f:" PQC_SIGALG_ARC "29", SLHDSA, PQC_SIGALG_ARC "29", "id-slh-dsa-shake-192f") \
    X(slh_shake_256s, SIG, "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256s:id-slh-dsa-shake-256s:" PQC_SIGALG_ARC "30", SLHDSA, PQC_SIGALG_ARC "30", "id-slh-dsa-shake-256s") \
    X(slh_shake_256f, SIG, "SLH-DSA-SHAKE-256f", "SLH-DSA-SHAKE-256f:id-slh-dsa-shake-256f:" PQC_SIGALG_ARC "31", SLHDSA, PQC_SIGALG_ARC "31", "id-slh-dsa-shake-256f") \
    X(fndsa512,  SIG, "FN-DSA-512",  "FN-DSA-512",  NONE, NULL, NULL) \
    X(fndsa1024, SIG, "FN-DSA-1024", "FN-DSA-1024", NONE, NULL, NULL) \
    X(sphincs_sha2_128s,  SIG, "SPHINCS+-SHA2-128s",  "SPHINCS+-SHA2-128s",  NONE, NULL, NULL) \
    X(sphincs_sha2_128f,  SIG, "SPHINCS+-SHA2-128f",  "SPHINCS+-SHA2-128f",  NONE, NULL, NULL) \
    X(sphincs_sha2_192s,  SIG, "SPHINCS+-SHA2-192s",  "SPHINCS+-SHA2-192s",  NONE, NULL, NULL) \
    X(sphincs_sha2_192f,  SIG, "SPHINCS+-SHA2-192f",  "SPHINCS+-SHA2-192f",  NONE, NULL, NULL) \
    X(sphincs_sha2_256s,  SIG, "SPHINCS+-SHA2-256s",  "SPHINCS+-SHA2-256s",  NONE, NULL, NULL) \
    X(sphincs_sha2_256f,  SIG, "SPHINCS+-SHA2-256f",  "SPHINCS+-SHA2-256f",  NONE, NULL, NULL) \
    X(sphincs_shake_128s, SIG, "SPHINCS+-SHAKE-128s", "SPHINCS+-SHAKE-128s", NONE, NULL, NULL) \
    X(sphincs_shake_128f, SIG, "SPHINCS+-SHAKE-128f", "SPHINCS+-SHAKE-128f", NONE, NULL, NULL) \
    X(sphincs_shake_192s, SIG, "SPHINCS+-SHAKE-192s", "SPHINCS+-SHAKE-192s", NONE, NULL, NULL) \
    X(sphincs_shake_192f, SIG, "SPHINCS+-SHAKE-192f", "SPHINCS+-SHAKE-192f", NONE, NULL, NULL) \
    X(sphincs_shake_256s, SIG, "SPHINCS+-SHAKE-256s", "SPHINCS+-SHAKE-256s", NONE, NULL, NULL) \
    X(sphincs_shake_256f, SIG, "SPHINCS+-SHAKE-256f", "SPHINCS+-SHAKE-256f", NONE, NULL, NULL) \
    X(mayo1, SIG, "MAYO-1", "MAYO-1", NONE, NULL, NULL) \
    X(mayo2, SIG, "MAYO-2", "MAYO-2", NONE, NULL, NULL) \
    X(mayo3, SIG, "MAYO-3", "MAYO-3", NONE, NULL, NULL) \
    X(mayo5, SIG, "MAYO-5", "MAYO-5", NONE, NULL, NULL) \
    X(uov_i,   SIG, "UOV-Is",   "UOV-Is",   NONE, NULL, NULL) \
    X(uov_iii, SIG, "UOV-IIIs", "UOV-IIIs", NONE, NULL, NULL) \
    X(uov_v,   SIG, "UOV-Vs",   "UOV-Vs",   NONE, NULL, NULL) \
    X(snova_24_5_4,  SIG, "SNOVA-24-5-4",  "SNOVA-24-5-4",  NONE, NULL, NULL) \
    X(snova_25_8_3,  SIG, "SNOVA-25-8-3",  "SNOVA-25-8-3",  NONE, NULL, NULL) \
    X(snova_28_17_3, SIG, "SNOVA-28-17-3", "SNOVA-28-17-3", NONE, NULL, NULL) \
    X(cross_128_fast,  SIG, "CROSS-RSDP-128-fast",  "CROSS-RSDP-128-fast",  NONE, NULL, NULL) \
    X(cross_128_small, SIG, "CROSS-RSDP-128-small", "CROSS-RSDP-128-small", NONE, NULL, NULL) \
    X(cross_192_fast,  SIG, "CROSS-RSDP-192-fast",  "CROSS-RSDP-192-fast",  NONE, NULL, NULL) \
    X(cross_192_small, SIG, "CROSS-RSDP-192-small", "CROSS-RSDP-192-small", NONE, NULL, NULL) \
    X(cross_256_fast,  SIG, "CROSS-RSDP-256-fast",  "CROSS-RSDP-256-fast",  NONE, NULL, NULL) \
    X(cross_256_small, SIG, "CROSS-RSDP-256-small", "CROSS-RSDP-256-small", NONE, NULL, NULL) \
    X(lms_h10, SIG, "LMS-SHA256-H10", "LMS-SHA256-H10", NONE, NULL, NULL) \
    X(lms_h15, SIG, "LMS-SHA256-H15", "LMS-SHA256-H15", NONE, NULL, NULL) \
    X(lms_h20, SIG, "LMS-SHA256-H20", "LMS-SHA256-H20", NONE, NULL, NULL) \
    X(lms_h25, SIG, "LMS-SHA256-H25", "LMS-SHA256-H25", NONE, NULL, NULL) \
    X(xmss_10, SIG, "XMSS-SHA2-10-256", "XMSS-SHA2-10-256", NONE, NULL, NULL) \
    X(xmss_16, SIG, "XMSS-SHA2-16-256", "XMSS-SHA2-16-256", NONE, NULL, NULL) \
    X(xmss_20, SIG, "XMSS-SHA2-20-256", "XMSS-SHA2-20-256", NONE, NULL, NULL) \
    X(mldsa65_ed25519, SIG, "ML-DSA-65+Ed25519", "ML-DSA-65+Ed25519", NONE, NULL, NULL) \
    X(mldsa87_p256,    SIG, "ML-DSA-87+P256",    "ML-DSA-87+P256",    NONE, NULL, NULL)

#define PQC_PROV_X_ENUM(id, kind, name, names, codec, oid, sn) PQC_ALG_##id,
enum { PQC_PROV_ALG_LIST(PQC_PROV_X_ENUM) PQC_ALG_COUNT };

extern const PQC_PROV_ALG pqc_prov_algs[PQC_ALG_COUNT];

/* Per-algorithm keymgmt and decoder dispatch tables, indexed like
 * pqc_prov_algs (pqc_keymgmt_prov.c, pqc_codec_prov.c). */
extern const OSSL_DISPATCH *const pqc_keymgmt_dispatch[PQC_ALG_COUNT];
extern const OSSL_DISPATCH *const pqc_decoder_dispatch[PQC_ALG_COUNT];

/* Shared dispatch tables (the key object carries the algorithm). */
extern const OSSL_DISPATCH pqc_kem_dispatch[];
extern const OSSL_DISPATCH pqc_signature_dispatch[];
extern const OSSL_DISPATCH pqc_encoder_der_pki_dispatch[];
extern const OSSL_DISPATCH pqc_encoder_pem_pki_dispatch[];
extern const OSSL_DISPATCH pqc_encoder_der_spki_dispatch[];
extern const OSSL_DISPATCH pqc_encoder_pem_spki_dispatch[];
extern const OSSL_DISPATCH pqc_encoder_text_dispatch[];

/* -------------------------------------------------------------------------- */
/* Provider context                                                            */
/* -------------------------------------------------------------------------- */

typedef struct pqc_prov_ctx_s {
    const OSSL_CORE_HANDLE *handle;
    char buildinfo[64];
    OSSL_ALGORITHM *keymgmt;
    OSSL_ALGORITHM *kem;
    OSSL_ALGORITHM *signature;
    OSSL_ALGORITHM *encoder;
    OSSL_ALGORITHM *decoder;
} PQC_PROV_CTX;

/* Core upcalls, filled in by OSSL_provider_init (pqc_provider.c). */
extern OSSL_FUNC_BIO_read_ex_fn  *pqc_core_bio_read_ex;
extern OSSL_FUNC_BIO_write_ex_fn *pqc_core_bio_write_ex;

/* Raise an error on OpenSSL's error queue through the core. */
#define PQC_R_INVALID_KEY          1
#define PQC_R_MISSING_KEY          2
#define PQC_R_BUFFER_TOO_SMALL     3
#define PQC_R_OPERATION_FAILED     4
#define PQC_R_NOT_SUPPORTED        5
#define PQC_R_BAD_ENCODING         6
#define PQC_R_STATEFUL_KEY         7
#define PQC_R_INVALID_ARGUMENT     8
void pqc_prov_raise(const PQC_PROV_CTX *ctx, int reason, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 3, 4)))
#endif
    ;
#define PQC_RAISE(reason, ...) pqc_prov_raise(NULL, (reason), __VA_ARGS__)

/* -------------------------------------------------------------------------- */
/* Key object                                                                  */
/* -------------------------------------------------------------------------- */

typedef struct pqc_prov_key_s {
    const PQC_PROV_ALG *alg;
    PQC_KEM *kem;        /* set when alg->kind == PQC_PROV_KEM */
    PQC_SIG *sig;        /* set when alg->kind == PQC_PROV_SIG */
    int      stateful;   /* LMS / XMSS: signing updates priv */

    uint8_t *pub;
    size_t   pub_len;
    uint8_t *priv;
    size_t   priv_len;
    int      has_pub;
    int      has_priv;

    int            refcnt;
    CRYPTO_RWLOCK *lock;   /* refcount and stateful signing */
} PQC_PROV_KEY;

PQC_PROV_KEY *pqc_prov_key_new(const PQC_PROV_ALG *alg);
int  pqc_prov_key_up_ref(PQC_PROV_KEY *key);
void pqc_prov_key_free(PQC_PROV_KEY *key);

/*
 * Install key material. pub and/or priv may be NULL. Lengths must be exact.
 * A missing public key is derived from the private key where the format
 * embeds it (ML-KEM, SLH-DSA, SPHINCS+); when both are given they are
 * checked against each other. Returns 1 on success.
 */
int pqc_prov_key_set(PQC_PROV_KEY *key,
                     const uint8_t *pub, size_t pub_len,
                     const uint8_t *priv, size_t priv_len);

int pqc_prov_security_bits(const PQC_PROV_KEY *key);

/* DER-encoded OID for alg (NULL if it has none). */
const uint8_t *pqc_prov_oid_der(const PQC_PROV_ALG *alg, size_t *len);

/* Algorithm whose index this is. */
static inline size_t pqc_prov_alg_index(const PQC_PROV_ALG *alg)
{
    return (size_t)(alg - pqc_prov_algs);
}

#ifdef __cplusplus
}
#endif

#endif /* PQC_PROVIDER_H */
