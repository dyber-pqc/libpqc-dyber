/* libpqc-dyber Conan test_package: an ML-KEM-768 round trip. */
#include <pqc/pqc.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    PQC_KEM *kem;
    uint8_t *pk, *sk, *ct, *ss1, *ss2;
    int ok;

    if (pqc_init() != PQC_OK || (kem = pqc_kem_new("ML-KEM-768")) == NULL)
        return 1;
    pk = malloc(pqc_kem_public_key_size(kem));
    sk = malloc(pqc_kem_secret_key_size(kem));
    ct = malloc(pqc_kem_ciphertext_size(kem));
    ss1 = malloc(pqc_kem_shared_secret_size(kem));
    ss2 = malloc(pqc_kem_shared_secret_size(kem));
    ok = pk && sk && ct && ss1 && ss2
        && pqc_kem_keygen(kem, pk, sk) == PQC_OK
        && pqc_kem_encaps(kem, ct, ss1, pk) == PQC_OK
        && pqc_kem_decaps(kem, ss2, ct, sk) == PQC_OK
        && memcmp(ss1, ss2, pqc_kem_shared_secret_size(kem)) == 0;
    printf("libpqc-dyber %s: ML-KEM-768 round trip %s\n", pqc_version(),
           ok ? "ok" : "FAILED");
    free(pk); free(sk); free(ct); free(ss1); free(ss2);
    pqc_kem_free(kem);
    return ok ? 0 : 1;
}
