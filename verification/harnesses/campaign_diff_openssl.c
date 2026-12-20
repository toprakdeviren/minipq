#define _POSIX_C_SOURCE 200809L
/*
 * campaign_diff_openssl.c — Cross-implementation interoperability testing of
 * dist/minipq.c against OpenSSL 3.5+ / 4.x across all 6 ML-KEM and ML-DSA
 * parameter sets (both directions: minipq -> OpenSSL and OpenSSL -> minipq).
 */

#include "minipq.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int ossl_rng(uint8_t *out, size_t len, void *ctx) {
    (void)ctx;
    return RAND_bytes(out, (int)len) == 1 ? 0 : -1;
}

static uint64_t g_ops = 0, g_asserts = 0, g_fails = 0;
#define CHECK(cond, msg) do { g_asserts++; if (!(cond)) { fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); g_fails++; return 1; } } while (0)

static int test_kem_ossl(minipq_alg alg, const char *ossl_name, int iters) {
    minipq_sizes sz;
    CHECK(minipq_get_sizes(alg, &sz) == MINIPQ_OK, "get_sizes");
    uint8_t *pk = malloc(sz.pk), *sk = malloc(sz.sk), *ct = malloc(sz.ct);
    uint8_t ss1[32], ss2[32];

    for (int i = 0; i < iters; i++) {
        /* Direction A: minipq keygen -> OpenSSL encaps -> minipq decaps */
        CHECK(minipq_kem_keypair(alg, pk, sz.pk, sk, sz.sk, ossl_rng, NULL) == MINIPQ_OK, "mp kg");
        EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key_ex(NULL, ossl_name, NULL, pk, sz.pk);
        CHECK(pkey != NULL, "ossl import pk");
        EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        CHECK(ectx != NULL && EVP_PKEY_encapsulate_init(ectx, NULL) == 1, "ossl enc init");
        size_t ct_len = sz.ct, ss_len = 32;
        CHECK(EVP_PKEY_encapsulate(ectx, ct, &ct_len, ss1, &ss_len) == 1 && ct_len == sz.ct && ss_len == 32, "ossl enc");
        EVP_PKEY_CTX_free(ectx);
        EVP_PKEY_free(pkey);
        CHECK(minipq_kem_decaps(alg, ss2, 32, ct, sz.ct, sk, sz.sk) == MINIPQ_OK, "mp dec");
        CHECK(memcmp(ss1, ss2, 32) == 0, "dir A ss match");

        /* Direction B: OpenSSL keygen -> minipq encaps -> OpenSSL decaps */
        EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, ossl_name, NULL);
        EVP_PKEY *kp = NULL;
        CHECK(kctx != NULL && EVP_PKEY_keygen_init(kctx) == 1 && EVP_PKEY_keygen(kctx, &kp) == 1, "ossl kg");
        EVP_PKEY_CTX_free(kctx);
        size_t pub_len = sz.pk;
        CHECK(EVP_PKEY_get_raw_public_key(kp, pk, &pub_len) == 1 && pub_len == sz.pk, "ossl export pk");
        CHECK(minipq_kem_encaps(alg, ct, sz.ct, ss1, 32, pk, sz.pk, ossl_rng, NULL) == MINIPQ_OK, "mp enc");
        EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(NULL, kp, NULL);
        ss_len = 32;
        CHECK(dctx != NULL && EVP_PKEY_decapsulate_init(dctx, NULL) == 1 &&
              EVP_PKEY_decapsulate(dctx, ss2, &ss_len, ct, sz.ct) == 1 && ss_len == 32, "ossl dec");
        EVP_PKEY_CTX_free(dctx);
        EVP_PKEY_free(kp);
        CHECK(memcmp(ss1, ss2, 32) == 0, "dir B ss match");
        g_ops += 6;
    }
    free(pk); free(sk); free(ct);
    printf("  [PASS] %-12s <-> OpenSSL (%s): %d bi-dir iters (%d crypto ops)\n",
           ossl_name, OPENSSL_VERSION_STR, iters, iters * 6);
    return 0;
}

static int test_dsa_ossl(minipq_alg alg, const char *ossl_name, int iters) {
    minipq_sizes sz;
    CHECK(minipq_get_sizes(alg, &sz) == MINIPQ_OK, "get_sizes");
    uint8_t *pk = malloc(sz.pk), *sk = malloc(sz.sk), *sig = malloc(sz.sig);
    uint8_t msg[64], ctx[16];

    for (int i = 0; i < iters; i++) {
        size_t mlen = (size_t)(i % 64);
        size_t clen = (size_t)(i % 16);
        CHECK(RAND_bytes(msg, (int)mlen) == 1 && RAND_bytes(ctx, (int)clen) == 1, "rand msg/ctx");
        OSSL_PARAM params[2];
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx, clen);
        params[1] = OSSL_PARAM_construct_end();

        /* Direction A: minipq keygen + sign(ctx) -> OpenSSL verify(ctx) */
        CHECK(minipq_dsa_keypair(alg, pk, sz.pk, sk, sz.sk, ossl_rng, NULL) == MINIPQ_OK, "mp dsa kg");
        CHECK(minipq_dsa_sign(alg, sig, sz.sig, msg, mlen, ctx, clen, sk, sz.sk, ossl_rng, NULL) == MINIPQ_OK, "mp dsa sign");
        EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key_ex(NULL, ossl_name, NULL, pk, sz.pk);
        CHECK(pkey != NULL, "ossl import dsa pk");
        EVP_SIGNATURE *sig_alg = EVP_SIGNATURE_fetch(NULL, ossl_name, NULL);
        EVP_PKEY_CTX *vctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        CHECK(sig_alg && vctx && EVP_PKEY_verify_message_init(vctx, sig_alg, params) == 1 &&
              EVP_PKEY_verify(vctx, sig, sz.sig, msg, mlen) == 1, "ossl verify mp sig");
        EVP_PKEY_CTX_free(vctx);
        EVP_PKEY_free(pkey);

        /* Direction B: OpenSSL keygen + sign(ctx) -> minipq verify(ctx) */
        EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, ossl_name, NULL);
        EVP_PKEY *kp = NULL;
        CHECK(kctx != NULL && EVP_PKEY_keygen_init(kctx) == 1 && EVP_PKEY_keygen(kctx, &kp) == 1, "ossl dsa kg");
        EVP_PKEY_CTX_free(kctx);
        size_t pub_len = sz.pk, sig_len = sz.sig;
        CHECK(EVP_PKEY_get_raw_public_key(kp, pk, &pub_len) == 1 && pub_len == sz.pk, "ossl export dsa pk");
        EVP_PKEY_CTX *sctx = EVP_PKEY_CTX_new_from_pkey(NULL, kp, NULL);
        CHECK(sctx && EVP_PKEY_sign_message_init(sctx, sig_alg, params) == 1 &&
              EVP_PKEY_sign(sctx, sig, &sig_len, msg, mlen) == 1 && sig_len == sz.sig, "ossl dsa sign");
        EVP_PKEY_CTX_free(sctx);
        EVP_SIGNATURE_free(sig_alg);
        EVP_PKEY_free(kp);
        CHECK(minipq_dsa_verify(alg, sig, sig_len, msg, mlen, ctx, clen, pk, sz.pk) == MINIPQ_OK, "mp verify ossl sig");
        g_ops += 6;
    }
    free(pk); free(sk); free(sig);
    printf("  [PASS] %-12s <-> OpenSSL (%s): %d bi-dir iters (%d crypto ops)\n",
           ossl_name, OPENSSL_VERSION_STR, iters, iters * 6);
    return 0;
}

int main(void) {
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    printf("===============================================================================\n");
    printf("minipq v0.1 <-> OpenSSL %s Bi-Directional Interoperability\n", OpenSSL_version(OPENSSL_VERSION));
    printf("===============================================================================\n");

    if (test_kem_ossl(MINIPQ_MLKEM512,  "ML-KEM-512",  500) != 0) return 1;
    if (test_kem_ossl(MINIPQ_MLKEM768,  "ML-KEM-768",  500) != 0) return 1;
    if (test_kem_ossl(MINIPQ_MLKEM1024, "ML-KEM-1024", 500) != 0) return 1;
    if (test_dsa_ossl(MINIPQ_MLDSA44,   "ML-DSA-44",   200) != 0) return 1;
    if (test_dsa_ossl(MINIPQ_MLDSA65,   "ML-DSA-65",   200) != 0) return 1;
    if (test_dsa_ossl(MINIPQ_MLDSA87,   "ML-DSA-87",   200) != 0) return 1;

    clock_gettime(CLOCK_MONOTONIC, &t1);
    double elapsed = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) * 1e-9;
    printf("-------------------------------------------------------------------------------\n");
    printf("OPS=%llu  ASSERTS=%llu  FAIL=%llu  TIME=%.2fs\n",
           (unsigned long long)g_ops, (unsigned long long)g_asserts,
           (unsigned long long)g_fails, elapsed);
    printf("===============================================================================\n");
    return 0;
}
